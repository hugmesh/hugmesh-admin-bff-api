package net.hugmesh.adminbff.nodereport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import net.hugmesh.adminbff.imagegen.DeviceDialIdentity;
import net.hugmesh.adminbff.web.dto.ImageBuildIngestRequest;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * Creates a device's own node report client in Casdoor when its image build completes
 * (hugmesh-generator#748, option A; "Yes, build it" 2026-12-14).
 *
 * <p>The generator mints the client with the device's key stick: client id
 * {@code node-report-<device id>}, a random secret installed on the node, and the same secret
 * escrowed to Vault ({@code hugmesh/device/<device id>/node-report}, property
 * {@code client_secret}). The generator's ExternalSecret {@code node-report-clients} finds every
 * device's doc and syncs them all into ONE Secret, mounted at {@link #secretDir}: the file
 * {@code node-report-<device id>} holds the Vault doc as JSON, {@code {"client_secret": "..."}}.
 * (The older per-device layout, a directory {@code node-report-<device id>/} holding
 * {@code client_secret}, is still read.) On the build's COMPLETED ingest this class:
 * <ol>
 *   <li>creates the Casdoor application {@code node-report-<device id>} (client-credentials only)
 *       with that secret, its tokens naming {@code ROLE_NODE_REPORT}, unless it already exists; when it exists with another secret (the device
 *       was re-keyed: a new stick is a new secret), replaces only its secret;</li>
 *   <li>creates its machine account {@code svc-node-report-<device id>}, unless it exists;</li>
 *   <li>adds that account to {@code ROLE_NODE_REPORT}, the narrow role admin-bff admits on the
 *       two node report endpoints only.</li>
 * </ol>
 * The client is bound to one node on its first report (the report binding guard, admin-bff #245).
 *
 * <p>{@link NodeReportClientReconciler} runs the same steps on a timer for every device in the
 * mounted Secret, so neither a key-stick device (no build ingest ever runs for it) nor a re-keyed
 * one needs the admin action by hand.
 *
 * <p>The client id is never taken from the body: it is derived from the device id the BFF minted
 * for the build, and the body's {@code nodeReportClientId} only says that the build minted one
 * (it must equal the derived value).
 *
 * <p><b>Ships dark.</b> Nothing happens unless both {@code node-report.provision.enabled} and
 * {@code casdoor.admin.enabled} are true. Every failure is a WARN and never fails the ingest: the
 * node keeps reporting with the shared service token until its client exists.
 */
@Component
public class NodeReportClientProvisioner {

    private static final Logger log = LoggerFactory.getLogger(NodeReportClientProvisioner.class);

    static final String CLIENT_PREFIX = "node-report-";
    /** The minted client id shape; the same rule the report binding admits a client by. */
    static final java.util.regex.Pattern CLIENT_ID = java.util.regex.Pattern.compile("^node-report-[a-z0-9-]{1,64}$");
    static final String ACCOUNT_PREFIX = "svc-";
    static final String ROLE = "ROLE_NODE_REPORT";
    /**
     * The token names the role itself. Casdoor issues a client-credentials token for the application, so the
     * account's role membership never reaches it (measured on 3.80.0, hugmesh-generator#748).
     */
    static final List<Map<String, String>> TOKEN_ROLES = List.of(
            Map.of("name", "roles", "category", "Static Value", "value", ROLE, "type", "Array"));
    /** The secret's property in the Vault doc, and its file name in the per-device layout. */
    static final String SECRET_FILE = "client_secret";
    private static final ObjectMapper JSON = new ObjectMapper();
    /** Casdoor applications are owned by the organization's owner, never the org itself
     *  (see the generator's casdoor init-data notes: a wrong owner makes add-user refuse). */
    static final String APP_OWNER = "admin";

    private final @Nullable WebClient http;
    private final String organization;
    private final Path secretDir;

    @Autowired
    public NodeReportClientProvisioner(
            @Value("${node-report.provision.enabled:false}") boolean enabled,
            @Value("${node-report.provision.secret-dir:/var/run/secrets/node-report}") String secretDir,
            @Value("${casdoor.admin.enabled:false}") boolean casdoorAdmin,
            @Value("${casdoor.admin.base-url:${casdoor.gateway-base:http://casdoor.hugmesh-pki.svc.cluster.local:8000}}") String baseUrl,
            @Value("${casdoor.admin.client-id:admin-bff}") String clientId,
            @Value("${casdoor.admin.client-secret:}") String clientSecret,
            @Value("${casdoor.admin.organization:${casdoor.organization:hugmesh}}") String organization) {
        this(enabled && casdoorAdmin
                        ? WebClient.builder().baseUrl(baseUrl).defaultHeader("Authorization", "Basic "
                                + Base64.getEncoder().encodeToString(
                                        (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8)))
                                .build()
                        : null,
                organization, Path.of(secretDir));
    }

    /** Test seam: a stubbed WebClient, or null for "dark". */
    NodeReportClientProvisioner(@Nullable WebClient http, String organization, Path secretDir) {
        this.http = http;
        this.organization = organization;
        this.secretDir = secretDir;
    }

    /** A provisioner that never does anything (the ships-dark state). */
    public static NodeReportClientProvisioner dark() {
        return new NodeReportClientProvisioner(null, "hugmesh", Path.of("/nonexistent"));
    }

    public boolean enabled() {
        return http != null;
    }

    /** The client id the generator mints for a device. */
    public static String clientIdFor(String deviceId) {
        return CLIENT_PREFIX + deviceId;
    }

    /**
     * Create the build's device report client, when the build completed and minted one. Never
     * errors: a skip or a Casdoor failure is a WARN.
     */
    public Mono<Void> provision(String buildId, ImageBuildIngestRequest in) {
        if (http == null || !in.isCompleted() || in.nodeReportClientId() == null) {
            return Mono.empty();
        }
        String deviceId = DeviceDialIdentity.mintDeviceId(buildId);
        String client = clientIdFor(deviceId);
        if (!deviceId.equals(in.deviceId()) || !client.equals(in.nodeReportClientId())) {
            log.warn("[node-report] client for build {} skipped: the report does not name the device"
                    + " minted for this build ({})", buildId, deviceId);
            return Mono.empty();
        }
        if (!CLIENT_ID.matcher(client).matches()) {
            log.warn("[node-report] client for build {} skipped: derived client id has the wrong shape",
                    buildId);
            return Mono.empty();
        }
        return ensureClient(client)
                .doOnSuccess(v -> log.info("[node-report] report client {} ready for build {}", client, buildId))
                .onErrorResume(e -> {
                    log.warn("[node-report] client {} for build {} not created: {}", client, buildId,
                            e.getMessage());
                    return Mono.empty();
                });
    }

    /** Why an admin's request to create a device's report client did not happen. */
    public enum Refusal {
        /** {@code node-report.provision.enabled} or {@code casdoor.admin.enabled} is off. */
        OFF,
        /** The device id is not the shape the generator mints. */
        BAD_DEVICE_ID,
        /** No synced secret for the device: its key stick never minted one, or Vault has not synced. */
        NO_SECRET,
        /** Casdoor refused or could not be reached. */
        CASDOOR
    }

    /** An admin's request failed; {@link #getMessage()} names why, never the secret. */
    public static final class ProvisionRefused extends RuntimeException {
        private final Refusal reason;

        ProvisionRefused(Refusal reason, String message) {
            super(message);
            this.reason = reason;
        }

        public Refusal reason() {
            return reason;
        }
    }

    /**
     * The admin action for a device set up from a key stick (hugmesh-generator#748): such a device
     * never reports a cluster build, so {@link #provision} never runs for it. Creates the same
     * client, account and role membership from the device's escrowed secret (or replaces the
     * client's secret after a re-key), and is safe to repeat.
     * Unlike {@link #provision}, a failure is an error ({@link ProvisionRefused}) the admin sees.
     *
     * @return the client id, once Casdoor has the client, its account and the role membership
     */
    public Mono<String> provisionDevice(String deviceId) {
        if (http == null) {
            return Mono.error(new ProvisionRefused(Refusal.OFF,
                    "creating node report clients is switched off on this mesh"));
        }
        String client = deviceId == null ? "" : clientIdFor(deviceId);
        if (!CLIENT_ID.matcher(client).matches()) {
            return Mono.error(new ProvisionRefused(Refusal.BAD_DEVICE_ID,
                    "not a device id the key stick mints"));
        }
        return readSecret(client)
                .onErrorMap(e -> !(e instanceof ProvisionRefused),
                        e -> new ProvisionRefused(Refusal.NO_SECRET, e.getMessage()))
                .flatMap(secret -> ensureClient(client, secret)
                        .onErrorMap(e -> new ProvisionRefused(Refusal.CASDOOR,
                                "Casdoor did not take the client: " + e.getMessage())))
                .thenReturn(client)
                .doOnSuccess(c -> log.info("[node-report] report client {} ready (admin action)", c));
    }

    /** Create the client, its machine account and the role membership; each step only if missing. */
    private Mono<Void> ensureClient(String client) {
        return readSecret(client).flatMap(secret -> ensureClient(client, secret));
    }

    /**
     * The client ids that have a synced secret in the mount: a bundle file {@code <client>} or a
     * per-device directory {@code <client>/client_secret}. Only names of the minted shape count, so
     * kubelet's own {@code ..data} entries are skipped. Empty when dark or when nothing is mounted.
     */
    public Flux<String> syncedClients() {
        if (http == null) {
            return Flux.empty();
        }
        return Mono.fromCallable(this::listSyncedClients)
                .onErrorMap(IOException.class, e -> new IllegalStateException("cannot list " + secretDir))
                .flatMapIterable(names -> names)
                .subscribeOn(Schedulers.boundedElastic());
    }

    private List<String> listSyncedClients() throws IOException {
        if (!Files.isDirectory(secretDir)) {
            return List.of();
        }
        try (Stream<Path> entries = Files.list(secretDir)) {
            return entries
                    .filter(e -> Files.isRegularFile(e) || Files.isRegularFile(e.resolve(SECRET_FILE)))
                    .map(e -> e.getFileName().toString())
                    .filter(n -> CLIENT_ID.matcher(n).matches())
                    .sorted()
                    .toList();
        }
    }

    /**
     * Bring one synced client's Casdoor side in line with its secret: create what is missing, or
     * replace the secret after a re-key. {@code appliedFingerprint} is what the last successful
     * call returned for this client; when the secret still has that fingerprint, Casdoor is not
     * called at all. Returns the secret's fingerprint (a SHA-256, never the secret) once Casdoor
     * matches it.
     */
    public Mono<String> reconcile(String client, @Nullable String appliedFingerprint) {
        if (http == null) {
            return Mono.empty();
        }
        if (!CLIENT_ID.matcher(client).matches()) {
            return Mono.error(new IllegalArgumentException("not a node report client id"));
        }
        return readSecret(client).flatMap(secret -> {
            String fingerprint = fingerprint(secret);
            return fingerprint.equals(appliedFingerprint) ? Mono.just(fingerprint)
                    : ensureClient(client, secret).thenReturn(fingerprint);
        });
    }

    static String fingerprint(String secret) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(secret.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(d);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private Mono<Void> ensureClient(String client, String secret) {
        return ensureApplication(client, secret)
                .then(Mono.defer(() -> ensureAccount(ACCOUNT_PREFIX + client)))
                .then(Mono.defer(() -> ensureRoleMember(ACCOUNT_PREFIX + client)));
    }

    /** The mounted secret, or an error naming what is missing (never the value). */
    Mono<String> readSecret(String client) {
        Path bundled = secretDir.resolve(client);
        Path perDevice = bundled.resolve(SECRET_FILE);
        return Mono.fromCallable(() -> loadSecret(bundled, perDevice))
                .onErrorMap(IOException.class, e -> new IllegalStateException("cannot read " + bundled))
                .subscribeOn(Schedulers.boundedElastic());
    }

    /**
     * The bundle's file {@code <client>} (the Vault doc as JSON) first, else the per-device
     * {@code <client>/client_secret}. A bundle file that is not JSON is taken as the bare secret.
     */
    private static String loadSecret(Path bundled, Path perDevice) throws IOException {
        String secret;
        if (Files.isRegularFile(bundled)) {
            secret = fromBundle(Files.readString(bundled, StandardCharsets.UTF_8).strip(), bundled);
        } else if (Files.isRegularFile(perDevice)) {
            secret = Files.readString(perDevice, StandardCharsets.UTF_8).strip();
        } else {
            throw new IllegalStateException("no synced secret at " + bundled
                    + " (the device's Vault escrow is not in the node-report-clients Secret yet)");
        }
        if (secret.length() < 32) {
            throw new IllegalStateException("the synced secret at " + bundled + " is too short");
        }
        return secret;
    }

    private static String fromBundle(String content, Path file) {
        if (!content.startsWith("{")) {
            return content;
        }
        JsonNode value;
        try {
            value = JSON.readTree(content).get(SECRET_FILE);
        } catch (IOException e) {
            throw new IllegalStateException("the synced doc at " + file + " is not valid JSON");
        }
        if (value == null || !value.isTextual()) {
            throw new IllegalStateException("the synced doc at " + file + " has no " + SECRET_FILE);
        }
        return value.asText().strip();
    }

    /**
     * Create the application, or, when it exists with another secret, replace only its secret.
     * admin-bff's Casdoor client (an application, which Casdoor treats as a global admin) reads the
     * stored secret in clear; a masked or missing one counts as different, and replacing it with
     * the same value changes nothing.
     */
    @SuppressWarnings("unchecked")
    private Mono<Void> ensureApplication(String client, String secret) {
        return http.get().uri(u -> u.path("/api/get-application").queryParam("id", APP_OWNER + "/" + client).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(r -> r.get("data") instanceof Map<?, ?> app
                        ? keepInLine(client, (Map<String, Object>) app, secret)
                        : addApplication(client, secret));
    }

    /** The application exists: leave it when its secret matches, else replace only the secret. */
    private Mono<Void> keepInLine(String client, Map<String, Object> app, String secret) {
        if (!client.equals(app.get("clientId"))) {
            return Mono.error(new IllegalStateException("Casdoor already has an application named "
                    + client + " with another client id; it was left alone"));
        }
        Mono<Void> role = TOKEN_ROLES.equals(app.get("tokenAttributes")) ? Mono.empty() : nameRole(client, app, secret);
        return secret.equals(app.get("clientSecret")) ? role
                : replaceSecret(client, app, secret).then(role);
    }

    /** What makes a token of this application carry {@link #ROLE}, and lets nobody else sign in for it. */
    private static Map<String, Object> tokenShape() {
        Map<String, Object> shape = new LinkedHashMap<>();
        shape.put("grantTypes", List.of("client_credentials"));
        shape.put("tokenFormat", "JWT-Custom");
        shape.put("tokenFields", List.of("Id", "Name"));
        shape.put("tokenAttributes", TOKEN_ROLES);
        return shape;
    }

    /** An application from before {@link #TOKEN_ROLES}: write the token's shape, nothing else. */
    private Mono<Void> nameRole(String client, Map<String, Object> app, String secret) {
        Map<String, Object> body = new LinkedHashMap<>(app);
        body.put("clientSecret", secret);
        body.putAll(tokenShape());
        log.info("[node-report] the tokens of client {} carried no role; setting {}", client, ROLE);
        return http.post().uri(u -> u.path("/api/update-application")
                        .queryParam("id", APP_OWNER + "/" + client)
                        .queryParam("columns", String.join(",", tokenShape().keySet())).build())
                .bodyValue(body).retrieve().bodyToMono(Map.class)
                .flatMap(r -> requireOk("update-application", r));
    }

    /**
     * Replace the stored secret of an existing application (the device was re-keyed). Only the
     * {@code client_secret} column is written ({@code columns=clientSecret}); the rest of the body
     * is the application as Casdoor returned it, which its update checks need.
     */
    private Mono<Void> replaceSecret(String client, Map<String, Object> app, String secret) {
        Map<String, Object> body = new LinkedHashMap<>(app);
        body.put("clientSecret", secret);
        log.info("[node-report] client {} holds another secret in Casdoor (the device was re-keyed);"
                + " replacing it", client);
        return http.post().uri(u -> u.path("/api/update-application")
                        .queryParam("id", APP_OWNER + "/" + client)
                        .queryParam("columns", "clientSecret").build())
                .bodyValue(body).retrieve().bodyToMono(Map.class)
                .flatMap(r -> requireOk("update-application", r));
    }

    private Mono<Void> addApplication(String client, String secret) {
        Map<String, Object> app = new LinkedHashMap<>();
        app.put("owner", APP_OWNER);
        app.put("name", client);
        app.put("displayName", "hugmesh node report " + client.substring(CLIENT_PREFIX.length()));
        app.put("organization", organization);
        app.put("clientId", client);
        app.put("clientSecret", secret);
        app.putAll(tokenShape());
        app.put("redirectUris", List.of());
        app.put("enablePassword", false);
        app.put("enableSignUp", false);
        app.put("expireInHours", 1);
        app.put("tokenSigningMethod", "RS256");
        return http.post().uri("/api/add-application").bodyValue(app).retrieve().bodyToMono(Map.class)
                .flatMap(r -> requireOk("add-application", r));
    }

    private Mono<Void> ensureAccount(String account) {
        return http.get().uri(u -> u.path("/api/get-user").queryParam("id", organization + "/" + account).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(r -> r.get("data") != null ? Mono.<Void>empty() : addAccount(account));
    }

    private Mono<Void> addAccount(String account) {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("owner", organization);
        user.put("name", account);
        user.put("displayName", account);
        user.put("type", "normal-user");
        user.put("isAdmin", false);
        user.put("isForbidden", false);
        user.put("isDeleted", false);
        return http.post().uri("/api/add-user").bodyValue(user).retrieve().bodyToMono(Map.class)
                .flatMap(r -> requireOk("add-user", r));
    }

    @SuppressWarnings("unchecked")
    private Mono<Void> ensureRoleMember(String account) {
        String member = organization + "/" + account;
        return http.get().uri(u -> u.path("/api/get-role").queryParam("id", organization + "/" + ROLE).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(r -> addRoleMember((Map<String, Object>) r.get("data"), member));
    }

    private Mono<Void> addRoleMember(Map<String, Object> role, String member) {
        if (role == null) {
            return Mono.error(new IllegalStateException(ROLE + " does not exist in Casdoor"));
        }
        List<String> users = new ArrayList<>();
        if (role.get("users") instanceof List<?> l) {
            l.forEach(u -> users.add(String.valueOf(u)));
        }
        if (users.contains(member)) {
            return Mono.empty();
        }
        users.add(member);
        Map<String, Object> body = new LinkedHashMap<>(role);
        body.put("users", users);
        return http.post().uri(u -> u.path("/api/update-role").queryParam("id", organization + "/" + ROLE).build())
                .bodyValue(body).retrieve().bodyToMono(Map.class)
                .flatMap(res -> requireOk("update-role " + ROLE, res));
    }

    private static Mono<Void> requireOk(String what, Map<?, ?> r) {
        return "ok".equals(r.get("status")) ? Mono.empty()
                : Mono.error(new IllegalStateException(what + " was refused: " + r.get("msg")));
    }
}

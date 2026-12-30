package net.hugmesh.adminbff.nodereport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import com.fasterxml.jackson.databind.ObjectMapper;
import net.hugmesh.adminbff.imagegen.DeviceDialIdentity;
import net.hugmesh.adminbff.web.dto.ImageBuildIngestRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.client.reactive.MockClientHttpRequest;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Creating a device's own node report client in Casdoor on its build's COMPLETED ingest
 * (hugmesh-generator#748).
 */
class NodeReportClientProvisionerTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String BUILD = "B0a1b2c3-d4e5-f6a7";
    private static final String DEVICE = DeviceDialIdentity.mintDeviceId(BUILD);
    private static final String CLIENT = "node-report-" + DEVICE;
    private static final String SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @TempDir Path secrets;

    /** One recorded Casdoor call: method, path+query, and the JSON body (null for a GET). */
    record Call(String method, String target, Map<String, Object> body) {}

    private final List<Call> calls = new ArrayList<>();

    /** A stub Casdoor: answers each call with what {@code answer} returns for it. */
    private WebClient casdoor(Function<Call, Map<String, Object>> answer) {
        ExchangeFunction stub = req -> body(req).map(b -> {
            Call c = new Call(req.method().name(),
                    req.url().getRawPath() + (req.url().getRawQuery() == null ? "" : "?" + req.url().getRawQuery()), b);
            calls.add(c);
            try {
                return ClientResponse.create(HttpStatus.OK)
                        .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                        .body(JSON.writeValueAsString(answer.apply(c))).build();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        return WebClient.builder().exchangeFunction(stub).build();
    }

    @SuppressWarnings("unchecked")
    private static Mono<Map<String, Object>> body(ClientRequest req) {
        MockClientHttpRequest out = new MockClientHttpRequest(req.method(), req.url());
        return req.body().insert(out, new org.springframework.web.reactive.function.BodyInserter.Context() {
                    @Override public List<org.springframework.http.codec.HttpMessageWriter<?>> messageWriters() {
                        return org.springframework.web.reactive.function.client.ExchangeStrategies.withDefaults().messageWriters();
                    }
                    @Override public java.util.Optional<org.springframework.http.server.reactive.ServerHttpRequest> serverRequest() {
                        return java.util.Optional.empty();
                    }
                    @Override public Map<String, Object> hints() {
                        return Map.of();
                    }
                })
                .then(Mono.defer(() -> out.getBodyAsString()))
                .map(s -> {
                    try {
                        return s.isEmpty() ? Map.<String, Object>of() : (Map<String, Object>) JSON.readValue(s, Map.class);
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                })
                .defaultIfEmpty(Map.of());
    }

    /** A fresh Casdoor: no app, no account, an empty ROLE_NODE_REPORT. */
    private static Map<String, Object> fresh(Call c) {
        if (c.method().equals("GET") && c.target().startsWith("/api/get-role")) {
            return Map.of("status", "ok", "data", Map.of("owner", "hugmesh", "name", "ROLE_NODE_REPORT",
                    "users", List.of(), "isEnabled", true));
        }
        if (c.method().equals("GET")) {
            return Map.of("status", "ok");   // data absent = not found
        }
        return Map.of("status", "ok");
    }

    /** The application as Casdoor's get-application returns it to an admin client (secret in clear). */
    private static Map<String, Object> existing(String storedSecret) {
        return Map.of("owner", "admin", "name", CLIENT, "organization", "hugmesh", "clientId", CLIENT,
                "clientSecret", storedSecret, "grantTypes", List.of("client_credentials"),
                "enablePassword", false, "expireInHours", 1,
                "tokenAttributes", NodeReportClientProvisioner.TOKEN_ROLES);
    }

    /** Casdoor already has the account and the role membership; the application answers {@code app}. */
    private Map<String, Object> withApp(Call c, Map<String, Object> app) {
        if (c.target().startsWith("/api/get-application")) {
            return Map.of("status", "ok", "data", app);
        }
        if (c.target().startsWith("/api/get-role")) {
            return Map.of("status", "ok", "data", Map.of("name", "ROLE_NODE_REPORT",
                    "users", List.of("hugmesh/svc-" + CLIENT)));
        }
        if (c.method().equals("GET")) {
            return Map.of("status", "ok", "data", Map.of("name", "svc-" + CLIENT));
        }
        return Map.of("status", "ok");
    }

    private void syncedSecret(String value) throws Exception {
        Path dir = Files.createDirectories(secrets.resolve(CLIENT));
        Files.writeString(dir.resolve("client_secret"), value + "\n");
    }

    /** The bundled layout: one file per device in the node-report-clients Secret. */
    private void bundledSecret(String content) throws Exception {
        Files.writeString(secrets.resolve(CLIENT), content);
    }

    private static ImageBuildIngestRequest completed(String deviceId, String clientId) {
        return new ImageBuildIngestRequest("COMPLETED", "img", "keys", deviceId, null, null, null,
                null, null, null, null, null, null, clientId);
    }

    @Test
    void completedBuild_createsTheClient_itsAccount_andAddsItToTheRole() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);

        StepVerifier.create(p.provision(BUILD, completed(DEVICE, CLIENT))).verifyComplete();

        assertThat(calls).extracting(c -> c.method() + " " + c.target().replaceAll("\\?.*", ""))
                .containsExactly("GET /api/get-application", "POST /api/add-application",
                        "GET /api/get-user", "POST /api/add-user",
                        "GET /api/get-role", "POST /api/update-role");
        Map<String, Object> app = calls.get(1).body();
        assertThat(app).containsEntry("owner", "admin").containsEntry("name", CLIENT)
                .containsEntry("organization", "hugmesh").containsEntry("clientId", CLIENT)
                .containsEntry("clientSecret", SECRET)
                .containsEntry("grantTypes", List.of("client_credentials"))
                .containsEntry("enablePassword", false).containsEntry("enableSignUp", false)
                .containsEntry("tokenFormat", "JWT-Custom")
                .containsEntry("tokenAttributes", NodeReportClientProvisioner.TOKEN_ROLES);
        assertThat(calls.get(0).target()).contains("id=admin/" + CLIENT);
        assertThat(calls.get(3).body()).containsEntry("owner", "hugmesh")
                .containsEntry("name", "svc-" + CLIENT).containsEntry("type", "normal-user")
                .containsEntry("isAdmin", false);
        assertThat(calls.get(5).target()).contains("id=hugmesh/ROLE_NODE_REPORT");
        assertThat(calls.get(5).body()).containsEntry("users", List.of("hugmesh/svc-" + CLIENT));
    }

    @Test
    void secondRun_changesNothing_whenAllThreeAlreadyExist() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(c -> c.target().startsWith("/api/get-role")
                ? Map.of("status", "ok", "data", Map.of("name", "ROLE_NODE_REPORT",
                        "users", List.of("hugmesh/other", "hugmesh/svc-" + CLIENT)))
                : Map.of("status", "ok", "data", existing(SECRET))), "hugmesh", secrets);

        StepVerifier.create(p.provision(BUILD, completed(DEVICE, CLIENT))).verifyComplete();

        assertThat(calls).extracting(Call::method).containsOnly("GET");
    }

    @Test
    void roleUpdate_keepsTheRolesOtherMembers() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(c -> c.target().startsWith("/api/get-role")
                ? Map.of("status", "ok", "data", Map.of("name", "ROLE_NODE_REPORT", "users", List.of("hugmesh/svc-node-report-dev-old")))
                : fresh(c)), "hugmesh", secrets);

        StepVerifier.create(p.provision(BUILD, completed(DEVICE, CLIENT))).verifyComplete();

        assertThat(calls.get(calls.size() - 1).body()).containsEntry("users",
                List.of("hugmesh/svc-node-report-dev-old", "hugmesh/svc-" + CLIENT));
    }

    @Test
    void noSyncedSecret_createsNothing_andDoesNotFail() {
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);
        StepVerifier.create(p.provision(BUILD, completed(DEVICE, CLIENT))).verifyComplete();
        assertThat(calls).isEmpty();
    }

    @Test
    void aShortSecret_isRefused() throws Exception {
        syncedSecret("short");
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);
        StepVerifier.create(p.provision(BUILD, completed(DEVICE, CLIENT))).verifyComplete();
        assertThat(calls).isEmpty();
    }

    @Test
    void theClientIdIsDerived_aReportNamingAnotherClientOrDevice_createsNothing() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);
        StepVerifier.create(p.provision(BUILD, completed(DEVICE, "node-report-dev-victim"))).verifyComplete();
        StepVerifier.create(p.provision(BUILD, completed("dev-victim", CLIENT))).verifyComplete();
        assertThat(calls).isEmpty();
    }

    @Test
    void aBuildWithoutAClient_aFailedBuild_orTheDarkState_createNothing() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);
        StepVerifier.create(p.provision(BUILD, completed(DEVICE, null))).verifyComplete();
        StepVerifier.create(p.provision(BUILD, new ImageBuildIngestRequest("FAILED", null, null, DEVICE,
                null, null, null, null, null, null, null, null, "boom", CLIENT))).verifyComplete();
        StepVerifier.create(NodeReportClientProvisioner.dark().provision(BUILD, completed(DEVICE, CLIENT)))
                .verifyComplete();
        assertThat(calls).isEmpty();
        assertThat(NodeReportClientProvisioner.dark().enabled()).isFalse();
    }

    @Test
    void aCasdoorRefusal_stopsTheChain_withoutFailingTheIngest() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(c -> c.target().startsWith("/api/add-application")
                ? Map.of("status", "error", "msg", "nope") : fresh(c)), "hugmesh", secrets);

        StepVerifier.create(p.provision(BUILD, completed(DEVICE, CLIENT))).verifyComplete();

        assertThat(calls).extracting(c -> c.target().replaceAll("\\?.*", ""))
                .containsExactly("/api/get-application", "/api/add-application");
    }

    @Test
    void theDerivedClientId_hasTheMintedShape() {
        assertThat(NodeReportClientProvisioner.CLIENT_ID.matcher(CLIENT).matches()).isTrue();
        assertThat(NodeReportClientProvisioner.clientIdFor("dev-abc")).isEqualTo("node-report-dev-abc");
    }

    @Test
    void anOlderReportWithoutTheField_stillBinds() throws Exception {
        String body = "{\"status\":\"COMPLETED\",\"deviceId\":\"dev-x\",\"k8sSecretName\":null}";
        // the runtime's mapper (Jackson 3), which must still pick the record's canonical constructor
        tools.jackson.databind.json.JsonMapper runtime = tools.jackson.databind.json.JsonMapper.builder().build();
        ImageBuildIngestRequest in = runtime.readValue(body, ImageBuildIngestRequest.class);
        assertThat(in.nodeReportClientId()).isNull();
        assertThat(in.deviceId()).isEqualTo("dev-x");
        assertThat(runtime.readValue("{\"status\":\"COMPLETED\",\"nodeReportClientId\":\"node-report-dev-x\"}",
                ImageBuildIngestRequest.class).nodeReportClientId()).isEqualTo("node-report-dev-x");
    }

    // ── the bundled Secret (node-report-clients): one file per device, the Vault doc as JSON ──

    @Test
    void bundledSecret_theVaultDocAsJson_isWhatTheClientIsCreatedWith() throws Exception {
        bundledSecret("{\"client_secret\":\"" + SECRET + "\"}");
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE)).expectNext(CLIENT).verifyComplete();

        assertThat(calls.get(1).body()).containsEntry("clientId", CLIENT).containsEntry("clientSecret", SECRET);
    }

    @Test
    void bundledSecret_aBareValue_isTakenAsIs() throws Exception {
        bundledSecret(SECRET + "\n");
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE)).expectNext(CLIENT).verifyComplete();

        assertThat(calls.get(1).body()).containsEntry("clientSecret", SECRET);
    }

    @Test
    void perDeviceLayout_isStillRead() throws Exception {
        syncedSecret(SECRET);   // the per-device layout: <client>/client_secret
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);

        StepVerifier.create(p.readSecret(CLIENT)).expectNext(SECRET).verifyComplete();
    }

    @Test
    void bundledSecret_withoutClientSecret_orNotJson_isRefused_withoutTheValue() throws Exception {
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);
        for (String doc : new String[] {"{\"other\":\"" + SECRET + "\"}", "{\"client_secret\":42}",
                "{not json " + SECRET}) {
            bundledSecret(doc);
            StepVerifier.create(p.provisionDevice(DEVICE))
                    .expectErrorSatisfies(e -> {
                        assertThat(refusal(e)).isEqualTo(NodeReportClientProvisioner.Refusal.NO_SECRET);
                        assertThat(e.getMessage()).doesNotContain(SECRET);
                    })
                    .verify();
        }
        assertThat(calls).isEmpty();
    }

    @Test
    void bundledSecret_tooShort_isRefused() throws Exception {
        bundledSecret("{\"client_secret\":\"short\"}");
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE))
                .expectErrorSatisfies(e -> assertThat(e.getMessage()).contains("too short"))
                .verify();
        assertThat(calls).isEmpty();
    }

    // ── the admin action for a key-stick device (no build ingest ever runs for it) ──

    @Test
    void adminAction_createsTheSameClient_accountAndRole_fromTheEscrowedSecret() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE)).expectNext(CLIENT).verifyComplete();

        assertThat(calls).extracting(c -> c.method() + " " + c.target().replaceAll("\\?.*", ""))
                .containsExactly("GET /api/get-application", "POST /api/add-application",
                        "GET /api/get-user", "POST /api/add-user",
                        "GET /api/get-role", "POST /api/update-role");
        assertThat(calls.get(1).body()).containsEntry("clientId", CLIENT).containsEntry("clientSecret", SECRET);
        assertThat(calls.get(5).body()).containsEntry("users", List.of("hugmesh/svc-" + CLIENT));
    }

    @Test
    void adminAction_repeated_changesNothing() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(c -> c.target().startsWith("/api/get-role")
                ? Map.of("status", "ok", "data", Map.of("name", "ROLE_NODE_REPORT",
                        "users", List.of("hugmesh/svc-" + CLIENT)))
                : Map.of("status", "ok", "data", existing(SECRET))), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE)).expectNext(CLIENT).verifyComplete();

        assertThat(calls).allMatch(c -> c.method().equals("GET"));
    }

    @Test
    void adminAction_whenOff_isRefused_andCallsNothing() throws Exception {
        syncedSecret(SECRET);
        StepVerifier.create(NodeReportClientProvisioner.dark().provisionDevice(DEVICE))
                .expectErrorSatisfies(e -> assertThat(refusal(e)).isEqualTo(NodeReportClientProvisioner.Refusal.OFF))
                .verify();
    }

    @Test
    void adminAction_refusesADeviceIdOfTheWrongShape_beforeReadingAnything() {
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);
        for (String bad : new String[] {"../../etc", "Dev-UPPER", "dev x", "", "a".repeat(70)}) {
            StepVerifier.create(p.provisionDevice(bad))
                    .expectErrorSatisfies(e -> assertThat(refusal(e))
                            .isEqualTo(NodeReportClientProvisioner.Refusal.BAD_DEVICE_ID))
                    .verify();
        }
        StepVerifier.create(p.provisionDevice(null))
                .expectErrorSatisfies(e -> assertThat(refusal(e))
                        .isEqualTo(NodeReportClientProvisioner.Refusal.BAD_DEVICE_ID))
                .verify();
        assertThat(calls).isEmpty();
    }

    @Test
    void adminAction_withoutASyncedSecret_saysSo_andCallsNothing() {
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE))
                .expectErrorSatisfies(e -> {
                    assertThat(refusal(e)).isEqualTo(NodeReportClientProvisioner.Refusal.NO_SECRET);
                    assertThat(e.getMessage()).contains("not in the node-report-clients Secret yet");
                })
                .verify();
        assertThat(calls).isEmpty();
    }

    @Test
    void adminAction_aCasdoorRefusal_isReported_withoutTheSecret() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(c -> c.target().startsWith("/api/add-application")
                ? Map.of("status", "error", "msg", "nope") : fresh(c)), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE))
                .expectErrorSatisfies(e -> {
                    assertThat(refusal(e)).isEqualTo(NodeReportClientProvisioner.Refusal.CASDOOR);
                    assertThat(e.getMessage()).contains("nope").doesNotContain(SECRET);
                })
                .verify();
        assertThat(calls).extracting(c -> c.target().replaceAll("\\?.*", ""))
                .doesNotContain("/api/add-user", "/api/update-role");
    }

    // ── re-keying: a new stick is a new secret; Casdoor's copy must follow it ──

    private static final String OLD_SECRET = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    @Test
    void reKeyedDevice_theClientsSecretIsReplaced_onlyThatColumn_restOfTheAppKept() throws Exception {
        bundledSecret("{\"client_secret\":\"" + SECRET + "\"}");
        var p = new NodeReportClientProvisioner(casdoor(c -> withApp(c, existing(OLD_SECRET))), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE)).expectNext(CLIENT).verifyComplete();

        assertThat(calls).extracting(c -> c.method() + " " + c.target().replaceAll("\\?.*", ""))
                .containsExactly("GET /api/get-application", "POST /api/update-application",
                        "GET /api/get-user", "GET /api/get-role");
        Call update = calls.get(1);
        assertThat(update.target()).contains("id=admin/" + CLIENT).contains("columns=clientSecret");
        assertThat(update.body()).containsEntry("clientSecret", SECRET).containsEntry("clientId", CLIENT)
                .containsEntry("organization", "hugmesh").containsEntry("name", CLIENT)
                .containsEntry("grantTypes", List.of("client_credentials"));
    }

    @Test
    void anAppWhoseTokensCarryNoRole_getsIt_onlyThoseColumns() throws Exception {
        syncedSecret(SECRET);
        Map<String, Object> old = new java.util.HashMap<>(existing(SECRET));
        old.remove("tokenAttributes");
        old.put("grantTypes", List.of("client_credentials", "password"));
        var p = new NodeReportClientProvisioner(casdoor(c -> withApp(c, old)), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE)).expectNext(CLIENT).verifyComplete();

        assertThat(calls).filteredOn(c -> c.method().equals("POST")).hasSize(1);
        Call update = calls.get(1);
        assertThat(java.net.URLDecoder.decode(update.target(), java.nio.charset.StandardCharsets.UTF_8))
                .contains("id=admin/" + CLIENT)
                .endsWith("columns=grantTypes,tokenFormat,tokenFields,tokenAttributes");
        assertThat(update.body()).containsEntry("tokenAttributes", NodeReportClientProvisioner.TOKEN_ROLES)
                .containsEntry("grantTypes", List.of("client_credentials"))
                .containsEntry("clientSecret", SECRET);
    }

    @Test
    void reKeyedDevice_onTheBuildIngest_isReplacedToo() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(c -> withApp(c, existing(OLD_SECRET))), "hugmesh", secrets);

        StepVerifier.create(p.provision(BUILD, completed(DEVICE, CLIENT))).verifyComplete();

        assertThat(calls).extracting(c -> c.target().replaceAll("\\?.*", ""))
                .contains("/api/update-application");
    }

    @Test
    void aMaskedStoredSecret_countsAsDifferent_andIsReplaced() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(c -> withApp(c, existing("***"))), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE)).expectNext(CLIENT).verifyComplete();

        assertThat(calls.get(1).target()).startsWith("/api/update-application");
        assertThat(calls.get(1).body()).containsEntry("clientSecret", SECRET);
    }

    @Test
    void anAppOfThatNameWithAnotherClientId_isLeftAlone_andTheChainStops() throws Exception {
        syncedSecret(SECRET);
        Map<String, Object> foreign = new java.util.HashMap<>(existing(OLD_SECRET));
        foreign.put("clientId", "someone-else");
        var p = new NodeReportClientProvisioner(casdoor(c -> withApp(c, foreign)), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE))
                .expectErrorSatisfies(e -> {
                    assertThat(refusal(e)).isEqualTo(NodeReportClientProvisioner.Refusal.CASDOOR);
                    assertThat(e.getMessage()).contains("another client id").doesNotContain(SECRET);
                })
                .verify();
        assertThat(calls).extracting(Call::method).containsOnly("GET");
        assertThat(calls).hasSize(1);
    }

    @Test
    void aRefusedSecretReplacement_isReported_withoutTheSecret() throws Exception {
        syncedSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(c -> c.target().startsWith("/api/update-application")
                ? Map.of("status", "error", "msg", "denied") : withApp(c, existing(OLD_SECRET))), "hugmesh", secrets);

        StepVerifier.create(p.provisionDevice(DEVICE))
                .expectErrorSatisfies(e -> {
                    assertThat(refusal(e)).isEqualTo(NodeReportClientProvisioner.Refusal.CASDOOR);
                    assertThat(e.getMessage()).contains("update-application").contains("denied")
                            .doesNotContain(SECRET).doesNotContain(OLD_SECRET);
                })
                .verify();
    }

    // ── what the sweep reads: the mounted devices, and one device brought in line ──

    @Test
    void syncedClients_listsBundleFilesAndPerDeviceDirs_ofTheMintedShapeOnly() throws Exception {
        Files.writeString(secrets.resolve("node-report-dev-aaa"), SECRET);
        Files.createDirectories(secrets.resolve("node-report-dev-bbb"));
        Files.writeString(secrets.resolve("node-report-dev-bbb").resolve("client_secret"), SECRET);
        Files.createDirectories(secrets.resolve("node-report-dev-empty"));            // no secret inside
        Files.createDirectories(secrets.resolve("..2026_12_20_06_00_00.123"));      // kubelet's own
        Files.writeString(secrets.resolve("..data"), "x");
        Files.writeString(secrets.resolve("node-report-Dev-UPPER"), SECRET);
        Files.writeString(secrets.resolve("other-file"), SECRET);
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);

        StepVerifier.create(p.syncedClients().collectList())
                .expectNext(List.of("node-report-dev-aaa", "node-report-dev-bbb"))
                .verifyComplete();
        assertThat(calls).isEmpty();
    }

    @Test
    void syncedClients_isEmpty_whenDark_orNothingIsMounted() throws Exception {
        bundledSecret(SECRET);
        StepVerifier.create(NodeReportClientProvisioner.dark().syncedClients()).verifyComplete();
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh",
                secrets.resolve("absent"));
        StepVerifier.create(p.syncedClients()).verifyComplete();
    }

    @Test
    void reconcile_skipsCasdoor_whenTheSecretStillHasTheAppliedFingerprint() throws Exception {
        bundledSecret(SECRET);
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);
        String fp = NodeReportClientProvisioner.fingerprint(SECRET);

        StepVerifier.create(p.reconcile(CLIENT, fp)).expectNext(fp).verifyComplete();
        assertThat(calls).isEmpty();

        StepVerifier.create(p.reconcile(CLIENT, null)).expectNext(fp).verifyComplete();
        assertThat(calls).extracting(Call::method).contains("POST");
        assertThat(fp).hasSize(64).doesNotContain(SECRET);
    }

    @Test
    void reconcile_refusesANameOfTheWrongShape() {
        var p = new NodeReportClientProvisioner(casdoor(NodeReportClientProvisionerTest::fresh), "hugmesh", secrets);
        StepVerifier.create(p.reconcile("../node-report-x", null)).expectError(IllegalArgumentException.class).verify();
        assertThat(calls).isEmpty();
    }

    private static NodeReportClientProvisioner.Refusal refusal(Throwable e) {
        assertThat(e).isInstanceOf(NodeReportClientProvisioner.ProvisionRefused.class);
        return ((NodeReportClientProvisioner.ProvisionRefused) e).reason();
    }
}

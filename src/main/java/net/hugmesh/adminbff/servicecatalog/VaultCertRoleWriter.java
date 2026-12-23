package net.hugmesh.adminbff.servicecatalog;

import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;

import java.time.Duration;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * {@link CertRoleWriter} over Vault's HTTP API: {@code POST /v1/<mount>/roles/<role>} and
 * {@code DELETE /v1/<mount>/roles/<role>}. The token travels only in {@code X-Vault-Token}; no
 * request or response body is logged or copied into an exception. Only roles named
 * {@code appstore-...} are written or deleted, the one prefix the generator's
 * {@code appstore-cert-roles} policy grants, so this client can never touch a core role.
 */
public class VaultCertRoleWriter implements CertRoleWriter {

    /** One path segment of a mount, as Vault mounts are named here. */
    private static final Pattern MOUNT = Pattern.compile("^[a-z0-9][a-z0-9_-]{0,126}$");

    /** The only role names this client calls: the app-store prefix, then a slug. */
    static final Pattern ROLE = Pattern.compile("^appstore-[a-z0-9]([a-z0-9-]{0,118}[a-z0-9])?$");

    private final WebClient http;
    private final Duration timeout;

    /** Production constructor: the outbound (cluster-CA-trusting) reactor-netty client. */
    public VaultCertRoleWriter(String vaultAddr, String token, long timeoutMs, HttpClient httpClient) {
        this(WebClient.builder()
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .baseUrl(vaultAddr)
                .defaultHeader("X-Vault-Token", token == null ? "" : token)
                .build(), timeoutMs);
    }

    /** Test seam: a pre-built WebClient. */
    VaultCertRoleWriter(WebClient http, long timeoutMs) {
        this.http = http;
        this.timeout = Duration.ofMillis(timeoutMs);
    }

    @Override
    public Mono<Void> writeRole(String mount, String role, Map<String, Object> parameters) {
        IllegalArgumentException bad = check(mount, role);
        if (bad != null) {
            return Mono.error(bad);
        }
        return http.post()
                .uri("/v1/{mount}/roles/{role}", mount, role)
                .contentType(MediaType.APPLICATION_JSON)
                .bodyValue(parameters)
                .exchangeToMono(r -> r.statusCode().is2xxSuccessful()
                        ? r.releaseBody()
                        : r.releaseBody().then(Mono.error(new IllegalStateException(
                                "vault write of certificate role " + role + " answered HTTP "
                                        + r.statusCode().value()))))
                .timeout(timeout);
    }

    @Override
    public Mono<Void> deleteRole(String mount, String role) {
        IllegalArgumentException bad = check(mount, role);
        if (bad != null) {
            return Mono.error(bad);
        }
        return http.delete()
                .uri("/v1/{mount}/roles/{role}", mount, role)
                .exchangeToMono(r -> r.statusCode().is2xxSuccessful()
                        || r.statusCode().value() == HttpStatus.NOT_FOUND.value()
                        ? r.releaseBody()
                        : r.releaseBody().then(Mono.error(new IllegalStateException(
                                "vault delete of certificate role " + role + " answered HTTP "
                                        + r.statusCode().value()))))
                .timeout(timeout);
    }

    private static @Nullable IllegalArgumentException check(String mount, String role) {
        if (mount == null || !MOUNT.matcher(mount).matches()) {
            return new IllegalArgumentException("refusing Vault PKI mount '" + mount + "': not one lowercase path segment");
        }
        if (role == null || !ROLE.matcher(role).matches()) {
            return new IllegalArgumentException("refusing certificate role '" + role
                    + "': only appstore-<slug> roles are written by the App-Store effector");
        }
        return null;
    }
}

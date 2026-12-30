package net.hugmesh.adminbff.nodereport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

import com.fasterxml.jackson.databind.ObjectMapper;
import net.hugmesh.adminbff.lease.LeaderElection;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The timed sweep that keeps every synced device's report client in Casdoor in line with its
 * escrowed secret (hugmesh-generator#748): key-stick devices get a client without the admin
 * action, and a re-key replaces the client's secret.
 */
class NodeReportClientReconcilerTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SECRET_A = "a".repeat(64);
    private static final String SECRET_B = "b".repeat(64);
    private static final String NEW_SECRET_A = "c".repeat(64);

    @TempDir Path secrets;

    /** method + path of each Casdoor call, and the clientSecret of each application write. */
    private final List<String> calls = new ArrayList<>();
    private final List<String> writtenSecrets = new ArrayList<>();
    /** What Casdoor stores: application name -> secret. */
    private final Map<String, String> casdoorApps = new java.util.concurrent.ConcurrentHashMap<>();
    private final AtomicBoolean leader = new AtomicBoolean(true);
    private Function<String, Boolean> refuse = target -> false;

    @SuppressWarnings("unchecked")
    private WebClient casdoor() {
        ExchangeFunction stub = req -> {
            String path = req.url().getRawPath();
            String query = req.url().getRawQuery() == null ? "" : req.url().getRawQuery();
            calls.add(req.method().name() + " " + path);
            return captureBody(req).map(body -> {
                Map<String, Object> answer;
                if (refuse.apply(path)) {
                    answer = Map.of("status", "error", "msg", "nope");
                } else if (path.equals("/api/get-application")) {
                    String name = query.replaceAll(".*id=admin/", "");
                    String stored = casdoorApps.get(name);
                    answer = stored == null ? Map.of("status", "ok")
                            : Map.of("status", "ok", "data", Map.of("name", name, "clientId", name,
                                    "organization", "hugmesh", "clientSecret", stored,
                                    "tokenAttributes", NodeReportClientProvisioner.TOKEN_ROLES));
                } else if (path.equals("/api/add-application") || path.equals("/api/update-application")) {
                    String name = String.valueOf(body.get("name"));
                    String secret = String.valueOf(body.get("clientSecret"));
                    writtenSecrets.add(name + "=" + secret.charAt(0));
                    casdoorApps.put(name, secret);
                    answer = Map.of("status", "ok");
                } else if (path.equals("/api/get-role")) {
                    answer = Map.of("status", "ok", "data", Map.of("name", "ROLE_NODE_REPORT", "users", List.of()));
                } else {
                    answer = Map.of("status", "ok");
                }
                try {
                    return ClientResponse.create(HttpStatus.OK)
                            .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                            .body(JSON.writeValueAsString(answer)).build();
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
        };
        return WebClient.builder().exchangeFunction(stub).build();
    }

    @SuppressWarnings("unchecked")
    private static Mono<Map<String, Object>> captureBody(org.springframework.web.reactive.function.client.ClientRequest req) {
        var out = new org.springframework.mock.http.client.reactive.MockClientHttpRequest(req.method(), req.url());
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
                .then(Mono.defer(out::getBodyAsString))
                .map(s -> {
                    try {
                        return s.isEmpty() ? Map.<String, Object>of() : (Map<String, Object>) JSON.readValue(s, Map.class);
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                })
                .defaultIfEmpty(Map.of());
    }

    private final LeaderElection election = new LeaderElection() {
        @Override public boolean isLeader() {
            return leader.get();
        }
        @Override public String label() {
            return "test";
        }
    };

    private NodeReportClientReconciler sweep() {
        return new NodeReportClientReconciler(new NodeReportClientProvisioner(casdoor(), "hugmesh", secrets), election);
    }

    private void device(String deviceId, String secret) throws Exception {
        Files.writeString(secrets.resolve("node-report-" + deviceId), "{\"client_secret\":\"" + secret + "\"}");
    }

    @Test
    void keyStickDevices_getTheirClients_withoutTheAdminAction() throws Exception {
        device("dev-aaa", SECRET_A);
        device("dev-bbb", SECRET_B);
        var s = sweep();

        StepVerifier.create(s.runOnce()).expectNext(2L).verifyComplete();

        assertThat(casdoorApps).containsEntry("node-report-dev-aaa", SECRET_A).containsEntry("node-report-dev-bbb", SECRET_B);
        assertThat(calls).contains("POST /api/add-user", "POST /api/update-role");
    }

    @Test
    void aSecondTick_withNothingChanged_callsCasdoorNotAtAll() throws Exception {
        device("dev-aaa", SECRET_A);
        var s = sweep();
        StepVerifier.create(s.runOnce()).expectNext(1L).verifyComplete();
        calls.clear();

        StepVerifier.create(s.runOnce()).expectNext(0L).verifyComplete();

        assertThat(calls).isEmpty();
    }

    @Test
    void aReKeyedDevice_hasItsClientsSecretReplaced_onTheNextTick() throws Exception {
        device("dev-aaa", SECRET_A);
        var s = sweep();
        StepVerifier.create(s.runOnce()).expectNext(1L).verifyComplete();

        device("dev-aaa", NEW_SECRET_A);   // a new stick: Vault and then the mount carry the new secret
        StepVerifier.create(s.runOnce()).expectNext(1L).verifyComplete();

        assertThat(casdoorApps).containsEntry("node-report-dev-aaa", NEW_SECRET_A);
        assertThat(calls).contains("POST /api/update-application");
        assertThat(writtenSecrets).containsExactly("node-report-dev-aaa=a", "node-report-dev-aaa=c");
    }

    @Test
    void afterARestart_aClientCasdoorAlreadyMatches_isOnlyRead() throws Exception {
        device("dev-aaa", SECRET_A);
        casdoorApps.put("node-report-dev-aaa", SECRET_A);   // made before the restart

        StepVerifier.create(sweep().runOnce()).expectNext(1L).verifyComplete();

        assertThat(writtenSecrets).isEmpty();
        assertThat(calls).noneMatch(c -> c.contains("-application") && c.startsWith("POST"));
    }

    @Test
    void oneDevicesCasdoorFailure_doesNotStopTheOthers_andIsRetriedNextTick() throws Exception {
        device("dev-aaa", SECRET_A);
        device("dev-bbb", SECRET_B);
        Files.writeString(secrets.resolve("node-report-dev-short"), "{\"client_secret\":\"short\"}");
        refuse = path -> path.equals("/api/add-application") && !casdoorApps.isEmpty();   // only the first app is taken
        var s = sweep();

        StepVerifier.create(s.runOnce()).expectNext(1L).verifyComplete();
        assertThat(casdoorApps).containsOnlyKeys("node-report-dev-aaa");

        refuse = path -> false;
        calls.clear();
        StepVerifier.create(s.runOnce()).expectNext(1L).verifyComplete();
        assertThat(casdoorApps).containsKeys("node-report-dev-aaa", "node-report-dev-bbb");
        assertThat(casdoorApps).doesNotContainKey("node-report-dev-short");
    }

    @Test
    void aReplicaThatIsNotTheLeader_doesNothing() throws Exception {
        device("dev-aaa", SECRET_A);
        leader.set(false);

        StepVerifier.create(sweep().runOnce()).expectNext(0L).verifyComplete();

        assertThat(calls).isEmpty();
    }

    @Test
    void dark_doesNothing() throws Exception {
        device("dev-aaa", SECRET_A);
        var s = new NodeReportClientReconciler(NodeReportClientProvisioner.dark(), election);

        StepVerifier.create(s.runOnce()).expectNext(0L).verifyComplete();

        assertThat(calls).isEmpty();
    }

    @Test
    void nothingMounted_isNotAnError() {
        var s = new NodeReportClientReconciler(
                new NodeReportClientProvisioner(casdoor(), "hugmesh", secrets.resolve("absent")), election);

        StepVerifier.create(s.runOnce()).expectNext(0L).verifyComplete();

        assertThat(calls).isEmpty();
    }
}

package net.hugmesh.adminbff.argocd;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What an app profile adds to the ArgoCD Application body (service-catalog-ui#3, second slice):
 * the resources patch on the service's own source, and the certificate template as a second
 * source. {@link ApplicationOverlay#NONE} must leave the body exactly as it was.
 */
class ApplicationOverlayTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static ApplicationOverlay.CertSource cert() {
        return new ApplicationOverlay.CertSource("https://git.example/generator.git",
                "specs/cluster/manifests/appstore-service-cert", "main", "acme-owncast-tls",
                "acme-owncast-tls", "pki_int/issue/appstore-acme-owncast",
                "owncast.acme-be.svc.cluster.local", List.of("owncast", "owncast.acme-be"), "720h");
    }

    private static Map<String, Object> body(ApplicationOverlay overlay) {
        RestArgoCdClient client = new RestArgoCdClient(WebClient.builder().build(), "default");
        return client.applicationBody("acme-owncast", "https://forgejo/acme/owncast", "deploy/", "HEAD",
                "acme-be", overlay);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> spec(Map<String, Object> body) {
        return (Map<String, Object>) body.get("spec");
    }

    @Test
    void none_isTheOneSourceBody_withNoKustomizeKey() {
        Map<String, Object> spec = spec(body(ApplicationOverlay.NONE));
        assertThat(spec).containsKey("source").doesNotContainKey("sources");
        assertThat(((Map<?, ?>) spec.get("source")).containsKey("kustomize")).isFalse();
        assertThat(ApplicationOverlay.NONE.isEmpty()).isTrue();
        assertThat(ApplicationOverlay.NONE.resourcesPatch()).isNull();
        assertThat(ApplicationOverlay.NONE.certPatches()).isEmpty();
    }

    @Test
    void resources_becomeOnePatch_cpuAndMemoryRequested_memoryLimited() throws Exception {
        Map<String, Object> patch = new ApplicationOverlay("500m", "512Mi", null).resourcesPatch();
        assertThat(patch).isNotNull();
        assertThat(patch.get("target")).isEqualTo(Map.of("kind", "Deployment"));
        JsonNode ops = JSON.readTree((String) patch.get("patch"));
        assertThat(ops).hasSize(1);
        assertThat(ops.get(0).get("op").asText()).isEqualTo("add");
        assertThat(ops.get(0).get("path").asText()).isEqualTo("/spec/template/spec/containers/0/resources");
        assertThat(ops.get(0).get("value")).isEqualTo(JSON.readTree(
                "{\"requests\":{\"cpu\":\"500m\",\"memory\":\"512Mi\"},\"limits\":{\"memory\":\"512Mi\"}}"));
    }

    @Test
    void cpuOnly_setsNoLimit_memoryOnly_requestsAndLimitsMemory() throws Exception {
        JsonNode cpuOnly = JSON.readTree((String) new ApplicationOverlay("1", null, null).resourcesPatch().get("patch"));
        assertThat(cpuOnly.get(0).get("value")).isEqualTo(JSON.readTree("{\"requests\":{\"cpu\":\"1\"}}"));
        JsonNode memOnly = JSON.readTree((String) new ApplicationOverlay(null, "1Gi", null).resourcesPatch().get("patch"));
        assertThat(memOnly.get(0).get("value")).isEqualTo(JSON.readTree(
                "{\"requests\":{\"memory\":\"1Gi\"},\"limits\":{\"memory\":\"1Gi\"}}"));
    }

    @Test
    void resources_goOnTheServicesOwnSource() {
        Map<String, Object> spec = spec(body(new ApplicationOverlay("500m", null, null)));
        assertThat(spec).containsKey("source").doesNotContainKey("sources");
        Map<?, ?> kustomize = (Map<?, ?>) ((Map<?, ?>) spec.get("source")).get("kustomize");
        assertThat((List<?>) kustomize.get("patches")).hasSize(1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void cert_makesTheBodyMultiSource_serviceFirst_templateSecond() throws Exception {
        Map<String, Object> spec = spec(body(new ApplicationOverlay(null, "1Gi", cert())));
        assertThat(spec).containsKey("sources").doesNotContainKey("source");
        List<Map<String, Object>> sources = (List<Map<String, Object>>) spec.get("sources");
        assertThat(sources).hasSize(2);
        assertThat(sources.get(0)).containsEntry("repoURL", "https://forgejo/acme/owncast")
                .containsKey("kustomize");
        Map<String, Object> template = sources.get(1);
        assertThat(template).containsEntry("repoURL", "https://git.example/generator.git")
                .containsEntry("path", "specs/cluster/manifests/appstore-service-cert")
                .containsEntry("targetRevision", "main");
        List<Map<String, Object>> patches =
                (List<Map<String, Object>>) ((Map<String, Object>) template.get("kustomize")).get("patches");
        assertThat(patches).hasSize(2);

        Map<String, Object> vds = patches.get(0);
        assertThat(vds.get("target")).isEqualTo(Map.of("kind", "VaultDynamicSecret",
                "name", ApplicationOverlay.TEMPLATE_OBJECT_NAME));
        JsonNode vdsOps = JSON.readTree((String) vds.get("patch"));
        assertThat(valueAt(vdsOps, "/metadata/name")).isEqualTo("acme-owncast-tls");
        assertThat(valueAt(vdsOps, "/spec/path")).isEqualTo("pki_int/issue/appstore-acme-owncast");
        assertThat(valueAt(vdsOps, "/spec/parameters/common_name")).isEqualTo("owncast.acme-be.svc.cluster.local");
        assertThat(valueAt(vdsOps, "/spec/parameters/alt_names")).isEqualTo("owncast,owncast.acme-be");
        assertThat(valueAt(vdsOps, "/spec/parameters/ttl")).isEqualTo("720h");

        Map<String, Object> es = patches.get(1);
        assertThat(es.get("target")).isEqualTo(Map.of("kind", "ExternalSecret",
                "name", ApplicationOverlay.TEMPLATE_OBJECT_NAME));
        JsonNode esOps = JSON.readTree((String) es.get("patch"));
        assertThat(valueAt(esOps, "/metadata/name")).isEqualTo("acme-owncast-tls");
        assertThat(valueAt(esOps, "/spec/target/name")).isEqualTo("acme-owncast-tls");
        assertThat(valueAt(esOps, "/spec/dataFrom/0/sourceRef/generatorRef/name")).isEqualTo("acme-owncast-tls");
    }

    private static String valueAt(JsonNode ops, String path) {
        for (JsonNode op : ops) {
            if (op.get("path").asText().equals(path)) {
                assertThat(op.get("op").asText()).isEqualTo("replace");
                return op.get("value").asText();
            }
        }
        throw new AssertionError("no op for " + path + " in " + ops);
    }

    @Test
    void theDefaultInterfaceMethod_refusesANonEmptyOverlay_insteadOfDroppingIt() {
        ArgoCdClient plain = new ArgoCdClient() {
            @Override public reactor.core.publisher.Mono<String> createApplication(String n, String r, String p,
                                                                                   String t, String ns) {
                return reactor.core.publisher.Mono.just(n);
            }
            @Override public reactor.core.publisher.Mono<Boolean> deleteApplication(String n) {
                return reactor.core.publisher.Mono.just(true);
            }
            @Override public boolean isReal() { return false; }
        };
        assertThat(plain.createApplication("a", "r", "p", "t", "ns", ApplicationOverlay.NONE).block()).isEqualTo("a");
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        plain.createApplication("a", "r", "p", "t", "ns", new ApplicationOverlay("1", null, null)).block())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("cannot apply");
    }
}

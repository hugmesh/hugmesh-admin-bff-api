package net.hugmesh.adminbff.extensionpool;

import io.fabric8.kubernetes.api.model.Node;
import io.fabric8.kubernetes.api.model.NodeBuilder;
import io.fabric8.kubernetes.api.model.Pod;
import io.fabric8.kubernetes.api.model.PodBuilder;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.server.mock.EnableKubernetesMockClient;
import io.fabric8.kubernetes.client.server.mock.KubernetesMockServer;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The real pools against a CRUD Kubernetes mock server: the same rules as the generator's
 * scripts/extension-pool.sh (only extension nodes, the GPU pool only for edge-AI nodes,
 * leaving a task removes that task's pods on the node and nothing else).
 */
@EnableKubernetesMockClient(crud = true)
class Fabric8ExtensionPoolEffectorTest {

    private static final String NS = ExtensionPools.INFERENCE_NAMESPACE;
    private static final String GPU_KEY = "node-restriction.kubernetes.io/hugmesh-pool-agent-gpu";
    private static final String TASK_KEY = "node-restriction.kubernetes.io/hugmesh-ai-task-edge-ai-analysis";

    KubernetesMockServer server;
    KubernetesClient client;

    @BeforeEach
    void seed() {
        client.nodes().resource(node("desk-ai", Map.of(ExtensionPools.EXTENSION_LABEL, "true",
                ExtensionPools.EDGE_AI_LABEL, "true", ExtensionPools.GPU_SHARE_LABEL, "30",
                ExtensionPools.ADMIN_LABEL, "dana"))).create();
        client.nodes().resource(node("desk-plain", Map.of(ExtensionPools.EXTENSION_LABEL, "true"))).create();
        client.nodes().resource(node("pki-1", Map.of("hugmesh.net/pki", "true"))).create();
        client.pods().inNamespace(NS).resource(pod("analysis-on-desk", "hugmesh-edge-ai-analysis", "desk-plain")).create();
        client.pods().inNamespace(NS).resource(pod("analysis-elsewhere", "hugmesh-edge-ai-analysis", "pki-1")).create();
        client.pods().inNamespace(NS).resource(pod("tts-on-desk", "hugmesh-edge-ai-tts", "desk-plain")).create();
    }

    private static Node node(String name, Map<String, String> labels) {
        return new NodeBuilder().withNewMetadata().withName(name).withLabels(labels).endMetadata().build();
    }

    private static Pod pod(String name, String app, String node) {
        return new PodBuilder().withNewMetadata().withName(name).addToLabels("app", app).endMetadata()
                .withNewSpec().withNodeName(node).endSpec().build();
    }

    private Fabric8ExtensionPoolEffector effector() {
        // a fresh client per call: the effector closes its own
        return new Fabric8ExtensionPoolEffector(() -> server.createClient());
    }

    private Map<String, String> labels(String node) {
        return client.nodes().withName(node).get().getMetadata().getLabels();
    }

    private static HttpStatus statusOf(Throwable t) {
        return ((ApiException) t).status();
    }

    @Test
    void lists_only_extension_nodes_with_what_they_carry() {
        List<ExtensionNode> nodes = effector().list().block();
        assertThat(nodes).extracting(ExtensionNode::name).containsExactly("desk-ai", "desk-plain");
        ExtensionNode ai = nodes.get(0);
        assertThat(ai.edgeAi()).isTrue();
        assertThat(ai.gpuShare()).isEqualTo(30);
        assertThat(ai.admin()).isEqualTo("dana");
        assertThat(ai.pools()).isEmpty();
    }

    @Test
    void an_edge_ai_node_joins_the_agents_gpu_pool() {
        ExtensionNode after = effector().add("desk-ai", ExtensionPools.AGENT_GPU).block();
        assertThat(labels("desk-ai")).containsEntry(GPU_KEY, "true");
        assertThat(after.pools()).containsExactly(ExtensionPools.AGENT_GPU);
    }

    @Test
    void a_node_without_edge_ai_cannot_join_the_gpu_pool() {
        assertThatThrownBy(() -> effector().add("desk-plain", ExtensionPools.AGENT_GPU).block())
                .isInstanceOf(ApiException.class)
                .satisfies(t -> assertThat(statusOf(t)).isEqualTo(HttpStatus.CONFLICT))
                .hasMessageContaining("no edge AI");
        assertThat(labels("desk-plain")).doesNotContainKey(GPU_KEY);
    }

    @Test
    void a_node_that_is_not_an_extension_node_is_never_pooled() {
        assertThatThrownBy(() -> effector().add("pki-1", "ai-task:edge-ai-analysis").block())
                .isInstanceOf(ApiException.class)
                .satisfies(t -> assertThat(statusOf(t)).isEqualTo(HttpStatus.CONFLICT));
        assertThat(labels("pki-1")).doesNotContainKey(TASK_KEY);
    }

    @Test
    void an_unknown_node_is_404_and_an_unknown_pool_is_400_before_the_cluster_is_touched() {
        assertThatThrownBy(() -> effector().add("desk-9", ExtensionPools.AGENT_GPU).block())
                .isInstanceOf(ApiException.class)
                .satisfies(t -> assertThat(statusOf(t)).isEqualTo(HttpStatus.NOT_FOUND));
        assertThatThrownBy(() -> effector().add("desk-ai", "ai-task:crypto-miner").block())
                .isInstanceOf(ApiException.class)
                .satisfies(t -> assertThat(statusOf(t)).isEqualTo(HttpStatus.BAD_REQUEST));
        assertThatThrownBy(() -> effector().add("Desk AI;rm", ExtensionPools.AGENT_GPU).block())
                .isInstanceOf(ApiException.class)
                .satisfies(t -> assertThat(statusOf(t)).isEqualTo(HttpStatus.BAD_REQUEST));
    }

    @Test
    void a_joined_desktop_joins_an_ai_task_and_leaving_removes_only_that_tasks_pods_on_it() {
        effector().add("desk-plain", "ai-task:edge-ai-analysis").block();
        assertThat(labels("desk-plain")).containsEntry(TASK_KEY, "true");

        ExtensionNode after = effector().remove("desk-plain", "ai-task:edge-ai-analysis").block();
        assertThat(labels("desk-plain")).doesNotContainKey(TASK_KEY);
        assertThat(after.pools()).isEmpty();
        assertThat(client.pods().inNamespace(NS).withName("analysis-on-desk").get()).isNull();
        // the same task on another node, and another task on this node, stay
        assertThat(client.pods().inNamespace(NS).withName("analysis-elsewhere").get()).isNotNull();
        assertThat(client.pods().inNamespace(NS).withName("tts-on-desk").get()).isNotNull();
    }

    @Test
    void leaving_the_gpu_pool_removes_the_label() {
        effector().add("desk-ai", ExtensionPools.AGENT_GPU).block();
        effector().remove("desk-ai", ExtensionPools.AGENT_GPU).block();
        assertThat(labels("desk-ai")).doesNotContainKey(GPU_KEY)
                .containsEntry(ExtensionPools.EDGE_AI_LABEL, "true");
    }
}

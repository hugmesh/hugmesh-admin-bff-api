package net.hugmesh.adminbff.extensionpool;

import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The pool vocabulary: the same labels and tasks as the generator's scripts/extension-pool.sh. */
class ExtensionPoolsTest {

    @Test
    void pool_labels_live_under_the_prefix_a_kubelet_cannot_set() {
        for (String pool : ExtensionPools.allPools()) {
            assertThat(ExtensionPools.labelKey(pool)).startsWith("node-restriction.kubernetes.io/");
        }
        assertThat(ExtensionPools.labelKey("agent-gpu"))
                .isEqualTo("node-restriction.kubernetes.io/hugmesh-pool-agent-gpu");
        assertThat(ExtensionPools.labelKey("ai-task:edge-ai-tts"))
                .isEqualTo("node-restriction.kubernetes.io/hugmesh-ai-task-edge-ai-tts");
    }

    @Test
    void the_pools_are_the_gpu_pool_and_one_per_known_task() {
        assertThat(ExtensionPools.allPools())
                .containsExactly("agent-gpu", "ai-task:edge-ai-analysis", "ai-task:edge-ai-tts");
    }

    @Test
    void an_unknown_pool_or_task_is_refused() {
        assertThatThrownBy(() -> ExtensionPools.labelKey("ai-task:crypto-miner")).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> ExtensionPools.labelKey("gpu")).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> ExtensionPools.labelKey(null)).isInstanceOf(ApiException.class);
    }

    @Test
    void node_names_are_validated() {
        assertThat(ExtensionPools.requireNodeName("desk-7")).isEqualTo("desk-7");
        assertThatThrownBy(() -> ExtensionPools.requireNodeName("Desk 7")).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> ExtensionPools.requireNodeName("../x")).isInstanceOf(ApiException.class);
    }

    @Test
    void a_node_is_read_from_its_labels_and_ignores_pool_labels_not_set_to_true() {
        ExtensionNode n = ExtensionNode.from("desk-7", Map.of(
                "hugmesh.net/edge-ai", "true", "hugmesh.net/gpu-share", "30",
                "node-restriction.kubernetes.io/hugmesh-pool-agent-gpu", "true",
                "node-restriction.kubernetes.io/hugmesh-ai-task-edge-ai-tts", "false"));
        assertThat(n.edgeAi()).isTrue();
        assertThat(n.gpuShare()).isEqualTo(30);
        assertThat(n.admin()).isEmpty();
        assertThat(n.pools()).containsExactly("agent-gpu");
    }
}

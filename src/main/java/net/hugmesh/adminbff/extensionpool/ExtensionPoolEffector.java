package net.hugmesh.adminbff.extensionpool;

import reactor.core.publisher.Mono;

import java.util.List;

/**
 * Lists mesh-extension nodes and adds them to, or takes them out of, the AI stack's pools.
 *
 * <p>SHIPS DARK: {@code app.extension-pools.enabled} defaults false, so the
 * {@link NoopExtensionPoolEffector} answers and nothing touches the cluster. Set it true
 * on a mesh whose admin-bff service account is bound to the generator's
 * {@code hugmesh-extension-pools} ClusterRole, and {@link Fabric8ExtensionPoolEffector}
 * does the real work.
 */
public interface ExtensionPoolEffector {

    /** Every mesh-extension node, sorted by name. */
    Mono<List<ExtensionNode>> list();

    /** Put {@code node} in {@code pool}; the node as it is afterwards. */
    Mono<ExtensionNode> add(String node, String pool);

    /**
     * Take {@code node} out of {@code pool}. For an AI task this also deletes that task's
     * pods still running on the node: the scheduler never moves running pods when a node
     * stops matching their affinity.
     */
    Mono<ExtensionNode> remove(String node, String pool);

    /** False for the dark no-op, so the console can say pools are not enabled. */
    boolean isReal();
}

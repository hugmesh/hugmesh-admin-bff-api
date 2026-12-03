package net.hugmesh.adminbff.extensionpool;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import io.fabric8.kubernetes.api.model.Node;
import io.fabric8.kubernetes.api.model.NodeBuilder;
import io.fabric8.kubernetes.api.model.Pod;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.KubernetesClientException;
import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.function.Function;

/**
 * The real pools: node labels through the Kubernetes API, as admin-bff's service account
 * (bound to the generator's {@code hugmesh-extension-pools} ClusterRole: get/list/patch
 * nodes, list/delete pods). The same rules as the generator's
 * {@code scripts/extension-pool.sh}: only mesh-extension nodes are pooled, only an edge-AI
 * node joins the agents' GPU pool, and leaving an AI task removes that task's pods still on
 * the node.
 */
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Spring constructor injection: the factory is a stateless collaborator owned by the container.")
public class Fabric8ExtensionPoolEffector implements ExtensionPoolEffector {

    private static final Logger log = LoggerFactory.getLogger(Fabric8ExtensionPoolEffector.class);

    /** A fresh client per call, closed after it (tests hand in the mock server's). */
    @FunctionalInterface
    public interface ClientFactory {
        KubernetesClient get();
    }

    private final ClientFactory clientFactory;

    public Fabric8ExtensionPoolEffector(ClientFactory clientFactory) {
        this.clientFactory = clientFactory;
    }

    @Override
    public Mono<List<ExtensionNode>> list() {
        return withClient(client -> client.nodes().withLabel(ExtensionPools.EXTENSION_LABEL, "true").list().getItems()
                .stream()
                .map(n -> ExtensionNode.from(n.getMetadata().getName(), n.getMetadata().getLabels()))
                .sorted(Comparator.comparing(ExtensionNode::name))
                .toList());
    }

    @Override
    public Mono<ExtensionNode> add(String node, String pool) {
        return checked(node, pool).then(withClient(client -> addTo(client, node, pool)));
    }

    @Override
    public Mono<ExtensionNode> remove(String node, String pool) {
        return checked(node, pool).then(withClient(client -> removeFrom(client, node, pool)));
    }

    private ExtensionNode addTo(KubernetesClient client, String node, String pool) {
        Node n = extensionNode(client, node);
        Map<String, String> labels = n.getMetadata().getLabels();
        if (ExtensionPools.AGENT_GPU.equals(pool) && !"true".equals(labels.get(ExtensionPools.EDGE_AI_LABEL))) {
            throw ApiException.conflict(node + " has no edge AI (its token was minted without it, or its "
                    + "desktop turned the GPU off); it cannot serve the agents' GPU pool");
        }
        String key = ExtensionPools.labelKey(pool);
        Node after = client.nodes().withName(node).edit(cur -> new NodeBuilder(cur)
                .editMetadata().addToLabels(key, "true").endMetadata().build());
        log.info("[extension-pools] {} added to {}", node, pool);
        return ExtensionNode.from(node, after.getMetadata().getLabels());
    }

    private ExtensionNode removeFrom(KubernetesClient client, String node, String pool) {
        extensionNode(client, node);
        String key = ExtensionPools.labelKey(pool);
        Node after = client.nodes().withName(node).edit(cur -> new NodeBuilder(cur)
                .editMetadata().removeFromLabels(key).endMetadata().build());
        Optional<String> task = ExtensionPools.taskOf(pool);
        if (task.isPresent()) {
            int removed = evictTaskPods(client, node, task.get());
            log.info("[extension-pools] {} left {}; {} of its pod(s) removed from the node", node, pool, removed);
        } else {
            log.info("[extension-pools] {} left {}", node, pool);
        }
        return ExtensionNode.from(node, after.getMetadata().getLabels());
    }

    /** The scheduler never moves a running pod when its node stops matching
     *  requiredDuringScheduling...IgnoredDuringExecution: remove them here. */
    private static int evictTaskPods(KubernetesClient client, String node, String task) {
        List<Pod> left = client.pods().inNamespace(ExtensionPools.INFERENCE_NAMESPACE)
                .withLabel("app", "hugmesh-" + task).list().getItems().stream()
                .filter(p -> p.getSpec() != null && node.equals(p.getSpec().getNodeName()))
                .toList();
        for (Pod p : left) {
            client.pods().inNamespace(ExtensionPools.INFERENCE_NAMESPACE)
                    .withName(p.getMetadata().getName()).delete();
        }
        return left.size();
    }

    @Override
    public boolean isReal() {
        return true;
    }

    /** 400 before anything reaches the cluster: an unknown pool or a malformed node name. */
    private static Mono<Void> checked(String node, String pool) {
        return Mono.fromRunnable(() -> {
            ExtensionPools.requireNodeName(node);
            ExtensionPools.labelKey(pool);
        });
    }

    private static Node extensionNode(KubernetesClient client, String node) {
        Node n = client.nodes().withName(node).get();
        if (n == null) {
            throw ApiException.notFound("no node named " + node);
        }
        Map<String, String> labels = n.getMetadata().getLabels();
        if (labels == null || !"true".equals(labels.get(ExtensionPools.EXTENSION_LABEL))) {
            throw ApiException.conflict(node + " is not a mesh-extension node; pools are for extension nodes only");
        }
        return n;
    }

    private <T> Mono<T> withClient(Function<KubernetesClient, T> body) {
        Callable<KubernetesClient> open = clientFactory::get;
        return Mono.usingWhen(Mono.fromCallable(open),
                        client -> Mono.fromCallable(() -> body.apply(client)),
                        client -> Mono.fromRunnable(client::close))
                .subscribeOn(Schedulers.boundedElastic())
                .onErrorMap(KubernetesClientException.class, e -> {
                    log.warn("[extension-pools] the Kubernetes API refused or failed: {}", e.toString());
                    return ApiException.badGateway("the cluster did not accept the change (" + e.getCode() + ")");
                });
    }
}

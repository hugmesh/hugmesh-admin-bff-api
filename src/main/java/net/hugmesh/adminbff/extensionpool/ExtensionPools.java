package net.hugmesh.adminbff.extensionpool;

import net.hugmesh.commons.web.ApiException;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * The pools a mesh-extension node (a joined desktop or edge device) can be added to, and
 * the node labels that mean it. The same vocabulary as the generator's
 * {@code scripts/extension-pool.sh} and its cluster manifests
 * ({@code specs/cluster/manifests/edge-ai/agent-gpu-pool.yaml}, the AI tasks' affinity);
 * hugmesh-generator {@code docs/MESH-EXTENSION.md} is the design.
 *
 * <p>Pool labels live under {@code node-restriction.kubernetes.io/}: the NodeRestriction
 * admission plugin forbids a kubelet to set labels under that prefix, so a node can never
 * add itself to a pool. Only an admin can, through this BFF or the devops script.
 */
public final class ExtensionPools {

    /** Every mesh-extension node carries this label (and the NoSchedule taint of the same key). */
    public static final String EXTENSION_LABEL = "hugmesh.net/extension";
    /** The node's own name from its token. */
    public static final String NODE_LABEL = "hugmesh.net/extension-node";
    /** The admin whose verified Casdoor login approved the node. */
    public static final String ADMIN_LABEL = "hugmesh.net/extension-admin";
    /** Set when the node's token grants edge AI and its GPU throttle took. */
    public static final String EDGE_AI_LABEL = "hugmesh.net/edge-ai";
    /** The share of the GPU's compute the node may use, in percent. */
    public static final String GPU_SHARE_LABEL = "hugmesh.net/gpu-share";

    /** The prefix a kubelet cannot set on itself. */
    public static final String RESTRICTED_PREFIX = "node-restriction.kubernetes.io/";
    /** The agents' GPU pool. */
    public static final String AGENT_GPU = "agent-gpu";
    /** {@code ai-task:<task>}. */
    public static final String AI_TASK_PREFIX = "ai-task:";
    /**
     * The AI tasks a node can join. Each task's Deployment carries the toleration and the
     * pool affinity term; the generator's tests/scripts/test-mesh-extension-pool.sh checks
     * its own list against the manifests. Keep the two lists equal.
     */
    public static final List<String> AI_TASKS = List.of("edge-ai-analysis", "edge-ai-tts");
    /** Where the AI tasks run. */
    public static final String INFERENCE_NAMESPACE = "hugmesh-inference";

    /** A Kubernetes node name (an RFC 1123 subdomain). */
    private static final Pattern NODE_NAME = Pattern.compile("^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$");

    private ExtensionPools() {
    }

    /** Every pool, as the API spells it. */
    public static List<String> allPools() {
        List<String> out = new ArrayList<>();
        out.add(AGENT_GPU);
        for (String t : AI_TASKS) {
            out.add(AI_TASK_PREFIX + t);
        }
        return List.copyOf(out);
    }

    /** The node label that puts a node in {@code pool}; 400 for a pool that does not exist. */
    public static String labelKey(String pool) {
        if (AGENT_GPU.equals(pool)) {
            return RESTRICTED_PREFIX + "hugmesh-pool-agent-gpu";
        }
        Optional<String> task = taskOf(pool);
        if (task.isPresent()) {
            return RESTRICTED_PREFIX + "hugmesh-ai-task-" + task.get();
        }
        throw ApiException.badRequest("unknown pool '" + pool + "' (known: " + String.join(", ", allPools()) + ")");
    }

    /** The AI task a pool names, when it names a known one. */
    public static Optional<String> taskOf(String pool) {
        if (pool != null && pool.startsWith(AI_TASK_PREFIX)) {
            String t = pool.substring(AI_TASK_PREFIX.length());
            if (AI_TASKS.contains(t)) {
                return Optional.of(t);
            }
        }
        return Optional.empty();
    }

    /** 400 unless {@code node} is a valid node name. */
    public static String requireNodeName(String node) {
        if (node == null || !NODE_NAME.matcher(node).matches()) {
            throw ApiException.badRequest("'" + node + "' is not a node name");
        }
        return node;
    }
}

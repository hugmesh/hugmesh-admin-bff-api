package net.hugmesh.adminbff.extensionpool;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * One mesh-extension node as the admin console shows it.
 *
 * @param name        the Kubernetes node name
 * @param admin       the admin whose verified login approved it ("" when unknown)
 * @param edgeAi      whether it serves edge AI (Ollama under its GPU throttle)
 * @param gpuShare    the GPU compute share its token grants, in percent, or null
 * @param pools       the pools it is in, as the API spells them
 */
public record ExtensionNode(String name, String admin, boolean edgeAi, Integer gpuShare, List<String> pools) {

    public ExtensionNode {
        pools = List.copyOf(pools);
    }

    /** Read a node from its labels. */
    public static ExtensionNode from(String name, Map<String, String> labels) {
        Map<String, String> l = labels == null ? Map.of() : labels;
        List<String> pools = new ArrayList<>();
        for (String pool : ExtensionPools.allPools()) {
            if ("true".equals(l.get(ExtensionPools.labelKey(pool)))) {
                pools.add(pool);
            }
        }
        Integer share = null;
        String s = l.get(ExtensionPools.GPU_SHARE_LABEL);
        if (s != null && s.matches("[0-9]{1,3}")) {
            share = Integer.valueOf(s);
        }
        return new ExtensionNode(name, l.getOrDefault(ExtensionPools.ADMIN_LABEL, ""),
                "true".equals(l.get(ExtensionPools.EDGE_AI_LABEL)), share, pools);
    }
}

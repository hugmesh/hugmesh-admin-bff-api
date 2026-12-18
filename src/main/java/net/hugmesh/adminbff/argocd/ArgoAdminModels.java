package net.hugmesh.adminbff.argocd;

import java.util.List;
import java.util.Map;

/** Wire shapes of the admin console's Argo CD tab (the contract hugmesh-admin-ui's bff.service.ts reads). */
public final class ArgoAdminModels {
    private ArgoAdminModels() {}

    public record ArgoApp(String name, String project, String namespace, String syncStatus, String health,
                          String revision, String repoUrl, String path, String targetRevision) {}

    public record ArgoAppList(List<ArgoApp> items, boolean unavailable) {
        public ArgoAppList { items = items == null ? null : List.copyOf(items); }
    }

    public record ResourceNode(String kind, String name, String namespace, String status, String health) {}

    public record ResourceTree(List<ResourceNode> nodes) {
        public ResourceTree { nodes = nodes == null ? null : List.copyOf(nodes); }
    }

    public record ArgoAppDetail(ArgoApp app, ResourceTree resourceTree, String message) {}

    public record SyncRequest(String confirm) {}

    public record SyncResult(String name, boolean accepted, String phase, String revision, String message) {}

    /** One container's compute settings; values are Kubernetes quantities ("250m", "1Gi") or null. */
    public record ContainerResources(String container, String cpuRequest, String memoryRequest,
                                     String cpuLimit, String memoryLimit) {}

    public record WorkloadResources(String kind, String name, String namespace, String qosClass,
                                    List<ContainerResources> containers) {
        public WorkloadResources { containers = containers == null ? null : List.copyOf(containers); }
    }

    public record WorkloadResourceList(List<WorkloadResources> items, boolean unavailable) {
        public WorkloadResourceList { items = items == null ? null : List.copyOf(items); }
    }

    public record ResourcesUpdate(List<ContainerResources> containers) {
        public ResourcesUpdate { containers = containers == null ? null : List.copyOf(containers); }
    }

    public record ContainerState(String name, String image, boolean ready, int restarts, String state, String reason) {}

    /** One pod with its live usage (null when the metrics API is unavailable). */
    public record PodInfo(String name, String namespace, String workloadKind, String workload, String phase,
                          String ready, int restarts, String node, String ip, String startedAt, String qosClass,
                          Long cpuMillicores, Long memoryBytes, List<ContainerState> containers) {
        public PodInfo { containers = containers == null ? null : List.copyOf(containers); }
    }

    public record WorkloadSummary(String kind, String name, String namespace, int desired, int ready, int updated,
                                  int available, List<PodInfo> pods) {
        public WorkloadSummary { pods = pods == null ? null : List.copyOf(pods); }
    }

    public record PodOverview(int workloads, int pods, int podsReady, int restarts, Long cpuMillicores, Long memoryBytes,
                              boolean metricsAvailable, List<WorkloadSummary> items, boolean unavailable) {
        public PodOverview { items = items == null ? null : List.copyOf(items); }
    }

    public record ConfirmBody(String confirm) {}

    public record ScaleBody(Integer replicas, String confirm) {}

    public record ActionResult(String action, String target, boolean accepted, String message) {}


    public static Map<String, Object> asMap(Object o) {
        @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) o;
        return m;
    }
}

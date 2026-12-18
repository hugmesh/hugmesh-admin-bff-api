package net.hugmesh.adminbff.argocd;

import java.util.List;
import java.util.Map;

/** Wire shapes of the admin console's Argo CD tab (the contract hugmesh-admin-ui's bff.service.ts reads). */
public final class ArgoAdminModels {
    private ArgoAdminModels() {}

    public record ArgoApp(String name, String project, String namespace, String syncStatus, String health,
                          String revision, String repoUrl, String path, String targetRevision) {}

    public record ArgoAppList(List<ArgoApp> items, boolean unavailable) {}

    public record ResourceNode(String kind, String name, String namespace, String status, String health) {}

    public record ResourceTree(List<ResourceNode> nodes) {}

    public record ArgoAppDetail(ArgoApp app, ResourceTree resourceTree, String message) {}

    public record SyncRequest(String confirm) {}

    public record SyncResult(String name, boolean accepted, String phase, String revision, String message) {}

    /** One container's compute settings; values are Kubernetes quantities ("250m", "1Gi") or null. */
    public record ContainerResources(String container, String cpuRequest, String memoryRequest,
                                     String cpuLimit, String memoryLimit) {}

    public record WorkloadResources(String kind, String name, String namespace, String qosClass,
                                    List<ContainerResources> containers) {}

    public record WorkloadResourceList(List<WorkloadResources> items, boolean unavailable) {}

    public record ResourcesUpdate(List<ContainerResources> containers) {}

    public static Map<String, Object> asMap(Object o) {
        @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) o;
        return m;
    }
}

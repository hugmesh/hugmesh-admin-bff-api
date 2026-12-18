package net.hugmesh.adminbff.argocd;

import io.fabric8.kubernetes.api.model.GenericKubernetesResource;
import io.fabric8.kubernetes.api.model.Quantity;
import io.fabric8.kubernetes.api.model.ResourceRequirements;
import io.fabric8.kubernetes.api.model.apps.Deployment;
import io.fabric8.kubernetes.api.model.apps.StatefulSet;
import io.fabric8.kubernetes.api.model.Container;
import io.fabric8.kubernetes.api.model.ContainerStatus;
import io.fabric8.kubernetes.api.model.Pod;
import io.fabric8.kubernetes.api.model.LabelSelector;
import io.fabric8.kubernetes.api.model.metrics.v1beta1.PodMetrics;
import io.fabric8.kubernetes.api.model.PodSpec;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.dsl.base.ResourceDefinitionContext;
import net.hugmesh.adminbff.argocd.ArgoAdminModels.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Reads Argo CD Application objects through the Kubernetes API (no Argo token: the admin-bff service
 * account is granted get/list/patch on applications.argoproj.io in the Argo namespace only) and edits
 * the compute settings of the workloads they own. Ships dark: with no client every call reports
 * "unavailable" and nothing dials the cluster.
 */
public class ArgoAdminService {

    private static final Logger log = LoggerFactory.getLogger(ArgoAdminService.class);
    static final ResourceDefinitionContext APPS = new ResourceDefinitionContext.Builder()
            .withGroup("argoproj.io").withVersion("v1alpha1").withKind("Application")
            .withPlural("applications").withNamespaced(true).build();
    private static final Pattern QUANTITY = Pattern.compile("^[0-9]+(\\.[0-9]+)?(m|k|M|G|T|P|E|Ki|Mi|Gi|Ti|Pi|Ei)?$");
    private static final Pattern NAME = Pattern.compile("^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$");

    private final Supplier<KubernetesClient> clientFactory;
    private final String argoNamespace;
    private KubernetesClient client;

    public ArgoAdminService(Supplier<KubernetesClient> clientFactory, String argoNamespace) {
        this.clientFactory = clientFactory;
        this.argoNamespace = argoNamespace;
    }

    public boolean available() { return clientFactory != null; }

    private synchronized KubernetesClient k8s() {
        if (client == null) client = clientFactory.get();
        return client;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> m(Object o) { return o instanceof Map ? (Map<String, Object>) o : Map.of(); }
    private static String s(Object o) { return o == null ? null : String.valueOf(o); }

    static ArgoApp toApp(GenericKubernetesResource r) {
        Map<String, Object> spec = m(r.getAdditionalProperties().get("spec"));
        Map<String, Object> status = m(r.getAdditionalProperties().get("status"));
        Map<String, Object> src = m(spec.get("source"));
        Map<String, Object> dest = m(spec.get("destination"));
        return new ArgoApp(r.getMetadata().getName(), s(spec.getOrDefault("project", "default")),
                s(dest.get("namespace")), s(m(status.get("sync")).getOrDefault("status", "Unknown")),
                s(m(status.get("health")).getOrDefault("status", "Unknown")),
                s(m(status.get("sync")).get("revision")), s(src.get("repoURL")), s(src.get("path")),
                s(src.get("targetRevision")));
    }

    public List<ArgoApp> list() {
        List<ArgoApp> out = new ArrayList<>();
        for (GenericKubernetesResource r : k8s().genericKubernetesResources(APPS).inNamespace(argoNamespace).list().getItems()) {
            out.add(toApp(r));
        }
        out.sort((a, b) -> a.name().compareTo(b.name()));
        return out;
    }

    public ArgoAppDetail detail(String name) {
        GenericKubernetesResource r = k8s().genericKubernetesResources(APPS).inNamespace(argoNamespace).withName(name).get();
        if (r == null) return null;
        Map<String, Object> status = m(r.getAdditionalProperties().get("status"));
        List<ResourceNode> nodes = new ArrayList<>();
        Object res = status.get("resources");
        if (res instanceof List<?> l) {
            for (Object o : l) {
                Map<String, Object> n = m(o);
                nodes.add(new ResourceNode(s(n.get("kind")), s(n.get("name")), s(n.get("namespace")),
                        s(n.get("status")), s(m(n.get("health")).get("status"))));
            }
        }
        String msg = null;
        for (String k : new String[] {"operationState", "conditions"}) {
            Object v = status.get(k);
            if (v instanceof Map<?, ?> mm && mm.get("message") != null) { msg = s(mm.get("message")); break; }
        }
        return new ArgoAppDetail(toApp(r), new ResourceTree(nodes), msg);
    }

    /** Ask Argo to sync now by setting the Application's operation (what the Argo API does). */
    public SyncResult sync(String name) {
        GenericKubernetesResource r = k8s().genericKubernetesResources(APPS).inNamespace(argoNamespace).withName(name).get();
        if (r == null) return null;
        Map<String, Object> op = new HashMap<>();
        op.put("initiatedBy", Map.of("username", "admin-bff"));
        op.put("sync", Map.of("prune", true));
        r.setAdditionalProperty("operation", op);
        k8s().genericKubernetesResources(APPS).inNamespace(argoNamespace).withName(name).patch(
                io.fabric8.kubernetes.client.dsl.base.PatchContext.of(io.fabric8.kubernetes.client.dsl.base.PatchType.JSON_MERGE),
                "{\"operation\":{\"initiatedBy\":{\"username\":\"admin-bff\"},\"sync\":{\"prune\":true}}}");
        ArgoApp a = toApp(r);
        return new SyncResult(name, true, "Running", a.revision(), "Sync requested");
    }

    // ── workload compute settings ────────────────────────────────────────────────────────────────

    private static List<ContainerResources> fromPod(PodSpec spec) {
        List<ContainerResources> out = new ArrayList<>();
        for (Container c : spec.getContainers()) {
            ResourceRequirements rr = c.getResources();
            out.add(new ContainerResources(c.getName(),
                    q(rr, true, "cpu"), q(rr, true, "memory"), q(rr, false, "cpu"), q(rr, false, "memory")));
        }
        return out;
    }

    private static String q(ResourceRequirements rr, boolean req, String key) {
        if (rr == null) return null;
        Map<String, Quantity> mp = req ? rr.getRequests() : rr.getLimits();
        return mp == null || mp.get(key) == null ? null : mp.get(key).toString();
    }

    /** QoS class a pod of these container settings gets (Guaranteed needs requests == limits for cpu AND memory). */
    static String qos(List<ContainerResources> cs) {
        boolean any = false, all = true;
        for (ContainerResources c : cs) {
            if (c.cpuRequest() != null || c.memoryRequest() != null || c.cpuLimit() != null || c.memoryLimit() != null) any = true;
            if (!(c.cpuRequest() != null && c.cpuRequest().equals(c.cpuLimit())
                    && c.memoryRequest() != null && c.memoryRequest().equals(c.memoryLimit()))) all = false;
        }
        return !any ? "BestEffort" : all ? "Guaranteed" : "Burstable";
    }

    public List<WorkloadResources> workloads(String appName) {
        ArgoAppDetail d = detail(appName);
        if (d == null) return null;
        List<WorkloadResources> out = new ArrayList<>();
        for (ResourceNode n : d.resourceTree().nodes()) {
            if (n.namespace() == null) continue;
            if ("Deployment".equals(n.kind())) {
                Deployment x = k8s().apps().deployments().inNamespace(n.namespace()).withName(n.name()).get();
                if (x != null) { var cs = fromPod(x.getSpec().getTemplate().getSpec()); out.add(new WorkloadResources(n.kind(), n.name(), n.namespace(), qos(cs), cs)); }
            } else if ("StatefulSet".equals(n.kind())) {
                StatefulSet x = k8s().apps().statefulSets().inNamespace(n.namespace()).withName(n.name()).get();
                if (x != null) { var cs = fromPod(x.getSpec().getTemplate().getSpec()); out.add(new WorkloadResources(n.kind(), n.name(), n.namespace(), qos(cs), cs)); }
            }
        }
        return out;
    }

    private static void check(String v, String what) {
        if (v != null && !v.isBlank() && !QUANTITY.matcher(v).matches())
            throw new IllegalArgumentException(what + ": '" + v + "' is not a Kubernetes quantity (e.g. 250m, 1Gi)");
    }

    /**
     * Replace the compute settings of the named containers of one workload that belongs to the
     * Application. Empty/blank values clear that setting. Applied live; the cluster must ignore
     * differences on container resources (argocd-cm customization) or Argo's self-heal reverts it.
     */
    public WorkloadResources updateResources(String appName, String kind, String name, ResourcesUpdate upd) {
        if (!NAME.matcher(name).matches()) throw new IllegalArgumentException("bad workload name");
        WorkloadResources current = null;
        List<WorkloadResources> all = workloads(appName);
        if (all == null) return null;
        for (WorkloadResources w : all) if (w.kind().equals(kind) && w.name().equals(name)) current = w;
        if (current == null) return null;
        Map<String, ContainerResources> byName = new HashMap<>();
        for (ContainerResources c : upd.containers()) {
            check(c.cpuRequest(), "cpuRequest"); check(c.memoryRequest(), "memoryRequest");
            check(c.cpuLimit(), "cpuLimit"); check(c.memoryLimit(), "memoryLimit");
            byName.put(c.container(), c);
        }
        List<Map<String, Object>> patch = new ArrayList<>();
        for (ContainerResources have : current.containers()) {
            ContainerResources c = byName.get(have.container());
            if (c == null) continue;
            Map<String, Object> req = new HashMap<>(), lim = new HashMap<>();
            put(req, "cpu", c.cpuRequest()); put(req, "memory", c.memoryRequest());
            put(lim, "cpu", c.cpuLimit()); put(lim, "memory", c.memoryLimit());
            Map<String, Object> res = new HashMap<>();
            res.put("requests", req.isEmpty() ? null : req);
            res.put("limits", lim.isEmpty() ? null : lim);
            patch.add(Map.of("name", have.container(), "resources", res));
        }
        if (patch.isEmpty()) throw new IllegalArgumentException("no known container named in the request");
        String body;
        try {
            body = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(
                    Map.of("spec", Map.of("template", Map.of("spec", Map.of("containers", patch)))));
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) { throw new IllegalStateException(e); }
        var ctx = io.fabric8.kubernetes.client.dsl.base.PatchContext.of(io.fabric8.kubernetes.client.dsl.base.PatchType.STRATEGIC_MERGE);
        if ("Deployment".equals(kind)) k8s().apps().deployments().inNamespace(current.namespace()).withName(name).patch(ctx, body);
        else k8s().apps().statefulSets().inNamespace(current.namespace()).withName(name).patch(ctx, body);
        log.info("[argo-admin] resources patched {}/{} {} in {}", kind, name, current.namespace(), appName);
        for (WorkloadResources w : workloads(appName)) if (w.kind().equals(kind) && w.name().equals(name)) return w;
        return null;
    }

    private static void put(Map<String, Object> m, String k, String v) {
        if (v != null && !v.isBlank()) m.put(k, v);
    }

    // ── pods: live state, usage, and podman-style controls ──────────────────────────────────────

    private static final java.time.format.DateTimeFormatter ISO = java.time.format.DateTimeFormatter.ISO_INSTANT;

    private Map<String, long[]> usage(String ns) {
        Map<String, long[]> out = new HashMap<>();
        try {
            for (PodMetrics pm : k8s().top().pods().inNamespace(ns).metrics().getItems()) {
                long cpu = 0, mem = 0;
                for (var c : pm.getContainers()) {
                    cpu += c.getUsage().get("cpu") == null ? 0 : c.getUsage().get("cpu").getNumericalAmount().movePointRight(3).longValue();
                    mem += c.getUsage().get("memory") == null ? 0 : c.getUsage().get("memory").getNumericalAmount().longValue();
                }
                out.put(pm.getMetadata().getName(), new long[] {cpu, mem});
            }
        } catch (Exception e) {
            log.debug("[argo-admin] metrics unavailable in {}: {}", ns, e.toString());
            return null;
        }
        return out;
    }

    private PodInfo toPod(Pod p, String kind, String workload, Map<String, long[]> usage) {
        int ready = 0, total = 0, restarts = 0;
        List<ContainerState> cs = new ArrayList<>();
        if (p.getStatus() != null && p.getStatus().getContainerStatuses() != null) {
            for (ContainerStatus c : p.getStatus().getContainerStatuses()) {
                total++; if (Boolean.TRUE.equals(c.getReady())) ready++;
                int r = c.getRestartCount() == null ? 0 : c.getRestartCount(); restarts += r;
                String st = "unknown", reason = null;
                if (c.getState() != null) {
                    if (c.getState().getRunning() != null) st = "running";
                    else if (c.getState().getWaiting() != null) { st = "waiting"; reason = c.getState().getWaiting().getReason(); }
                    else if (c.getState().getTerminated() != null) { st = "terminated"; reason = c.getState().getTerminated().getReason(); }
                }
                cs.add(new ContainerState(c.getName(), c.getImage(), Boolean.TRUE.equals(c.getReady()), r, st, reason));
            }
        }
        if (total == 0) total = p.getSpec().getContainers().size();
        long[] u = usage == null ? null : usage.get(p.getMetadata().getName());
        return new PodInfo(p.getMetadata().getName(), p.getMetadata().getNamespace(), kind, workload,
                p.getMetadata().getDeletionTimestamp() != null ? "Terminating" : p.getStatus().getPhase(),
                ready + "/" + total, restarts, p.getSpec().getNodeName(), p.getStatus().getPodIP(),
                p.getStatus().getStartTime(), p.getStatus().getQosClass(),
                u == null ? null : u[0], u == null ? null : u[1], cs);
    }

    private List<Pod> podsOf(String ns, LabelSelector sel) {
        if (sel == null || sel.getMatchLabels() == null || sel.getMatchLabels().isEmpty()) return List.of();
        return k8s().pods().inNamespace(ns).withLabels(sel.getMatchLabels()).list().getItems();
    }

    public PodOverview pods(String appName) {
        ArgoAppDetail d = detail(appName);
        if (d == null) return null;
        Map<String, Map<String, long[]>> usageByNs = new HashMap<>();
        List<WorkloadSummary> items = new ArrayList<>();
        boolean metrics = false;
        int pods = 0, ready = 0, restarts = 0; long cpu = 0, mem = 0;
        for (ResourceNode n : d.resourceTree().nodes()) {
            if (n.namespace() == null || !("Deployment".equals(n.kind()) || "StatefulSet".equals(n.kind()))) continue;
            LabelSelector sel; int desired, rdy, upd, avail;
            if ("Deployment".equals(n.kind())) {
                Deployment x = k8s().apps().deployments().inNamespace(n.namespace()).withName(n.name()).get();
                if (x == null) continue;
                sel = x.getSpec().getSelector(); desired = nz(x.getSpec().getReplicas());
                rdy = nz(x.getStatus().getReadyReplicas()); upd = nz(x.getStatus().getUpdatedReplicas()); avail = nz(x.getStatus().getAvailableReplicas());
            } else {
                StatefulSet x = k8s().apps().statefulSets().inNamespace(n.namespace()).withName(n.name()).get();
                if (x == null) continue;
                sel = x.getSpec().getSelector(); desired = nz(x.getSpec().getReplicas());
                rdy = nz(x.getStatus().getReadyReplicas()); upd = nz(x.getStatus().getUpdatedReplicas()); avail = rdy;
            }
            Map<String, long[]> u = usageByNs.computeIfAbsent(n.namespace(), this::usage);
            if (u != null) metrics = true;
            List<PodInfo> pi = new ArrayList<>();
            for (Pod p : podsOf(n.namespace(), sel)) {
                PodInfo i = toPod(p, n.kind(), n.name(), u);
                pi.add(i); pods++; restarts += i.restarts();
                String[] r = i.ready().split("/"); if (r[0].equals(r[1]) && "Running".equals(i.phase())) ready++;
                if (i.cpuMillicores() != null) { cpu += i.cpuMillicores(); mem += i.memoryBytes(); }
            }
            pi.sort((a, b) -> a.name().compareTo(b.name()));
            items.add(new WorkloadSummary(n.kind(), n.name(), n.namespace(), desired, rdy, upd, avail, pi));
        }
        return new PodOverview(items.size(), pods, ready, restarts, metrics ? cpu : null, metrics ? mem : null, metrics, items, false);
    }

    private static int nz(Integer i) { return i == null ? 0 : i; }

    private void requireMember(String appName, String kind, String name) {
        ArgoAppDetail d = detail(appName);
        if (d == null) throw new IllegalArgumentException("no such application");
        for (ResourceNode n : d.resourceTree().nodes())
            if (kind.equals(n.kind()) && name.equals(n.name()) && n.namespace() != null) { return; }
        throw new IllegalArgumentException("the workload does not belong to this application");
    }

    private String nsOf(String appName, String kind, String name) {
        for (ResourceNode n : detail(appName).resourceTree().nodes())
            if (kind.equals(n.kind()) && name.equals(n.name())) return n.namespace();
        throw new IllegalArgumentException("the workload does not belong to this application");
    }

    /** Rolling restart: the same annotation `kubectl rollout restart` writes. */
    public ActionResult restartWorkload(String appName, String kind, String name) {
        requireMember(appName, kind, name); String ns = nsOf(appName, kind, name);
        String body = "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"kubectl.kubernetes.io/restartedAt\":\"" + java.time.Instant.now() + "\"}}}}}";
        var ctx = io.fabric8.kubernetes.client.dsl.base.PatchContext.of(io.fabric8.kubernetes.client.dsl.base.PatchType.STRATEGIC_MERGE);
        if ("Deployment".equals(kind)) k8s().apps().deployments().inNamespace(ns).withName(name).patch(ctx, body);
        else k8s().apps().statefulSets().inNamespace(ns).withName(name).patch(ctx, body);
        log.info("[argo-admin] restart {}/{} in {}", kind, name, ns);
        return new ActionResult("restart", kind + "/" + name, true, "Rolling restart requested");
    }

    /** Start/stop/scale: replicas 0 stops the workload (its pods are removed), >0 starts it. */
    public ActionResult scaleWorkload(String appName, String kind, String name, int replicas) {
        if (replicas < 0 || replicas > 20) throw new IllegalArgumentException("replicas must be 0..20");
        requireMember(appName, kind, name); String ns = nsOf(appName, kind, name);
        if ("Deployment".equals(kind)) k8s().apps().deployments().inNamespace(ns).withName(name).scale(replicas);
        else k8s().apps().statefulSets().inNamespace(ns).withName(name).scale(replicas);
        log.info("[argo-admin] scale {}/{} in {} -> {}", kind, name, ns, replicas);
        return new ActionResult("scale", kind + "/" + name, true, replicas == 0 ? "Stopped (0 replicas)" : "Scaled to " + replicas);
    }

    private Pod ownedPod(String appName, String podName) {
        PodOverview o = pods(appName);
        if (o == null) throw new IllegalArgumentException("no such application");
        for (WorkloadSummary w : o.items()) for (PodInfo p : w.pods()) if (p.name().equals(podName)) {
            return k8s().pods().inNamespace(p.namespace()).withName(podName).get();
        }
        throw new IllegalArgumentException("the pod does not belong to this application");
    }

    /** Delete one pod; its controller recreates it (a single-pod restart). */
    public ActionResult deletePod(String appName, String podName) {
        Pod p = ownedPod(appName, podName);
        if (p == null) throw new IllegalArgumentException("no such pod");
        k8s().pods().inNamespace(p.getMetadata().getNamespace()).withName(podName).delete();
        log.info("[argo-admin] delete pod {} in {}", podName, p.getMetadata().getNamespace());
        return new ActionResult("delete-pod", podName, true, "Pod deleted; its controller recreates it");
    }

    public String logs(String appName, String podName, String container, int tail) {
        Pod p = ownedPod(appName, podName);
        if (p == null) throw new IllegalArgumentException("no such pod");
        int t = Math.max(1, Math.min(tail, 2000));
        var res = k8s().pods().inNamespace(p.getMetadata().getNamespace()).withName(podName);
        return (container == null || container.isBlank()) ? res.tailingLines(t).getLog()
                : res.inContainer(container).tailingLines(t).getLog();
    }

    private static final String UNUSED = "";
}

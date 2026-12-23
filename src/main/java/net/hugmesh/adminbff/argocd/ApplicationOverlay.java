package net.hugmesh.adminbff.argocd;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * What an app profile adds to the ArgoCD {@code Application} the App-Store effector creates
 * (service-catalog-ui#3, second slice): the workload's compute quantities, and the request for
 * the service's mTLS certificate. {@link #NONE} adds nothing, and an Application created with it
 * is byte-identical to one created before profiles carried resources or certs.
 *
 * <h3>Resources: a kustomize patch on the service's own source</h3>
 * {@code resources.cpu} and {@code resources.memory} become ONE JSON6902 patch, applied by ArgoCD
 * through {@code spec.source.kustomize.patches} to every {@code Deployment} the service's
 * {@code deploy/} directory renders:
 * {@code /spec/template/spec/containers/0/resources} is set to
 * {@code {requests: {cpu, memory}, limits: {memory}}}. Memory is both requested and limited and
 * CPU is requested only, which is the platform's own convention (the spring-bff scaffold's
 * {@code deploy/deployment.yaml}: a CPU limit throttles, a memory limit is what keeps one service
 * from starving its neighbours). A key the profile leaves unset is left out of the patch, and the
 * patch replaces the container's whole {@code resources} block. It acts on the FIRST container of
 * each Deployment and needs the source to be a kustomize directory, which every catalog service
 * is ({@code hugmesh-deploy.yaml} + a kustomize {@code deploy/}).
 *
 * <h3>Certificate: a second source, the generator's template</h3>
 * A {@link CertSource} adds a SECOND source to the Application ({@code spec.sources}): the
 * generator's {@code specs/cluster/manifests/appstore-service-cert} kustomize base, which holds one
 * placeholder {@code VaultDynamicSecret} and one {@code ExternalSecret}. Patches give both the
 * service's own names, point the generator at the service's Vault PKI role and set the
 * certificate's names and lifetime; ESO then keeps a {@code kubernetes.io/tls} Secret of that name
 * in the service's namespace, re-issued before it expires. The template is generator-owned, so a
 * service's own repository can never widen what is asked of Vault.
 */
public record ApplicationOverlay(@Nullable String cpu, @Nullable String memory, @Nullable CertSource cert) {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** The kind and name the generator's template gives its two objects; the patches target them. */
    public static final String TEMPLATE_OBJECT_NAME = "appstore-service-cert";

    /** Adds nothing: the Application is exactly the one-source body. */
    public static final ApplicationOverlay NONE = new ApplicationOverlay(null, null, null);

    /**
     * The certificate request: the template source, the names of the ESO objects and of the TLS
     * Secret, the Vault issue path and the certificate's names and lifetime.
     *
     * @param repoUrl        the generator repository holding the template
     * @param path           the template's directory in it
     * @param targetRevision the revision to track
     * @param objectName     the name both ESO objects get (the service's ExternalSecret name)
     * @param secretName     the {@code kubernetes.io/tls} Secret ESO keeps
     * @param issuePath      the Vault path the generator calls ({@code <mount>/issue/<role>})
     * @param commonName     the certificate's common name
     * @param altNames       its subject alternative names, joined with commas for Vault
     * @param ttl            its lifetime, a Vault duration
     */
    public record CertSource(String repoUrl, String path, String targetRevision, String objectName,
                             String secretName, String issuePath, String commonName,
                             List<String> altNames, String ttl) {
        public CertSource {
            Objects.requireNonNull(repoUrl, "repoUrl");
            Objects.requireNonNull(path, "path");
            Objects.requireNonNull(targetRevision, "targetRevision");
            Objects.requireNonNull(objectName, "objectName");
            Objects.requireNonNull(secretName, "secretName");
            Objects.requireNonNull(issuePath, "issuePath");
            Objects.requireNonNull(commonName, "commonName");
            Objects.requireNonNull(ttl, "ttl");
            altNames = List.copyOf(altNames);
        }
    }

    /** True when this overlay adds nothing at all. */
    public boolean isEmpty() {
        return !hasResources() && cert == null;
    }

    /** True when the profile set at least one compute quantity. */
    public boolean hasResources() {
        return cpu != null || memory != null;
    }

    /**
     * The {@code kustomize.patches} entry for the service's own source, or {@code null} when the
     * profile sets no compute quantity.
     */
    public @Nullable Map<String, Object> resourcesPatch() {
        if (!hasResources()) {
            return null;
        }
        Map<String, Object> requests = new LinkedHashMap<>();
        if (cpu != null) {
            requests.put("cpu", cpu);
        }
        if (memory != null) {
            requests.put("memory", memory);
        }
        Map<String, Object> resources = new LinkedHashMap<>();
        resources.put("requests", requests);
        if (memory != null) {
            resources.put("limits", Map.of("memory", memory));
        }
        return patch("Deployment", null,
                List.of(op("add", "/spec/template/spec/containers/0/resources", resources)));
    }

    /**
     * The {@code kustomize.patches} entries for the certificate template source: one patch per
     * template object. Empty when there is no certificate request.
     */
    public List<Map<String, Object>> certPatches() {
        if (cert == null) {
            return List.of();
        }
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(patch("VaultDynamicSecret", TEMPLATE_OBJECT_NAME, List.of(
                op("replace", "/metadata/name", cert.objectName()),
                op("replace", "/spec/path", cert.issuePath()),
                op("replace", "/spec/parameters/common_name", cert.commonName()),
                op("replace", "/spec/parameters/alt_names", String.join(",", cert.altNames())),
                op("replace", "/spec/parameters/ttl", cert.ttl()))));
        out.add(patch("ExternalSecret", TEMPLATE_OBJECT_NAME, List.of(
                op("replace", "/metadata/name", cert.objectName()),
                op("replace", "/spec/target/name", cert.secretName()),
                op("replace", "/spec/dataFrom/0/sourceRef/generatorRef/name", cert.objectName()))));
        return out;
    }

    private static Map<String, Object> op(String op, String path, Object value) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("op", op);
        m.put("path", path);
        m.put("value", value);
        return m;
    }

    private static Map<String, Object> patch(String kind, @Nullable String name, List<Map<String, Object>> ops) {
        Map<String, Object> target = new LinkedHashMap<>();
        target.put("kind", kind);
        if (name != null) {
            target.put("name", name);
        }
        Map<String, Object> entry = new LinkedHashMap<>();
        try {
            entry.put("patch", JSON.writeValueAsString(ops));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("could not render a kustomize patch", e);
        }
        entry.put("target", target);
        return entry;
    }
}

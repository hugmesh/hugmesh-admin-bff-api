package net.hugmesh.adminbff.servicecatalog;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import net.hugmesh.adminbff.argocd.ApplicationOverlay;
import net.hugmesh.commons.web.ApiException;
import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Turns an app profile's {@code certs} section into a real certificate request for the service
 * being provisioned (service-catalog-ui#3, second slice). Exists only when
 * {@code app.appstore.certs.enabled=true} ({@link ServiceCertProperties}).
 *
 * <h3>Two halves</h3>
 * <ol>
 *   <li>a Vault PKI ROLE for this one service, {@code <mount>/roles/appstore-<domain>-<service>},
 *       that may issue exactly the certificate's names and nothing else
 *       ({@code allow_bare_domains}, no subdomains, no globs, no IPs, no localhost, no
 *       wildcards: the same flags the generator's own per-app roles carry);</li>
 *   <li>the {@link ApplicationOverlay.CertSource} that adds the generator's certificate template
 *       to the service's ArgoCD Application, so ESO asks that role for the certificate and keeps
 *       it in the {@code kubernetes.io/tls} Secret {@link PerServiceIdentity#targetSecretName()}
 *       in the service's namespace.</li>
 * </ol>
 *
 * <h3>Which names a service may have</h3>
 * The common name is the service's in-cluster DNS name,
 * {@code <service>.<namespace>.svc.cluster.local}, and the bare {@code <service>} and
 * {@code <service>.<namespace>} are always alternative names: the same three names every
 * generator-issued certificate carries. A profile's {@code certs.altNames} may add the service's
 * own names only: one of those three, or a name UNDER {@code <service>.<namespace>} or
 * {@code <service>.<namespace>.svc.cluster.local}. Anything else is refused (422) before the
 * provision makes any effect. Every certificate here chains to the cluster CA the whole platform
 * trusts, so a name outside the service's own would let it present another workload's identity,
 * whether a core service in {@code hugmesh-backend}, another App-Store service in the same
 * namespace, or a brand host such as {@code registry.<domain>}. The
 * {@code <service>.<domain>} name {@link PerServiceIdentity#commonName()} derives is not used for
 * the same reason: under a brand's own domain it can equal a platform host's name.
 */
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Spring constructor injection of a configuration bean and a client; neither is caller-owned mutable data.")
public class ServiceCertIssuer {

    /** The prefix every role this issuer writes carries, and the only one its Vault policy grants. */
    public static final String ROLE_PREFIX = "appstore-";

    private final ServiceCertProperties props;
    private final CertRoleWriter vault;

    public ServiceCertIssuer(ServiceCertProperties props, CertRoleWriter vault) {
        this.props = props;
        this.vault = vault;
    }

    /** What one service's certificate is: its role, its names and its lifetime. */
    public record CertPlan(String role, String commonName, List<String> altNames, String ttl,
                           ApplicationOverlay.CertSource source) {
        public CertPlan {
            altNames = List.copyOf(altNames);
        }
    }

    /** The role name for this service: {@code appstore-<domain-slug>-<service-slug>}. */
    public static String roleName(PerServiceIdentity identity) {
        return ROLE_PREFIX + identity.vaultPkiRole();
    }

    /** The service's in-cluster DNS name, the certificate's common name. */
    public static String clusterName(PerServiceIdentity identity) {
        return serviceSlug(identity) + "." + identity.destNamespace() + ".svc.cluster.local";
    }

    private static String serviceSlug(PerServiceIdentity identity) {
        return PerServiceIdentity.slug(identity.serviceKey());
    }

    /**
     * The certificate this profile asks for, or {@code null} when the profile has no
     * {@code certs} section (then no certificate is requested, as before this slice). Refuses
     * (422) an alternative name that is not one of the service's own.
     */
    public @Nullable CertPlan plan(PerServiceIdentity identity, ResolvedAppProfile profile) {
        if (!profile.certsRequested()) {
            return null;
        }
        String svc = serviceSlug(identity);
        String ns = identity.destNamespace();
        String shortName = svc + "." + ns;
        String fqdn = clusterName(identity);

        Set<String> names = new LinkedHashSet<>(List.of(svc, shortName));
        for (String alt : profile.certAltNames()) {
            String a = alt.toLowerCase(Locale.ROOT);
            boolean own = a.equals(svc) || a.equals(shortName) || a.equals(fqdn)
                    || a.endsWith("." + shortName) || a.endsWith("." + fqdn);
            if (!own) {
                throw ApiException.unprocessable("app_profile '" + profile.name() + "' asks for the"
                        + " certificate name '" + alt + "', which is not one of service '" + svc
                        + "''s own names (" + svc + ", " + shortName + ", " + fqdn
                        + ", or a name under the last two) - fix certs.altNames, then provision again");
            }
            names.add(a);
        }
        names.remove(fqdn);   // it is the common name

        String ttl = profile.certTtl() == null ? props.getDefaultTtl() : profile.certTtl();
        List<String> altNames = List.copyOf(names);
        String role = roleName(identity);
        ApplicationOverlay.CertSource source = new ApplicationOverlay.CertSource(
                props.getTemplateRepoUrl(), props.getTemplatePath(), props.getTemplateRevision(),
                identity.externalSecretName(), identity.targetSecretName(),
                props.getPkiMount() + "/issue/" + role, fqdn, altNames, ttl);
        return new CertPlan(role, fqdn, altNames, ttl, source);
    }

    /** The exact parameters of the plan's Vault role. */
    Map<String, Object> roleParameters(CertPlan plan) {
        Set<String> allowed = new LinkedHashSet<>();
        allowed.add(plan.commonName());
        allowed.addAll(plan.altNames());
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("allowed_domains", String.join(",", allowed));
        p.put("allow_bare_domains", true);
        p.put("allow_subdomains", false);
        p.put("allow_glob_domains", false);
        p.put("allow_any_name", false);
        p.put("allow_localhost", false);
        p.put("allow_ip_sans", false);
        p.put("allow_wildcard_certificates", false);
        p.put("enforce_hostnames", true);
        p.put("server_flag", true);
        p.put("client_flag", true);
        p.put("key_type", props.getKeyType());
        p.put("key_bits", props.getKeyBits());
        p.put("signature_bits", props.getSignatureBits());
        p.put("max_ttl", props.getMaxTtl());
        p.put("ttl", plan.ttl());
        return p;
    }

    /** Write (or replace) the plan's role. Idempotent: a re-provision rewrites the same role. */
    public Mono<Void> ensureRole(CertPlan plan) {
        return vault.writeRole(props.getPkiMount(), plan.role(), roleParameters(plan));
    }

    /** Delete this service's role; an absent role is not an error. */
    public Mono<Void> deleteRole(PerServiceIdentity identity) {
        return vault.deleteRole(props.getPkiMount(), roleName(identity));
    }
}

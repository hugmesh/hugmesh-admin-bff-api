package net.hugmesh.adminbff.servicecatalog;

import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import reactor.core.publisher.Mono;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Which certificate a profile's {@code certs} becomes, and which names a service may never have.
 * Every certificate chains to the cluster CA the whole platform trusts, so a name outside the
 * service's own is an impersonation, not a convenience.
 */
class ServiceCertIssuerTest {

    private static final CertRoleWriter NO_VAULT = new CertRoleWriter() {
        @Override public Mono<Void> writeRole(String m, String r, Map<String, Object> p) { return Mono.empty(); }
        @Override public Mono<Void> deleteRole(String m, String r) { return Mono.empty(); }
    };

    private static final PerServiceIdentity OWNCAST = new PerServiceIdentity("acme.test", "owncast");

    private static ServiceCertIssuer issuer() {
        return new ServiceCertIssuer(new ServiceCertProperties(), NO_VAULT);
    }

    private static ResolvedAppProfile profile(String json) {
        return ResolvedAppProfile.parse("p", json);
    }

    @Test
    void noCertsSection_noCertificate() {
        assertThat(issuer().plan(OWNCAST, profile("{\"resources\":{\"cpu\":\"1\"}}"))).isNull();
        assertThat(issuer().plan(OWNCAST, ResolvedAppProfile.NONE)).isNull();
    }

    @Test
    void anEmptyCertsSection_isTheThreeOwnNames_withTheDefaultTtl() {
        ServiceCertIssuer.CertPlan plan = issuer().plan(OWNCAST, profile("{\"certs\":{}}"));
        assertThat(plan).isNotNull();
        assertThat(plan.role()).isEqualTo("appstore-acme-test-owncast");
        assertThat(plan.commonName()).isEqualTo("owncast.acme-test-be.svc.cluster.local");
        assertThat(plan.altNames()).containsExactly("owncast", "owncast.acme-test-be");
        assertThat(plan.ttl()).isEqualTo("720h");
        assertThat(plan.source().issuePath()).isEqualTo("pki_int/issue/appstore-acme-test-owncast");
        assertThat(plan.source().secretName()).isEqualTo("acme-test-owncast-tls");
    }

    @Test
    void theRole_allowsExactlyTheCertificatesNames_andNothingWider() {
        ServiceCertIssuer issuer = issuer();
        ServiceCertIssuer.CertPlan plan = issuer.plan(OWNCAST,
                profile("{\"certs\":{\"altNames\":[\"api.owncast.acme-test-be.svc.cluster.local\"]}}"));
        Map<String, Object> p = issuer.roleParameters(plan);
        assertThat(p).containsEntry("allowed_domains", "owncast.acme-test-be.svc.cluster.local,owncast,"
                        + "owncast.acme-test-be,api.owncast.acme-test-be.svc.cluster.local")
                .containsEntry("allow_bare_domains", true)
                .containsEntry("allow_subdomains", false)
                .containsEntry("allow_glob_domains", false)
                .containsEntry("allow_any_name", false)
                .containsEntry("allow_localhost", false)
                .containsEntry("allow_ip_sans", false)
                .containsEntry("allow_wildcard_certificates", false)
                .containsEntry("enforce_hostnames", true)
                .containsEntry("max_ttl", "2160h");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "hugmesh-api.hugmesh-backend.svc.cluster.local",   // a core service
            "phpbb.acme-test-be.svc.cluster.local",            // another App-Store service, same namespace
            "phpbb.acme-test-be",
            "phpbb",
            "registry.acme.test",                              // a brand host
            "owncast.acme.test",                               // the <service>.<domain> name
            "owncast.acme-be.svc.cluster.local",               // another brand's namespace
            "evilowncast.acme-test-be",                        // a suffix, not a subdomain
            "owncast.acme-test-be.evil"})
    void aNameTheServiceDoesNotOwn_isRefusedWith422(String alt) {
        assertThatThrownBy(() -> issuer().plan(OWNCAST, profile("{\"certs\":{\"altNames\":[\"" + alt + "\"]}}")))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining(alt)
                .extracting(e -> ((ApiException) e).status().value()).isEqualTo(422);
    }

    @Test
    void theProfilesTtl_isUsed() {
        assertThat(issuer().plan(OWNCAST, profile("{\"certs\":{\"ttl\":\"1h30m\"}}")).ttl()).isEqualTo("1h30m");
    }

    @Test
    void theRoleName_alwaysCarriesThePrefix_soADomainNamedHugmeshCannotNameACoreRole() {
        // without the prefix, domain "hugmesh" + service "api" would be the core role hugmesh-api.
        assertThat(ServiceCertIssuer.roleName(new PerServiceIdentity("hugmesh", "api")))
                .isEqualTo("appstore-hugmesh-api");
    }

    @Test
    void certsRequested_tracksWhetherTheSectionIsPresent() {
        assertThat(profile("{}").certsRequested()).isFalse();
        assertThat(profile("{\"certs\":{}}").certsRequested()).isTrue();
        assertThat(ResolvedAppProfile.NONE.certsRequested()).isFalse();
    }

    @Test
    void notConsumed_listsCertsOnlyWhileTheLegIsOff_andResourcesNever() {
        ResolvedAppProfile p = profile("{\"resources\":{\"cpu\":\"1\"},\"certs\":{\"ttl\":\"1h\"},"
                + "\"exposure\":{\"ports\":[8080]}}");
        assertThat(p.notConsumed(false)).hasSize(2).anyMatch(s -> s.startsWith("certs"))
                .anyMatch(s -> s.startsWith("exposure.ports"));
        assertThat(p.notConsumed(true)).containsExactly("exposure.ports=[8080]");
    }
}

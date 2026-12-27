package net.hugmesh.adminbff.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * The domain switch for member search (hugmesh-generator#1565, phase 1). What matters: a domain with
 * nothing stored is ON, so nothing changes on an existing mesh; a domain that is off lists nobody, to its
 * own members (no query at all) and to a SUPERADMIN (its issuers left out in the SQL); the exact-name
 * lookup is unaffected; and only an admin or moderator of the domain, or a superadmin, may turn it.
 */
class MemberDirectoryDiscoveryTest {

    static final String ISSUER_X = "https://id.brandx.example";
    static final String ISSUER_Y = "https://id.brandy.example";

    MemberDirectoryDiscoveryRepository store;
    MemberDirectoryDiscoveryService discovery;
    MeshUserDirectoryRepository repo;
    DomainRegistry domains;
    MeshUserDirectoryService directory;

    @BeforeEach
    void setUp() {
        store = mock(MemberDirectoryDiscoveryRepository.class);
        when(store.findEnabled(anyString())).thenReturn(Mono.empty());
        when(store.disabledDomains()).thenReturn(Flux.empty());
        when(store.save(anyString(), anyBoolean(), any())).thenReturn(Mono.empty());
        discovery = new MemberDirectoryDiscoveryService(store);

        repo = mock(MeshUserDirectoryRepository.class);
        domains = mock(DomainRegistry.class);
        when(domains.trustedIssuers()).thenReturn(Set.of(ISSUER_X, ISSUER_Y));
        when(domains.domainOf(ISSUER_X)).thenReturn("brandx");
        when(domains.domainOf(ISSUER_Y)).thenReturn("brandy");
        when(domains.isMultiIssuer()).thenReturn(true);
        RoleTierResolver tiers = mock(RoleTierResolver.class);
        when(tiers.tiers()).thenReturn(Mono.just(Map.of()));
        directory = new MeshUserDirectoryService(repo, domains, tiers, discovery);
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt())).thenReturn(Flux.empty());
        when(repo.searchInIssuersOrUnstamped(anyCollection(), anyString(), anyString(), anyInt())).thenReturn(Flux.empty());
        when(repo.searchAll(anyString(), anyString(), anyInt())).thenReturn(Flux.empty());
        when(repo.searchAllExcept(anyCollection(), anyBoolean(), anyString(), anyString(), anyInt())).thenReturn(Flux.empty());
    }

    private static MeshUserRow row(String user, String issuer) {
        return new MeshUserRow("id-" + user, user, user, issuer, "sub-" + user, "google", user + "@example.org", "user");
    }

    // ═══════════════════════════════ the default ═══════════════════════════════

    @Test
    void a_domain_with_nothing_stored_is_on() {
        StepVerifier.create(discovery.isEnabled("brandx")).expectNext(true).verifyComplete();
        StepVerifier.create(discovery.isEnabled(null)).expectNext(true).verifyComplete();
    }

    @Test
    void a_stored_row_decides_and_the_key_is_trimmed_and_lower_cased() {
        when(store.findEnabled("brandx")).thenReturn(Mono.just(false));
        StepVerifier.create(discovery.isEnabled(" BrandX ")).expectNext(false).verifyComplete();
        verify(store).findEnabled("brandx");
    }

    @Test
    void with_the_switch_on_a_member_search_is_unchanged() {
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(row("alice", ISSUER_X)));
        StepVerifier.create(directory.search(PrincipalDomain.forDomain("brandx"), "ali", 10))
                .assertNext(list -> assertThat(list).extracting(MeshUser::username).containsExactly("alice"))
                .verifyComplete();
    }

    // ═══════════════════════════════ switched off ══════════════════════════════

    @Test
    void with_the_switch_off_a_member_of_that_domain_finds_nobody_and_no_query_runs() {
        when(store.findEnabled("brandx")).thenReturn(Mono.just(false));

        StepVerifier.create(directory.search(PrincipalDomain.forDomain("brandx"), "ali", 10))
                .assertNext(list -> assertThat(list).isEmpty())
                .verifyComplete();

        verify(repo, never()).searchInIssuers(anyCollection(), anyString(), anyString(), anyInt());
        verify(repo, never()).searchInIssuersOrUnstamped(anyCollection(), anyString(), anyString(), anyInt());
    }

    @Test
    void another_domains_switch_does_not_touch_this_one() {
        when(store.findEnabled("brandy")).thenReturn(Mono.just(false));
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(row("alice", ISSUER_X)));

        StepVerifier.create(directory.search(PrincipalDomain.forDomain("brandx"), "ali", 10))
                .assertNext(list -> assertThat(list).hasSize(1))
                .verifyComplete();
    }

    @Test
    void a_superadmin_search_leaves_out_the_issuers_of_a_domain_that_is_off() {
        when(store.disabledDomains()).thenReturn(Flux.just("brandy"));

        StepVerifier.create(directory.search(PrincipalDomain.superadminFor("brandx"), "ali", 10))
                .expectNextCount(1).verifyComplete();

        verify(repo).searchAllExcept(eq(Set.of(ISSUER_Y)), eq(true), eq("%ali%"), eq("ali%"), eq(10));
        verify(repo, never()).searchAll(anyString(), anyString(), anyInt());
    }

    @Test
    void a_superadmin_search_on_a_single_issuer_mesh_whose_domain_is_off_drops_unstamped_rows_too() {
        when(domains.isMultiIssuer()).thenReturn(false);
        when(domains.trustedIssuers()).thenReturn(Set.of(ISSUER_X));
        when(store.disabledDomains()).thenReturn(Flux.just("brandx"));

        StepVerifier.create(directory.search(PrincipalDomain.superadminFor("brandx"), "ali", 10))
                .expectNextCount(1).verifyComplete();

        verify(repo).searchAllExcept(eq(Set.of(ISSUER_X)), eq(false), anyString(), anyString(), anyInt());
    }

    @Test
    void a_superadmin_search_with_every_domain_on_is_the_plain_unscoped_one() {
        StepVerifier.create(directory.search(PrincipalDomain.superadminFor("brandx"), "ali", 10))
                .expectNextCount(1).verifyComplete();
        verify(repo).searchAll("%ali%", "ali%", 10);
        verify(repo, never()).searchAllExcept(anyCollection(), anyBoolean(), anyString(), anyString(), anyInt());
    }

    @Test
    void an_exact_name_lookup_is_not_discovery_and_ignores_the_switch() {
        when(store.findEnabled("brandx")).thenReturn(Mono.just(false));
        when(repo.lookupInIssuers(anyCollection(), anyCollection())).thenReturn(Flux.just(row("alice", ISSUER_X)));

        StepVerifier.create(directory.lookup(PrincipalDomain.forDomain("brandx"), java.util.List.of("alice")))
                .assertNext(list -> assertThat(list).hasSize(1))
                .verifyComplete();
    }

    @Test
    void the_superadmin_finder_keeps_the_hidden_member_predicate() throws Exception {
        String q = Arrays.stream(MeshUserDirectoryRepository.class.getMethods())
                .filter(m -> m.getName().equals("searchAllExcept")).findFirst().orElseThrow()
                .getAnnotation(org.springframework.data.r2dbc.repository.Query.class).value();
        assertThat(q).contains("directory_hidden = FALSE").contains("account_issuer NOT IN (:off)").contains("LIMIT :limit");
    }

    // ═══════════════════════════════ who may turn it ═══════════════════════════

    @Test
    void an_admin_or_moderator_turns_their_own_domain_and_no_other() {
        PrincipalDomain own = PrincipalDomain.forDomain("brandx");

        StepVerifier.create(discovery.set(own, "", false, "sub-admin"))
                .expectNext(new MemberDirectoryDiscoveryService.Setting("brandx", false)).verifyComplete();
        verify(store).save("brandx", false, "sub-admin");

        StepVerifier.create(discovery.set(own, "brandy", false, "sub-admin"))
                .expectErrorSatisfies(e -> assertThat(((ResponseStatusException) e).getStatusCode().value())
                        .isEqualTo(403))
                .verify();
        StepVerifier.create(discovery.get(own, "brandy")).expectError(ResponseStatusException.class).verify();
        verify(store, never()).save(eq("brandy"), anyBoolean(), any());
    }

    @Test
    void a_superadmin_turns_any_domain() {
        StepVerifier.create(discovery.set(PrincipalDomain.superadminFor("brandx"), "BrandY", false, "sub-root"))
                .expectNext(new MemberDirectoryDiscoveryService.Setting("brandy", false)).verifyComplete();
        verify(store).save("brandy", false, "sub-root");
    }

    @Test
    void an_actor_whose_domain_cannot_be_resolved_reaches_nothing() {
        PrincipalDomain none = PrincipalDomain.forDomain(PrincipalDomain.NO_DOMAIN);
        StepVerifier.create(discovery.set(none, "", false, "x")).expectError(ResponseStatusException.class).verify();
        StepVerifier.create(discovery.set(none, PrincipalDomain.NO_DOMAIN, false, "x"))
                .expectError(ResponseStatusException.class).verify();
        StepVerifier.create(discovery.set(null, "brandx", false, "x")).expectError(ResponseStatusException.class).verify();
        verify(store, never()).save(anyString(), anyBoolean(), any());
    }

    @Test
    void reading_the_switch_says_on_for_a_domain_with_nothing_stored() {
        StepVerifier.create(discovery.get(PrincipalDomain.forDomain("brandx"), null))
                .expectNext(new MemberDirectoryDiscoveryService.Setting("brandx", true)).verifyComplete();
    }

    @Test
    void the_endpoints_admit_moderators_admins_and_superadmins() {
        for (Method m : MemberDirectoryDiscoveryController.class.getDeclaredMethods()) {
            if (m.isAnnotationPresent(org.springframework.web.bind.annotation.GetMapping.class)
                    || m.isAnnotationPresent(org.springframework.web.bind.annotation.PutMapping.class)) {
                assertThat(m.getAnnotation(PreAuthorize.class).value()).as(m.getName())
                        .isEqualTo("hasAnyRole('MOD','ADMIN','SUPERADMIN')");
            }
        }
        assertThat(MemberDirectoryDiscoveryController.class
                .getAnnotation(org.springframework.web.bind.annotation.RequestMapping.class).value())
                .as("under the one admin path a moderator reaches")
                .containsExactly("/bff/admin/members/discovery");
    }

    @Test
    void the_internal_read_says_whether_a_domain_is_on() {
        when(store.findEnabled("brandy")).thenReturn(Mono.just(false));
        var controller = new MeshUserDirectoryInternalController(directory, discovery);
        StepVerifier.create(controller.discovery("brandy"))
                .expectNext(new MeshUserDirectoryInternalController.Discovery(false)).verifyComplete();
        StepVerifier.create(controller.discovery("brandx"))
                .expectNext(new MeshUserDirectoryInternalController.Discovery(true)).verifyComplete();
    }
}

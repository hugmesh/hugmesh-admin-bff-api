package net.hugmesh.adminbff.directory;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The SECURITY half of the member directory: the domain predicate is applied by the QUERY (the caller's
 * issuers in the WHERE), an unresolvable scope fails closed without a query, only SUPERADMIN reaches the
 * unscoped finder, a short fragment reads nothing, the cap is the SQL limit, and no row can carry an e-mail.
 */
class MeshUserDirectoryServiceTest {

    static final String ISSUER_X = "https://id.brandx.example";
    static final String ISSUER_Y = "https://id.brandy.example";

    MeshUserDirectoryRepository repo;
    DomainRegistry domains;
    RoleTierResolver tiers;
    MemberDirectoryDiscoveryService discovery;
    MeshUserDirectoryService service;

    @BeforeEach
    void setUp() {
        repo = mock(MeshUserDirectoryRepository.class);
        domains = mock(DomainRegistry.class);
        when(domains.trustedIssuers()).thenReturn(Set.of(ISSUER_X, ISSUER_Y));
        when(domains.domainOf(ISSUER_X)).thenReturn("brandx");
        when(domains.domainOf(ISSUER_Y)).thenReturn("brandy");
        when(domains.isMultiIssuer()).thenReturn(true);
        tiers = mock(RoleTierResolver.class);
        when(tiers.tiers()).thenReturn(Mono.just(Map.of()));
        discovery = mock(MemberDirectoryDiscoveryService.class);
        when(discovery.isEnabled(anyString())).thenReturn(Mono.just(true));
        when(discovery.disabledDomains()).thenReturn(Mono.just(Set.of()));
        service = new MeshUserDirectoryService(repo, domains, tiers, discovery);
    }

    private static MeshUserRow row(String user, String localpart, String issuer) {
        return new MeshUserRow("id-" + user, user, localpart, issuer, "sub-" + user, "google", user + "@example.org", "user");
    }

    @Test
    void a_scoped_member_reaches_only_the_issuers_of_their_own_domain_and_never_the_unscoped_finder() {
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(row("alice", "alice", ISSUER_X)));

        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "ali", 10))
                .assertNext(list -> assertThat(list).containsExactly(new MeshUser("alice", "alice", "brandx", "member", "sub-alice", "google:alice@example.org")))
                .verifyComplete();

        verify(repo).searchInIssuers(eq(Set.of(ISSUER_X)), eq("%ali%"), eq("ali%"), eq(10));
        verify(repo, never()).searchAll(anyString(), anyString(), anyInt());
        verify(repo, never()).searchInIssuersOrUnstamped(anyCollection(), anyString(), anyString(), anyInt());
    }

    @Test
    void only_a_superadmin_reaches_the_unscoped_finder() {
        when(repo.searchAll(anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(row("alice", "alice", ISSUER_X), row("alina", null, ISSUER_Y)));

        StepVerifier.create(service.search(PrincipalDomain.superadminFor("brandx"), "ali", 10))
                .assertNext(list -> assertThat(list).extracting(MeshUser::domain).containsExactly("brandx", "brandy"))
                .verifyComplete();

        verify(repo).searchAll("%ali%", "ali%", 10);
        verify(repo, never()).searchInIssuers(anyCollection(), anyString(), anyString(), anyInt());
    }

    @Test
    void a_scope_that_resolves_to_no_issuer_fails_closed_without_a_query() {
        StepVerifier.create(service.search(PrincipalDomain.forDomain("no-such-brand"), "ali", 10))
                .assertNext(list -> assertThat(list).isEmpty())
                .verifyComplete();
        StepVerifier.create(service.search(null, "ali", 10))
                .assertNext(list -> assertThat(list).isEmpty())
                .verifyComplete();
        verifyNoInteractions(repo);
    }

    @Test
    void a_fragment_shorter_than_the_minimum_reads_nothing() {
        for (String q : new String[] {null, "", " ", "a", " a "}) {
            StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), q, 10))
                    .assertNext(list -> assertThat(list).isEmpty())
                    .verifyComplete();
        }
        verifyNoInteractions(repo);
    }

    @Test
    void the_cap_is_clamped_into_the_sql_limit_whatever_is_asked_for() {
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt())).thenReturn(Flux.empty());

        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "ali", 100000)).expectNextCount(1).verifyComplete();
        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "ali", -5)).expectNextCount(1).verifyComplete();

        verify(repo).searchInIssuers(any(), anyString(), anyString(), eq(MeshUserDirectoryService.MAX_LIMIT));
        verify(repo).searchInIssuers(any(), anyString(), anyString(), eq(1));
    }

    @Test
    void like_metacharacters_in_the_typed_text_match_themselves() {
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt())).thenReturn(Flux.empty());

        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "100%_a\\", 10)).expectNextCount(1).verifyComplete();

        verify(repo).searchInIssuers(any(), eq("%100\\%\\_a\\\\%"), eq("100\\%\\_a\\\\%"), eq(10));
    }

    @Test
    void a_single_issuer_deployment_also_reads_rows_never_stamped_with_an_issuer() {
        when(domains.isMultiIssuer()).thenReturn(false);
        when(repo.searchInIssuersOrUnstamped(anyCollection(), anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(row("old", "old", null)));

        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "ol", 10))
                .assertNext(list -> assertThat(list).containsExactly(new MeshUser("old", "old", null, "member", "sub-old", "google:old@example.org")))
                .verifyComplete();

        verify(repo, never()).searchInIssuers(anyCollection(), anyString(), anyString(), anyInt());
    }

    @Test
    void a_row_carries_no_email_or_invite_handle() {
        // The projection and the DTO simply have no such field: guard that this stays true.
        assertThat(MeshUser.class.getRecordComponents()).extracting(c -> c.getName())
                .containsExactly("username", "matrixLocalpart", "domain", "roleGroup", "subject", "identity");
        assertThat(MeshUserRow.class.getRecordComponents()).extracting(c -> c.getName())
                .doesNotContain("email");
        assertThat(MeshUserRow.class.getRecordComponents()).extracting(c -> c.getName()).contains("casdoorSub");
    }

    // ════════════════════════ staff tier + exact-name lookup ══════════════════════

    @Test
    void each_row_carries_the_public_staff_tier_and_everyone_else_is_a_member() {
        when(tiers.tiers()).thenReturn(Mono.just(Map.of("alice", "admin", "zed", "superadmin")));
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(row("alice", "alice", ISSUER_X), row("alina", "alina", ISSUER_X)));

        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "ali", 10))
                .assertNext(list -> assertThat(list).extracting(MeshUser::roleGroup).containsExactly("admin", "member"))
                .verifyComplete();
    }

    @Test
    void lookup_is_scoped_like_search_and_never_reaches_the_unscoped_finder_for_a_member() {
        when(repo.lookupInIssuers(anyCollection(), anyCollection())).thenReturn(Flux.just(row("alice", "alice", ISSUER_X)));

        StepVerifier.create(service.lookup(PrincipalDomain.forDomain("brandx"), List.of(" alice ", "alice", "", "bob")))
                .assertNext(list -> assertThat(list).extracting(MeshUser::username).containsExactly("alice"))
                .verifyComplete();

        verify(repo).lookupInIssuers(eq(Set.of(ISSUER_X)), eq(List.of("alice", "bob")));
        verify(repo, never()).lookupAll(anyCollection());
    }

    @Test
    void only_a_superadmin_lookup_reaches_every_domain_and_an_empty_or_unscoped_one_reads_nothing() {
        when(repo.lookupAll(anyCollection())).thenReturn(Flux.just(row("alina", null, ISSUER_Y)));
        StepVerifier.create(service.lookup(PrincipalDomain.superadminFor("brandx"), List.of("alina")))
                .assertNext(list -> assertThat(list).hasSize(1)).verifyComplete();

        StepVerifier.create(service.lookup(PrincipalDomain.forDomain("brandx"), List.of())).assertNext(l -> assertThat(l).isEmpty()).verifyComplete();
        StepVerifier.create(service.lookup(PrincipalDomain.forDomain("no-such-brand"), List.of("alice"))).assertNext(l -> assertThat(l).isEmpty()).verifyComplete();
        verify(repo, never()).lookupInIssuers(anyCollection(), anyCollection());
    }

    @Test
    void lookup_reads_at_most_the_cap_of_distinct_names() {
        when(repo.lookupInIssuers(anyCollection(), anyCollection())).thenReturn(Flux.empty());
        List<String> many = java.util.stream.IntStream.range(0, 80).mapToObj(i -> "u" + i).toList();

        StepVerifier.create(service.lookup(PrincipalDomain.forDomain("brandx"), many)).expectNextCount(1).verifyComplete();

        verify(repo).lookupInIssuers(any(), eq(many.subList(0, MeshUserDirectoryService.MAX_LOOKUP)));
    }

    @Test
    void the_row_carries_the_casdoor_subject_the_grant_rules_key_on() {
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(row("alice", "alice", ISSUER_X)));
        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "ali", 10))
                .assertNext(list -> assertThat(list).extracting(MeshUser::subject).containsExactly("sub-alice"))
                .verifyComplete();
    }

    @Test
    void the_row_carries_provider_colon_handle_for_the_grant_boxes_that_key_on_it_and_null_without_a_pair() {
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(row("alice", "alice", ISSUER_X),
                        new MeshUserRow("id-x", "nohandle", "nohandle", ISSUER_X, "sub-x", "google", " ", "user")));
        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "a", 10).then(service.search(PrincipalDomain.forDomain("brandx"), "al", 10)))
                .assertNext(list -> assertThat(list).extracting(MeshUser::identity).containsExactly("google:alice@example.org", null))
                .verifyComplete();
    }

    @Test
    void the_tier_comes_from_the_stored_roles_with_no_casdoor_read_and_casdoor_can_only_raise_it() {
        when(repo.searchInIssuers(anyCollection(), anyString(), anyString(), anyInt()))
                .thenReturn(Flux.just(
                        new MeshUserRow("1", "root", "root", ISSUER_X, "s1", "google", "r@x", "superadmin"),
                        new MeshUserRow("2", "ann", "ann", ISSUER_X, "s2", "google", "a@x", "admin,user"),
                        new MeshUserRow("3", "max", "max", ISSUER_X, "s3", "google", "m@x", "ROLE_MOD"),
                        new MeshUserRow("4", "zed", "zed", ISSUER_X, "s4", "google", "z@x", "user,games"),
                        new MeshUserRow("5", "ola", "ola", ISSUER_X, "s5", "google", "o@x", null),
                        new MeshUserRow("6", "up", "up", ISSUER_X, "s6", "google", "u@x", "user")));
        when(tiers.tiers()).thenReturn(Mono.just(Map.of("up", "admin")));   // casdoor says admin, stored says user: raised

        StepVerifier.create(service.search(PrincipalDomain.forDomain("brandx"), "ro", 25))
                .assertNext(list -> assertThat(list).extracting(MeshUser::roleGroup)
                        .containsExactly("superadmin", "admin", "moderator", "member", "member", "admin"))
                .verifyComplete();
    }
}

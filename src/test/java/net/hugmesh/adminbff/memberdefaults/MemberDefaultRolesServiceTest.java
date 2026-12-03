package net.hugmesh.adminbff.memberdefaults;

import net.hugmesh.adminbff.oidcprovider.OidcProviderRoleRepository;
import net.hugmesh.authcore.casdoor.CasdoorAdminClient;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Policy "default service roles for new members": allowlist, additive apply, never escalates. */
class MemberDefaultRolesServiceTest {

    private final OidcProviderRoleRepository repo = mock(OidcProviderRoleRepository.class);
    private final CasdoorAdminClient casdoor = mock(CasdoorAdminClient.class);

    private MemberDefaultRolesService svc() {
        when(casdoor.organization()).thenReturn("hugmesh");
        when(casdoor.addUserToRole(anyString(), anyString())).thenReturn(Mono.empty());
        return new MemberDefaultRolesService(repo, casdoor);
    }

    @Test
    void unconfigured_meansOff_noRolesAreGiven() {
        when(repo.rolesFor("d", "local")).thenReturn(Flux.empty());
        StepVerifier.create(svc().applyTo("d", "alice"))
                .assertNext(r -> assertThat(r).isEmpty()).verifyComplete();
        verify(casdoor, never()).addUserToRole(anyString(), anyString());
    }

    @Test
    void apply_givesEachConfiguredServiceRole_underRolePrefix() {
        when(repo.rolesFor("d", "local")).thenReturn(Flux.just("forum", "matrix"));
        StepVerifier.create(svc().applyTo("d", "alice"))
                .assertNext(r -> assertThat(r).containsExactly("forum", "matrix")).verifyComplete();
        verify(casdoor).addUserToRole("ROLE_FORUM", "hugmesh/alice");
        verify(casdoor).addUserToRole("ROLE_MATRIX", "hugmesh/alice");
    }

    @Test
    void apply_neverGivesAStaleStoredPrivilegedRole() {
        // A row written by some other path (direct DB seed): still never applied here.
        when(repo.rolesFor("d", "local")).thenReturn(Flux.just("forum", "admin", "mod", "superadmin", "forum_mod"));
        StepVerifier.create(svc().applyTo("d", "alice"))
                .assertNext(r -> assertThat(r).containsExactly("forum")).verifyComplete();
        verify(casdoor, never()).addUserToRole(eq("ROLE_ADMIN"), anyString());
        verify(casdoor, never()).addUserToRole(eq("ROLE_MOD"), anyString());
        verify(casdoor, never()).addUserToRole(eq("ROLE_SUPERADMIN"), anyString());
        verify(casdoor, never()).addUserToRole(eq("ROLE_FORUM_MOD"), anyString());
    }

    @Test
    void apply_oneFailingRoleIsSkipped_theRestStillApply() {
        when(repo.rolesFor("d", "local")).thenReturn(Flux.just("forum", "matrix"));
        MemberDefaultRolesService s = svc();
        when(casdoor.addUserToRole(eq("ROLE_FORUM"), anyString())).thenReturn(Mono.error(new RuntimeException("boom")));
        StepVerifier.create(s.applyTo("d", "alice"))
                .assertNext(r -> assertThat(r).containsExactly("matrix")).verifyComplete();
    }

    @Test
    void apply_withoutCasdoor_isANoOp() {
        MemberDefaultRolesService s = new MemberDefaultRolesService(repo, null);
        StepVerifier.create(s.applyTo("d", "alice")).assertNext(r -> assertThat(r).isEmpty()).verifyComplete();
    }

    @Test
    void set_acceptsServiceRoles_normalisesAndDedupes() {
        when(repo.replaceRoles(eq("d"), eq("local"), any())).thenReturn(Mono.empty());
        StepVerifier.create(svc().set("d", List.of("Forum", " matrix ", "forum")))
                .assertNext(r -> assertThat(r).containsExactly("forum", "matrix")).verifyComplete();
        verify(repo).replaceRoles("d", "local", List.of("forum", "matrix"));
    }

    @Test
    void set_rejectsEveryPrivilegedOrUnknownRole_beforeAnyWrite() {
        for (String bad : List.of("admin", "mod", "superadmin", "service", "gateway", "forum_mod",
                "games_admin", "matrix_external_client", "mastodon_domainlocked", "nope", "")) {
            StepVerifier.create(svc().set("d", List.of("forum", bad)))
                    .expectError(IllegalArgumentException.class).verify();
        }
        verify(repo, never()).replaceRoles(anyString(), anyString(), any());
    }

    @Test
    void set_emptyListTurnsTheFeatureOff() {
        when(repo.replaceRoles(eq("d"), eq("local"), any())).thenReturn(Mono.empty());
        StepVerifier.create(svc().set("d", List.of())).assertNext(r -> assertThat(r).isEmpty()).verifyComplete();
    }

    @Test
    void existingMembers_previewCountsOnlyMembersWithNoServiceRole_andWritesNothing() {
        when(repo.rolesFor("d", "local")).thenReturn(Flux.just("forum"));
        MemberDefaultRolesService s = svc();
        when(casdoor.getRoleMembers("ROLE_USER")).thenReturn(Mono.just(List.of("hugmesh/a", "hugmesh/b", "hugmesh/c")));
        when(casdoor.getRoleMembers(anyString())).thenAnswer(inv ->
                "ROLE_USER".equals(inv.getArgument(0)) ? Mono.just(List.of("hugmesh/a", "hugmesh/b", "hugmesh/c"))
                        : "ROLE_MATRIX".equals(inv.getArgument(0)) ? Mono.just(List.of("hugmesh/b"))
                        : Mono.just(List.<String>of()));
        StepVerifier.create(s.existingMembers("d", false))
                .assertNext(m -> { assertThat(m.get("wouldChange")).isEqualTo(2); assertThat(m.get("applied")).isEqualTo(0); })
                .verifyComplete();
        verify(casdoor, never()).addUserToRole(anyString(), anyString());
    }

    @Test
    void existingMembers_apply_givesTheDefaultsToThoseMembersOnly() {
        when(repo.rolesFor("d", "local")).thenReturn(Flux.just("forum"));
        MemberDefaultRolesService s = svc();
        when(casdoor.getRoleMembers(anyString())).thenAnswer(inv ->
                "ROLE_USER".equals(inv.getArgument(0)) ? Mono.just(List.of("hugmesh/a", "hugmesh/b"))
                        : "ROLE_MATRIX".equals(inv.getArgument(0)) ? Mono.just(List.of("hugmesh/b"))
                        : Mono.just(List.<String>of()));
        StepVerifier.create(s.existingMembers("d", true))
                .assertNext(m -> assertThat(((Number) m.get("applied")).intValue()).isEqualTo(1)).verifyComplete();
        verify(casdoor).addUserToRole("ROLE_FORUM", "hugmesh/a");
        verify(casdoor, never()).addUserToRole("ROLE_FORUM", "hugmesh/b");
    }
}

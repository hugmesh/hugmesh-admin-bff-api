package net.hugmesh.adminbff.member;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Set;
import org.junit.jupiter.api.Test;

class MemberCreateServiceTest {

    @Test
    void moderatorMayHandOutFeatureRolesOnly() {
        assertThat(MemberCreateService.grantable(Set.of("MOD"))).contains("USER", "MATRIX", "FORUM")
                .doesNotContain("MOD", "ADMIN", "SUPERADMIN");
    }

    @Test
    void adminMayGrantModeratorAndFeatureRolesButNotAdmin() {
        Set<String> g = MemberCreateService.grantable(Set.of("ADMIN"));
        assertThat(g).contains("USER", "MOD", "MATRIX", "FORUM").doesNotContain("ADMIN", "SUPERADMIN");
    }

    @Test
    void superadminMayGrantEverything() {
        assertThat(MemberCreateService.grantable(Set.of("SUPERADMIN"))).contains("ADMIN", "SUPERADMIN", "MOD", "USER");
    }

    @Test
    void usernameRuleRefusesShortUppercaseAndPunctuation() {
        assertThat(MemberCreateService.NAME.matcher("ab").matches()).isFalse();
        assertThat(MemberCreateService.NAME.matcher("Magus").matches()).isFalse();
        assertThat(MemberCreateService.NAME.matcher("a;b").matches()).isFalse();
        assertThat(MemberCreateService.NAME.matcher("new-member1").matches()).isTrue();
    }

    @Test
    void moderatorAskingForAnAdminRoleIsRefused() {
        org.junit.jupiter.api.Assertions.assertThrows(net.hugmesh.commons.web.ApiException.class,
                () -> MemberCreateService.rolesFor(Set.of("MOD"), java.util.List.of("ADMIN")));
    }

    @Test
    void userRoleIsAlwaysIncluded() {
        assertThat(MemberCreateService.rolesFor(Set.of("ADMIN"), java.util.List.of("role_mod"))).containsExactly("USER", "MOD");
    }
}

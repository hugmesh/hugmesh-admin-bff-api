package net.hugmesh.adminbff.themepolicy;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Set;
import net.hugmesh.adminbff.themepolicy.ThemePolicyResolver.Effective;
import org.junit.jupiter.api.Test;

class ThemePolicyResolverTest {

    private static ThemePolicyRule domain(Set<String> allowed, String forced, String def) {
        return new ThemePolicyRule("d", "domain", "", allowed, forced, def, "a");
    }

    private static ThemePolicyRule role(String name, Set<String> allowed, String forced, String def) {
        return new ThemePolicyRule("d", "role", name, allowed, forced, def, "a");
    }

    private static ThemePolicyRule member(Set<String> allowed, String forced, String def) {
        return new ThemePolicyRule("d", "member", "m1", allowed, forced, def, "a");
    }

    private static final String PLATFORM = "dark";

    @Test
    void with_no_policy_a_member_keeps_their_own_pick_and_may_pick_anything() {
        Effective e = ThemePolicyResolver.resolve(null, List.of(), null, "pride", PLATFORM);
        assertThat(e.theme()).isEqualTo("pride");
        assertThat(e.forced()).isFalse();
        assertThat(e.allowed()).as("null = the whole catalogue").isNull();
        assertThat(e.mayPick("anything")).isTrue();
        assertThat(ThemePolicyResolver.resolve(null, List.of(), null, null, PLATFORM).theme()).isEqualTo(PLATFORM);
    }

    @Test
    void a_forced_member_theme_beats_a_forced_role_theme_beats_a_forced_domain_theme() {
        ThemePolicyRule d = domain(null, "domain-look", null);
        ThemePolicyRule r = role("USER", null, "role-look", null);
        ThemePolicyRule m = member(null, "member-look", null);
        assertThat(ThemePolicyResolver.resolve(d, List.of(r), m, "own", PLATFORM).theme()).isEqualTo("member-look");
        assertThat(ThemePolicyResolver.resolve(d, List.of(r), null, "own", PLATFORM).theme()).isEqualTo("role-look");
        assertThat(ThemePolicyResolver.resolve(d, List.of(), null, "own", PLATFORM).theme()).isEqualTo("domain-look");
    }

    @Test
    void a_forced_theme_locks_the_picker_and_ignores_the_members_own_pick() {
        Effective e = ThemePolicyResolver.resolve(domain(null, "domain-look", null), List.of(), null, "pride", PLATFORM);
        assertThat(e.forced()).isTrue();
        assertThat(e.theme()).isEqualTo("domain-look");
        assertThat(e.mayPick("pride")).isFalse();
        assertThat(e.source()).isEqualTo("domain-forced");
    }

    @Test
    void the_first_role_in_the_callers_order_that_forces_wins() {
        List<ThemePolicyRule> roles = List.of(role("ADMIN", null, null, null), role("MOD", null, "mod-look", null),
                role("USER", null, "user-look", null));
        assertThat(ThemePolicyResolver.resolve(null, roles, null, null, PLATFORM).theme()).isEqualTo("mod-look");
    }

    @Test
    void a_forced_theme_is_always_allowed_even_when_the_set_leaves_it_out() {
        Effective e = ThemePolicyResolver.resolve(domain(Set.of("a"), null, null), List.of(),
                member(null, "z", null), null, PLATFORM);
        assertThat(e.allowed()).contains("a", "z");
    }

    @Test
    void the_own_pick_counts_only_when_allowed_and_otherwise_falls_to_the_defaults_in_order() {
        ThemePolicyRule d = domain(Set.of("a", "b", "c"), null, "b");
        ThemePolicyRule r = role("USER", null, null, "c");
        ThemePolicyRule m = member(null, null, "a");
        assertThat(ThemePolicyResolver.resolve(d, List.of(r), m, "z", PLATFORM).theme()).as("not allowed -> member default").isEqualTo("a");
        assertThat(ThemePolicyResolver.resolve(d, List.of(r), null, "z", PLATFORM).theme()).as("-> role default").isEqualTo("c");
        assertThat(ThemePolicyResolver.resolve(d, List.of(), null, "z", PLATFORM).theme()).as("-> domain default").isEqualTo("b");
        assertThat(ThemePolicyResolver.resolve(d, List.of(), null, "b", PLATFORM).source()).isEqualTo("own");
    }

    @Test
    void a_default_that_is_not_allowed_is_skipped_not_applied() {
        ThemePolicyRule d = domain(Set.of("a"), null, "not-allowed");
        assertThat(ThemePolicyResolver.resolve(d, List.of(), null, null, PLATFORM).theme()).isEqualTo(PLATFORM);
    }

    @Test
    void a_role_set_only_narrows_the_domain_set_and_a_member_set_adds_to_it() {
        ThemePolicyRule d = domain(Set.of("a", "b", "c"), null, null);
        ThemePolicyRule r = role("USER", Set.of("b", "c", "outside"), null, null);
        Effective narrowed = ThemePolicyResolver.resolve(d, List.of(r), null, null, PLATFORM);
        assertThat(narrowed.allowed()).containsExactlyInAnyOrder("b", "c");
        assertThat(narrowed.allowed()).as("a role can never see more than the domain offers").doesNotContain("outside");

        Effective widened = ThemePolicyResolver.resolve(d, List.of(r), member(Set.of("a", "extra"), null, null), null, PLATFORM);
        assertThat(widened.allowed()).containsExactlyInAnyOrder("a", "b", "c", "extra");
    }

    @Test
    void with_no_domain_set_a_role_set_defines_the_allowed_themes() {
        Effective e = ThemePolicyResolver.resolve(domain(null, null, null), List.of(role("USER", Set.of("x", "y"), null, null)),
                null, null, PLATFORM);
        assertThat(e.allowed()).containsExactlyInAnyOrder("x", "y");
        assertThat(e.mayPick("x")).isTrue();
        assertThat(e.mayPick("pride")).isFalse();
    }

    @Test
    void an_empty_set_offers_nothing_and_a_member_set_cannot_narrow_an_unrestricted_domain() {
        assertThat(ThemePolicyResolver.resolve(domain(Set.of(), null, null), List.of(), null, "a", PLATFORM).theme())
                .as("nothing allowed -> platform default").isEqualTo(PLATFORM);
        assertThat(ThemePolicyResolver.resolve(null, List.of(), member(Set.of("only"), null, null), null, PLATFORM).allowed())
                .as("unrestricted stays unrestricted").isNull();
    }
}

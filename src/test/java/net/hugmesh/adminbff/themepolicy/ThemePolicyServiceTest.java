package net.hugmesh.adminbff.themepolicy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import net.hugmesh.adminbff.theme.DomainThemeService;
import net.hugmesh.commons.security.PrincipalDomain;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class ThemePolicyServiceTest {

    ThemePolicyRepository repo;
    DomainThemeService themes;
    ThemePolicyService service;
    final PrincipalDomain scope = PrincipalDomain.forDomain("brandx");

    @BeforeEach
    void setUp() {
        repo = mock(ThemePolicyRepository.class);
        themes = mock(DomainThemeService.class);
        service = new ThemePolicyService(repo, themes);
        when(themes.canManage(any(), anyString())).thenReturn(false);
        when(themes.canManage(scope, "brandx")).thenReturn(true);
        when(repo.upsert(any())).thenReturn(Mono.empty());
    }

    @Test
    void a_domain_admin_reaches_their_own_domain_and_no_other_and_never_the_mesh_default() {
        assertThat(service.canManage(scope, "brandx")).isTrue();
        assertThat(service.canManage(scope, "other")).isFalse();
        assertThat(service.canManage(scope, "")).as("the mesh default is not a policy domain").isFalse();
    }

    @Test
    void another_domains_rules_are_refused_and_the_database_is_never_asked() {
        StepVerifier.create(service.rules(scope, "other")).expectError(ResponseStatusException.class).verify();
        StepVerifier.create(service.put(scope, "other", "domain", "_", null, "x", null, "a"))
                .expectError(ResponseStatusException.class).verify();
        StepVerifier.create(service.remove(scope, "other", "domain", "_")).expectError(ResponseStatusException.class).verify();
        verify(repo, never()).findByDomain(anyString());
        verify(repo, never()).upsert(any());
        verify(repo, never()).delete(anyString(), anyString(), anyString());
    }

    @Test
    void a_valid_rule_is_stored_for_the_callers_domain_and_the_domain_rule_has_no_subject() {
        StepVerifier.create(service.put(scope, "brandx", "domain", "ignored", Set.of("a", "b"), "a", "b", "me")).verifyComplete();
        verify(repo).upsert(new ThemePolicyRule("brandx", "domain", "", Set.of("a", "b"), "a", "b", "me"));
    }

    @Test
    void hostile_input_is_refused_before_storage() {
        assertThat(ThemePolicyService.problem("galaxy", "", null, null, null)).contains("scope");
        assertThat(ThemePolicyService.problem("role", "user", null, null, null)).contains("role name");
        assertThat(ThemePolicyService.problem("role", "USER;DROP", null, null, null)).contains("role name");
        assertThat(ThemePolicyService.problem("member", "", null, null, null)).contains("account");
        assertThat(ThemePolicyService.problem("domain", "", Set.of("ok", "Bad Id"), null, null)).contains("not a theme id");
        assertThat(ThemePolicyService.problem("domain", "", null, "../x", null)).contains("not a theme id");
        assertThat(ThemePolicyService.problem("domain", "", null, null, "x".repeat(65))).contains("not a theme id");
        Set<String> huge = new java.util.HashSet<>();
        for (int i = 0; i <= ThemePolicyService.MAX_SET; i++) {
            huge.add("t" + i);
        }
        assertThat(ThemePolicyService.problem("domain", "", huge, null, null)).contains("at most");
        assertThat(ThemePolicyService.problem("role", "MOD", Set.of("pride", "dark"), "pride", "dark")).isNull();
        StepVerifier.create(service.put(scope, "brandx", "role", "bad role", null, null, null, "a"))
                .expectError(ResponseStatusException.class).verify();
        verify(repo, never()).upsert(any());
    }

    @Test
    void resolution_picks_the_domain_the_members_roles_and_the_member_rule_from_the_stored_rows() {
        List<ThemePolicyRule> rows = List.of(
                new ThemePolicyRule("brandx", "domain", "", Set.of("a", "b", "c"), null, "b", "x"),
                new ThemePolicyRule("brandx", "role", "MOD", null, "c", null, "x"),
                new ThemePolicyRule("brandx", "role", "USER", null, null, "a", "x"),
                new ThemePolicyRule("brandx", "member", "m1", null, null, "a", "x"),
                new ThemePolicyRule("brandx", "member", "someone-else", null, "z", null, "x"));
        assertThat(ThemePolicyService.resolveFrom(rows, List.of("MOD", "USER"), "m1", "a", "dark").theme())
                .as("MOD forces c").isEqualTo("c");
        assertThat(ThemePolicyService.resolveFrom(rows, List.of("USER"), "m1", null, "dark").theme())
                .as("member default a").isEqualTo("a");
        assertThat(ThemePolicyService.resolveFrom(rows, List.of("USER"), null, "zzz", "dark").theme())
                .as("own pick not allowed -> role default a").isEqualTo("a");
        assertThat(ThemePolicyService.resolveFrom(rows, List.of("USER"), "m2", null, "dark").forced())
                .as("another member's forced rule never leaks").isFalse();
    }

    @Test
    void every_route_requires_admin_so_a_new_one_cannot_be_added_unguarded() {
        List<Method> routes = Arrays.stream(ThemePolicyController.class.getDeclaredMethods())
                .filter(m -> m.isAnnotationPresent(GetMapping.class) || m.isAnnotationPresent(PutMapping.class)
                        || m.isAnnotationPresent(DeleteMapping.class)).toList();
        assertThat(routes).hasSize(4);
        for (Method m : routes) {
            assertThat(m.getAnnotation(PreAuthorize.class)).as(m.getName()).isNotNull();
            assertThat(m.getAnnotation(PreAuthorize.class).value()).isEqualTo("hasRole('ADMIN')");
        }
    }

    @Test
    void the_internal_resolve_reads_only_the_named_domains_rows_and_needs_no_admin_scope() {
        when(repo.findByDomain("brandx")).thenReturn(Flux.just(
                new ThemePolicyRule("brandx", "domain", "", null, "calm", null, "x")));
        StepVerifier.create(service.resolveInternal("brandx", List.of("USER"), "m1", "pride", "dark"))
                .assertNext(e -> {
                    assertThat(e.theme()).isEqualTo("calm");
                    assertThat(e.forced()).isTrue();
                }).verifyComplete();
        verify(repo).findByDomain("brandx");
    }

    @Test
    void the_internal_resolve_with_no_domain_means_no_policy_and_never_reads_a_table() {
        StepVerifier.create(service.resolveInternal("", List.of("USER"), "m1", "pride", "dark"))
                .assertNext(e -> {
                    assertThat(e.theme()).isEqualTo("pride");
                    assertThat(e.forced()).isFalse();
                }).verifyComplete();
        verify(repo, never()).findByDomain(anyString());
    }

    @Test
    void the_internal_route_is_not_open_to_the_browser_it_lives_under_internal() {
        assertThat(ThemePolicyInternalController.class.getAnnotation(
                org.springframework.web.bind.annotation.RequestMapping.class).value()).containsExactly("/bff/internal/theme-policy");
    }
}

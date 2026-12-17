package net.hugmesh.adminbff.config;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/** Catch-all stand-in for the internal and admin handlers this test probes. */
@RestController
class ModerationDelegateProbes {
    @RequestMapping({"/bff/internal/**", "/bff/admin/**"})
    String any() {
        return "reached";
    }
}

/**
 * ROLE_MOD_DELEGATE (hugmesh-admin-bff-api#110, operator answer B): mod-bff's own machine
 * login. It reaches {@code /bff/internal/moderation-delegate/**} and nothing else, and nothing
 * else reaches that subtree: not SERVICE, not the shared internal token (which must not be
 * promoted over the delegate's principal there), and no human role.
 */
@WebFluxTest(controllers = ModerationDelegateProbes.class,
        excludeFilters = @org.springframework.context.annotation.ComponentScan.Filter(
                type = org.springframework.context.annotation.FilterType.ASSIGNABLE_TYPE,
                classes = net.hugmesh.authcore.config.InternalTokenWebFilter.class))
@Import({SecurityConfig.class, net.hugmesh.commons.security.DomainRegistry.class})
@TestPropertySource(properties = {
        "app.internal.token=s3cret",
        "app.internal.token-header=X-Internal-Token"
})
class ModerationDelegateRoleTest {

    static final String LOCK = "/bff/internal/moderation-delegate/domain-lock/ROLE_MATRIX_DOMAINLOCKED/alice";
    static final String BAN = "/bff/internal/moderation-delegate/access-roles/ROLE_MATRIX/alice";

    @Autowired ApplicationContext context;

    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    WebTestClient client;

    @BeforeEach
    void setUp() {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    private static Collection<GrantedAuthority> roles(String... names) {
        List<GrantedAuthority> out = new ArrayList<>();
        for (String n : names) out.add(new SimpleGrantedAuthority(n));
        return out;
    }

    static Stream<org.junit.jupiter.params.provider.Arguments> delegateCalls() {
        return Stream.of(
                arguments(HttpMethod.POST, LOCK),
                arguments(HttpMethod.DELETE, LOCK),
                arguments(HttpMethod.POST, BAN),
                arguments(HttpMethod.DELETE, BAN));
    }

    @ParameterizedTest(name = "MOD_DELEGATE may {0} {1}")
    @MethodSource("delegateCalls")
    void modDelegate_reachesTheDelegateSurface(HttpMethod method, String path) {
        client.mutateWith(mockJwt().authorities(roles("ROLE_MOD_DELEGATE")))
                .method(method).uri(path).exchange().expectStatus().isOk();
    }

    @ParameterizedTest(name = "MOD_DELEGATE with the shared token too may {0} {1}")
    @MethodSource("delegateCalls")
    void modDelegate_isNotReplacedByTheSharedToken(HttpMethod method, String path) {
        client.mutateWith(mockJwt().authorities(roles("ROLE_MOD_DELEGATE")))
                .method(method).uri(path).header("X-Internal-Token", "s3cret")
                .exchange().expectStatus().isOk();
    }

    @ParameterizedTest(name = "SERVICE is refused on {0} {1}")
    @MethodSource("delegateCalls")
    void service_isRefused(HttpMethod method, String path) {
        client.mutateWith(mockJwt().authorities(roles("ROLE_SERVICE")))
                .method(method).uri(path).exchange().expectStatus().isForbidden();
    }

    @ParameterizedTest(name = "the shared token alone is refused on {0} {1}")
    @MethodSource("delegateCalls")
    void sharedTokenAlone_isRefused(HttpMethod method, String path) {
        client.method(method).uri(path).header("X-Internal-Token", "s3cret")
                .exchange().expectStatus().isUnauthorized();
    }

    @ParameterizedTest(name = "a human {0} is refused on the delegate surface")
    @ValueSource(strings = {"ROLE_MOD", "ROLE_ADMIN", "ROLE_SUPERADMIN", "ROLE_USER"})
    void humans_areRefused(String role) {
        client.mutateWith(mockJwt().authorities(roles(role)))
                .post().uri(LOCK).exchange().expectStatus().isForbidden();
        client.mutateWith(mockJwt().authorities(roles(role)))
                .post().uri(LOCK).header("X-Internal-Token", "s3cret")
                .exchange().expectStatus().isForbidden();
    }

    @Test
    void anonymous_isRefused() {
        client.post().uri(LOCK).exchange().expectStatus().isUnauthorized();
    }

    static Stream<org.junit.jupiter.params.provider.Arguments> elsewhere() {
        return Stream.of(
                arguments(HttpMethod.POST, "/bff/internal/accounts/ensure"),
                arguments(HttpMethod.POST, "/bff/internal/session/exchange"),
                arguments(HttpMethod.POST, "/bff/internal/device-enrollment/self-report"),
                arguments(HttpMethod.POST, "/bff/internal/moderation-delegate-extra"),
                arguments(HttpMethod.POST, "/bff/admin/access-roles/ROLE_MATRIX/alice"),
                arguments(HttpMethod.POST, "/bff/admin/domain-lock/ROLE_MATRIX_DOMAINLOCKED/alice"));
    }

    @ParameterizedTest(name = "MOD_DELEGATE is refused on {0} {1}")
    @MethodSource("elsewhere")
    void modDelegate_reachesNothingElse(HttpMethod method, String path) {
        client.mutateWith(mockJwt().authorities(roles("ROLE_MOD_DELEGATE")))
                .method(method).uri(path).exchange().expectStatus().isForbidden();
    }
}

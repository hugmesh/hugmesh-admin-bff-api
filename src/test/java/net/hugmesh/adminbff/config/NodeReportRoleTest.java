package net.hugmesh.adminbff.config;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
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

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/** Catch-all stand-in for the {@code /bff/internal/**} handlers (see InternalSurfaceRoleMatrixTest). */
@RestController
class NodeReportProbes {
    @RequestMapping("/bff/internal/**")
    String any() {
        return "reached";
    }
}

/**
 * ROLE_NODE_REPORT (hugmesh-generator#748, option A): the narrow machine role a node presents
 * instead of the shared {@code X-Internal-Token}. It is valid for exactly the three node-report
 * POSTs and refused on every other {@code /bff/internal/**} path, on the wrong method, and
 * anywhere outside the subtree. SERVICE keeps working on the two paths.
 */
@WebFluxTest(controllers = NodeReportProbes.class,
        excludeFilters = @org.springframework.context.annotation.ComponentScan.Filter(
                type = org.springframework.context.annotation.FilterType.ASSIGNABLE_TYPE,
                classes = net.hugmesh.authcore.config.InternalTokenWebFilter.class))
@Import({SecurityConfig.class, net.hugmesh.commons.security.DomainRegistry.class})
@TestPropertySource(properties = {
        "app.internal.token=s3cret",
        "app.internal.token-header=X-Internal-Token"
})
class NodeReportRoleTest {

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

    static Stream<org.junit.jupiter.params.provider.Arguments> reportPaths() {
        return Stream.of(
                arguments("/bff/internal/device-enrollment/self-report"),
                arguments("/bff/internal/tor/onions"),
                arguments("/bff/internal/network/links"));
    }

    static Stream<org.junit.jupiter.params.provider.Arguments> otherInternalPaths() {
        return Stream.of(
                arguments(HttpMethod.POST, "/bff/internal/accounts/ensure"),
                arguments(HttpMethod.GET, "/bff/internal/accounts/acct-1"),
                arguments(HttpMethod.GET, "/bff/internal/session/introspect"),
                arguments(HttpMethod.POST, "/bff/internal/session/exchange"),
                arguments(HttpMethod.POST, "/bff/internal/image-builds/b-1/ingest"),
                arguments(HttpMethod.POST, "/bff/internal/go-live/gl-1/applied-ack"),
                arguments(HttpMethod.POST, "/bff/internal/oidc/first-login"),
                arguments(HttpMethod.POST, "/bff/internal/device-registry/phone-ingest"),
                arguments(HttpMethod.POST, "/bff/internal/tor/onions/extra"),
                arguments(HttpMethod.POST, "/bff/internal/network/links/extra"),
                arguments(HttpMethod.POST, "/bff/internal/network/other"),
                arguments(HttpMethod.POST, "/bff/internal/device-enrollment/other"),
                arguments(HttpMethod.GET, "/bff/internal/some-future-endpoint"));
    }

    @ParameterizedTest(name = "NODE_REPORT may POST {0}")
    @MethodSource("reportPaths")
    void nodeReport_reachesTheTwoReportEndpoints(String path) {
        client.mutateWith(mockJwt().authorities(roles("ROLE_NODE_REPORT")))
                .post().uri(path).exchange().expectStatus().isOk();
    }

    @ParameterizedTest(name = "SERVICE still may POST {0}")
    @MethodSource("reportPaths")
    void service_stillReachesTheTwoReportEndpoints(String path) {
        client.mutateWith(mockJwt().authorities(roles("ROLE_SERVICE")))
                .post().uri(path).exchange().expectStatus().isOk();
    }

    @ParameterizedTest(name = "shared token still may POST {0}")
    @MethodSource("reportPaths")
    void sharedToken_stillReachesTheTwoReportEndpoints(String path) {
        client.post().uri(path).header("X-Internal-Token", "s3cret").exchange().expectStatus().isOk();
    }

    @ParameterizedTest(name = "anonymous POST {0} is 401")
    @MethodSource("reportPaths")
    void anonymous_isRefused(String path) {
        client.post().uri(path).exchange().expectStatus().isUnauthorized();
    }

    @ParameterizedTest(name = "human role ADMIN/SUPERADMIN/USER POST {0} is 403")
    @MethodSource("reportPaths")
    void humanRoles_areRefused(String path) {
        for (String r : new String[] {"ROLE_USER", "ROLE_ADMIN", "ROLE_SUPERADMIN"}) {
            client.mutateWith(mockJwt().authorities(roles(r)))
                    .post().uri(path).exchange().expectStatus().isForbidden();
        }
    }

    @ParameterizedTest(name = "NODE_REPORT is refused on {0} {1}")
    @MethodSource("otherInternalPaths")
    void nodeReport_isRefusedEverywhereElseUnderInternal(HttpMethod method, String path) {
        client.mutateWith(mockJwt().authorities(roles("ROLE_NODE_REPORT")))
                .method(method).uri(path).exchange().expectStatus().isForbidden();
    }

    @ParameterizedTest(name = "NODE_REPORT GET {0} is refused (POST only)")
    @MethodSource("reportPaths")
    void nodeReport_isPostOnly(String path) {
        client.mutateWith(mockJwt().authorities(roles("ROLE_NODE_REPORT")))
                .get().uri(path).exchange().expectStatus().isForbidden();
    }

    @Test
    void nodeReport_isNotAnAdminRole() {
        client.mutateWith(mockJwt().authorities(roles("ROLE_NODE_REPORT")))
                .get().uri("/bff/admin/allowlist").exchange().expectStatus().isForbidden();
    }
}

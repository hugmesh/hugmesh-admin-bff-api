package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.web.ApiExceptionHandler;
import net.hugmesh.adminbff.web.ValidationExceptionHandler;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * {@code GET /bff/admin/network/*} (hugmesh-generator#1575): ADMIN and SUPERADMIN read it, a
 * SUPERADMIN unscoped and an ADMIN scoped; nobody else reaches the service; the not-connected
 * answer of Local and Service pipes says why.
 */
@WebFluxTest(controllers = NetworkController.class)
@Import({SecurityConfig.class, DomainRegistry.class, ValidationExceptionHandler.class, ApiExceptionHandler.class})
class NetworkControllerTest {

    @Autowired ApplicationContext context;

    WebTestClient web;

    @MockitoBean NetworkService network;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    static final Instant NOW = Instant.parse("2026-12-30T12:00:00Z");

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
        when(network.overview(any())).thenReturn(Mono.just(new NetworkViews.Overview(NOW, List.of(
                new NetworkViews.Link("local", NetworkViews.NOT_CONNECTED, "Not connected: x", null)))));
        when(network.local()).thenReturn(Mono.just(new NetworkViews.Pending(NOW,
                NetworkViews.Source.notConnected(NetworkService.LOCAL_REASON))));
        when(network.pipes()).thenReturn(Mono.just(new NetworkViews.Pending(NOW,
                NetworkViews.Source.notConnected(NetworkService.PIPES_REASON))));
    }

    private WebTestClient as(String... roles) {
        SimpleGrantedAuthority[] a = new SimpleGrantedAuthority[roles.length + 1];
        a[0] = new SimpleGrantedAuthority("ROLE_USER");
        for (int i = 0; i < roles.length; i++) a[i + 1] = new SimpleGrantedAuthority("ROLE_" + roles[i]);
        List<String> claim = new ArrayList<>();
        for (String r : roles) claim.add(r.toLowerCase());
        return web.mutateWith(mockJwt().jwt(j -> j.claim("roles", claim)).authorities(a));
    }

    @Test
    void overview_superadmin_isUnscoped() {
        as("SUPERADMIN").get().uri("/bff/admin/network/overview").exchange()
                .expectStatus().isOk()
                .expectBody().jsonPath("$.links[0].kind").isEqualTo("local")
                .jsonPath("$.links[0].state").isEqualTo("not-connected");
        ArgumentCaptor<PrincipalDomain> scope = ArgumentCaptor.forClass(PrincipalDomain.class);
        verify(network).overview(scope.capture());
        assertThat(scope.getValue().superadmin()).isTrue();
    }

    @Test
    void overview_admin_isScoped() {
        as("ADMIN").get().uri("/bff/admin/network/overview").exchange().expectStatus().isOk();
        ArgumentCaptor<PrincipalDomain> scope = ArgumentCaptor.forClass(PrincipalDomain.class);
        verify(network).overview(scope.capture());
        assertThat(scope.getValue().superadmin()).isFalse();
    }

    @Test
    void everyView_userAndModerator_areForbidden_andNeverReachTheService() {
        for (String path : List.of("overview", "vpn", "tor", "local", "pipes")) {
            as().get().uri("/bff/admin/network/" + path).exchange().expectStatus().isForbidden();
            as("MOD").get().uri("/bff/admin/network/" + path).exchange().expectStatus().isForbidden();
        }
        verify(network, never()).overview(any());
        verify(network, never()).vpn(any());
        verify(network, never()).tor(any());
        verify(network, never()).local();
        verify(network, never()).pipes();
    }

    @Test
    void anonymous_isUnauthorized() {
        web.get().uri("/bff/admin/network/overview").exchange().expectStatus().isUnauthorized();
        verify(network, never()).overview(any());
    }

    @Test
    void localAndPipes_sayWhyTheyAreNotConnected() {
        as("ADMIN").get().uri("/bff/admin/network/local").exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.source.connected").isEqualTo(false)
                .jsonPath("$.source.reason").isEqualTo(NetworkService.LOCAL_REASON)
                .jsonPath("$.source.items").isEmpty();
        as("ADMIN").get().uri("/bff/admin/network/pipes").exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.source.reason").isEqualTo(NetworkService.PIPES_REASON);
    }
}

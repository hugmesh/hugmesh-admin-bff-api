package net.hugmesh.adminbff.extensionpool;

import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.web.ApiExceptionHandler;
import net.hugmesh.adminbff.web.ValidationExceptionHandler;
import net.hugmesh.commons.security.DomainRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import java.util.List;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/** Only admins and superadmins see or change the mesh-extension pools. */
@WebFluxTest(controllers = ExtensionPoolController.class)
@Import({SecurityConfig.class, DomainRegistry.class, ValidationExceptionHandler.class, ApiExceptionHandler.class})
class ExtensionPoolControllerTest {

    @Autowired ApplicationContext context;
    private WebTestClient web;

    @MockitoBean ExtensionPoolEffector pools;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    private WebTestClient as(String... roles) {
        SimpleGrantedAuthority[] a = new SimpleGrantedAuthority[roles.length];
        for (int i = 0; i < roles.length; i++) {
            a[i] = new SimpleGrantedAuthority(roles[i]);
        }
        return web.mutateWith(mockJwt().authorities(a));
    }

    private static final ExtensionNode DESK = new ExtensionNode("desk-7", "dana", true, 30, List.of("agent-gpu"));

    @Test
    void an_admin_lists_the_nodes_and_pools() {
        when(pools.list()).thenReturn(Mono.just(List.of(DESK)));
        when(pools.isReal()).thenReturn(true);
        as("ROLE_USER", "ROLE_ADMIN").get().uri("/bff/admin/extension-pools").exchange()
                .expectStatus().isOk()
                .expectBody()
                .jsonPath("$.enabled").isEqualTo(true)
                .jsonPath("$.pools[0]").isEqualTo("agent-gpu")
                .jsonPath("$.nodes[0].name").isEqualTo("desk-7")
                .jsonPath("$.nodes[0].gpuShare").isEqualTo(30);
    }

    @Test
    void a_superadmin_adds_and_removes() {
        when(pools.add("desk-7", "agent-gpu")).thenReturn(Mono.just(DESK));
        when(pools.remove("desk-7", "ai-task:edge-ai-tts")).thenReturn(Mono.just(DESK));
        as("ROLE_USER", "ROLE_SUPERADMIN").put().uri("/bff/admin/extension-pools/nodes/desk-7/pools/agent-gpu")
                .exchange().expectStatus().isOk().expectBody().jsonPath("$.pools[0]").isEqualTo("agent-gpu");
        as("ROLE_USER", "ROLE_SUPERADMIN").delete().uri("/bff/admin/extension-pools/nodes/desk-7/pools/ai-task:edge-ai-tts")
                .exchange().expectStatus().isOk();
        verify(pools).add("desk-7", "agent-gpu");
        verify(pools).remove("desk-7", "ai-task:edge-ai-tts");
    }

    @Test
    void a_moderator_or_a_plain_user_is_refused_and_nothing_changes() {
        for (String role : new String[] {"ROLE_MOD", "ROLE_USER", "ROLE_FLEET_ADMIN"}) {
            as("ROLE_USER", role).put().uri("/bff/admin/extension-pools/nodes/desk-7/pools/agent-gpu")
                    .exchange().expectStatus().isForbidden();
            as("ROLE_USER", role).get().uri("/bff/admin/extension-pools").exchange().expectStatus().isForbidden();
        }
        verify(pools, never()).add(anyString(), anyString());
        verify(pools, never()).list();
    }

    @Test
    void no_token_is_unauthorized() {
        web.get().uri("/bff/admin/extension-pools").exchange().expectStatus().isUnauthorized();
    }

    @Test
    void with_pools_dark_a_change_is_503_naming_the_switch() {
        when(pools.add("desk-7", "agent-gpu")).thenReturn(new NoopExtensionPoolEffector().add("desk-7", "agent-gpu"));
        as("ROLE_USER", "ROLE_ADMIN").put().uri("/bff/admin/extension-pools/nodes/desk-7/pools/agent-gpu")
                .exchange().expectStatus().isEqualTo(503)
                .expectBody(String.class).value(b -> org.assertj.core.api.Assertions.assertThat(b)
                        .contains("app.extension-pools.enabled"));
    }
}

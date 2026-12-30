package net.hugmesh.adminbff.discord;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

import java.util.List;
import net.hugmesh.adminbff.account.RegistrationDomainResolver;
import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.usage.UsageService;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

/** Who may open a server, what is refused before the service, and the sign-up question (InternalSurfaceRoleMatrixTest holds its role gate). */
@WebFluxTest(controllers = {DiscordServerInviteController.class, DiscordMemberInviteInternalController.class})
@Import({SecurityConfig.class, DomainRegistry.class, RegistrationDomainResolver.class})
class DiscordServerInviteControllerTest {

    static final String PATH = "/bff/admin/discord-servers";

    @Autowired ApplicationContext context;
    @MockitoBean DiscordServerInviteService service;
    @MockitoBean UsageService usage;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    WebTestClient web;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
        when(usage.record(anyString(), any(), anyString())).thenReturn(Mono.empty());
    }

    private WebTestClient as(String... roles) {
        return web.mutateWith(mockJwt().authorities(java.util.Arrays.stream(roles)
                .map(r -> new SimpleGrantedAuthority("ROLE_" + r)).toArray(SimpleGrantedAuthority[]::new)));
    }

    @Test
    void an_admin_opens_a_server_for_the_domain_invitations_are_written_for() {
        when(service.open(eq("default"), eq("123"), anyString()))
                .thenReturn(Mono.just(new DiscordServerInviteService.View("ok", null, List.of())));
        as("USER", "ADMIN").put().uri(PATH + "/123").exchange().expectStatus().isOk().expectBody().jsonPath("$.state").isEqualTo("ok");
        verify(usage).record(anyString(), any(), eq("admin.discord-server.open"));
    }

    @Test
    void members_and_moderators_cannot() {
        for (String role : List.of("USER", "MOD")) {
            as("USER", role).get().uri(PATH).exchange().expectStatus().isForbidden();
            as("USER", role).put().uri(PATH + "/123").exchange().expectStatus().isForbidden();
            as("USER", role).delete().uri(PATH + "/123").exchange().expectStatus().isForbidden();
        }
        verifyNoInteractions(service);
    }

    @Test
    void the_reason_for_a_refusal_reaches_the_page() {
        when(service.open(anyString(), anyString(), anyString()))
                .thenReturn(Mono.error(new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "the bot is not in that Discord server")));
        as("USER", "ADMIN").put().uri(PATH + "/123").exchange().expectStatus().isEqualTo(422)
                .expectBody().jsonPath("$.error").isEqualTo("the bot is not in that Discord server");
    }

    @Test
    void malformed_ids_and_messages_are_refused() {
        as("USER", "ADMIN").put().uri(PATH + "/abc").exchange().expectStatus().isBadRequest();
        for (String body : List.of("{}", "{\"channelId\":\"x\",\"text\":\"hi\"}", "{\"channelId\":\"5\",\"text\":\" \"}")) {
            as("USER", "ADMIN").post().uri(PATH + "/123/announce").contentType(MediaType.APPLICATION_JSON).bodyValue(body)
                    .exchange().expectStatus().isBadRequest();
        }
        verifyNoInteractions(service);
    }

    @Test
    void the_sign_up_question_takes_only_a_discord_id() {
        when(service.admits("33333333333333333", "default")).thenReturn(Mono.just(true));
        String path = "/bff/internal/discord-members/33333333333333333";
        as("SERVICE").get().uri(path).exchange().expectStatus().isOk().expectBody().jsonPath("$.invited").isEqualTo(true);
        as("SERVICE").get().uri("/bff/internal/discord-members/alice").exchange().expectStatus().isBadRequest();
    }
}

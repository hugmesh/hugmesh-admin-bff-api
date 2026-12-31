package net.hugmesh.adminbff.discord;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

import java.util.Arrays;
import java.util.List;
import net.hugmesh.adminbff.account.RegistrationDomainResolver;
import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.member.MemberCreateStepUpGate;
import net.hugmesh.adminbff.usage.UsageService;
import net.hugmesh.authcore.casdoor.MfaStepUpService;
import net.hugmesh.commons.security.DomainRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

/** Who may invite, the confirmation for the whole list, and what is refused before the service. */
@WebFluxTest(controllers = DiscordPersonInviteController.class)
@Import({SecurityConfig.class, DomainRegistry.class, RegistrationDomainResolver.class})
class DiscordPersonInviteControllerTest {

    static final String PATH = "/bff/admin/discord-people";
    static final String TWO = "{\"people\":[{\"id\":\"1\"},{\"id\":\"2\",\"username\":\"two\"}],\"roles\":[\"MATRIX\"]}";

    @Autowired ApplicationContext context;
    @MockitoBean DiscordPersonInviteService service;
    @MockitoBean UsageService usage;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean MemberCreateStepUpGate stepUp;
    @MockitoBean MfaStepUpService mfa;

    WebTestClient web;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
        when(usage.record(anyString(), any(), anyString())).thenReturn(Mono.empty());
        when(mfa.isFresh(any())).thenReturn(Mono.just(true));
        when(mfa.consume(any())).thenReturn(Mono.empty());
        when(stepUp.isSatisfied(any(), any(), eq(true))).thenReturn(true);
    }

    private WebTestClient as(String... roles) {
        return web.mutateWith(mockJwt().authorities(Arrays.stream(roles)
                .map(r -> new SimpleGrantedAuthority("ROLE_" + r)).toArray(SimpleGrantedAuthority[]::new)));
    }

    private WebTestClient.ResponseSpec post(String path, String body, String... roles) {
        return as(roles).post().uri(PATH + path).contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange();
    }

    @Test
    void anAdministratorPreparesSeveralPeopleWithOneConfirmation() {
        when(service.prepare(any(), any(), any(), any(), any())).thenReturn(Mono.just(List.of()));
        post("", TWO, "ADMIN").expectStatus().isOk();
        verify(service).prepare(eq("default"), argThat(r -> r.contains("ADMIN")), anyString(),
                argThat(p -> p.size() == 2 && "two".equals(p.get(1).username())), eq(List.of("MATRIX")));
        verify(mfa).consume(any());
    }

    @Test
    void withoutTheConfirmationNothingIsMade() {
        when(mfa.isFresh(any())).thenReturn(Mono.just(false));
        post("", TWO, "ADMIN").expectStatus().isForbidden().expectHeader().valueEquals("X-Step-Up-Required", "X-MemberCreate-StepUp");
        verifyNoInteractions(service);
    }

    @Test
    void nobodyElseMayAskOrInvite() {
        for (String role : List.of("USER", "MOD")) {
            post("", TWO, role).expectStatus().isForbidden();
            post("/1/message", "{\"text\":\"x\"}", role).expectStatus().isForbidden();
            as(role).get().uri(PATH).exchange().expectStatus().isForbidden();
            as(role).get().uri(PATH + "/servers/1").exchange().expectStatus().isForbidden();
            as(role).get().uri(PATH + "/1").exchange().expectStatus().isForbidden();
            as(role).delete().uri(PATH + "/1").exchange().expectStatus().isForbidden();
        }
        verifyNoInteractions(service);
    }

    @Test
    void refusesWhatIsNoDiscordIdNoTextOrTooMany() {
        String many = "{\"people\":[" + "{\"id\":\"1\"},".repeat(25) + "{\"id\":\"1\"}]}";
        for (String bad : List.of("{\"people\":[]}", "{\"people\":[{\"id\":\"nin\"}]}", many, "{\"people\":[{\"id\":\"1\"}],\"roles\":[\"a,b\"]}")) {
            post("", bad, "ADMIN").expectStatus().isBadRequest();
        }
        post("/nin/message", "{\"text\":\"x\"}", "ADMIN").expectStatus().isBadRequest();
        post("/1/message", "{\"text\":\" \"}", "ADMIN").expectStatus().isBadRequest();
        verifyNoInteractions(service);
    }

    @Test
    void writesToOnePersonAndTakesOneBack() {
        when(service.write("default", "1", "Hi")).thenReturn(Mono.empty());
        when(service.withdraw("default", "1")).thenReturn(Mono.empty());
        post("/1/message", "{\"text\":\"Hi\"}", "ADMIN").expectStatus().isNoContent();
        as("ADMIN").delete().uri(PATH + "/1").exchange().expectStatus().isNoContent();
    }
}

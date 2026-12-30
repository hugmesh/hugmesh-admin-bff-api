package net.hugmesh.adminbff.wikioffline;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.commons.security.DomainRegistry;

import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * The admin console's wiki page gate (hugmesh-generator#1607): ADMIN and SUPERADMIN reach
 * wiki-bff's offline controls through admin-bff; a moderator or a plain user does not, and
 * wiki-bff's own answer, refusals included, reaches the console unchanged.
 */
@WebFluxTest(controllers = WikiOfflineAdminController.class)
@Import({SecurityConfig.class, DomainRegistry.class})
class WikiOfflineAdminControllerTest {

    @Autowired ApplicationContext context;

    WebTestClient web;

    @MockitoBean WikiOfflineClient wiki;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean net.hugmesh.authcore.casdoor.MfaStepUpService mfaStepUp;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
        when(wiki.call(any(), anyString(), any(), any(), any()))
                .thenReturn(Mono.just(ResponseEntity.ok(Map.of("domain", "brandx"))));
    }

    private WebTestClient as(String... roles) {
        SimpleGrantedAuthority[] auths = new SimpleGrantedAuthority[roles.length + 1];
        auths[0] = new SimpleGrantedAuthority("ROLE_USER");
        for (int i = 0; i < roles.length; i++) {
            auths[i + 1] = new SimpleGrantedAuthority("ROLE_" + roles[i]);
        }
        return web.mutateWith(mockJwt().jwt(j -> j.tokenValue("admin-token")).authorities(auths));
    }

    @Test
    void anAdminGetsTheStatusWithTheirOwnToken() {
        as("ADMIN").get().uri("/bff/admin/wiki/offline").exchange()
                .expectStatus().isOk().expectBody().jsonPath("$.domain").isEqualTo("brandx");
        verify(wiki).call(eq(HttpMethod.GET), eq(""), isNull(), isNull(), eq("admin-token"));
    }

    @Test
    void aSuperadminNamesTheBrand() {
        as("SUPERADMIN").get().uri("/bff/admin/wiki/offline?targetDomain=brandy").exchange().expectStatus().isOk();
        verify(wiki).call(eq(HttpMethod.GET), eq(""), eq("brandy"), isNull(), eq("admin-token"));
    }

    @Test
    void aModeratorOrAUserIsRefusedBeforeWikiBffIsCalled() {
        as("MOD", "WIKI").post().uri("/bff/admin/wiki/offline/rebuild").exchange().expectStatus().isForbidden();
        as().get().uri("/bff/admin/wiki/offline").exchange().expectStatus().isForbidden();
        web.get().uri("/bff/admin/wiki/offline").exchange().expectStatus().isUnauthorized();
        verify(wiki, never()).call(any(), anyString(), any(), any(), any());
    }

    @Test
    void theScheduleBodyGoesThroughAndARefusalComesBack() {
        when(wiki.call(eq(HttpMethod.PUT), eq("/schedule"), any(), any(), any()))
                .thenReturn(Mono.just(ResponseEntity.badRequest().body(Map.of("error", "nightlyHourUtc must be 0 to 23"))));
        as("ADMIN").put().uri("/bff/admin/wiki/offline/schedule").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"nightly\":true,\"nightlyHourUtc\":24,\"keepSnapshots\":3}")
                .exchange().expectStatus().isBadRequest()
                .expectBody().jsonPath("$.error").isEqualTo("nightlyHourUtc must be 0 to 23");
        verify(wiki).call(eq(HttpMethod.PUT), eq("/schedule"), isNull(),
                eq(Map.of("nightly", true, "nightlyHourUtc", 24, "keepSnapshots", 3)), eq("admin-token"));
    }

    @Test
    void rebuildAndRollbackReachTheirPaths() {
        as("ADMIN").post().uri("/bff/admin/wiki/offline/rebuild").exchange().expectStatus().isOk();
        as("ADMIN").post().uri("/bff/admin/wiki/offline/rollback").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"file\":\"brandx_wiki_20261229T030100Z.zim\"}").exchange().expectStatus().isOk();
        verify(wiki).call(eq(HttpMethod.POST), eq("/rebuild"), isNull(), isNull(), eq("admin-token"));
        verify(wiki).call(eq(HttpMethod.POST), eq("/rollback"), isNull(),
                eq(Map.of("file", "brandx_wiki_20261229T030100Z.zim")), eq("admin-token"));
    }
}

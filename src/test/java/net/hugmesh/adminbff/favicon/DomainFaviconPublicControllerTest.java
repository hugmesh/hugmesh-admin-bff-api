package net.hugmesh.adminbff.favicon;

import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.web.ApiExceptionHandler;
import net.hugmesh.adminbff.web.ValidationExceptionHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * The public, host-resolved favicon endpoints: anonymous, typed as the stored file, nosniff,
 * revalidated by ETag, and the forwarded host preferred over the upstream Host.
 */
@WebFluxTest(controllers = DomainFaviconPublicController.class)
@Import({SecurityConfig.class, net.hugmesh.commons.security.DomainRegistry.class,
        ValidationExceptionHandler.class, ApiExceptionHandler.class})
class DomainFaviconPublicControllerTest {

    @Autowired ApplicationContext context;

    WebTestClient web;

    @MockitoBean DomainFaviconService service;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean net.hugmesh.authcore.provision.GatewayRevocationClient revocations;

    @BeforeEach
    void setUpWebTestClient() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    @Test
    void anAnonymousVisitor_getsTheIconForTheForwardedHost() {
        byte[] png = FaviconBytes.png(32, 32);
        when(service.forHost(eq("login.acme.test")))
                .thenReturn(Mono.just(new DomainFavicon(png, "image/png", "abc123")));

        web.get().uri("/bff/public/favicon.ico")
                .header("Host", "admin-bff:8080")
                .header("X-Forwarded-Host", "login.acme.test")
                .exchange().expectStatus().isOk()
                .expectHeader().contentType(MediaType.IMAGE_PNG)
                .expectHeader().valueEquals("X-Content-Type-Options", "nosniff")
                .expectHeader().valueEquals("ETag", "\"abc123\"")
                .expectHeader().value("Cache-Control", v -> assertThat(v).contains("no-cache"))
                .expectBody(byte[].class).isEqualTo(png);
    }

    @Test
    void withoutAForwardedHost_theHostHeaderIsUsed() {
        when(service.forHost(eq("acme.test")))
                .thenReturn(Mono.just(DefaultFavicons.icon()));
        web.get().uri("/bff/public/favicon.ico").header("Host", "acme.test")
                .exchange().expectStatus().isOk()
                .expectHeader().contentType("image/x-icon");
    }

    @Test
    void anUnchangedIcon_is304WithNoBody() {
        when(service.forHost(anyString()))
                .thenReturn(Mono.just(new DomainFavicon(FaviconBytes.png(32, 32), "image/png",
                        "abc123")));
        web.get().uri("/bff/public/favicon.ico").header("Host", "acme.test")
                .header("If-None-Match", "\"abc123\"")
                .exchange().expectStatus().isNotModified()
                .expectBody().isEmpty();
    }

    @Test
    void theTouchIcon_isAnonymousToo() {
        when(service.touchIconForHost(anyString()))
                .thenReturn(Mono.just(DefaultFavicons.touchIcon()));
        web.get().uri("/bff/public/apple-touch-icon.png").header("Host", "acme.test")
                .exchange().expectStatus().isOk()
                .expectHeader().contentType(MediaType.IMAGE_PNG)
                .expectBody(byte[].class).isEqualTo(DefaultFavicons.touchIcon().bytes());
    }
}

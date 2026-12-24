package net.hugmesh.adminbff.favicon;

import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.web.ApiExceptionHandler;
import net.hugmesh.adminbff.web.ValidationExceptionHandler;
import net.hugmesh.commons.security.PrincipalDomain;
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

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * Web-layer contract for the favicon admin endpoints: the role gate, the raw-bytes body, and
 * that the service's refusals reach the caller with their status. Which DOMAIN an admin may
 * touch is the service's decision ({@link DomainFaviconServiceTest}).
 */
@WebFluxTest(controllers = DomainFaviconAdminController.class)
@Import({SecurityConfig.class, net.hugmesh.commons.security.DomainRegistry.class,
        ValidationExceptionHandler.class, ApiExceptionHandler.class})
class DomainFaviconAdminControllerTest {

    private static final String PATH = "/bff/admin/domains/acme.test/favicon";

    @Autowired ApplicationContext context;

    WebTestClient web;

    @MockitoBean DomainFaviconService service;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;
    @MockitoBean net.hugmesh.authcore.provision.GatewayRevocationClient revocations;

    @BeforeEach
    void setUpWebTestClient() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    private WebTestClient asAdmin() {
        return web.mutateWith(mockJwt().authorities(
                new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority("ROLE_ADMIN")));
    }

    private WebTestClient asSuperadmin() {
        return web.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_SUPERADMIN")));
    }

    private WebTestClient asUser() {
        return web.mutateWith(mockJwt().authorities(new SimpleGrantedAuthority("ROLE_USER")));
    }

    @Test
    void anAdmin_putsTheFileAsTheBody_andGetsWhatItWasReadAs() {
        byte[] png = FaviconBytes.png(32, 32);
        when(service.set(eq("acme.test"), eq(png), any(PrincipalDomain.class), anyString()))
                .thenReturn(Mono.just(new FaviconInfo("acme.test", "image/png", 32, 32,
                        png.length, "abc")));

        asAdmin().put().uri(PATH).contentType(MediaType.APPLICATION_OCTET_STREAM).bodyValue(png)
                .exchange().expectStatus().isOk()
                .expectBody()
                .jsonPath("$.contentType").isEqualTo("image/png")
                .jsonPath("$.width").isEqualTo(32);
    }

    @Test
    void theDeclaredContentType_doesNotDecideAnything() {
        byte[] png = FaviconBytes.png(32, 32);
        when(service.set(eq("acme.test"), eq(png), any(PrincipalDomain.class), anyString()))
                .thenReturn(Mono.just(new FaviconInfo("acme.test", "image/png", 32, 32,
                        png.length, "abc")));

        asAdmin().put().uri(PATH).contentType(MediaType.valueOf("image/svg+xml")).bodyValue(png)
                .exchange().expectStatus().isOk()
                .expectBody().jsonPath("$.contentType").isEqualTo("image/png");
    }

    @Test
    void aSuperadmin_passesTheRoleGate() {
        when(service.clear(eq("acme.test"), any(PrincipalDomain.class), anyString()))
                .thenReturn(Mono.empty());
        asSuperadmin().delete().uri(PATH).exchange().expectStatus().isNoContent();
    }

    @Test
    void theServicesRefusals_keepTheirStatus() {
        when(service.set(eq("acme.test"), any(), any(PrincipalDomain.class), anyString()))
                .thenReturn(Mono.error(new ApiException(HttpStatus.UNSUPPORTED_MEDIA_TYPE,
                        "SVG and other markup files are not accepted")));
        asAdmin().put().uri(PATH).contentType(MediaType.APPLICATION_OCTET_STREAM)
                .bodyValue("<svg/>".getBytes())
                .exchange().expectStatus().isEqualTo(415)
                .expectBody().jsonPath("$.error").value(v ->
                        org.assertj.core.api.Assertions.assertThat(v.toString()).contains("SVG"));

        when(service.clear(eq("acme.test"), any(PrincipalDomain.class), anyString()))
                .thenReturn(Mono.error(ApiException.forbidden("not permitted")));
        asAdmin().delete().uri(PATH).exchange().expectStatus().isForbidden();
    }

    @Test
    void get_servesTheDomainsOwnIcon_or404WhenOnTheDefault() {
        byte[] png = FaviconBytes.png(32, 32);
        when(service.get(eq("acme.test"), any(PrincipalDomain.class)))
                .thenReturn(Mono.just(new DomainFavicon(png, "image/png", "abc")));
        asAdmin().get().uri(PATH).exchange().expectStatus().isOk()
                .expectHeader().contentType(MediaType.IMAGE_PNG)
                .expectBody(byte[].class).isEqualTo(png);

        when(service.get(eq("globex.test"), any(PrincipalDomain.class))).thenReturn(Mono.empty());
        asAdmin().get().uri("/bff/admin/domains/globex.test/favicon")
                .exchange().expectStatus().isNotFound();
    }

    @Test
    void aPlainUser_isRefused_andTheServiceIsNeverAsked() {
        asUser().put().uri(PATH).contentType(MediaType.APPLICATION_OCTET_STREAM)
                .bodyValue(FaviconBytes.png(32, 32))
                .exchange().expectStatus().isForbidden();
        asUser().delete().uri(PATH).exchange().expectStatus().isForbidden();
        verify(service, never()).set(anyString(), any(), any(), anyString());
        verify(service, never()).clear(anyString(), any(), anyString());
    }

    @Test
    void anonymous_isRefused() {
        web.put().uri(PATH).contentType(MediaType.APPLICATION_OCTET_STREAM)
                .bodyValue(FaviconBytes.png(32, 32))
                .exchange().expectStatus().isUnauthorized();
    }
}

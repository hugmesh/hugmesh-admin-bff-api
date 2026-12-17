package net.hugmesh.adminbff.config;

import java.util.List;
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

import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * With no shared internal token configured (dev, CI) the internal subtree promotes every
 * request to SERVICE. The moderation-delegate subtree is the exception
 * (hugmesh-admin-bff-api#110): an anonymous caller is still refused there, and the delegate's
 * own login still works.
 */
@WebFluxTest(controllers = ModerationDelegateProbes.class)
@Import({SecurityConfig.class, net.hugmesh.commons.security.DomainRegistry.class})
class ModerationDelegateUnarmedTest {

    @Autowired ApplicationContext context;

    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    WebTestClient client;

    @BeforeEach
    void setUp() {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    @Test
    void anonymous_isStillRefused_whenUnarmed() {
        client.post().uri(ModerationDelegateRoleTest.LOCK).exchange().expectStatus().isUnauthorized();
    }

    @Test
    void otherInternalPaths_keepTheUnarmedParity() {
        client.post().uri("/bff/internal/accounts/ensure").exchange().expectStatus().isOk();
    }

    @Test
    void modDelegate_stillReaches_whenUnarmed() {
        client.mutateWith(mockJwt().authorities(List.of(new SimpleGrantedAuthority("ROLE_MOD_DELEGATE"))))
                .post().uri(ModerationDelegateRoleTest.LOCK).exchange().expectStatus().isOk();
    }
}

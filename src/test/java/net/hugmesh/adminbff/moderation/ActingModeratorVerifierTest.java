package net.hugmesh.adminbff.moderation;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * The acting moderator's token (hugmesh-admin-bff-api#110, answer B): it must be present, a
 * Casdoor token, valid for the resource server's own verifier, and a moderator's.
 */
class ActingModeratorVerifierTest {

    /** Tokens "valid-&lt;name&gt;-&lt;ROLE&gt;" verify as that user with that role; "bad" fails verification. */
    private static final ReactiveAuthenticationManager MANAGER = auth -> {
        String token = ((BearerTokenAuthenticationToken) auth).getToken();
        if (token.equals("boom")) {
            return Mono.error(new IllegalStateException("jwks unreachable"));
        }
        if (!token.startsWith("valid-")) {
            return Mono.error(new BadCredentialsException("bad signature"));
        }
        String[] parts = token.split("-");
        Jwt jwt = Jwt.withTokenValue(token).header("alg", "RS256").subject(parts[1])
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).claims(c -> c.putAll(Map.of("iss", "https://sso.example"))).build();
        return Mono.just(new JwtAuthenticationToken(jwt, List.of(new SimpleGrantedAuthority(parts[2]))));
    };

    private final ActingModeratorVerifier verifier =
            new ActingModeratorVerifier(new DomainRegistry("", ""), exchange -> Mono.just(MANAGER));

    private static MockServerWebExchange call(String token) {
        MockServerHttpRequest.BaseBuilder<?> req = MockServerHttpRequest.post("/bff/internal/moderation-delegate/x");
        if (token != null) {
            req.header(ActingModeratorVerifier.HEADER, token);
        }
        return MockServerWebExchange.from(req);
    }

    private static void refused(Mono<?> result, HttpStatus status) {
        StepVerifier.create(result).expectErrorSatisfies(e -> {
            assertThat(e).isInstanceOf(ApiException.class);
            assertThat(((ApiException) e).status()).isEqualTo(status);
        }).verify();
    }

    @Test
    void aModeratorsToken_namesTheModerator() {
        StepVerifier.create(verifier.verify(call("valid-mira-ROLE_MOD")))
                .assertNext(m -> {
                    assertThat(m.name()).isEqualTo("mira");
                    assertThat(m.scope()).isNotNull();
                })
                .verifyComplete();
    }

    @Test
    void anAdminOrSuperadminToken_isAModerator() {
        StepVerifier.create(verifier.verify(call("valid-ann-ROLE_ADMIN"))).expectNextCount(1).verifyComplete();
        StepVerifier.create(verifier.verify(call("valid-sam-ROLE_SUPERADMIN"))).expectNextCount(1).verifyComplete();
    }

    @Test
    void aMissingToken_isRefused() {
        refused(verifier.verify(call(null)), HttpStatus.UNAUTHORIZED);
        refused(verifier.verify(call(" ")), HttpStatus.UNAUTHORIZED);
    }

    @Test
    void aSessionToken_isRefused() {
        refused(verifier.verify(call("bff_abc")), HttpStatus.UNAUTHORIZED);
    }

    @Test
    void aTokenThatDoesNotVerify_isRefused() {
        refused(verifier.verify(call("forged")), HttpStatus.UNAUTHORIZED);
    }

    @Test
    void aMemberOrMachineToken_isNotAModerator() {
        refused(verifier.verify(call("valid-ivy-ROLE_USER")), HttpStatus.FORBIDDEN);
        refused(verifier.verify(call("valid-svc-ROLE_MOD_DELEGATE")), HttpStatus.FORBIDDEN);
        refused(verifier.verify(call("valid-svc-ROLE_SERVICE")), HttpStatus.FORBIDDEN);
    }

    @Test
    void aVerifierFailure_isAServiceError_notAPass() {
        refused(verifier.verify(call("boom")), HttpStatus.SERVICE_UNAVAILABLE);
    }

    @Test
    void noVerifier_isAServiceError_notAPass() {
        ActingModeratorVerifier none = new ActingModeratorVerifier(new DomainRegistry("", ""), exchange -> Mono.empty());
        refused(none.verify(call("valid-mira-ROLE_MOD")), HttpStatus.SERVICE_UNAVAILABLE);
    }
}

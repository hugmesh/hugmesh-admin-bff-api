package net.hugmesh.adminbff.moderation;

import java.util.Set;
import java.util.function.Function;
import net.hugmesh.commons.security.CasdoorAuthorities;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.commons.web.ApiException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.authentication.ReactiveAuthenticationManagerResolver;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtReactiveAuthenticationManager;
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverter;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Verifies the ACTING MODERATOR that mod-bff names on a moderation-delegate call
 * (hugmesh-admin-bff-api#110, operator answer B).
 *
 * <p>mod-bff calls {@code /bff/internal/moderation-delegate/**} with its OWN narrow machine
 * login ({@code ROLE_MOD_DELEGATE}) in {@code Authorization}, and names the moderator it acts
 * for in {@value #HEADER}: that moderator's own Casdoor JWT. The JWT is the signed data. It is
 * checked here with the SAME machinery the resource server uses for a Bearer (the multi-issuer
 * tenant resolver when the cluster is multi-brand, else the single-issuer decoder), so a forged,
 * expired or foreign-issuer token is refused exactly as it would be at the front door. The
 * moderator's name becomes the audited actor and their brand becomes the write's scope, so a
 * brand-X moderator writes brand-X rows only.
 *
 * <p>The holder of the machine login cannot act on its own: without a valid moderator token
 * every call is refused, and the token must carry {@code ROLE_MOD}, {@code ROLE_ADMIN} or
 * {@code ROLE_SUPERADMIN}.
 */
@Component
public class ActingModeratorVerifier {

    /** The header mod-bff puts the acting moderator's Casdoor JWT in. */
    public static final String HEADER = "X-Acting-User-Token";

    /** The roles that make the acting user a moderator for this surface. */
    static final Set<String> MODERATOR_AUTHORITIES = Set.of("ROLE_MOD", "ROLE_ADMIN", "ROLE_SUPERADMIN");

    private static final String BFF_TOKEN_PREFIX = "bff_";

    /** The verified moderator: their name (the audited actor) and their brand scope. */
    public record ActingModerator(String name, PrincipalDomain scope) { }

    private final Function<ServerWebExchange, Mono<ReactiveAuthenticationManager>> managers;
    private final DomainRegistry domainRegistry;

    @Autowired
    public ActingModeratorVerifier(DomainRegistry domainRegistry,
                                   ObjectProvider<ReactiveAuthenticationManagerResolver<ServerWebExchange>>
                                           tenantAuthManagerResolver,
                                   ObjectProvider<ReactiveJwtDecoder> jwtDecoder,
                                   @Value("${app.mfa.enabled:false}") boolean mfaEnabled,
                                   @Value("${app.mfa.freshness-window:600000}") long mfaFreshnessWindowMillis) {
        this(domainRegistry, exchange -> managerFor(exchange, domainRegistry, tenantAuthManagerResolver,
                jwtDecoder, new CasdoorAuthorities.MfaConfig(mfaEnabled, mfaFreshnessWindowMillis)));
    }

    /** The same choice SecurityConfig#resourceServer makes for the front-door Bearer. */
    private static Mono<ReactiveAuthenticationManager> managerFor(
            ServerWebExchange exchange, DomainRegistry domainRegistry,
            ObjectProvider<ReactiveAuthenticationManagerResolver<ServerWebExchange>> tenantAuthManagerResolver,
            ObjectProvider<ReactiveJwtDecoder> jwtDecoder, CasdoorAuthorities.MfaConfig mfa) {
        ReactiveAuthenticationManagerResolver<ServerWebExchange> resolver = tenantAuthManagerResolver.getIfAvailable();
        if (resolver != null && domainRegistry.isMultiIssuer()) {
            return resolver.resolve(exchange);
        }
        ReactiveJwtDecoder decoder = jwtDecoder.getIfAvailable();
        if (decoder == null) {
            return Mono.empty();
        }
        ReactiveJwtAuthenticationConverter converter = new ReactiveJwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(CasdoorAuthorities.converter(domainRegistry, mfa));
        JwtReactiveAuthenticationManager manager = new JwtReactiveAuthenticationManager(decoder);
        manager.setJwtAuthenticationConverter(converter);
        return Mono.just(manager);
    }

    /** Test seam: supply the authentication manager directly. */
    ActingModeratorVerifier(DomainRegistry domainRegistry,
                            Function<ServerWebExchange, Mono<ReactiveAuthenticationManager>> managers) {
        this.domainRegistry = domainRegistry;
        this.managers = managers;
    }

    /**
     * Verify the acting moderator named on {@code exchange}. Errors: 401 when the token is
     * missing, is an opaque session token or does not verify; 403 when it verifies but is not a
     * moderator's; 503 when no verifier is configured or the verifier itself fails.
     */
    public Mono<ActingModerator> verify(ServerWebExchange exchange) {
        String token = exchange.getRequest().getHeaders().getFirst(HEADER);
        if (token == null || token.isBlank()) {
            return Mono.error(ApiException.unauthorized("the acting moderator's token is missing"));
        }
        String value = token.trim();
        if (value.startsWith(BFF_TOKEN_PREFIX)) {
            return Mono.error(ApiException.unauthorized(
                    "the acting moderator's token must be a Casdoor token, not a session token"));
        }
        return managers.apply(exchange)
                .switchIfEmpty(Mono.error(() -> ApiException.serviceUnavailable(
                        "no verifier is configured for the acting moderator's token")))
                .flatMap(m -> m.authenticate(new BearerTokenAuthenticationToken(value)))
                .switchIfEmpty(Mono.error(() -> ApiException.unauthorized(
                        "the acting moderator's token is not valid")))
                .onErrorMap(e -> !(e instanceof ApiException), e -> e instanceof AuthenticationException
                        ? ApiException.unauthorized("the acting moderator's token is not valid")
                        : ApiException.serviceUnavailable("the acting moderator's token could not be checked"))
                .flatMap(this::requireModerator);
    }

    private Mono<ActingModerator> requireModerator(Authentication auth) {
        boolean moderator = auth.isAuthenticated() && auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(MODERATOR_AUTHORITIES::contains);
        if (!moderator) {
            return Mono.error(ApiException.forbidden("the acting user is not a moderator"));
        }
        String name = auth.getName();
        if (name == null || name.isBlank()) {
            return Mono.error(ApiException.unauthorized("the acting moderator's token names no user"));
        }
        return Mono.just(new ActingModerator(name, PrincipalDomain.of(auth, domainRegistry)));
    }
}

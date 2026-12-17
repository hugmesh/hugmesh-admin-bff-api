package net.hugmesh.adminbff.moderation;

import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * The below-them guard for moderation-delegate writes (hugmesh-admin-bff-api#110, answer B):
 * a moderator acting through mod-bff may not ban, suspend or domain-lock anyone who holds
 * {@code ROLE_SUPERADMIN}, {@code ROLE_ADMIN} or {@code ROLE_MOD}, and may not act on themself.
 *
 * <p>The target is not the caller, so its roles are read from Casdoor
 * ({@code GET /api/get-role}) with the same {@code casdoor.admin.*} credentials
 * {@code MemberCreateService} uses. <b>It fails closed</b>: when the reader is not configured,
 * Casdoor errors, answers a non-{@code ok} status, or does not return the role, the write is
 * refused with 503 rather than allowed. (auth-core's {@code CasdoorAdminClient.getRoleMembers}
 * turns errors into an empty list, which is right for its reconcile loop and wrong here, so it
 * is deliberately not reused.)
 *
 * <p>A target may arrive in any of the string forms the suspension and domain-lock services
 * accept ({@code alice}, {@code org/alice}, {@code google:alice@x.com}); every form is reduced
 * to the Casdoor usernames it could stand for and each is checked, so a different spelling of a
 * protected member cannot slip past.
 */
@Component
public class ModerationTargetGuard {

    private static final Logger log = LoggerFactory.getLogger(ModerationTargetGuard.class);

    /** The roles a moderator may not act on, highest first. */
    static final List<String> PROTECTED_ROLES = List.of("ROLE_SUPERADMIN", "ROLE_ADMIN", "ROLE_MOD");

    private static final ParameterizedTypeReference<Map<String, Object>> MAP =
            new ParameterizedTypeReference<>() { };

    /** Null when {@code casdoor.admin.enabled=false}: every check then fails closed. */
    private final WebClient http;
    private final String organization;

    @Autowired
    public ModerationTargetGuard(
            @Value("${casdoor.admin.enabled:false}") boolean enabled,
            @Value("${casdoor.admin.base-url:${casdoor.gateway-base:http://casdoor.hugmesh-pki.svc.cluster.local:8000}}") String baseUrl,
            @Value("${casdoor.admin.client-id:admin-bff}") String clientId,
            @Value("${casdoor.admin.client-secret:}") String clientSecret,
            @Value("${casdoor.admin.organization:${casdoor.organization:hugmesh}}") String organization) {
        this(enabled ? WebClient.builder().baseUrl(baseUrl).defaultHeader("Authorization", "Basic "
                + Base64.getEncoder().encodeToString((clientId + ":" + clientSecret).getBytes())).build() : null,
                organization);
    }

    /** Test seam: a WebClient backed by a stub exchange (or null for the disabled reader). */
    ModerationTargetGuard(WebClient http, String organization) {
        this.http = http;
        this.organization = organization;
    }

    /**
     * Complete empty when {@code target} is an ordinary member {@code actor} may act on;
     * error 403 when the target holds a protected role or is the actor, 503 when the target's
     * roles cannot be read.
     */
    public Mono<Void> requireOrdinaryMember(String target, String actor) {
        Set<String> names = candidates(target);
        if (names.isEmpty()) {
            return Mono.error(ApiException.badRequest("user is required"));
        }
        if (!candidates(actor).isEmpty() && names.stream().anyMatch(candidates(actor)::contains)) {
            return Mono.error(ApiException.forbidden("a moderator may not act on their own account"));
        }
        if (http == null) {
            return Mono.error(ApiException.serviceUnavailable(
                    "the moderator target check is not available (casdoor.admin.enabled=false)"));
        }
        return Flux.fromIterable(PROTECTED_ROLES)
                .concatMap(role -> members(role).map(members -> holds(members, names) ? role : ""))
                .filter(role -> !role.isEmpty())
                .next()
                .flatMap(role -> Mono.<Void>error(ApiException.forbidden(
                        "a moderator may not act on a member who holds " + role)));
    }

    private Mono<List<String>> members(String role) {
        return http.get().uri(u -> u.path("/api/get-role").queryParam("id", organization + "/" + role).build())
                .retrieve()
                .bodyToMono(MAP)
                .switchIfEmpty(Mono.error(() -> new IllegalStateException("empty get-role body")))
                .flatMap(body -> {
                    if (!"ok".equals(body.get("status")) || !(body.get("data") instanceof Map<?, ?> data)) {
                        return Mono.error(new IllegalStateException("get-role " + role + " answered " + body.get("msg")));
                    }
                    Object users = data.get("users");
                    return Mono.just(users instanceof List<?> list
                            ? list.stream().map(String::valueOf).toList() : List.<String>of());
                })
                .onErrorMap(e -> !(e instanceof ApiException), e -> {
                    log.warn("[moderation-delegate] could not read {}/{} (refusing the write): {}",
                            organization, role, e.toString());
                    return ApiException.serviceUnavailable("the target's roles could not be checked");
                });
    }

    private static boolean holds(List<String> members, Set<String> names) {
        for (String member : members) {
            String m = member == null ? "" : member.trim().toLowerCase(Locale.ROOT);
            int slash = m.lastIndexOf('/');
            if (names.contains(slash >= 0 ? m.substring(slash + 1) : m)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Every Casdoor username {@code identity} could stand for: the whole value, the part after
     * an {@code org/} prefix, the handle after a {@code provider:} prefix, and that handle with
     * any {@code @domain} removed (Casdoor usernames never carry {@code @}).
     */
    static Set<String> candidates(String identity) {
        Set<String> out = new LinkedHashSet<>();
        if (identity == null || identity.isBlank()) {
            return out;
        }
        String s = identity.trim().toLowerCase(Locale.ROOT);
        out.add(s);
        int slash = s.lastIndexOf('/');
        if (slash >= 0) {
            s = s.substring(slash + 1);
            out.add(s);
        }
        int colon = s.indexOf(':');
        if (colon >= 0) {
            s = s.substring(colon + 1);
            out.add(s);
        }
        int at = s.indexOf('@');
        if (at > 0) {
            out.add(s.substring(0, at));
        }
        out.remove("");
        return out;
    }
}

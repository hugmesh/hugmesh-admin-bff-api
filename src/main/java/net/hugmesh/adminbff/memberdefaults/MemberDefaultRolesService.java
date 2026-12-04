package net.hugmesh.adminbff.memberdefaults;

import net.hugmesh.authcore.casdoor.CasdoorAdminClient;
import net.hugmesh.adminbff.oidcprovider.OidcProviderRoleRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Semaphore;

/**
 * "Default service roles for new members": which service-access roles a member receives the
 * moment they are added or finish registering, so a new member can use the forum, chat and so on
 * without an admin granting each role by hand.
 *
 * <p>The policy is stored in the existing {@code oidc_provider_default_roles} table under the
 * reserved provider key {@value #LOCAL_KEY} (one row set per brand domain), so it shares the
 * audited store with the OIDC first-login defaults. It is deliberately NARROWER than that
 * channel: only the names in {@link #SERVICES} can ever be stored or applied. Moderator, admin,
 * domain-locked and external-client roles, and every reserved role, are impossible here, so
 * this setting can never escalate anyone.
 *
 * <p>Default is OFF: no rows means no grants. Applying is additive and idempotent.
 */
@Service
public class MemberDefaultRolesService {

    private static final Logger log = LoggerFactory.getLogger(MemberDefaultRolesService.class);

    /** Reserved provider key in oidc_provider_default_roles for "members added or registered here". */
    public static final String LOCAL_KEY = "local";

    /** Short name (what the UI and the table store) -> label shown to the admin. */
    public static final Map<String, String> SERVICES;
    static {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("forum", "Forum: read and post on the forum");
        m.put("matrix", "Matrix chat: rooms, direct messages, calls");
        m.put("mastodon", "Mastodon/Akkoma social: post, follow, reply");
        m.put("games", "Games: play on the games service");
        m.put("mesh", "Mesh: LoRa mesh features");
        m.put("owncast", "Live streaming (Owncast)");
        m.put("tube", "Video (Tube)");
        m.put("wiki", "Wiki");
        m.put("assistant", "AI assistant: chat with the local models");
        SERVICES = java.util.Collections.unmodifiableMap(m);
    }

    private final OidcProviderRoleRepository repo;
    @Nullable private final CasdoorAdminClient casdoor;

    /** Casdoor role membership is a whole-list read-modify-write: serialise it in-process. */
    private final Semaphore casdoorWrites = new Semaphore(1);

    public MemberDefaultRolesService(OidcProviderRoleRepository repo, @Nullable CasdoorAdminClient casdoor) {
        this.repo = repo;
        this.casdoor = casdoor;
    }

    /** Casdoor role name for a stored short name ({@code forum} -> {@code ROLE_FORUM}). */
    static String casdoorRole(String shortName) {
        return "ROLE_" + shortName.trim().toUpperCase(Locale.ROOT).replace('-', '_');
    }

    /** True when the short name is one of the grantable service roles. */
    public static boolean isService(String shortName) {
        return shortName != null && SERVICES.containsKey(shortName);
    }

    /** The configured default service roles for a brand domain (empty = feature off). */
    public Mono<List<String>> configured(String domain) {
        return repo.rolesFor(domain, LOCAL_KEY).filter(MemberDefaultRolesService::isService).collectList();
    }

    /**
     * Replace the configured set. Rejects anything outside {@link #SERVICES} before any write.
     */
    public Mono<List<String>> set(String domain, List<String> requested) {
        List<String> clean = requested == null ? List.of()
                : requested.stream().map(s -> s == null ? "" : s.trim().toLowerCase(Locale.ROOT)).distinct().toList();
        for (String r : clean) {
            if (!isService(r)) {
                return Mono.error(new IllegalArgumentException(
                        "'" + r + "' is not a default-grantable service role (allowed: " + SERVICES.keySet() + ")"));
            }
        }
        return repo.replaceRoles(domain, LOCAL_KEY, clean).thenReturn(clean);
    }

    /**
     * Give one member the configured roles. Never fails the caller: a per-role failure is logged and
     * skipped (under-grant, never over-grant). Returns the roles that were applied or already held.
     */
    public Mono<List<String>> applyTo(String domain, String casdoorUsername) {
        if (casdoor == null) {
            return Mono.just(List.of());
        }
        String userRef = casdoor.organization() + "/" + casdoorUsername;
        return configured(domain)
                .flatMapMany(Flux::fromIterable)
                .concatMap(role -> locked(casdoor.addUserToRole(casdoorRole(role), userRef))
                        .thenReturn(role)
                        .onErrorResume(e -> {
                            log.warn("[member-defaults] could not give {} to {}: {}", role, userRef, e.toString());
                            return Mono.empty();
                        }))
                .collectList()
                .doOnNext(applied -> {
                    if (!applied.isEmpty()) {
                        log.info("[member-defaults] user={} domain={} roles={}", casdoorUsername, domain, applied);
                    }
                });
    }

    /**
     * Existing members (holders of ROLE_USER) who hold NONE of the service roles, i.e. the people a
     * "give existing members the defaults" run would change. {@code apply=false} only counts.
     */
    public Mono<Map<String, Object>> existingMembers(String domain, boolean apply) {
        if (casdoor == null) {
            return Mono.just(Map.of("error", "Casdoor admin client not enabled", "wouldChange", 0, "applied", 0));
        }
        return Mono.zip(
                        casdoor.getRoleMembers("ROLE_USER"),
                        Flux.fromIterable(SERVICES.keySet())
                                .concatMap(s -> casdoor.getRoleMembers(casdoorRole(s)))
                                .collectList(),
                        configured(domain))
                .flatMap(t -> applyToUnserved(domain, apply, t.getT1(), t.getT2(), t.getT3()));
    }

    /** Targets = ROLE_USER holders with no service role; count them, or (apply) give them the defaults. */
    private Mono<Map<String, Object>> applyToUnserved(String domain, boolean apply, List<String> users,
                                                      List<List<String>> serviceHolders, List<String> roles) {
        java.util.Set<String> holders = new java.util.HashSet<>();
        serviceHolders.forEach(holders::addAll);
        List<String> targets = users.stream().filter(u -> !holders.contains(u)).toList();
        if (!apply || roles.isEmpty() || targets.isEmpty()) {
            return Mono.just(Map.<String, Object>of(
                    "wouldChange", roles.isEmpty() ? 0 : targets.size(), "applied", 0, "roles", roles));
        }
        String prefix = casdoor.organization() + "/";
        return Flux.fromIterable(targets)
                .concatMap(u -> applyTo(domain, u.startsWith(prefix) ? u.substring(prefix.length()) : u))
                .count()
                .map(n -> Map.<String, Object>of("wouldChange", targets.size(), "applied", n, "roles", roles));
    }

    private <T> Mono<T> locked(Mono<T> inner) {
        return Mono.fromCallable(() -> { casdoorWrites.acquire(); return true; })
                .subscribeOn(Schedulers.boundedElastic())
                .flatMap(x -> inner.doFinally(sig -> casdoorWrites.release()));
    }
}

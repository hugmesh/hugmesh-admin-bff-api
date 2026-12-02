package net.hugmesh.adminbff.directory;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import net.hugmesh.authcore.casdoor.CasdoorAdminClient;

import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The PUBLIC staff tier of a mesh user, for the member directory: {@code superadmin}, {@code admin},
 * {@code moderator} or {@code member}. Read from Casdoor's role membership (the same source the gateway's
 * roles come from), cached for {@link #TTL_MILLIS} so a typeahead does not turn into three Casdoor reads per
 * keystroke.
 *
 * <p>Only these four coarse names ever leave this class. The raw role list is NOT exposed to other members:
 * it also carries domain-lock, suspension, MFA and operator markers that are nobody else's business.
 * Priority when someone holds several: superadmin, then admin, then moderator.
 *
 * <p>The primary source is the account's own stored roles ({@link #tierFromStored}); Casdoor's role membership, when the
 * admin client is enabled, can only RAISE a tier (it is fresher, but absent by default).
 *
 * <p>Fail-soft by design: with no Casdoor client (a Casdoor-less dev run) or on a read error everyone shows
 * as {@code member} rather than the directory failing; a failed read is not cached.
 */
@Component
public class RoleTierResolver {

    public static final String SUPERADMIN = "superadmin";
    public static final String ADMIN = "admin";
    public static final String MODERATOR = "moderator";
    public static final String MEMBER = "member";

    static final long TTL_MILLIS = 30_000;
    private static final Logger log = LoggerFactory.getLogger(RoleTierResolver.class);

    private final ObjectProvider<CasdoorAdminClient> casdoor;
    private final Clock clock;

    private record Snapshot(Map<String, String> tiers, long loadedAt) {}

    private volatile Snapshot snapshot;

    @Autowired
    public RoleTierResolver(ObjectProvider<CasdoorAdminClient> casdoor) {
        this(casdoor, Clock.systemUTC());
    }

    RoleTierResolver(ObjectProvider<CasdoorAdminClient> casdoor, Clock clock) {
        this.casdoor = casdoor;
        this.clock = clock;
    }

    /** Casdoor username to tier, for everyone who holds a staff role; anyone absent is a {@link #MEMBER}. */
    public Mono<Map<String, String>> tiers() {
        CasdoorAdminClient client = casdoor.getIfAvailable();
        if (client == null) {
            return Mono.just(Map.of());
        }
        Snapshot s = snapshot;
        if (s != null && clock.millis() - s.loadedAt() < TTL_MILLIS) {
            return Mono.just(s.tiers());
        }
        return Mono.zip(members(client, "ROLE_SUPERADMIN"), members(client, "ROLE_ADMIN"), members(client, "ROLE_MOD"))
                .map(t -> {
                    Map<String, String> out = new HashMap<>();
                    // lowest priority first, so a higher tier overwrites
                    put(out, t.getT3(), MODERATOR);
                    put(out, t.getT2(), ADMIN);
                    put(out, t.getT1(), SUPERADMIN);
                    snapshot = new Snapshot(Map.copyOf(out), clock.millis());
                    return snapshot.tiers();
                })
                .onErrorResume(e -> {
                    log.debug("[directory] staff tiers unavailable: {}", e.toString());
                    return Mono.just(Map.of());
                });
    }

    /**
     * The tier an account's STORED roles (the {@code account.roles} CSV, refreshed at each sign-in) name, with no
     * Casdoor read: {@code superadmin}, {@code admin}, {@code moderator}, else {@code member}. This is the primary
     * source, because Casdoor's role membership needs the admin client, which ships dark.
     */
    public static String tierFromStored(String rolesCsv) {
        String best = MEMBER;
        if (rolesCsv == null) return best;
        for (String raw : rolesCsv.split(",")) {
            String r = raw.trim().toLowerCase(java.util.Locale.ROOT).replaceFirst("^role_", "");
            String t = switch (r) {
                case "superadmin" -> SUPERADMIN;
                case "admin" -> ADMIN;
                case "mod", "moderator" -> MODERATOR;
                default -> MEMBER;
            };
            best = higher(best, t);
        }
        return best;
    }

    /** The more senior of two tiers (superadmin, admin, moderator, member). */
    public static String higher(String a, String b) {
        return rank(a) <= rank(b) ? a : b;
    }

    private static int rank(String tier) {
        return switch (tier == null ? MEMBER : tier) {
            case SUPERADMIN -> 0;
            case ADMIN -> 1;
            case MODERATOR -> 2;
            default -> 3;
        };
    }

    public static String tierOf(Map<String, String> tiers, String username) {
        return username == null ? MEMBER : tiers.getOrDefault(username, MEMBER);
    }

    private static Mono<List<String>> members(CasdoorAdminClient client, String role) {
        return client.getRoleMembers(role);
    }

    /** Casdoor lists members as {@code org/name}; the directory keys on the bare name. */
    private static void put(Map<String, String> out, List<String> members, String tier) {
        if (members == null) return;
        for (String m : members) {
            if (m == null || m.isBlank()) continue;
            out.put(m.substring(m.lastIndexOf('/') + 1), tier);
        }
    }
}

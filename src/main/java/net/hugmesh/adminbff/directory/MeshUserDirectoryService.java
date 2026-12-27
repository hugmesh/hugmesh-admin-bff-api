package net.hugmesh.adminbff.directory;

import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The directory a SIGNED-IN MEMBER's pickers autofill from (start a chat, invite to a room or a
 * game): registered accounts on the member's OWN domain, or every domain for a SUPERADMIN.
 *
 * <p>The scope is the point, exactly as for the admin typeahead ({@link UserDirectoryService}):
 * <ul>
 *   <li>the domain predicate is applied by the QUERY (the caller's domain's issuers go in the
 *       {@code WHERE}), never by filtering after a wider read;</li>
 *   <li>a scope that resolves to no issuer FAILS CLOSED (empty list, no query);</li>
 *   <li>only a SUPERADMIN scope reaches the unscoped finder;</li>
 *   <li>the row cap is the SQL {@code LIMIT}, and a fragment shorter than {@link #MIN_QUERY} returns
 *       nothing, so the endpoint answers "who is named like this" and cannot be walked to list everyone;</li>
 *   <li>rows carry NO e-mail/handle ({@link MeshUser});</li>
 *   <li>a domain whose member-search switch is off ({@link MemberDirectoryDiscoveryService}) lists
 *       nobody: its own members get an empty list without a query, and a SUPERADMIN's cross-domain
 *       search leaves its issuers out in the SQL. The exact-name {@link #lookup} is not discovery and
 *       is unaffected, exactly as for a member who hides themselves.</li>
 * </ul>
 */
@Service
public class MeshUserDirectoryService {

    /** Shortest fragment that searches at all. */
    public static final int MIN_QUERY = 2;
    /** Hard cap on rows, whatever the caller asks for. */
    public static final int MAX_LIMIT = 25;

    /** Most names one lookup may carry. */
    public static final int MAX_LOOKUP = 50;

    private final MeshUserDirectoryRepository repo;
    private final DomainRegistry domains;
    private final RoleTierResolver tiers;
    private final MemberDirectoryDiscoveryService discovery;

    public MeshUserDirectoryService(MeshUserDirectoryRepository repo, DomainRegistry domains, RoleTierResolver tiers,
                                    MemberDirectoryDiscoveryService discovery) {
        this.repo = repo;
        this.domains = domains;
        this.tiers = tiers;
        this.discovery = discovery;
    }

    public Mono<List<MeshUser>> search(PrincipalDomain scope, String query, int limit) {
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        if (q.length() < MIN_QUERY) {
            return Mono.just(List.of());
        }
        int cap = Math.max(1, Math.min(limit, MAX_LIMIT));
        String escaped = escapeLike(q);
        String contains = "%" + escaped + "%";
        String prefix = escaped + "%";
        PrincipalDomain effective = scope == null ? PrincipalDomain.forDomain(PrincipalDomain.NO_DOMAIN) : scope;

        if (effective.superadmin()) {
            return discovery.disabledDomains().flatMap(off -> {
                Set<String> offIssuers = issuersIn(off);
                if (offIssuers.isEmpty()) {
                    return withTiers(repo.searchAll(contains, prefix, cap).collectList());
                }
                // Unstamped rows belong to the one domain of a single-issuer deployment, and that domain is off.
                boolean unstamped = domains.isMultiIssuer();
                return withTiers(repo.searchAllExcept(offIssuers, unstamped, contains, prefix, cap).collectList());
            });
        }
        Set<String> issuers = issuersOf(effective);
        if (issuers.isEmpty()) {
            return Mono.just(List.of());
        }
        return discovery.isEnabled(effective.domain()).flatMap(on -> {
            if (!on) {
                return Mono.just(List.<MeshUser>of());
            }
            var rows = domains.isMultiIssuer()
                    ? repo.searchInIssuers(issuers, contains, prefix, cap)
                    : repo.searchInIssuersOrUnstamped(issuers, contains, prefix, cap);
            return withTiers(rows.collectList());
        });
    }

    /**
     * Label people the caller already has (a friends list) by exact Casdoor username: the same scope, the
     * same fail-closed rules, the same row shape as {@link #search}. At most {@link #MAX_LOOKUP} distinct
     * non-blank names are read; the rest are ignored.
     */
    public Mono<List<MeshUser>> lookup(PrincipalDomain scope, List<String> names) {
        List<String> wanted = names == null ? List.of() : names.stream()
                .filter(n -> n != null && !n.isBlank()).map(String::trim)
                .collect(Collectors.toCollection(LinkedHashSet::new)).stream().limit(MAX_LOOKUP).toList();
        if (wanted.isEmpty()) {
            return Mono.just(List.of());
        }
        PrincipalDomain effective = scope == null ? PrincipalDomain.forDomain(PrincipalDomain.NO_DOMAIN) : scope;
        if (effective.superadmin()) {
            return withTiers(repo.lookupAll(wanted).collectList());
        }
        Set<String> issuers = issuersOf(effective);
        if (issuers.isEmpty()) {
            return Mono.just(List.of());
        }
        var rows = domains.isMultiIssuer()
                ? repo.lookupInIssuers(issuers, wanted)
                : repo.lookupInIssuersOrUnstamped(issuers, wanted);
        return withTiers(rows.collectList());
    }

    /** A member's own visibility switch, keyed by their Casdoor subject (never a name the browser sends). */
    public Mono<Boolean> setHidden(String sub, boolean hidden) {
        if (sub == null || sub.isBlank()) {
            return Mono.just(false);
        }
        return repo.setHidden(sub, hidden).map(n -> n > 0);
    }

    /** Whether the member is hidden; false for an unknown subject (nothing to hide). */
    public Mono<Boolean> isHidden(String sub) {
        if (sub == null || sub.isBlank()) {
            return Mono.just(false);
        }
        return repo.isHidden(sub).defaultIfEmpty(false);
    }

    /** The trusted issuers of any of these (normalised) domains. */
    private Set<String> issuersIn(Set<String> offDomains) {
        if (offDomains.isEmpty()) {
            return Set.of();
        }
        return domains.trustedIssuers().stream()
                .filter(i -> offDomains.contains(MemberDirectoryDiscoveryService.normalize(domains.domainOf(i))))
                .collect(Collectors.toUnmodifiableSet());
    }

    private Set<String> issuersOf(PrincipalDomain scope) {
        return domains.trustedIssuers().stream()
                .filter(i -> scope.domain().equals(domains.domainOf(i)))
                .collect(Collectors.toUnmodifiableSet());
    }

    private Mono<List<MeshUser>> withTiers(Mono<List<MeshUserRow>> rows) {
        return Mono.zip(rows, tiers.tiers()).map(t -> t.getT1().stream().map(r -> toUser(r, t.getT2())).toList());
    }

    private MeshUser toUser(MeshUserRow row, Map<String, String> tierByName) {
        String domain = row.accountIssuer() == null ? null : domains.domainOf(row.accountIssuer());
        return new MeshUser(row.casdoorUsername(), row.localpart(), domain,
                RoleTierResolver.higher(RoleTierResolver.tierFromStored(row.roles()),
                        RoleTierResolver.tierOf(tierByName, row.casdoorUsername())),
                row.casdoorSub(), identityOf(row));
    }

    /** Escape the LIKE metacharacters so a typed {@code %} or {@code _} matches itself. */
    static String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    /** {@code provider:handle}, or null when the account has no usable pair. */
    private static String identityOf(MeshUserRow row) {
        if (row.provider() == null || row.provider().isBlank() || row.handle() == null || row.handle().isBlank()) {
            return null;
        }
        return row.provider() + ":" + row.handle();
    }
}

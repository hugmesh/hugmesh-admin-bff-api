package net.hugmesh.adminbff.directory;

import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import net.hugmesh.commons.security.PrincipalDomain;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;

/**
 * A domain's switch for whether its members can be found by name in the member directory at all
 * (hugmesh-generator#1565, phase 1). Members can already hide themselves one by one (450); this is the
 * domain-wide switch on top of that.
 *
 * <p>ON BY DEFAULT: a domain with no stored row is on, so nothing changes on an existing mesh until an
 * admin or moderator turns it off. A domain ADMIN or MOD reaches their own domain only; a SUPERADMIN any
 * domain. An actor whose domain cannot be resolved reaches nothing.
 */
@Service
public class MemberDirectoryDiscoveryService {

    /** One domain's switch. */
    public record Setting(String domain, boolean enabled) {
    }

    private final MemberDirectoryDiscoveryRepository repo;

    public MemberDirectoryDiscoveryService(MemberDirectoryDiscoveryRepository repo) {
        this.repo = repo;
    }

    /** Is the domain's directory on? True when nothing is stored (the default). */
    public Mono<Boolean> isEnabled(String domain) {
        String d = normalize(domain);
        if (d.isEmpty()) {
            return Mono.just(true);
        }
        return repo.findEnabled(d).defaultIfEmpty(true);
    }

    /** The (normalised) domains whose switch is off. */
    public Mono<Set<String>> disabledDomains() {
        return repo.disabledDomains().map(MemberDirectoryDiscoveryService::normalize)
                .filter(d -> !d.isEmpty()).collect(Collectors.toUnmodifiableSet());
    }

    /** The switch of {@code domain} (blank = the caller's own), for an admin, moderator or superadmin. */
    public Mono<Setting> get(PrincipalDomain scope, String domain) {
        return target(scope, domain).flatMap(d -> isEnabled(d).map(on -> new Setting(d, on)));
    }

    /** Turn the switch of {@code domain} (blank = the caller's own) on or off. */
    public Mono<Setting> set(PrincipalDomain scope, String domain, boolean enabled, String by) {
        return target(scope, domain).flatMap(d -> repo.save(d, enabled, by).thenReturn(new Setting(d, enabled)));
    }

    /** May this caller manage this domain's switch? Own domain for a scoped caller; any for a superadmin. */
    static boolean canManage(PrincipalDomain scope, String domain) {
        String target = normalize(domain);
        if (target.isEmpty() || scope == null) {
            return false;
        }
        if (scope.superadmin()) {
            return true;
        }
        String own = acting(scope);
        return !own.isEmpty() && own.equals(target);
    }

    private static Mono<String> target(PrincipalDomain scope, String domain) {
        String d = normalize(domain);
        if (d.isEmpty()) {
            d = acting(scope);
        }
        if (d.isEmpty()) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "name a domain"));
        }
        if (!canManage(scope, d)) {
            return Mono.error(new ResponseStatusException(HttpStatus.FORBIDDEN,
                    "not permitted to change member search for domain '" + d + "'"));
        }
        return Mono.just(d);
    }

    /** The caller's own domain, with null, blank and the NO_DOMAIN sentinel all meaning "none". */
    private static String acting(PrincipalDomain scope) {
        if (scope == null) {
            return "";
        }
        String d = normalize(scope.domain());
        return d.equals(normalize(PrincipalDomain.NO_DOMAIN)) ? "" : d;
    }

    /** Trimmed and lower-cased, the one form the row is keyed by; null becomes empty. */
    static String normalize(String domain) {
        return domain == null ? "" : domain.trim().toLowerCase(Locale.ROOT);
    }
}

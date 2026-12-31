package net.hugmesh.adminbff.favicon;

import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Per-domain favicons (hugmesh-generator#1587, phase 1).
 *
 * <h3>Who may set or remove one (design point 3)</h3>
 * A SUPERADMIN, for any registered domain. A domain ADMIN, for their own domain only: the
 * registry row whose {@code brand} is the admin's brand (resolved from the validated token
 * issuer, {@link PrincipalDomain}). On a single-brand mesh every admin's brand is the
 * back-compat {@code "default"}; there, and only while the registry holds exactly one domain,
 * that one domain is theirs. A scoped admin gets the same 403 for another brand's domain as
 * for a domain that does not exist, so the endpoint does not tell them which names are taken.
 *
 * <h3>Serving (design point 4)</h3>
 * {@link #forHost} never fails and never comes back empty: an unknown host, a disabled domain
 * and a domain with no icon all get the platform default, byte for byte the same answer, so
 * the public endpoint says nothing about which domains exist.
 */
@Service
public class DomainFaviconService {

    private static final Logger log = LoggerFactory.getLogger(DomainFaviconService.class);

    /** The single-issuer brand every principal resolves to ({@code DomainRegistry}). */
    static final String SINGLE_BRAND = "default";

    /** A plausible DNS host: letters, digits, dots and hyphens, at most 253 characters. */
    private static final Pattern HOST = Pattern.compile("[a-z0-9.-]{1,253}");

    private final DomainFaviconRepository repo;
    private final DomainRegistry tenancy;

    public DomainFaviconService(DomainFaviconRepository repo, DomainRegistry tenancy) {
        this.repo = repo;
        this.tenancy = tenancy;
    }

    /** Check the file, then store it as the domain's icon. */
    public Mono<FaviconInfo> set(String clusterDomain, byte[] body, PrincipalDomain scope,
                                 String actor) {
        String d = clusterDomain == null ? "" : clusterDomain.trim();
        return authorize(d, scope).then(Mono.defer(() -> store(d, body, actor)));
    }

    private Mono<FaviconInfo> store(String d, byte[] body, String actor) {
        FaviconSniffer.Sniffed s = FaviconSniffer.check(body);
        DomainFavicon icon = new DomainFavicon(body, s.kind().contentType(), etagOf(body));
        return repo.store(d, icon, actor)
                .flatMap(n -> n == 0 ? Mono.<Long>error(notFound(d)) : Mono.just(n))
                .doOnNext(n -> log.info("[favicon] AUDIT set cluster_domain={} type={} size={}px "
                        + "bytes={} by={}", d, icon.contentType(), s.width(), body.length, actor))
                .thenReturn(new FaviconInfo(d, icon.contentType(), s.width(), s.height(),
                        body.length, icon.etag()));
    }

    /** Remove the domain's icon, back to the platform default. Idempotent. */
    public Mono<Void> clear(String clusterDomain, PrincipalDomain scope, String actor) {
        String d = clusterDomain == null ? "" : clusterDomain.trim();
        return authorize(d, scope)
                .then(Mono.defer(() -> repo.clear(d, actor)))
                .doOnNext(n -> log.info("[favicon] AUDIT clear cluster_domain={} by={}", d, actor))
                .then();
    }

    /** The domain's own icon for an admin's preview, or empty when it has none. */
    public Mono<DomainFavicon> get(String clusterDomain, PrincipalDomain scope) {
        String d = clusterDomain == null ? "" : clusterDomain.trim();
        return authorize(d, scope).then(Mono.defer(() -> repo.find(d)));
    }

    /** The icon a request to {@code host} should get. Never empty, never an error. */
    public Mono<DomainFavicon> forHost(String host) {
        return own(host).defaultIfEmpty(DefaultFavicons.icon());
    }

    /**
     * The Apple touch icon for {@code host}: the domain's own icon when it is a PNG (iOS
     * shows only PNG there), otherwise the default PNG.
     */
    public Mono<DomainFavicon> touchIconForHost(String host) {
        return own(host)
                .filter(f -> FaviconSniffer.Kind.PNG.contentType().equals(f.contentType()))
                .defaultIfEmpty(DefaultFavicons.touchIcon());
    }

    private Mono<DomainFavicon> own(String rawHost) {
        String host = normalizeHost(rawHost);
        if (host == null) {
            return Mono.empty();
        }
        return repo.matchHost(host)
                .filter(m -> m.enabled() && m.favicon() != null)
                .map(DomainFaviconRepository.HostMatch::favicon)
                .onErrorResume(e -> {
                    // A favicon is never worth a 500: log it and serve the default.
                    log.warn("[favicon] host lookup failed for host={}: {}", host, e.toString());
                    return Mono.empty();
                });
    }

    /**
     * May {@code scope} change {@code clusterDomain}'s icon? Completes empty when yes; errors
     * 403 (scoped admin: not theirs, or no such domain) or 404 (superadmin: no such domain).
     */
    Mono<Void> authorize(String clusterDomain, PrincipalDomain scope) {
        if (clusterDomain.isEmpty()) {
            return Mono.error(ApiException.badRequest("clusterDomain is required"));
        }
        boolean superadmin = scope != null && !scope.scoped();
        return repo.owner(clusterDomain)
                .map(o -> superadmin ? Mono.<Void>empty() : ownsIt(scope, o.brand(), clusterDomain))
                .defaultIfEmpty(Mono.<Void>error(superadmin ? notFound(clusterDomain)
                        : forbidden(clusterDomain)))
                .flatMap(m -> m);
    }

    private Mono<Void> ownsIt(PrincipalDomain scope, String brand, String clusterDomain) {
        String own = actingBrand(scope);
        if (own.isEmpty()) {
            return Mono.error(forbidden(clusterDomain));        // unresolvable actor: fail closed
        }
        if (own.equals(brand)) {
            return Mono.empty();
        }
        if (own.equals(SINGLE_BRAND) && !tenancy.isMultiIssuer()) {
            return repo.countDomains().flatMap(n -> n == 1 ? Mono.<Void>empty()
                    : Mono.<Void>error(forbidden(clusterDomain)));
        }
        return Mono.error(forbidden(clusterDomain));
    }

    /** The admin's brand, with null, blank and the NO_DOMAIN sentinel all meaning none. */
    private static String actingBrand(PrincipalDomain scope) {
        if (scope == null || scope.domain() == null) {
            return "";
        }
        String d = scope.domain().trim();
        return d.equals(PrincipalDomain.NO_DOMAIN.trim()) ? "" : d;
    }

    /**
     * A request host reduced to the name to look up: the first of a comma list, lower case,
     * without a port or a trailing dot. Null for anything that is not a plain DNS name (an IP
     * literal in brackets, odd characters), which then gets the default icon.
     */
    public static String normalizeHost(String raw) {
        if (raw == null) {
            return null;
        }
        String h = raw;
        int comma = h.indexOf(',');
        if (comma >= 0) {
            h = h.substring(0, comma);
        }
        h = h.trim().toLowerCase(Locale.ROOT);
        int colon = h.indexOf(':');
        if (colon >= 0) {
            h = h.substring(0, colon);
        }
        while (h.endsWith(".")) {
            h = h.substring(0, h.length() - 1);
        }
        return HOST.matcher(h).matches() ? h : null;
    }

    /** A content hash for the ETag: the first 16 bytes of SHA-256, in hex. */
    static String etagOf(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            return HexFormat.of().formatHex(digest, 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static ApiException notFound(String d) {
        return ApiException.notFound("no domain registered for cluster_domain '" + d + "'");
    }

    private static ApiException forbidden(String d) {
        return ApiException.forbidden("not permitted to change the favicon for domain '" + d
                + "'");
    }
}

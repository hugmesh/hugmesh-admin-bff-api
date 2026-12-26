package net.hugmesh.adminbff.favicon;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import net.hugmesh.adminbff.domainregistry.DomainCreateHook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * The BUILD'S TAB ICONS (hugmesh-generator#1587, operator choice 2026-12-26: "every domain,
 * once"). The Studio lets each domain pick a tab icon before the mesh exists; the builder ships
 * them as one file per domain, named after the domain, in a directory this service reads
 * ({@code app.domain-favicon.seed-dir}, the {@code admin-bff-domain-favicon-seed} ConfigMap).
 *
 * <h3>When an icon lands</h3>
 * Each seeded icon is put on its domain ONCE: the first time a {@code domain_registry} row of
 * that name exists and its icon has NEVER been set or removed ({@code favicon_updated_at IS
 * NULL}). That is checked
 * <ul>
 *   <li>when the service is ready (after the first-start domain import has run), for every
 *       seeded name, so imported domains get theirs; and</li>
 *   <li>when a SUPERADMIN registers a new domain ({@link DomainCreateHook}), so a domain the
 *       build named but that is added later, the mesh's own domain included, gets it too.</li>
 * </ul>
 * An icon an admin sets or removes afterwards is never overwritten: removing it stamps
 * {@code favicon_updated_at}, so a restart does not bring the seed back.
 *
 * <h3>Never worth a failed start</h3>
 * Unlike the domain import, nothing here can stop the service: a seed file the upload rules
 * would refuse ({@link FaviconSniffer}), a file whose name is not a lowercase DNS name, an
 * unreadable directory or a database error is logged and skipped. A missing icon costs a
 * default tab icon; a crash loop would cost the admin plane.
 */
@Component
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Spring constructor injection: the repository is a container-owned singleton collaborator, never mutated by this class.")
public class DomainFaviconSeed implements DomainCreateHook {

    private static final Logger log = LoggerFactory.getLogger(DomainFaviconSeed.class);

    /** {@code favicon_updated_by} on every seeded icon. */
    public static final String SEED_SUBJECT = "system:build-favicon-seed";

    /** A lowercase DNS name — the importer's rule; also a valid ConfigMap key. */
    private static final Pattern DNS_NAME = Pattern.compile(
            "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$");

    private static final int MAX_DOMAIN = 253;
    private static final Duration TIMEOUT = Duration.ofSeconds(60);

    private final DomainFaviconRepository repo;
    private final String seedDir;
    private final Map<String, DomainFavicon> icons;

    public DomainFaviconSeed(DomainFaviconRepository repo,
                             @Value("${app.domain-favicon.seed-dir:}") String seedDir) {
        this.repo = repo;
        this.seedDir = seedDir == null ? "" : seedDir.trim();
        this.icons = this.seedDir.isEmpty() ? Map.of() : load(Path.of(this.seedDir));
    }

    /** At start, after every ApplicationRunner (the first-start domain import is one). */
    @EventListener(ApplicationReadyEvent.class)
    public void applyWhenReady() {
        if (icons.isEmpty()) {
            return;
        }
        try {
            Long n = applyAll().block(TIMEOUT);
            log.info("[favicon] build seed: {} of {} seeded icon(s) applied at start from {}",
                    n, icons.size(), seedDir);
        } catch (RuntimeException e) {
            log.warn("[favicon] build seed could not be applied at start ({}); a domain "
                    + "registered later still gets its icon", e.toString());
        }
    }

    /** Apply every seeded icon whose domain exists and was never touched. Emits the count. */
    Mono<Long> applyAll() {
        return Flux.fromIterable(icons.keySet())
                .concatMap(this::applyTo)
                .filter(Boolean::booleanValue)
                .count();
    }

    @Override
    public Mono<Void> onCreated(String clusterDomain) {
        return applyTo(clusterDomain).then();
    }

    /** True when {@code clusterDomain}'s seeded icon was stored just now. */
    Mono<Boolean> applyTo(String clusterDomain) {
        String d = clusterDomain == null ? "" : clusterDomain.trim().toLowerCase(Locale.ROOT);
        DomainFavicon icon = icons.get(d);
        if (icon == null) {
            return Mono.just(false);
        }
        return repo.storeIfNeverSet(d, icon, SEED_SUBJECT)
                .map(n -> n > 0)
                .doOnNext(stored -> {
                    if (stored) {
                        log.info("[favicon] AUDIT set cluster_domain={} type={} bytes={} by={}",
                                d, icon.contentType(), icon.size(), SEED_SUBJECT);
                    }
                });
    }

    /**
     * Read the seed directory: one regular file per domain, named after it. Hidden entries (a
     * mounted ConfigMap's {@code ..data} links) and subdirectories are not icons. Every file
     * that breaks a rule is logged and left out; nothing here throws.
     */
    static Map<String, DomainFavicon> load(Path dir) {
        Map<String, DomainFavicon> out = new TreeMap<>();
        if (!Files.isDirectory(dir)) {
            log.warn("[favicon] build seed directory {} does not exist; no seeded icons", dir);
            return Map.of();
        }
        try (DirectoryStream<Path> files = Files.newDirectoryStream(dir)) {
            for (Path f : files) {
                String name = f.getFileName().toString();
                if (name.startsWith(".") || !Files.isRegularFile(f)) {
                    continue;
                }
                if (name.length() > MAX_DOMAIN || !DNS_NAME.matcher(name).matches()) {
                    log.warn("[favicon] build seed: '{}' is not a lowercase domain name; skipped",
                            name);
                    continue;
                }
                byte[] body;
                try {
                    if (Files.size(f) > FaviconSniffer.MAX_BYTES) {
                        log.warn("[favicon] build seed: the icon for {} is over {} bytes; skipped",
                                name, FaviconSniffer.MAX_BYTES);
                        continue;
                    }
                    body = Files.readAllBytes(f);
                } catch (IOException e) {
                    log.warn("[favicon] build seed: cannot read the icon for {} ({}); skipped",
                            name, e.toString());
                    continue;
                }
                try {
                    FaviconSniffer.Sniffed s = FaviconSniffer.check(body);
                    out.put(name, new DomainFavicon(body, s.kind().contentType(),
                            DomainFaviconService.etagOf(body)));
                } catch (RuntimeException e) {
                    log.warn("[favicon] build seed: the icon for {} is refused ({}); skipped",
                            name, e.getMessage());
                }
            }
        } catch (IOException e) {
            log.warn("[favicon] build seed directory {} cannot be listed ({}); no seeded icons",
                    dir, e.toString());
            return Map.of();
        }
        return Collections.unmodifiableMap(out);
    }
}

package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import net.hugmesh.adminbff.contentedit.PublicPagesRules.Page;
import net.hugmesh.commons.web.ApiException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads and proposes edits to a domain's public pages and app settings through the configured
 * {@link RepoWriter} (issues #1318 / #1319). Every input is validated by the same rules the
 * Studio and the shell use; nothing reaches the writer unvalidated.
 */
@Service
public class ContentEditService {

    static final Pattern DOMAIN = Pattern.compile("^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$");
    static final String PAGES_DIR = "assets/pages/";

    private final RepoWriter writer;
    private final AppAttributeCatalog catalog;
    private final ObjectMapper mapper;
    private final String pagesRepo;
    private final String pagesPrefix;
    private final String valuesRepo;
    private final String valuesPrefix;

    public ContentEditService(RepoWriter writer, AppAttributeCatalog catalog, ObjectMapper mapper,
                              @Value("${app.contentedit.pages.repo:hugmesh/hugmesh-host-shell-{domain}}") String pagesRepo,
                              @Value("${app.contentedit.pages.path-prefix:src/}") String pagesPrefix,
                              @Value("${app.contentedit.attributes.repo:}") String valuesRepo,
                              @Value("${app.contentedit.attributes.path-prefix:domains/}") String valuesPrefix) {
        this.writer = writer;
        this.catalog = catalog;
        this.mapper = mapper;
        this.pagesRepo = pagesRepo;
        this.pagesPrefix = pagesPrefix;
        this.valuesRepo = valuesRepo;
        this.valuesPrefix = valuesPrefix;
    }

    public String mode() {
        return writer.mode();
    }

    public AppAttributeCatalog catalog() {
        return catalog;
    }

    static void requireDomain(String domain) {
        if (domain == null || !DOMAIN.matcher(domain).matches()) {
            throw ApiException.badRequest("that is not a domain name");
        }
    }

    private RepoWriter.Location pagesAt(String domain) {
        return new RepoWriter.Location(pagesRepo.replace("{domain}", domain.replace('.', '-')),
                pagesPrefix, "by-host/" + domain);
    }

    private RepoWriter.Location valuesAt(String domain) {
        return new RepoWriter.Location(valuesRepo.replace("{domain}", domain.replace('.', '-')),
                valuesPrefix, "by-host/" + domain);
    }

    // ---- pages ---------------------------------------------------------------------------
    public Mono<List<Page>> pages(String domain) {
        requireDomain(domain);
        RepoWriter.Location at = pagesAt(domain);
        return writer.read(at, PAGES_DIR + "index.json").flatMap(idx -> pagesFrom(at, idx));
    }

    /** The pages named by an index.json (none when it is absent or unreadable), each with its body. */
    private Mono<List<Page>> pagesFrom(RepoWriter.Location at, java.util.Optional<String> idx) {
        if (idx.isEmpty()) {
            return Mono.just(List.<Page>of());
        }
        JsonNode root;
        try {
            root = mapper.readTree(idx.get());
        } catch (Exception e) {
            return Mono.just(List.<Page>of());
        }
        List<Page> heads = new ArrayList<>();
        for (JsonNode n : root.path("pages")) {
            Page p = new Page(n.path("slug").asText(""), n.path("title").asText(""), "",
                    n.path("audience").asText(PublicPagesRules.DEFAULT_AUDIENCE));
            if (PublicPagesRules.SLUG.matcher(p.slug()).matches()) {
                heads.add(p);
            }
        }
        return Flux.fromIterable(heads)
                .concatMap(h -> writer.read(at, PAGES_DIR + h.slug() + ".html")
                        .map(body -> new Page(h.slug(), h.title(), body.orElse(""), h.audience())))
                .collectList();
    }

    public Mono<RepoWriter.Result> proposePages(String domain, List<Page> pages) {
        requireDomain(domain);
        List<String> problems = PublicPagesRules.problems(pages);
        if (!problems.isEmpty()) {
            return Mono.error(ApiException.badRequest(problems.get(0)));
        }
        RepoWriter.Location at = pagesAt(domain);
        return pages(domain).flatMap(current -> proposePagesOver(domain, at, pages, current));
    }

    /** Propose {@code pages} as the new set: write each one and the index, delete the dropped ones. */
    private Mono<RepoWriter.Result> proposePagesOver(String domain, RepoWriter.Location at, List<Page> pages,
                                                     List<Page> current) {
        Map<String, String> files = new LinkedHashMap<>();
        files.put(PAGES_DIR + "index.json", PublicPagesRules.indexJson(pages, mapper));
        Set<String> keep = new HashSet<>();
        for (Page p : pages) {
            files.put(PAGES_DIR + p.slug() + ".html", p.html());
            keep.add(p.slug());
        }
        List<String> deletes = current.stream().map(Page::slug).filter(s -> !keep.contains(s))
                .map(s -> PAGES_DIR + s + ".html").toList();
        return writer.propose(at, files, deletes, "Update public pages for " + domain,
                "Edited from the admin console: " + pages.size() + " public page(s) for " + domain
                        + ". Review the diff, then merge to publish.");
    }

    // ---- app attributes ------------------------------------------------------------------
    private static String attrPath(String domain, String app) {
        return domain + "/" + app + ".attributes.json";
    }

    public Mono<Map<String, Object>> stored(String app, String domain) {
        requireDomain(domain);
        if (!catalog.knows(app)) {
            return Mono.error(ApiException.notFound("that app has no declared settings"));
        }
        return writer.read(valuesAt(domain), attrPath(domain, app)).map(txt -> {
            if (txt.isEmpty()) {
                return Map.<String, Object>of();
            }
            try {
                return catalog.clean(app, mapper.readValue(txt.get(), new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {}));
            } catch (Exception e) {
                return Map.<String, Object>of();
            }
        });
    }

    public Mono<RepoWriter.Result> proposeAttributes(String app, String domain, Map<String, Object> values) {
        requireDomain(domain);
        if (!catalog.knows(app)) {
            return Mono.error(ApiException.notFound("that app has no declared settings"));
        }
        List<String> problems = catalog.problems(app, values);
        if (!problems.isEmpty()) {
            return Mono.error(ApiException.badRequest(problems.get(0)));
        }
        if ("local-folder".equals(writer.mode())) {
            return Mono.error(ApiException.conflict(
                    "This deployment has no repository, so a running mesh's app settings are set in the "
                            + "Studio (the App settings step) and applied when the mesh starts."));
        }
        Map<String, Object> clean = catalog.clean(app, values);
        String text;
        try {
            text = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(clean) + "\n";
        } catch (Exception e) {
            return Mono.error(new IllegalStateException(e));
        }
        return writer.propose(valuesAt(domain), Map.of(attrPath(domain, app), text), List.of(),
                "Update " + app + " settings for " + domain,
                "Edited from the admin console: " + clean.size() + " non-default setting(s) of " + app
                        + " for " + domain + ". Secrets are never stored here, only the names of secrets.");
    }
}

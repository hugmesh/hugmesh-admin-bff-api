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

    /** The pages repository as configured ({@code owner/name}, may hold {@code {domain}}). */
    public String pagesRepoTemplate() {
        return pagesRepo;
    }

    /** The settings repository as configured; "" when none is set. */
    public String settingsRepoTemplate() {
        return valuesRepo;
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

    // ---- shell options (the greeter and the menu position) -----------------------------------
    static final String SHELL_OPTIONS = "assets/shell-options.json";
    /** Where the shell may put its main menu; the shell's own list (shell-options.service.ts). */
    public static final List<String> MENU_PLACEMENTS = List.of("top", "left", "right", "bottom");
    /**
     * Where the domain offers the Home and building app (hugmesh-generator#1643); the shell's own
     * list (shell-options.service.ts HOME_APP_PLACEMENTS). {@code profile}: the profile menu only
     * (the default), {@code menu}: the main menu bar too, {@code hidden}: nowhere on this domain.
     */
    public static final List<String> HOME_APP_PLACEMENTS = List.of("profile", "menu", "hidden");

    /** The domain's shell options as stored; every option at its default when the file is absent. */
    public Mono<Map<String, Object>> shellOptions(String domain) {
        requireDomain(domain);
        return writer.read(pagesAt(domain), SHELL_OPTIONS).map(txt -> optionsFrom(txt.orElse("")));
    }

    private Map<String, Object> optionsFrom(String text) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publicGreeter", false);
        out.put("menuPlacement", "top");
        out.put("homeApp", "profile");
        try {
            JsonNode n = mapper.readTree(text);
            out.put("publicGreeter", n.path("publicGreeter").isBoolean() && n.path("publicGreeter").asBoolean());
            String p = n.path("menuPlacement").asText("");
            out.put("menuPlacement", MENU_PLACEMENTS.contains(p) ? p : "top");
            String h = n.path("homeApp").asText("");
            out.put("homeApp", HOME_APP_PLACEMENTS.contains(h) ? h : "profile");
        } catch (Exception ignored) {
            // an absent or unreadable file is the defaults, as it is for the shell
        }
        return out;
    }

    /** As {@link #proposeShellOptions(String, boolean, String, String)}, keeping the stored home app place. */
    public Mono<RepoWriter.Result> proposeShellOptions(String domain, boolean publicGreeter, String menuPlacement) {
        return proposeShellOptions(domain, publicGreeter, menuPlacement, null);
    }

    /**
     * Propose the domain's whole shell options file. A {@code homeApp} of null or blank keeps the
     * place stored now (so a console that predates the field does not reset it); any other value
     * must be one of {@link #HOME_APP_PLACEMENTS}.
     */
    public Mono<RepoWriter.Result> proposeShellOptions(String domain, boolean publicGreeter, String menuPlacement,
                                                       String homeApp) {
        requireDomain(domain);
        String placement = menuPlacement == null || menuPlacement.isBlank() ? "top" : menuPlacement.trim().toLowerCase();
        if (!MENU_PLACEMENTS.contains(placement)) {
            return Mono.error(ApiException.badRequest("the menu position must be one of "
                    + String.join(", ", MENU_PLACEMENTS)));
        }
        String home = homeApp == null || homeApp.isBlank() ? null : homeApp.trim().toLowerCase();
        if (home != null && !HOME_APP_PLACEMENTS.contains(home)) {
            return Mono.error(ApiException.badRequest("the home app's place must be one of "
                    + String.join(", ", HOME_APP_PLACEMENTS)));
        }
        Mono<String> homeNow = home != null ? Mono.just(home)
                : shellOptions(domain).map(o -> String.valueOf(o.get("homeApp")));
        return homeNow.flatMap(h -> writeShellOptions(domain, publicGreeter, placement, h));
    }

    private Mono<RepoWriter.Result> writeShellOptions(String domain, boolean publicGreeter, String placement,
                                                      String homeApp) {
        Map<String, Object> opts = new LinkedHashMap<>();
        opts.put("publicGreeter", publicGreeter);
        opts.put("menuPlacement", placement);
        opts.put("homeApp", homeApp);
        String text;
        try {
            text = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(opts) + "\n";
        } catch (Exception e) {
            return Mono.error(new IllegalStateException(e));
        }
        return writer.propose(pagesAt(domain), Map.of(SHELL_OPTIONS, text), List.of(),
                "Update shell options for " + domain,
                "Edited from the admin console: public greeter " + (publicGreeter ? "on" : "off")
                        + ", menu position " + placement + ", home app " + homeApp + " for " + domain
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
        List<String> problems = catalog.problems(app, values, domain);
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

package net.hugmesh.adminbff.contentedit;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import net.hugmesh.adminbff.contentedit.PublicPagesRules.Page;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The web editors for a domain's public pages and its apps' settings (generator issues #1318 /
 * #1319). SUPERADMIN only. A PUT never changes anything live: it opens a pull request (or, in
 * the Docker lane, writes the by-Host folder) and says which.
 */
@RestController
@RequestMapping("/bff/admin")
@Validated
public class ContentEditController {

    private final ContentEditService service;
    private final ContentEditCheck check;
    private final ContentEditProposals proposals;
    private final ContentEditConnection connection;

    public ContentEditController(ContentEditService service, ContentEditCheck check, ContentEditProposals proposals,
                                 ContentEditConnection connection) {
        this.service = service;
        this.check = check;
        this.proposals = proposals;
        this.connection = connection;
    }

    public record PageBody(@NotNull String slug, @NotNull String title, @NotNull String html, String audience) {}

    public record PagesRequest(@NotNull @Size(max = 12) List<@Valid PageBody> pages) {

        public PagesRequest {
            pages = pages == null ? null : java.util.Collections.unmodifiableList(new java.util.ArrayList<>(pages));
        }
    }

    public record ShellOptionsRequest(Boolean publicGreeter, String menuPlacement, String homeApp) {}

    public record AttributesRequest(@NotNull Map<String, Object> values) {

        public AttributesRequest {
            values = values == null ? null : java.util.Collections.unmodifiableMap(new LinkedHashMap<>(values));
        }
    }

    private static Map<String, Object> change(RepoWriter.Result r) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applied", false);                    // a proposal, never live until merged
        out.put("mode", r.mode());
        out.put("reference", r.reference());
        return out;
    }

    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "A domain's public pages", operationId = "domainPagesGet")
    @GetMapping("/domains/{domain}/pages")
    public Mono<Map<String, Object>> pages(@PathVariable String domain) {
        return service.pages(domain).map(p -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("domain", domain);
            out.put("pages", p);
            out.put("mode", service.mode());
            out.put("limits", Map.of("maxPages", PublicPagesRules.MAX_PAGES,
                    "titleMax", PublicPagesRules.TITLE_MAX, "htmlMax", PublicPagesRules.HTML_MAX,
                    "audiences", PublicPagesRules.AUDIENCES));
            return out;
        });
    }

    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Propose a domain's public pages", operationId = "domainPagesPut")
    @PutMapping("/domains/{domain}/pages")
    public Mono<Map<String, Object>> putPages(@PathVariable String domain, @Valid @RequestBody PagesRequest body) {
        List<Page> pages = body.pages().stream().map(p -> new Page(p.slug(), p.title(), p.html(), p.audience())).toList();
        return service.proposePages(domain, pages).map(ContentEditController::change);
    }

    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "A domain's shell options (public greeter, menu position, home app place)", operationId = "domainShellOptionsGet")
    @GetMapping("/domains/{domain}/shell-options")
    public Mono<Map<String, Object>> shellOptions(@PathVariable String domain) {
        return service.shellOptions(domain).map(o -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("domain", domain);
            out.putAll(o);
            out.put("menuPlacements", ContentEditService.MENU_PLACEMENTS);
            out.put("homeAppPlacements", ContentEditService.HOME_APP_PLACEMENTS);
            out.put("mode", service.mode());
            return out;
        });
    }

    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Propose a domain's shell options", operationId = "domainShellOptionsPut")
    @PutMapping("/domains/{domain}/shell-options")
    public Mono<Map<String, Object>> putShellOptions(@PathVariable String domain, @RequestBody ShellOptionsRequest body) {
        return service.proposeShellOptions(domain, Boolean.TRUE.equals(body.publicGreeter()), body.menuPlacement(),
                        body.homeApp())
                .map(ContentEditController::change);
    }

    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "An app's editable settings", operationId = "appAttributesGet")
    @GetMapping("/apps/{app}/attributes")
    public Mono<Map<String, Object>> attributes(@PathVariable String app, @RequestParam String domain) {
        return service.stored(app, domain).map(stored -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("app", app);
            out.put("domain", domain);
            out.put("schema", service.catalog().schema(app));
            out.put("values", service.catalog().effective(app, stored));
            out.put("changed", stored);
            out.put("mode", service.mode());
            return out;
        });
    }

    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Propose an app's settings", operationId = "appAttributesPut")
    @PutMapping("/apps/{app}/attributes")
    public Mono<Map<String, Object>> putAttributes(@PathVariable String app, @RequestParam String domain,
                                                   @Valid @RequestBody AttributesRequest body) {
        return service.proposeAttributes(app, domain, body.values()).map(ContentEditController::change);
    }

    /**
     * Can the page editors' token read and push to the pages and settings repositories, and use
     * their pull requests (generator #1609 phase 2)? Read-only at GitHub. Says only whether a
     * token is present and where it came from, never its value. {@code domain} picks the pages
     * repository when it is chosen per domain.
     */
    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Check the page editors' GitHub token and repositories", operationId = "contentEditorsCheck")
    @GetMapping("/content-editors/check")
    public Mono<Map<String, Object>> checkEditors(@RequestParam(required = false) String domain) {
        return check.check(domain);
    }

    /**
     * The open pull requests the editors opened in the pages and settings repositories (generator
     * #1609, "open proposed-change PRs"). Read-only at GitHub; nothing is sent while GitHub is
     * disconnected or no token is set.
     */
    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "The page editors' open proposed changes on GitHub", operationId = "contentEditorsProposals")
    @GetMapping("/content-editors/proposals")
    public Mono<Map<String, Object>> editorProposals(@RequestParam(required = false) String domain) {
        return proposals.list(domain);
    }

    /**
     * Disconnect the editors from GitHub (generator #1609): from now on they send nothing to
     * GitHub, and say so. The token is left where it is; revoking it stays a step on GitHub.
     */
    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Disconnect the page editors from GitHub", operationId = "contentEditorsDisconnect")
    @PostMapping("/content-editors/disconnect")
    public Mono<Map<String, Object>> disconnectEditors(Authentication auth) {
        return connection.disconnect(auth == null ? null : auth.getName()).map(ContentEditConnection.State::toMap);
    }

    /** Undo Disconnect: the editors use the token they already have again. */
    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Reconnect the page editors to GitHub", operationId = "contentEditorsReconnect")
    @PostMapping("/content-editors/reconnect")
    public Mono<Map<String, Object>> reconnectEditors(Authentication auth) {
        return connection.reconnect(auth == null ? null : auth.getName()).map(ContentEditConnection.State::toMap);
    }
}

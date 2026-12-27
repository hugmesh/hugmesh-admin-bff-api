package net.hugmesh.adminbff.directory;

import io.swagger.v3.oas.annotations.Operation;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.commons.web.ApiException;

import java.util.List;

/**
 * Service-to-service read for user-bff's member directory ({@code GET /bff/user/directory/search}).
 * Guarded like every {@code /bff/internal/**} route by the shared internal token, so only
 * user-bff can call it; user-bff passes the scope it resolved from the caller's VALIDATED JWT
 * ({@code domain}, and {@code superadmin} only for a SUPERADMIN), so the browser never names a domain.
 */
@RestController
@RequestMapping("/bff/internal/directory")
@Validated
public class MeshUserDirectoryInternalController {

    private final MeshUserDirectoryService service;
    private final MemberDirectoryDiscoveryService discovery;

    public MeshUserDirectoryInternalController(MeshUserDirectoryService service,
                                               MemberDirectoryDiscoveryService discovery) {
        this.service = service;
        this.discovery = discovery;
    }

    @Operation(summary = "Search mesh users", operationId = "meshUserDirectoryInternalSearch")
    @GetMapping("/search")
    public Mono<List<MeshUser>> search(
            @RequestParam(name = "q", required = false, defaultValue = "") @Size(max = 200) String q,
            @RequestParam(name = "limit", required = false, defaultValue = "10")
            @Min(1) @Max(MeshUserDirectoryService.MAX_LIMIT) int limit,
            @RequestParam(name = "domain", required = false, defaultValue = "") @Size(max = 255) String domain,
            @RequestParam(name = "superadmin", required = false, defaultValue = "false") boolean superadmin) {
        PrincipalDomain scope = superadmin ? PrincipalDomain.superadminFor(domain) : PrincipalDomain.forDomain(domain);
        return service.search(scope, q, limit);
    }

    @Operation(summary = "Look up mesh users by exact name", operationId = "meshUserDirectoryInternalLookup")
    @GetMapping("/lookup")
    public Mono<List<MeshUser>> lookup(
            @RequestParam(name = "names", required = false, defaultValue = "") @NotNull
            @Size(max = MeshUserDirectoryService.MAX_LOOKUP) List<@Size(max = 200) String> names,
            @RequestParam(name = "domain", required = false, defaultValue = "") @Size(max = 255) String domain,
            @RequestParam(name = "superadmin", required = false, defaultValue = "false") boolean superadmin) {
        PrincipalDomain scope = superadmin ? PrincipalDomain.superadminFor(domain) : PrincipalDomain.forDomain(domain);
        return service.lookup(scope, names);
    }

    /** The body of a visibility change: the member's Casdoor subject (from their validated JWT, set by user-bff). */
    public record VisibilityRequest(@NotBlank @Size(max = 200) String sub, boolean hidden) {
    }

    /** The visibility answer. */
    public record Visibility(boolean hidden) {
    }

    @Operation(summary = "Hide a member from, or return them to, directory search",
            operationId = "meshUserDirectoryInternalSetVisibility")
    @PutMapping("/visibility")
    public Mono<Visibility> setVisibility(@Valid @RequestBody VisibilityRequest body) {
        return service.setHidden(body.sub(), body.hidden())
                .flatMap(found -> found ? Mono.just(new Visibility(body.hidden()))
                        : Mono.error(ApiException.notFound("No such member.")));
    }

    @Operation(summary = "Is a member hidden from directory search", operationId = "meshUserDirectoryInternalVisibility")
    @GetMapping("/visibility")
    public Mono<Visibility> visibility(@RequestParam("sub") @NotBlank @Size(max = 200) String sub) {
        return service.isHidden(sub).map(Visibility::new);
    }

    /** Whether a domain's members can be found by name (on when nothing is stored). */
    public record Discovery(boolean enabled) {
    }

    @Operation(summary = "Can members of a domain be found by name", operationId = "meshUserDirectoryInternalDiscovery")
    @GetMapping("/discovery")
    public Mono<Discovery> discovery(@RequestParam(name = "domain", required = false, defaultValue = "")
                                     @Size(max = 255) String domain) {
        return discovery.isEnabled(domain).map(Discovery::new);
    }
}

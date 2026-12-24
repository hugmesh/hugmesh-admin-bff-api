package net.hugmesh.adminbff.favicon;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Set, read and remove a domain's favicon (hugmesh-generator#1587, phase 1).
 *
 * <ul>
 *   <li>{@code PUT    /bff/admin/domains/{clusterDomain}/favicon}: the request body is the
 *       image file itself. Its type is read from the bytes; the request's Content-Type is
 *       ignored. 400 damaged, not square or not 16 to 512 px; 413 over 64 KiB; 415 not PNG,
 *       ICO, GIF or WebP (SVG is refused by name).</li>
 *   <li>{@code GET    /bff/admin/domains/{clusterDomain}/favicon}: the domain's own icon, for a
 *       preview; 404 when it has none and is on the platform default.</li>
 *   <li>{@code DELETE /bff/admin/domains/{clusterDomain}/favicon}: back to the default.</li>
 * </ul>
 *
 * <p>AUTHORIZATION IS NOT HERE. {@code hasRole('ADMIN')} only says the caller is some domain's
 * admin (a SUPERADMIN passes through the role hierarchy); which domain they may touch is
 * {@link DomainFaviconService#authorize}, the same split the per-domain theme uses.
 */
@RestController
@RequestMapping("/bff/admin/domains/{clusterDomain}/favicon")
@Validated
public class DomainFaviconAdminController {

    private final DomainFaviconService service;
    private final DomainRegistry domainRegistry;

    public DomainFaviconAdminController(DomainFaviconService service,
                                        DomainRegistry domainRegistry) {
        this.service = service;
        this.domainRegistry = domainRegistry;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Set a domain's favicon", operationId = "domainFaviconSet")
    @PutMapping
    public Mono<FaviconInfo> set(
            @PathVariable @NotBlank @Size(max = 253) String clusterDomain,
            // Documented as a raw binary upload so a generated client sends the file as it is,
            // not as base64 JSON. Any Content-Type is accepted; the bytes decide the type.
            @io.swagger.v3.oas.annotations.parameters.RequestBody(required = true,
                    content = @Content(mediaType = MediaType.APPLICATION_OCTET_STREAM_VALUE,
                            schema = @Schema(type = "string", format = "binary")))
            @RequestBody byte[] body,
            Authentication auth) {
        return service.set(clusterDomain, body, scope(auth), actor(auth));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Get a domain's own favicon", operationId = "domainFaviconGet")
    @ApiResponse(responseCode = "200", description = "OK", content = @Content(
            mediaType = "image/*", schema = @Schema(type = "string", format = "binary")))
    @ApiResponse(responseCode = "404",
            description = "The domain has no icon of its own and uses the platform default")
    @GetMapping
    public Mono<ResponseEntity<byte[]>> get(
            @PathVariable @NotBlank @Size(max = 253) String clusterDomain,
            Authentication auth) {
        return service.get(clusterDomain, scope(auth))
                .map(f -> ResponseEntity.ok()
                        .contentType(MediaType.parseMediaType(f.contentType()))
                        .cacheControl(CacheControl.noStore())
                        .body(f.bytes()))
                .defaultIfEmpty(ResponseEntity.notFound().build());
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Remove a domain's favicon", operationId = "domainFaviconClear")
    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> clear(
            @PathVariable @NotBlank @Size(max = 253) String clusterDomain,
            Authentication auth) {
        return service.clear(clusterDomain, scope(auth), actor(auth));
    }

    private PrincipalDomain scope(Authentication auth) {
        return PrincipalDomain.of(auth, domainRegistry);
    }

    private static String actor(Authentication auth) {
        return auth == null ? "admin" : auth.getName();
    }
}

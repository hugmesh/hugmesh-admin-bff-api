package net.hugmesh.adminbff.directory;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * The domain switch for member search (hugmesh-generator#1565, phase 1): can members of this domain be
 * found by name in the member directory at all. ADMIN or MOD of the domain, or SUPERADMIN.
 *
 * <p>It lives under {@code /bff/admin/members/} because that is the one admin path a moderator already
 * reaches, here and at the gateway. With no {@code domain}, the caller's own domain is meant.
 */
@RestController
@RequestMapping("/bff/admin/members/discovery")
@Validated
public class MemberDirectoryDiscoveryController {

    /** The body of a change. {@code domain} may be left out to mean the caller's own. */
    public record DiscoveryRequest(@Size(max = 255) String domain, @NotNull Boolean enabled) {
    }

    private final MemberDirectoryDiscoveryService service;
    private final DomainRegistry domains;

    public MemberDirectoryDiscoveryController(MemberDirectoryDiscoveryService service, DomainRegistry domains) {
        this.service = service;
        this.domains = domains;
    }

    @PreAuthorize("hasAnyRole('MOD','ADMIN','SUPERADMIN')")
    @Operation(summary = "Can members of a domain be found by name", operationId = "memberDirectoryDiscoveryGet")
    @GetMapping
    public Mono<MemberDirectoryDiscoveryService.Setting> get(
            @RequestParam(name = "domain", required = false, defaultValue = "") @Size(max = 255) String domain,
            Authentication auth) {
        return service.get(PrincipalDomain.of(auth, domains), domain);
    }

    @PreAuthorize("hasAnyRole('MOD','ADMIN','SUPERADMIN')")
    @Operation(summary = "Turn member search for a domain on or off", operationId = "memberDirectoryDiscoveryPut")
    @PutMapping
    public Mono<MemberDirectoryDiscoveryService.Setting> put(@Valid @RequestBody DiscoveryRequest body,
                                                             Authentication auth) {
        return service.set(PrincipalDomain.of(auth, domains), body.domain(), body.enabled(), actor(auth));
    }

    private static String actor(Authentication auth) {
        if (auth == null) {
            return null;
        }
        return auth.getPrincipal() instanceof Jwt jwt ? jwt.getSubject() : auth.getName();
    }
}

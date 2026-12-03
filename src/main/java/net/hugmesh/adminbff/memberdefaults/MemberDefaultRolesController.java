package net.hugmesh.adminbff.memberdefaults;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.commons.web.ApiException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Admin endpoint for the "default service roles for new members" policy (see
 * {@link MemberDefaultRolesService}). ADMIN only, scoped to the acting admin's brand domain.
 */
@RestController
@RequestMapping("/bff/admin/member-defaults")
@Validated
public class MemberDefaultRolesController {

    private final MemberDefaultRolesService service;
    private final DomainRegistry domainRegistry;

    public MemberDefaultRolesController(MemberDefaultRolesService service, DomainRegistry domainRegistry) {
        this.service = service;
        this.domainRegistry = domainRegistry;
    }

    public record SetRequest(@Size(max = 20) List<String> roles) {
        public SetRequest {
            roles = roles == null ? null : roles.stream().filter(java.util.Objects::nonNull).toList();
        }

        @Override
        public List<String> roles() {
            return roles == null ? null : List.copyOf(roles);
        }
    }

    private Map<String, Object> view(String domain, List<String> roles) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("domain", domain);
        out.put("enabled", !roles.isEmpty());
        out.put("roles", roles);
        out.put("available", MemberDefaultRolesService.SERVICES);
        return out;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Get member default roles", operationId = "memberDefaultsGet")
    @GetMapping
    public Mono<Map<String, Object>> get(Authentication auth) {
        String domain = PrincipalDomain.of(auth, domainRegistry).domain();
        return service.configured(domain).map(r -> view(domain, r));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Set member default roles", operationId = "memberDefaultsSet")
    @PutMapping
    public Mono<Map<String, Object>> set(@Valid @RequestBody SetRequest body, Authentication auth) {
        String domain = PrincipalDomain.of(auth, domainRegistry).domain();
        return service.set(domain, body.roles())
                .onErrorMap(IllegalArgumentException.class, e -> ApiException.badRequest(e.getMessage()))
                .map(r -> view(domain, r));
    }

    /** Preview (default) or run "give the defaults to existing members who hold no service role". */
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Apply defaults to existing members", operationId = "memberDefaultsApplyExisting")
    @PostMapping("/apply-existing")
    public Mono<Map<String, Object>> applyExisting(
            @RequestParam(name = "dryRun", defaultValue = "true") boolean dryRun, Authentication auth) {
        String domain = PrincipalDomain.of(auth, domainRegistry).domain();
        return service.existingMembers(domain, !dryRun);
    }
}

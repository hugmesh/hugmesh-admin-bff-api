package net.hugmesh.adminbff.appearance;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import java.util.Map;

/**
 * ADMIN-only surface for the hugmesh-matrix-ui look default (hugmesh-generator#1582), the
 * Matrix twin of {@link MastodonAppearanceDefaultAdminController}: the same gating (gateway
 * {@code /bff/admin/**} floor, resource-server filter and {@code @PreAuthorize}) and the same
 * scoping to the acting admin's own domain.
 *
 * <ul>
 *   <li>{@code GET /bff/admin/matrix/appearance-default}: the domain's current default.</li>
 *   <li>{@code PUT /bff/admin/matrix/appearance-default { prefs }}: set one or more fields.</li>
 * </ul>
 *
 * <p>Members read the default through user-bff ({@code GET /bff/user/appearance/defaults/matrix}),
 * which asks {@link AppearanceDefaultInternalController}, because the front gateway has no
 * member route to this service's own read paths.
 */
@Tag(name = "Matrix appearance default admin", description = "ADMIN-write-gated: set the "
        + "default look for the hugmesh-matrix-ui remote (domain-scoped to the acting admin's own brand).")
@RestController
@RequestMapping("/bff/admin/matrix/appearance-default")
@Validated
public class MatrixAppearanceDefaultAdminController {

    private final MatrixAppearanceDefaultService service;
    private final DomainRegistry domainRegistry;

    public MatrixAppearanceDefaultAdminController(MatrixAppearanceDefaultService service,
                                                  DomainRegistry domainRegistry) {
        this.service = service;
        this.domainRegistry = domainRegistry;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "My brand's matrix-ui appearance default.", operationId = "matrixAppearanceDefaultGet")
    @GetMapping
    public Mono<Map<String, Object>> get(Authentication auth) {
        return service.get(PrincipalDomain.of(auth, domainRegistry).domain());
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Set my brand's matrix-ui appearance default.", operationId = "matrixAppearanceDefaultPut")
    @PutMapping
    public Mono<Map<String, Object>> put(
            @RequestBody @jakarta.validation.Valid
            MastodonAppearanceDefaultAdminController.AppearanceDefaultUpdate body,
            Authentication auth) {
        PrincipalDomain scope = PrincipalDomain.of(auth, domainRegistry);
        String actor = auth == null ? "admin" : auth.getName();
        return service.put(body.prefs(), scope.domain(), actor);
    }
}

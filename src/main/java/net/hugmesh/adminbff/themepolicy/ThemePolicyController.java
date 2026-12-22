package net.hugmesh.adminbff.themepolicy;

import io.swagger.v3.oas.annotations.Operation;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.hugmesh.adminbff.themepolicy.ThemePolicyResolver.Effective;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/** The admin API for the theme policy (hugmesh-generator#1583). ADMIN of the domain, or SUPERADMIN. */
@RestController
@RequestMapping("/bff/admin/theme-policy")
public class ThemePolicyController {

    /** The path segment standing for the domain's own rule (a path cannot carry an empty segment). */
    public static final String DOMAIN_SUBJECT = "_";

    /** Body of one rule. {@code allowed == null} leaves the level unrestricted. */
    public record ThemePolicyRuleRequest(Set<String> allowed, String forced, String defaultTheme) {
        public ThemePolicyRuleRequest {
            allowed = allowed == null ? null : Set.copyOf(allowed);
        }

        @Override
        public Set<String> allowed() {
            return allowed == null ? null : Set.copyOf(allowed);
        }
    }

    private final ThemePolicyService service;
    private final DomainRegistry domains;

    public ThemePolicyController(ThemePolicyService service, DomainRegistry domains) {
        this.service = service;
        this.domains = domains;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Every theme policy rule of a domain", operationId = "themePolicyList")
    @GetMapping("/{domain}")
    public Mono<Map<String, Object>> list(@PathVariable String domain, Authentication auth) {
        return service.rules(PrincipalDomain.of(auth, domains), domain).collectList().map(l -> Map.of("rules", l));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Set a domain, role or member rule", operationId = "themePolicyPut")
    @PutMapping("/{domain}/{scope}/{subject}")
    public Mono<Void> put(@PathVariable String domain, @PathVariable String scope, @PathVariable String subject,
                          @RequestBody ThemePolicyRuleRequest body, Authentication auth) {
        return service.put(PrincipalDomain.of(auth, domains), domain, scope, subject,
                body == null ? null : body.allowed(), body == null ? null : body.forced(),
                body == null ? null : body.defaultTheme(), auth == null ? "admin" : auth.getName());
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Remove a rule", operationId = "themePolicyDelete")
    @DeleteMapping("/{domain}/{scope}/{subject}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> delete(@PathVariable String domain, @PathVariable String scope, @PathVariable String subject,
                             Authentication auth) {
        return service.remove(PrincipalDomain.of(auth, domains), domain, scope, subject);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "What a member with these roles would see", operationId = "themePolicyResolve")
    @GetMapping("/{domain}/resolve")
    public Mono<Map<String, Object>> resolve(@PathVariable String domain,
                                             @RequestParam(defaultValue = "") String roles,
                                             @RequestParam(required = false) String member,
                                             @RequestParam(required = false) String pick,
                                             @RequestParam(defaultValue = "dark") String platform,
                                             Authentication auth) {
        List<String> order = Arrays.stream(roles.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
        return service.resolve(PrincipalDomain.of(auth, domains), domain, order, member, pick, platform)
                .map(ThemePolicyController::view);
    }

    private static Map<String, Object> view(Effective e) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("theme", e.theme());
        body.put("forced", e.forced());
        body.put("source", e.source());
        body.put("allowedAll", e.allowed() == null);
        body.put("allowed", e.allowed() == null ? List.of() : e.allowed().stream().sorted().toList());
        return body;
    }
}

package net.hugmesh.adminbff.themepolicy;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.constraints.Size;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Service-to-service read for user-bff (hugmesh-generator#1583): what theme a member gets and what
 * they may pick. Guarded like every {@code /bff/internal/**} route by the shared internal token, so
 * only user-bff can call it; user-bff passes the domain and roles it resolved from the caller's
 * VALIDATED JWT, so the browser never names a domain.
 */
@RestController
@RequestMapping("/bff/internal/theme-policy")
@Validated
public class ThemePolicyInternalController {

    private final ThemePolicyService service;

    public ThemePolicyInternalController(ThemePolicyService service) {
        this.service = service;
    }

    @Operation(summary = "What theme a member gets and may pick", operationId = "themePolicyInternalResolve")
    @GetMapping("/resolve")
    public Mono<Map<String, Object>> resolve(
            @RequestParam(name = "domain", defaultValue = "") @Size(max = 255) String domain,
            @RequestParam(name = "roles", defaultValue = "") @Size(max = 500) String roles,
            @RequestParam(name = "member", required = false) @Size(max = 200) String member,
            @RequestParam(name = "pick", required = false) @Size(max = 64) String pick,
            @RequestParam(name = "platform", defaultValue = "dark") @Size(max = 64) String platform) {
        List<String> order = Arrays.stream(roles.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
        return service.resolveInternal(domain, order, member, pick, platform).map(ThemePolicyController::view);
    }
}

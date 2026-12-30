package net.hugmesh.adminbff.appearance;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.constraints.Size;
import java.util.Map;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;

/**
 * Service-to-service read for user-bff (hugmesh-generator#1582): a domain's admin-set look
 * default for one remote ({@code mastodon} or {@code matrix}). Guarded like every
 * {@code /bff/internal/**} route by the shared internal token. user-bff passes the domain it
 * resolved from the member's VALIDATED JWT, so the browser never names one.
 *
 * <p>Why it exists: the member-facing read {@code GET /bff/mastodon/appearance-default} has no
 * row on the front gateway, which default-denies it, so a member never received their admin's
 * default. user-bff's {@code /bff/user/**} is routed for every member, and it asks here.
 * A domain the service cannot resolve (a superadmin, an unknown issuer) gets an empty default.
 */
@RestController
@RequestMapping("/bff/internal/appearance-default")
@Validated
public class AppearanceDefaultInternalController {

    private final MastodonAppearanceDefaultService mastodon;
    private final MatrixAppearanceDefaultService matrix;

    public AppearanceDefaultInternalController(MastodonAppearanceDefaultService mastodon,
                                               MatrixAppearanceDefaultService matrix) {
        this.mastodon = mastodon;
        this.matrix = matrix;
    }

    @Operation(summary = "A domain's look default for one remote", operationId = "appearanceDefaultInternalGet")
    @GetMapping("/{remote}")
    public Mono<Map<String, Object>> get(@PathVariable("remote") String remote,
                                         @RequestParam(name = "domain", defaultValue = "")
                                         @Size(max = 255) String domain) {
        if (domain.isBlank()) {
            return Mono.just(Map.of());
        }
        return switch (remote) {
            case "mastodon" -> mastodon.get(domain);
            case "matrix" -> matrix.get(domain);
            default -> Mono.error(ApiException.notFound("no appearance default for " + remote));
        };
    }
}

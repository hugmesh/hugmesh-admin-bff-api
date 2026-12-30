package net.hugmesh.adminbff.wikioffline;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.util.Map;

/**
 * The admin console's wiki page (hugmesh-generator#1607): the offline wiki's status,
 * Rebuild now, the schedule and retention, and rolling back to a kept snapshot, under
 * {@code /bff/admin/wiki/offline}. Each call goes to wiki-bff with the admin's own token
 * ({@link WikiOfflineClient}); wiki-bff checks the role again and picks the brand from the
 * token, so an ADMIN only ever sees and changes their own brand, and a SUPERADMIN names one
 * with {@code targetDomain}.
 *
 * <p>The gate here is the generic {@code /bff/admin/**} ADMIN rule plus this
 * {@code @PreAuthorize}; wiki-bff's own gate is the one that decides.
 */
@RestController
@RequestMapping("/bff/admin/wiki/offline")
@Validated
@Tag(name = "Wiki offline", description = "The offline wiki's snapshots: status, Rebuild now, schedule, retention, roll-back")
public class WikiOfflineAdminController {

    static final String GATE = "hasAnyRole('ADMIN','SUPERADMIN')";

    private final WikiOfflineClient wiki;

    public WikiOfflineAdminController(WikiOfflineClient wiki) {
        this.wiki = wiki;
    }

    @PreAuthorize(GATE)
    @Operation(summary = "The offline wiki's status", operationId = "wikiOfflineAdminStatus")
    @GetMapping
    public Mono<ResponseEntity<Map<String, Object>>> status(
            @RequestParam(name = "targetDomain", required = false) @Size(max = 64) String targetDomain,
            Authentication auth) {
        return wiki.call(HttpMethod.GET, "", targetDomain, null, jwt(auth));
    }

    @PreAuthorize(GATE)
    @Operation(summary = "Rebuild the offline wiki at the snapshot job's next run", operationId = "wikiOfflineAdminRebuild")
    @PostMapping("/rebuild")
    public Mono<ResponseEntity<Map<String, Object>>> rebuild(@RequestBody(required = false) Map<String, Object> body, Authentication auth) {
        return wiki.call(HttpMethod.POST, "/rebuild", null, body, jwt(auth));
    }

    @PreAuthorize(GATE)
    @Operation(summary = "Save the offline wiki's schedule and retention", operationId = "wikiOfflineAdminSchedule")
    @PutMapping("/schedule")
    public Mono<ResponseEntity<Map<String, Object>>> schedule(@RequestBody Map<String, Object> body, Authentication auth) {
        return wiki.call(HttpMethod.PUT, "/schedule", null, body, jwt(auth));
    }

    @PreAuthorize(GATE)
    @Operation(summary = "Serve a kept offline wiki snapshot again", operationId = "wikiOfflineAdminRollback")
    @PostMapping("/rollback")
    public Mono<ResponseEntity<Map<String, Object>>> rollback(@RequestBody Map<String, Object> body, Authentication auth) {
        return wiki.call(HttpMethod.POST, "/rollback", null, body, jwt(auth));
    }

    private static String jwt(Authentication auth) {
        if (auth instanceof JwtAuthenticationToken token) {
            return token.getToken().getTokenValue();
        }
        if (auth != null && auth.getCredentials() instanceof Jwt j) {
            return j.getTokenValue();
        }
        return null;
    }
}

package net.hugmesh.adminbff.moderation;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import net.hugmesh.adminbff.domainlock.DomainLockService;
import net.hugmesh.adminbff.moderation.ActingModeratorVerifier.ActingModerator;
import net.hugmesh.adminbff.suspension.SuspensionService;
import net.hugmesh.adminbff.usage.UsageService;
import net.hugmesh.adminbff.web.dto.DomainLockRequest;
import net.hugmesh.adminbff.web.dto.SuspensionRequest;
import net.hugmesh.commons.security.RoleName;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * The moderation writes mod-bff makes FOR a moderator (hugmesh-admin-bff-api#110, operator
 * answer B).
 *
 * <p>Before this, mod-bff forwarded the moderator's own bearer to {@code /bff/admin/access-roles}
 * and {@code /bff/admin/domain-lock}, which admit only ADMIN/SUPERADMIN, so a pure moderator's
 * ban or domain-lock was refused with 403 and never landed. Rather than open the admin surface
 * to {@code ROLE_MOD}, mod-bff now calls this surface with its OWN narrow machine login,
 * {@code ROLE_MOD_DELEGATE} (a Casdoor client-credentials role that only mod-bff's application
 * holds), and names the moderator in {@value ActingModeratorVerifier#HEADER}. Every write:
 * <ol>
 *   <li>is admitted only for {@code ROLE_MOD_DELEGATE} (SecurityConfig and the method gate);
 *       neither the shared internal token, {@code ROLE_SERVICE} nor any human role reaches it;</li>
 *   <li>verifies the moderator's Casdoor JWT ({@link ActingModeratorVerifier}) and requires
 *       MOD, ADMIN or SUPERADMIN in it; the moderator is the audited actor and their brand is
 *       the scope of the write;</li>
 *   <li>refuses a target who holds SUPERADMIN, ADMIN or MOD, or who is the moderator, failing
 *       closed when Casdoor cannot answer ({@link ModerationTargetGuard});</li>
 *   <li>then calls the SAME {@link SuspensionService} / {@link DomainLockService} the admin
 *       endpoints use, so the desired-state table and its reconcile loop are unchanged.</li>
 * </ol>
 * The role vocabularies are the admin endpoints' own closed patterns.
 */
@RestController
@RequestMapping("/bff/internal/moderation-delegate")
@Validated
public class ModerationDelegateController {

    private static final Logger log = LoggerFactory.getLogger(ModerationDelegateController.class);

    static final String SUSPEND_ROLE_PATTERN = "ROLE_MATRIX|ROLE_MASTODON|ROLE_MESH|PROFILE";
    static final String DOMAINLOCK_ROLE_PATTERN = "ROLE_MATRIX_DOMAINLOCKED|ROLE_MASTODON_DOMAINLOCKED";

    private final ActingModeratorVerifier moderators;
    private final ModerationTargetGuard targets;
    private final SuspensionService suspensions;
    private final DomainLockService domainLocks;
    private final UsageService usage;

    public ModerationDelegateController(ActingModeratorVerifier moderators, ModerationTargetGuard targets,
                                        SuspensionService suspensions, DomainLockService domainLocks,
                                        UsageService usage) {
        this.moderators = moderators;
        this.targets = targets;
        this.suspensions = suspensions;
        this.domainLocks = domainLocks;
        this.usage = usage;
    }

    @PreAuthorize("hasRole('MOD_DELEGATE')")
    @Operation(summary = "Suspend access role for a moderator", operationId = "modDelegateSuspendAccessRole")
    @PostMapping("/access-roles/{role}/{user}")
    public Mono<ResponseEntity<Map<String, Object>>> suspend(
            @PathVariable
            @Pattern(regexp = SUSPEND_ROLE_PATTERN,
                    message = "role must be one of ROLE_MATRIX, ROLE_MASTODON, ROLE_MESH, PROFILE")
            String role,
            @PathVariable @NotBlank(message = "user is required")
            @Size(max = 400, message = "user is too long") String user,
            @RequestBody(required = false) @Valid SuspensionRequest body,
            ServerWebExchange exchange) {
        Long ttlSeconds = body == null ? null : body.ttlSeconds();
        String reason = body == null ? null : str(body.reason());
        List<String> notifyChannels = body == null ? null : body.notifyChannels();
        return actingOn(exchange, user)
                .flatMap(mod -> suspensions.suspend(role, user, ttlSeconds, reason, mod.name(), mod.scope(), notifyChannels)
                        .doOnSuccess(s -> audit(mod, "mod.access-suspend", role, user))
                        .map(s -> {
                            Map<String, Object> out = new LinkedHashMap<>();
                            out.put("suspended", s);
                            return ResponseEntity.ok(out);
                        }));
    }

    @PreAuthorize("hasRole('MOD_DELEGATE')")
    @Operation(summary = "Clear access role for a moderator", operationId = "modDelegateClearAccessRole")
    @DeleteMapping("/access-roles/{role}/{user}")
    public Mono<ResponseEntity<Map<String, Object>>> clear(
            @PathVariable
            @Pattern(regexp = SUSPEND_ROLE_PATTERN,
                    message = "role must be one of ROLE_MATRIX, ROLE_MASTODON, ROLE_MESH, PROFILE")
            String role,
            @PathVariable @NotBlank(message = "user is required")
            @Size(max = 400, message = "user is too long") String user,
            ServerWebExchange exchange) {
        return actingOn(exchange, user)
                .flatMap(mod -> suspensions.clearByHandle(role, user, mod.name(), mod.scope())
                        .defaultIfEmpty(0L)
                        .doOnSuccess(n -> audit(mod, "mod.access-restore", role, user))
                        .map(n -> ResponseEntity.ok(Map.<String, Object>of("cleared", n))));
    }

    @PreAuthorize("hasRole('MOD_DELEGATE')")
    @Operation(summary = "Lock domain for a moderator", operationId = "modDelegateLockDomain")
    @PostMapping("/domain-lock/{role}/{user}")
    public Mono<ResponseEntity<Map<String, Object>>> lock(
            @PathVariable
            @Pattern(regexp = DOMAINLOCK_ROLE_PATTERN,
                    message = "role must be one of ROLE_MATRIX_DOMAINLOCKED, ROLE_MASTODON_DOMAINLOCKED")
            String role,
            @PathVariable @NotBlank(message = "user is required")
            @Size(max = 400, message = "user is too long") String user,
            @RequestBody(required = false) @Valid DomainLockRequest body,
            ServerWebExchange exchange) {
        String reason = body == null ? null : str(body.reason());
        return actingOn(exchange, user)
                .flatMap(mod -> domainLocks.lock(role, user, reason, mod.name(), mod.scope())
                        .doOnSuccess(l -> audit(mod, "mod.domain-lock", role, user))
                        .map(l -> {
                            Map<String, Object> out = new LinkedHashMap<>();
                            out.put("locked", l);
                            return ResponseEntity.ok(out);
                        }));
    }

    @PreAuthorize("hasRole('MOD_DELEGATE')")
    @Operation(summary = "Unlock domain for a moderator", operationId = "modDelegateUnlockDomain")
    @DeleteMapping("/domain-lock/{role}/{user}")
    public Mono<ResponseEntity<Map<String, Object>>> unlock(
            @PathVariable
            @Pattern(regexp = DOMAINLOCK_ROLE_PATTERN,
                    message = "role must be one of ROLE_MATRIX_DOMAINLOCKED, ROLE_MASTODON_DOMAINLOCKED")
            String role,
            @PathVariable @NotBlank(message = "user is required")
            @Size(max = 400, message = "user is too long") String user,
            ServerWebExchange exchange) {
        return actingOn(exchange, user)
                .flatMap(mod -> domainLocks.unlock(role, user, mod.name(), mod.scope())
                        .then(Mono.fromRunnable(() -> audit(mod, "mod.domain-unlock", role, user)))
                        .thenReturn(ResponseEntity.ok(Map.<String, Object>of("unlocked", user))));
    }

    /** Verify the moderator, then refuse a protected target, before any write. */
    private Mono<ActingModerator> actingOn(ServerWebExchange exchange, String user) {
        return moderators.verify(exchange)
                .flatMap(mod -> targets.requireOrdinaryMember(user, mod.name()).thenReturn(mod));
    }

    private void audit(ActingModerator mod, String action, String role, String user) {
        log.info("[moderation-delegate] {} role={} user={} by moderator={}", action, role, user, mod.name());
        usage.record(mod.name(), List.of(RoleName.MOD.value()), action).subscribe();
    }

    private static String str(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}

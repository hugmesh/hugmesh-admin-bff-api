package net.hugmesh.adminbff.backup;

import io.swagger.v3.oas.annotations.Operation;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.codec.ServerSentEvent;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.cloudbackup.BackupStepUpGate;
import net.hugmesh.adminbff.mfa.PrincipalSessionToken;
import net.hugmesh.adminbff.web.StepUpRequiredException;
import net.hugmesh.adminbff.web.dto.StartBackupRequest;
import net.hugmesh.adminbff.web.dto.StartRestoreRequest;
import net.hugmesh.authcore.casdoor.MfaStepUpService;
import net.hugmesh.authcore.config.SessionCookieWebFilter;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;

import java.util.Map;

/**
 * ADMIN-only cloud Backup &amp; Recovery endpoints (reactive WebFlux). Admin
 * gating is defence-in-depth identical to {@link net.hugmesh.adminbff.AdminController}:
 * the gateway denies {@code /bff/admin/**} to non-admins, the resource-server
 * filter re-applies {@code hasRole('ADMIN')} on the path, AND
 * {@code @PreAuthorize("hasRole('ADMIN')")} re-checks at every method here.
 *
 * <ul>
 *   <li>{@code POST /bff/admin/backups} — start a backup → {backupId}.</li>
 *   <li>{@code GET  /bff/admin/backups} — backup history.</li>
 *   <li>{@code GET  /bff/admin/backups/{id}/events} — SSE progress (backup OR restore id).</li>
 *   <li>{@code GET  /bff/admin/usb-devices} — connected USB targets/sources (+ backups on them).</li>
 *   <li>{@code POST /bff/admin/restores} — start a restore → {restoreId}. PRIVILEGED: a
 *       restore overwrites live data, so it needs the same step-up as the cloud-backup
 *       restore ({@link BackupStepUpGate}, header {@code X-Backup-StepUp}, or a fresh MFA
 *       stamp on the session), on top of the role and, for an encrypted backup, its
 *       password.</li>
 * </ul>
 *
 * <p>Validation: jakarta Bean Validation on the typed request bodies (@Valid); a
 * malformed body is a clean 400 {error,fields} via the existing reactive
 * {@code ValidationExceptionHandler}. Application-level failures (USB not found,
 * wrong decryption password, unknown scope) are {@code ApiException}s mapped to
 * the {@code {error}} body by {@code ApiExceptionHandler}.
 */
@RestController
@RequestMapping("/bff/admin")
@Validated
public class BackupController {

    private static final Logger log = LoggerFactory.getLogger(BackupController.class);

    private final BackupService service;
    private final BackupStepUpGate stepUp;
    private final MfaStepUpService mfaStepUp;
    private final DomainRegistry domainRegistry;

    public BackupController(BackupService service, BackupStepUpGate stepUp,
                            MfaStepUpService mfaStepUp, DomainRegistry domainRegistry) {
        this.service = service;
        this.stepUp = stepUp;
        this.mfaStepUp = mfaStepUp;
        this.domainRegistry = domainRegistry;
    }

    /** The acting principal's tenant scope (brand-ADMIN constrained; SUPERADMIN unscoped). */
    private PrincipalDomain scope(Authentication auth) {
        return PrincipalDomain.of(auth, domainRegistry);
    }

    // ── Start a backup ──────────────────────────────────────────────────
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Start backup", operationId = "backupStartBackup")
    @PostMapping("/backups")
    public Mono<Map<String, Object>> startBackup(@Valid @RequestBody StartBackupRequest b, Authentication auth) {
        return service.startBackup(actor(auth), b.scope(), b.target(), b.usbDeviceId(), b.encrypt(),
                        b.password(), scope(auth))
                .map(id -> Map.of("id", id, "status", "QUEUED"));
    }

    // ── Backup history ──────────────────────────────────────────────────
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "History", operationId = "backupHistory")
    @GetMapping("/backups")
    public Mono<Map<String, Object>> history(Authentication auth) {
        return service.history(scope(auth)).collectList().map(list -> Map.of("backups", list));
    }

    // ── SSE progress for a running backup OR restore ────────────────────
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Events", operationId = "backupEvents")
    @GetMapping(value = "/backups/{id}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public Flux<ServerSentEvent<JobEvent>> events(
            @PathVariable
            @NotBlank(message = "id is required")
            @Size(max = 100, message = "id is too long")
            String id) {
        return service.events(id)
                .map(ev -> ServerSentEvent.<JobEvent>builder(ev)
                        .event(ev.done() ? (ev.error() == null ? "complete" : "error") : "progress")
                        .build());
    }

    // ── Connected USB devices (targets / sources) ───────────────────────
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Usb devices", operationId = "backupUsbDevices")
    @GetMapping("/usb-devices")
    public Mono<Map<String, Object>> usbDevices() {
        return service.usbDevices().map(devices -> Map.of("devices", devices));
    }

    // ── Start a restore (PRIVILEGED: requires step-up) ──────────────────
    /**
     * Start a USB/cluster restore. A restore overwrites live data, so like the cloud-backup
     * restore ({@code POST /bff/admin/cloud-backups/{id}/restore}) it needs a satisfied STEP-UP
     * through the same {@link BackupStepUpGate}: a workload step-up token in the
     * {@code X-Backup-StepUp} header, or a fresh Casdoor-MFA stamp on the caller's session. A
     * miss is the 403 "requires step-up" contract with the step-up signal header, so admin-ui
     * can open its inline MFA dialog and retry. On success the step-up is spent (the MFA stamp
     * and the token are both single-use) BEFORE the restore starts, so a failed password
     * attempt needs a new step-up too. An encrypted backup still needs its password as well.
     */
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Start restore", operationId = "backupStartRestore")
    @PostMapping("/restores")
    public Mono<Map<String, Object>> startRestore(
            @Valid @RequestBody StartRestoreRequest b,
            @RequestHeader(name = BackupStepUpGate.STEP_UP_HEADER, required = false) String stepUpToken,
            @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String sessionCookie,
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            Authentication auth) {
        String subject = actor(auth);
        String sessionToken = PrincipalSessionToken.of(sessionCookie, authHeader);
        return mfaStepUp.isFresh(sessionToken)
                .flatMap(mfaFresh -> executeRestore(b, subject, stepUpToken, sessionToken, mfaFresh,
                        scope(auth)));
    }

    /** Enforce the step-up gate, spend the step-up, then start the restore. */
    private Mono<Map<String, Object>> executeRestore(StartRestoreRequest b, String subject,
            String stepUpToken, String sessionToken, boolean mfaFresh, PrincipalDomain scope) {
        if (!stepUp.isSatisfied(subject, stepUpToken, mfaFresh)) {
            log.warn("[backup] DENY restore without step-up: backup={} by={}", b.backupId(), subject);
            return Mono.error(StepUpRequiredException.forRetryHeader(BackupStepUpGate.STEP_UP_HEADER, "restore"));
        }
        Mono<Void> consume = mfaFresh ? mfaStepUp.consume(sessionToken) : Mono.empty();
        return consume
                .then(Mono.fromRunnable(() -> stepUp.consume(subject)))
                .then(service.startRestore(b.backupId(), b.scope(), b.password(), scope))
                .map(id -> Map.<String, Object>of("id", id, "status", "QUEUED"));
    }

    /** The acting admin's identity (JWT subject/name) for {@code requested_by}. */
    private static String actor(Authentication auth) {
        return auth == null ? "admin" : auth.getName();
    }
}

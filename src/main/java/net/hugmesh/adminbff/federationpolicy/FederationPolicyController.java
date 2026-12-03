package net.hugmesh.adminbff.federationpolicy;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import net.hugmesh.adminbff.mfa.PrincipalSessionToken;
import net.hugmesh.adminbff.web.StepUpRequiredException;
import net.hugmesh.authcore.casdoor.MfaStepUpService;
import net.hugmesh.authcore.config.SessionCookieWebFilter;
import net.hugmesh.commons.web.ApiException;
import org.springframework.http.HttpHeaders;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.function.Supplier;

/**
 * The admin federation console API: which remote servers each service federates with, allow/block
 * rules, relays, and the audit trail. ADMIN (or SUPERADMIN) only; every change needs the step-up
 * token (or a fresh MFA) and is audited. Rule reads work without step-up.
 */
@RestController
@RequestMapping("/bff/admin/federation")
@Validated
public class FederationPolicyController {

    private final FederationPolicyService service;
    private final FederationPolicyStepUpGate stepUp;
    private final MfaStepUpService mfaStepUp;

    public FederationPolicyController(FederationPolicyService service, FederationPolicyStepUpGate stepUp,
                                      MfaStepUpService mfaStepUp) {
        this.service = service;
        this.stepUp = stepUp;
        this.mfaStepUp = mfaStepUp;
    }

    public record RuleRequest(@NotBlank @Size(max = 40) String kind, @NotBlank @Size(max = 260) String domain,
                              @Size(max = 500) String reason) {}

    public record EnforcementRequest(boolean enabled) {}

    public record RelayRequest(@NotBlank @Size(max = 300) String url) {}

    private static String subject(Authentication auth) {
        if (auth != null && auth.getPrincipal() instanceof Jwt jwt) {
            return jwt.getSubject();
        }
        return auth == null ? null : auth.getName();
    }

    private static FedService svc(String raw) {
        return FedService.parse(raw).orElseThrow(() -> ApiException.notFound("unknown service '" + raw + "'"));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Federation overview for one service (live state, rules with honest status, relays)",
            operationId = "federationOverview")
    @GetMapping("/{service}")
    public Mono<Map<String, Object>> overview(@PathVariable("service") String service) {
        return service(() -> this.service.overview(svc(service)));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Recent federation policy changes (who, what, when, outcome)", operationId = "federationAudit")
    @GetMapping("/audit")
    public Mono<Map<String, Object>> audit(@RequestParam(name = "limit", defaultValue = "100") int limit) {
        return service.audit(limit).map(rows -> Map.of("entries", rows));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Add an allow/block/limit rule for a remote server", operationId = "federationAddRule")
    @PostMapping("/{service}/rules")
    public Mono<Map<String, Object>> add(@PathVariable("service") String service, @Valid @RequestBody RuleRequest body,
                                         @RequestHeader(value = FederationPolicyStepUpGate.STEP_UP_HEADER, required = false) String token,
                                         @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie,
                                         @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
                                         Authentication auth) {
        FedService s = svc(service);
        return gated(token, cookie, authHeader, auth, "federation rule change",
                actor -> this.service.add(s, actor, body.kind(), body.domain(), body.reason()));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Remove a rule for a remote server", operationId = "federationRemoveRule")
    @PostMapping("/{service}/rules/remove")
    public Mono<Map<String, Object>> remove(@PathVariable("service") String service, @Valid @RequestBody RuleRequest body,
                                            @RequestHeader(value = FederationPolicyStepUpGate.STEP_UP_HEADER, required = false) String token,
                                            @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie,
                                            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
                                            Authentication auth) {
        FedService s = svc(service);
        return gated(token, cookie, authHeader, auth, "federation rule change",
                actor -> this.service.remove(s, actor, body.kind(), body.domain()));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Follow a relay", operationId = "federationAddRelay")
    @PostMapping("/{service}/relays")
    public Mono<Map<String, Object>> addRelay(@PathVariable("service") String service, @Valid @RequestBody RelayRequest body,
                                              @RequestHeader(value = FederationPolicyStepUpGate.STEP_UP_HEADER, required = false) String token,
                                              @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie,
                                              @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
                                              Authentication auth) {
        FedService s = svc(service);
        return gated(token, cookie, authHeader, auth, "federation relay change",
                actor -> this.service.relay(s, actor, body.url(), true));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Unfollow a relay", operationId = "federationRemoveRelay")
    @PostMapping("/{service}/relays/remove")
    public Mono<Map<String, Object>> removeRelay(@PathVariable("service") String service, @Valid @RequestBody RelayRequest body,
                                                 @RequestHeader(value = FederationPolicyStepUpGate.STEP_UP_HEADER, required = false) String token,
                                                 @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie,
                                                 @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
                                                 Authentication auth) {
        FedService s = svc(service);
        return gated(token, cookie, authHeader, auth, "federation relay change",
                actor -> this.service.relay(s, actor, body.url(), false));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Switch a service's federation policy engine on or off", operationId = "federationSetEnforcement")
    @PostMapping("/{service}/enforcement")
    public Mono<Map<String, Object>> enforcement(@PathVariable("service") String service,
                                                 @Valid @RequestBody EnforcementRequest body,
                                                 @RequestHeader(value = FederationPolicyStepUpGate.STEP_UP_HEADER, required = false) String token,
                                                 @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie,
                                                 @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
                                                 Authentication auth) {
        FedService s = svc(service);
        return gated(token, cookie, authHeader, auth, "federation policy engine change",
                actor -> this.service.enforcement(s, actor, body.enabled()));
    }

    /** Step-up (or fresh MFA, consumed single-use), then run the change as the acting admin. */
    private Mono<Map<String, Object>> gated(String token, String cookie, String authHeader, Authentication auth,
                                            String what, java.util.function.Function<String, Mono<Map<String, Object>>> run) {
        String actor = subject(auth);
        if (actor == null || actor.isBlank()) {
            return Mono.error(ApiException.unauthorized("no subject on token"));
        }
        String sessionToken = PrincipalSessionToken.of(cookie, authHeader);
        return mfaStepUp.isFresh(sessionToken).flatMap(mfaFresh -> {
            if (!stepUp.isSatisfied(actor, token, mfaFresh)) {
                return Mono.error(StepUpRequiredException.forRetryHeader(FederationPolicyStepUpGate.STEP_UP_HEADER, what));
            }
            Mono<Void> consume = mfaFresh ? mfaStepUp.consume(sessionToken) : Mono.empty();
            return consume.then(Mono.defer(() -> run.apply(actor)));
        }).onErrorMap(FederationPolicyService.InvalidException.class, e -> ApiException.badRequest(e.getMessage()));
    }

    private Mono<Map<String, Object>> service(Supplier<Mono<Map<String, Object>>> s) {
        return s.get().onErrorMap(FederationPolicyService.InvalidException.class, e -> ApiException.badRequest(e.getMessage()));
    }
}

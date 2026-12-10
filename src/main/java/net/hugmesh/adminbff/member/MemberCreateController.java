package net.hugmesh.adminbff.member;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import net.hugmesh.adminbff.mfa.PrincipalSessionToken;
import net.hugmesh.adminbff.web.StepUpRequiredException;
import net.hugmesh.authcore.casdoor.MfaStepUpService;
import net.hugmesh.authcore.config.SessionCookieWebFilter;
import net.hugmesh.commons.web.ApiException;
import org.springframework.http.HttpHeaders;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Admin console "add member": create an account with a first password. Moderators, admins and superadmins may use it;
 * which roles each may hand out is decided in {@link MemberCreateService#grantable}. The new person must change the
 * password at first sign-in. Needs the step-up token (or a fresh MFA).
 */
@RestController
@RequestMapping("/bff/admin/members")
@Validated
public class MemberCreateController {

    private final MemberCreateService service;
    private final MemberCreateStepUpGate stepUp;
    private final MfaStepUpService mfaStepUp;

    public MemberCreateController(MemberCreateService service, MemberCreateStepUpGate stepUp, MfaStepUpService mfaStepUp) {
        this.service = service;
        this.stepUp = stepUp;
        this.mfaStepUp = mfaStepUp;
    }

    public record CreateRequest(@NotBlank @Size(max = 31) String username, @Size(max = 200) String email,
                                @Size(max = 128) String password, List<@Size(max = 30) String> roles) {
        public CreateRequest {
            roles = roles == null ? List.of() : List.copyOf(roles);
        }
    }

    private static Set<String> roles(Authentication auth) {
        return auth == null ? Set.of() : auth.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                .map(a -> a.replaceFirst("^ROLE_", "")).collect(Collectors.toSet());
    }

    private static String subject(Authentication auth) {
        return auth != null && auth.getPrincipal() instanceof Jwt jwt ? jwt.getSubject() : auth == null ? null : auth.getName();
    }

    @PreAuthorize("hasAnyRole('MOD','ADMIN','SUPERADMIN')")
    @Operation(summary = "Which roles the caller may give a new member", operationId = "memberGrantableRoles")
    @GetMapping("/grantable-roles")
    public Mono<List<String>> grantable(Authentication auth) {
        return Mono.just(MemberCreateService.grantable(roles(auth)).stream().sorted().toList());
    }

    @PreAuthorize("hasAnyRole('MOD','ADMIN','SUPERADMIN')")
    @Operation(summary = "Create a member with a first password (must be changed at first sign-in)",
            operationId = "memberCreate")
    @PostMapping
    public Mono<MemberCreateService.Created> create(
            Authentication auth,
            @RequestHeader(value = MemberCreateStepUpGate.STEP_UP_HEADER, required = false) String token,
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie,
            @Valid @RequestBody CreateRequest body) {
        String actor = subject(auth);
        if (actor == null || actor.isBlank()) {
            return Mono.error(ApiException.unauthorized("no subject on token"));
        }
        String sessionToken = PrincipalSessionToken.of(cookie, authHeader);
        return mfaStepUp.isFresh(sessionToken).flatMap(mfaFresh -> {
            if (!stepUp.isSatisfied(actor, token, mfaFresh)) {
                return Mono.error(StepUpRequiredException.forRetryHeader(MemberCreateStepUpGate.STEP_UP_HEADER,
                        "member creation"));
            }
            Mono<Void> consume = mfaFresh ? mfaStepUp.consume(sessionToken) : Mono.empty();
            return consume.then(Mono.defer(() -> service.create(roles(auth), body.username(), body.email(),
                    body.password(), body.roles())));
        });
    }

    @PreAuthorize("hasAnyRole('MOD','ADMIN','SUPERADMIN')")
    @Operation(summary = "Give a member a role the caller may hand out", operationId = "memberGrantRole")
    @PostMapping("/roles/{role}/{user}")
    public Mono<java.util.Map<String, String>> grantRole(
            Authentication auth, @PathVariable("role") String role, @PathVariable("user") String user,
            @RequestHeader(value = MemberCreateStepUpGate.STEP_UP_HEADER, required = false) String token,
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie) {
        return stepped(auth, token, authHeader, cookie, "role change", () -> service.grant(roles(auth), user, role));
    }

    @PreAuthorize("hasAnyRole('MOD','ADMIN','SUPERADMIN')")
    @Operation(summary = "Take a role from a member (only roles the caller may hand out)", operationId = "memberRevokeRole")
    @DeleteMapping("/roles/{role}/{user}")
    public Mono<java.util.Map<String, String>> revokeRole(
            Authentication auth, @PathVariable("role") String role, @PathVariable("user") String user,
            @RequestHeader(value = MemberCreateStepUpGate.STEP_UP_HEADER, required = false) String token,
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie) {
        return stepped(auth, token, authHeader, cookie, "role change", () -> service.revoke(roles(auth), user, role));
    }

    public record ResetRequest(@Size(max = 128) String password) {}

    @PreAuthorize("hasAnyRole('MOD','ADMIN','SUPERADMIN')")
    @Operation(summary = "Give an existing member a new first password (must be changed at the next sign-in)",
            operationId = "memberResetPassword")
    @PostMapping("/{user}/password")
    public Mono<MemberCreateService.Reset> resetPassword(
            Authentication auth, @PathVariable("user") String user,
            @RequestHeader(value = MemberCreateStepUpGate.STEP_UP_HEADER, required = false) String token,
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie,
            @Valid @RequestBody(required = false) ResetRequest body) {
        String password = body == null ? null : body.password();
        return stepped(auth, token, authHeader, cookie, "password reset",
                () -> service.resetPassword(roles(auth), username(auth), user, password));
    }

    /** The caller's Casdoor login name (the JWT subject is a UUID). */
    private static String username(Authentication auth) {
        if (auth != null && auth.getPrincipal() instanceof Jwt jwt) {
            String n = jwt.getClaimAsString("preferred_username");
            return n == null || n.isBlank() ? jwt.getClaimAsString("name") : n;
        }
        return auth == null ? null : auth.getName();
    }

    private <T> Mono<T> stepped(Authentication auth, String token, String authHeader, String cookie, String what,
                                java.util.function.Supplier<Mono<T>> run) {
        String actor = subject(auth);
        if (actor == null || actor.isBlank()) {
            return Mono.error(ApiException.unauthorized("no subject on token"));
        }
        String sessionToken = PrincipalSessionToken.of(cookie, authHeader);
        return mfaStepUp.isFresh(sessionToken).flatMap(mfaFresh -> {
            if (!stepUp.isSatisfied(actor, token, mfaFresh)) {
                return Mono.error(StepUpRequiredException.forRetryHeader(MemberCreateStepUpGate.STEP_UP_HEADER, what));
            }
            Mono<Void> consume = mfaFresh ? mfaStepUp.consume(sessionToken) : Mono.empty();
            return consume.then(Mono.defer(run));
        });
    }
}

package net.hugmesh.adminbff.discord;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import net.hugmesh.adminbff.account.RegistrationDomainResolver;
import net.hugmesh.adminbff.member.MemberCreateStepUpGate;
import net.hugmesh.adminbff.mfa.PrincipalSessionToken;
import net.hugmesh.adminbff.usage.UsageService;
import net.hugmesh.adminbff.web.StepUpRequiredException;
import net.hugmesh.authcore.casdoor.MfaStepUpService;
import net.hugmesh.authcore.config.SessionCookieWebFilter;
import net.hugmesh.commons.web.ApiException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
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
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Invite chosen people from Discord to the acting admin's domain, each with an account that is ready (ADMIN only).
 * Making accounts asks for the same confirmation as adding a member, once for the whole list. Writing to somebody is
 * a call of its own, for one person.
 */
@RestController
@RequestMapping("/bff/admin/discord-people")
@Validated
public class DiscordPersonInviteController {

    private static final String ID = "[0-9]{1,20}";

    public record PersonChoice(@NotBlank @Pattern(regexp = ID, message = "id must be a Discord id") String id,
                               @Size(max = 31) String username) { }

    public record PrepareRequest(@NotEmpty @Size(max = 25, message = "at most 25 people at a time") List<@Valid PersonChoice> people,
                                 @Size(max = 12) List<@Pattern(regexp = "[A-Z_]{1,30}") String> roles) {
        public PrepareRequest {
            people = people == null ? List.of() : List.copyOf(people);
            roles = roles == null ? List.of() : List.copyOf(roles);
        }
    }

    public record MessageRequest(@NotBlank @Size(max = 1000) String text) { }

    private final DiscordPersonInviteService service;
    private final RegistrationDomainResolver domains;
    private final UsageService usage;
    private final MemberCreateStepUpGate stepUp;
    private final MfaStepUpService mfaStepUp;

    public DiscordPersonInviteController(DiscordPersonInviteService service, RegistrationDomainResolver domains,
                                         UsageService usage, MemberCreateStepUpGate stepUp, MfaStepUpService mfaStepUp) {
        this.service = service;
        this.domains = domains;
        this.usage = usage;
        this.stepUp = stepUp;
        this.mfaStepUp = mfaStepUp;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "People from Discord with a prepared account", operationId = "discordPeopleInvited")
    @GetMapping
    public Mono<List<DiscordPersonInviteRepository.Row>> invited(Authentication auth) {
        return service.invited(domain(auth));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "The people of a Discord server the bot is in", operationId = "discordPeopleOfServer")
    @GetMapping("/servers/{serverId}")
    public Mono<List<DiscordBridgeClient.Person>> people(@PathVariable @Pattern(regexp = ID) String serverId) {
        return service.people(serverId);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "One person by their Discord id", operationId = "discordPeopleFind")
    @GetMapping("/{userId}")
    public Mono<DiscordBridgeClient.Person> person(@PathVariable @Pattern(regexp = ID) String userId) {
        return service.person(userId);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Prepare accounts for chosen Discord people; nobody is told", operationId = "discordPeoplePrepare")
    @PostMapping
    public Mono<List<DiscordPersonInviteService.Result>> prepare(
            Authentication auth,
            @RequestHeader(value = MemberCreateStepUpGate.STEP_UP_HEADER, required = false) String token,
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false) String cookie,
            @Valid @RequestBody PrepareRequest body) {
        String actor = auth.getPrincipal() instanceof Jwt jwt ? jwt.getSubject() : auth.getName();
        if (actor == null || actor.isBlank()) {
            return Mono.error(ApiException.unauthorized("no subject on token"));
        }
        List<DiscordPersonInviteService.Choice> people = body.people().stream()
                .map(p -> new DiscordPersonInviteService.Choice(p.id(), p.username())).toList();
        String session = PrincipalSessionToken.of(cookie, authHeader);
        return mfaStepUp.isFresh(session).flatMap(mfaFresh -> {
            if (!stepUp.isSatisfied(actor, token, mfaFresh)) {
                return Mono.error(StepUpRequiredException.forRetryHeader(MemberCreateStepUpGate.STEP_UP_HEADER, "member creation"));
            }
            Mono<Void> consume = mfaFresh ? mfaStepUp.consume(session) : Mono.empty();
            return consume.then(Mono.defer(() -> service.prepare(domain(auth), roles(auth), auth.getName(), people, body.roles())))
                    .doOnSuccess(r -> record(auth, "admin.discord-person.prepare"));
        });
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Send one invited person the one message they may get", operationId = "discordPeopleMessage")
    @PostMapping("/{userId}/message")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> message(@PathVariable @Pattern(regexp = ID) String userId, @Valid @RequestBody MessageRequest body,
                              Authentication auth) {
        return service.write(domain(auth), userId, body.text()).doOnSuccess(v -> record(auth, "admin.discord-person.message"));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Take an invitation back, with its unused account", operationId = "discordPeopleWithdraw")
    @DeleteMapping("/{userId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> withdraw(@PathVariable @Pattern(regexp = ID) String userId, Authentication auth) {
        return service.withdraw(domain(auth), userId).doOnSuccess(v -> record(auth, "admin.discord-person.withdraw"));
    }

    private static Set<String> roles(Authentication auth) {
        return auth.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                .map(a -> a.replaceFirst("^ROLE_", "")).collect(Collectors.toSet());
    }

    private String domain(Authentication auth) {
        return domains.forActingAdmin(auth).domain();
    }

    private void record(Authentication auth, String action) {
        Mono<?> write = usage.record(auth.getName(), List.of("ADMIN"), action);
        if (write != null) {
            write.subscribe();
        }
    }
}

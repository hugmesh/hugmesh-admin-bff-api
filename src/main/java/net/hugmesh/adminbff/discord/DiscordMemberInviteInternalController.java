package net.hugmesh.adminbff.discord;

import jakarta.validation.constraints.Pattern;
import java.util.Map;
import net.hugmesh.adminbff.account.RegistrationDomainResolver;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * user-bff's question at the end of "sign up with Discord": is this person a member of a server that is open here?
 *
 * <p>Deliberately NOT part of {@code GET /bff/internal/allowlist/{provider}/{handle}}: that read also serves the
 * registration forms, where the person types their Discord name themselves. Discord ids are public, so answering
 * there would let anyone join by typing the id of some member. Ask this only with an id Discord itself returned.
 */
@RestController
@RequestMapping("/bff/internal/discord-members")
@Validated
public class DiscordMemberInviteInternalController {

    private final DiscordServerInviteService service;
    private final RegistrationDomainResolver domains;

    public DiscordMemberInviteInternalController(DiscordServerInviteService service, RegistrationDomainResolver domains) {
        this.service = service;
        this.domains = domains;
    }

    @GetMapping("/{userId}")
    public Mono<Map<String, Boolean>> invited(@PathVariable @Pattern(regexp = "[0-9]{17,20}") String userId,
                                              @RequestParam(required = false) String domain) {
        return service.admits(userId, domains.forInternalCaller(domain)).map(yes -> Map.of("invited", yes));
    }
}

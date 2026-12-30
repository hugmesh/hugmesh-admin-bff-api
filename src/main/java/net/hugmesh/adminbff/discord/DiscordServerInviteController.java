package net.hugmesh.adminbff.discord;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import net.hugmesh.adminbff.account.RegistrationDomainResolver;
import net.hugmesh.adminbff.usage.UsageService;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Invite a whole Discord server to the acting admin's domain. ADMIN only, like inviting one person, and in the
 * same domain an invitation of one person is written for.
 */
@RestController
@RequestMapping("/bff/admin/discord-servers")
@Validated
public class DiscordServerInviteController {

    private static final String ID = "[0-9]{1,20}";

    /** Ids stay text: they are larger than what a JSON number holds safely in a browser. */
    public record AnnounceRequest(@NotBlank @Pattern(regexp = ID, message = "channelId must be a Discord id") String channelId,
                                  @NotBlank @Size(max = 2000) String text) { }

    private final DiscordServerInviteService service;
    private final RegistrationDomainResolver domains;
    private final UsageService usage;

    public DiscordServerInviteController(DiscordServerInviteService service, RegistrationDomainResolver domains,
                                         UsageService usage) {
        this.service = service;
        this.domains = domains;
        this.usage = usage;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Discord servers the bot is in, and which are open", operationId = "discordServersGet")
    @GetMapping
    public Mono<DiscordServerInviteService.View> get(Authentication auth) {
        return service.view(domain(auth));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Let every member of a Discord server join", operationId = "discordServersOpen")
    @PutMapping("/{serverId}")
    public Mono<DiscordServerInviteService.View> open(@PathVariable @Pattern(regexp = ID) String serverId, Authentication auth) {
        return service.open(domain(auth), serverId, auth.getName())
                .doOnSuccess(v -> record(auth, "admin.discord-server.open"));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Stop inviting a Discord server's members", operationId = "discordServersClose")
    @DeleteMapping("/{serverId}")
    public Mono<DiscordServerInviteService.View> close(@PathVariable @Pattern(regexp = ID) String serverId, Authentication auth) {
        return service.close(domain(auth), serverId)
                .doOnSuccess(v -> record(auth, "admin.discord-server.close"));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Post the join message in a Discord channel", operationId = "discordServersAnnounce")
    @PostMapping("/{serverId}/announce")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> announce(@PathVariable @Pattern(regexp = ID) String serverId,
                               @Valid @RequestBody AnnounceRequest body, Authentication auth) {
        return service.announce(domain(auth), serverId, body.channelId(), body.text())
                .doOnSuccess(v -> record(auth, "admin.discord-server.announce"));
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

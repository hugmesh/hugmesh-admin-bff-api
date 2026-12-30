package net.hugmesh.adminbff.federationpolicy;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/** The homeserver sync job's side of the Matrix block rules (ROLE_SERVICE, like all of /bff/internal). */
@RestController
@RequestMapping("/bff/internal/federation-policy/matrix")
public class FederationPolicyInternalController {

    public record Server(String server) {}

    public record Refused(@NotNull @Size(max = 260) String server, @NotNull @Size(max = 300) String reason) {}

    public record Report(@NotNull @Size(max = 10_000) List<@NotNull String> applied,
                         @NotNull @Size(max = 10_000) List<@Valid Refused> refused) {
        public Report {   // a missing list stays null, for @NotNull to refuse; a null inside one is a 400 too
            applied = applied == null ? null : List.copyOf(applied);
            refused = refused == null ? null : List.copyOf(refused);
        }
    }

    private final FederationPolicyService service;

    public FederationPolicyInternalController(FederationPolicyService service) {
        this.service = service;
    }

    /** Same shape as federation-api's instance-blocks answer, so the job reads both alike. */
    @GetMapping
    public Mono<List<Server>> blocked() {
        return service.matrixBlocked().map(all -> all.stream().map(Server::new).toList());
    }

    @PostMapping("/report")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public Mono<Void> report(@Valid @RequestBody Report report) {
        Map<String, String> refused = new LinkedHashMap<>();
        report.refused().forEach(r -> refused.put(r.server(), r.reason()));
        return service.matrixReport(report.applied(), refused);
    }
}

package net.hugmesh.adminbff.control;

import io.swagger.v3.oas.annotations.Operation;
import java.util.List;
import java.util.regex.Pattern;
import net.hugmesh.adminbff.control.ComposeControlModels.ComposeActRequest;
import net.hugmesh.adminbff.control.ComposeControlModels.ComposeActResult;
import net.hugmesh.adminbff.control.ComposeControlModels.ComposeUnits;
import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * The Docker lane's controls on the Node and services tab (hugmesh-generator#1626, phase 3):
 * list the mesh's compose services, and start, stop or restart one.
 *
 * <p>Reading is ADMIN and above, like the rest of the tab. Acting is SUPERADMIN only: a Docker
 * mesh's services are shared by every domain on it, so no one domain's admin may stop them. Each
 * action needs the service's name typed back, and leaves an {@code [compose-control] AUDIT} line
 * naming who did what. The allow-list (three verbs, this project only, no stop on the console's
 * own path) is enforced again by the agent, which is the only holder of the Docker socket.
 */
@RestController
@RequestMapping("/bff/admin/control/compose")
public class ComposeControlController {

    private static final Logger log = LoggerFactory.getLogger(ComposeControlController.class);
    static final List<String> VERBS = ControlLane.COMPOSE_CONTROLS;
    private static final Pattern SERVICE = Pattern.compile("[a-z0-9][a-z0-9_.-]{0,62}");

    private final ComposeAgentClient agent;

    /** {@code agent} is null when this deployment has no control agent (every lane but compose). */
    public ComposeControlController(ComposeControlConfig.Agent agent) {
        this.agent = agent.client();
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "The Docker lane's services and what can be done to each", operationId = "composeControlUnits")
    @GetMapping("/units")
    public Mono<ComposeUnits> units() {
        if (agent == null) {
            return Mono.just(new ComposeUnits("", List.of(), true));
        }
        return agent.units().map(u -> new ComposeUnits(u.project(), u.units(), false));
    }

    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Start, stop or restart one Docker lane service (type its name to confirm)",
            operationId = "composeControlAct")
    @PostMapping("/units/{service}/{verb}")
    public Mono<ComposeActResult> act(@PathVariable String service, @PathVariable String verb,
                                      @RequestBody ComposeActRequest body, Authentication auth) {
        if (!VERBS.contains(verb)) {
            return Mono.error(ApiException.badRequest("verb must be start, stop or restart"));
        }
        if (!SERVICE.matcher(service).matches()) {
            return Mono.error(ApiException.badRequest("not a service name"));
        }
        if (body == null || !service.equals(body.confirm())) {
            return Mono.error(ApiException.badRequest("confirm must equal the service name"));
        }
        if (agent == null) {
            return Mono.error(ApiException.serviceUnavailable(
                    "This mesh has no Docker lane control agent"));
        }
        String actor = auth == null ? "unknown" : auth.getName();
        return agent.act(service, verb)
                .doOnNext(r -> log.info("[compose-control] AUDIT {} service={} containers={} by={}",
                        verb, service, r.containers(), actor))
                .doOnError(e -> log.info("[compose-control] AUDIT refused {} service={} by={} status={}",
                        verb, service, actor, status(e)));
    }

    private static int status(Throwable e) {
        return e instanceof ApiException a ? a.status().value() : 500;
    }
}

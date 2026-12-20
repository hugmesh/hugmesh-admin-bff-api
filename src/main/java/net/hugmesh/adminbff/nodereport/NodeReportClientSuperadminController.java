package net.hugmesh.adminbff.nodereport;

import java.util.Map;

import io.swagger.v3.oas.annotations.Operation;
import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * Create a device's node report client by hand (hugmesh-generator#748), SUPERADMIN only, at
 * {@code POST /bff/superadmin/node-report-clients/{deviceId}}.
 *
 * <p>A device set up from a key stick never reports a cluster build, so the build ingest that
 * creates its Casdoor client never runs for it. This action does the same work from the device's
 * escrowed secret: the Casdoor application {@code node-report-<deviceId>}, its machine account and
 * its {@code ROLE_NODE_REPORT} membership, each only if missing (and the application's secret
 * replaced if the device was re-keyed), so it is safe to repeat. The client is still bound to one
 * node on its first report by the report binding guard. {@link NodeReportClientReconciler} now
 * does this for every synced device on its own; this action is for doing it at once.
 *
 * <p>Gated twice: the {@code /bff/superadmin/**} path rule and {@code @PreAuthorize}. Off unless
 * {@code node-report.provision.enabled} and {@code casdoor.admin.enabled} are both true; when off
 * the action answers 409 and calls nothing. The answer never carries the secret.
 */
@RestController
@RequestMapping("/bff/superadmin/node-report-clients")
public class NodeReportClientSuperadminController {

    private static final Logger log = LoggerFactory.getLogger(NodeReportClientSuperadminController.class);

    private final NodeReportClientProvisioner provisioner;

    public NodeReportClientSuperadminController(NodeReportClientProvisioner provisioner) {
        this.provisioner = provisioner;
    }

    /** Create (or confirm) the device's report client; answers its client id. */
    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Create a device's node report client",
            operationId = "nodeReportClientProvision")
    @PostMapping("/{deviceId}")
    public Mono<ResponseEntity<Map<String, String>>> provision(@PathVariable String deviceId,
                                                               Authentication auth) {
        String actor = auth == null ? "superadmin" : auth.getName();
        return provisioner.provisionDevice(deviceId)
                .doOnSuccess(c -> log.info("[node-report] {} created report client {}", actor, c))
                .map(client -> ResponseEntity.ok(Map.of("clientId", client, "status", "ready")))
                .onErrorMap(NodeReportClientProvisioner.ProvisionRefused.class, NodeReportClientSuperadminController::toApi);
    }

    private static ApiException toApi(NodeReportClientProvisioner.ProvisionRefused e) {
        return switch (e.reason()) {
            case BAD_DEVICE_ID -> ApiException.badRequest(e.getMessage());
            case OFF, NO_SECRET -> ApiException.conflict(e.getMessage());
            case CASDOOR -> ApiException.badGateway(e.getMessage());
        };
    }
}

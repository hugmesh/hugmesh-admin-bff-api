package net.hugmesh.adminbff.control;

import io.swagger.v3.oas.annotations.Operation;
import java.nio.file.Files;
import java.nio.file.Path;
import net.hugmesh.adminbff.argocd.ArgoAdminService;
import net.hugmesh.adminbff.control.ControlLane.Inputs;
import net.hugmesh.adminbff.control.ControlLane.LaneInfo;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * The control tab's first question: which lane is this? Read-only; ADMIN and above, like the
 * Argo CD tab it grows out of.
 */
@RestController
@RequestMapping("/bff/admin/control")
public class ControlLaneController {

    private final String declaredLane;
    private final String declaredRuntime;
    private final ArgoAdminService argo;
    private final boolean composeAgent;

    public ControlLaneController(@Value("${app.control.lane:}") String declaredLane,
                                 @Value("${app.control.runtime:}") String declaredRuntime,
                                 ArgoAdminService argo, ComposeControlConfig.Agent composeAgent) {
        this.declaredLane = declaredLane;
        this.declaredRuntime = declaredRuntime;
        this.argo = argo;
        this.composeAgent = composeAgent.configured();
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Which lane is running, and which controls it supports", operationId = "controlLane")
    @GetMapping("/lane")
    public Mono<LaneInfo> lane() {
        return Mono.fromSupplier(() -> ControlLane.detect(new Inputs(declaredLane, declaredRuntime,
                System.getenv("KUBERNETES_SERVICE_HOST") != null, Files.exists(Path.of("/.dockerenv")),
                argo.available(), composeAgent)));
    }
}

package net.hugmesh.adminbff.tor;

import org.springframework.stereotype.Service;
import net.hugmesh.adminbff.workload.AbstractStepUpGate;
import net.hugmesh.adminbff.workload.WorkloadStepUpService;

/**
 * The step-up gate for {@code PUT /bff/admin/tor/nodes/{fp}/upstream}
 * (hugmesh-admin-bff-api#116, operator decision: add it). That request re-points every onion
 * on the node ({@code HiddenServicePort 443 -> <upstream>}) to any {@code host:port}, so it
 * takes the same posture as Go live and image builds: the SUPERADMIN role AND a fresh
 * re-confirmation (a workload step-up token, or a fresh Casdoor-MFA stamp on the session).
 *
 * <p>The controller reads the token from the {@code X-TorUpstream-StepUp} header. A missing or
 * invalid token is a 403 carrying the step-up signal, so the console can offer the MFA dialog.
 * The mint ({@link WorkloadStepUpService#mint}) is on a SUPERADMIN-only path, and this
 * endpoint is SUPERADMIN-only, so no role is widened.
 */
@Service
public class TorUpstreamStepUpGate extends AbstractStepUpGate {

    /** The header the controller reads the presented step-up token from. */
    public static final String STEP_UP_HEADER = "X-TorUpstream-StepUp";

    public TorUpstreamStepUpGate(WorkloadStepUpService stepUp) {
        super(stepUp);
    }
}

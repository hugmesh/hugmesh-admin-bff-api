package net.hugmesh.adminbff.federationpolicy;

import net.hugmesh.adminbff.workload.AbstractStepUpGate;
import net.hugmesh.adminbff.workload.WorkloadStepUpService;
import org.springframework.stereotype.Service;

/** Step-up for federation policy changes (same A5-unified token as the other admin step-ups). */
@Service
public class FederationPolicyStepUpGate extends AbstractStepUpGate {

    public static final String STEP_UP_HEADER = "X-FederationPolicy-StepUp";

    public FederationPolicyStepUpGate(WorkloadStepUpService stepUp) {
        super(stepUp);
    }
}

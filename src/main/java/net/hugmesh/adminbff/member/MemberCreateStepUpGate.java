package net.hugmesh.adminbff.member;

import net.hugmesh.adminbff.workload.AbstractStepUpGate;
import net.hugmesh.adminbff.workload.WorkloadStepUpService;
import org.springframework.stereotype.Service;

/** Step-up for creating a member account with a password (same A5-unified token as the other admin step-ups). */
@Service
public class MemberCreateStepUpGate extends AbstractStepUpGate {

    public static final String STEP_UP_HEADER = "X-MemberCreate-StepUp";

    public MemberCreateStepUpGate(WorkloadStepUpService stepUp) {
        super(stepUp);
    }
}

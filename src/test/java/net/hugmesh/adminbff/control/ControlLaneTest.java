package net.hugmesh.adminbff.control;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Method;
import java.util.Arrays;
import net.hugmesh.adminbff.control.ControlLane.Inputs;
import net.hugmesh.adminbff.control.ControlLane.LaneInfo;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;

class ControlLaneTest {

    private static LaneInfo detect(String lane, String runtime, boolean k8s, boolean container, boolean argo) {
        return detect(lane, runtime, k8s, container, argo, false);
    }

    private static LaneInfo detect(String lane, String runtime, boolean k8s, boolean container, boolean argo,
                                   boolean composeAgent) {
        return ControlLane.detect(new Inputs(lane, runtime, k8s, container, argo, composeAgent));
    }

    @Test
    void a_declared_lane_wins_over_what_the_host_looks_like() {
        LaneInfo i = detect("compose", "", true, false, true);
        assertThat(i.lane()).isEqualTo("compose");
        assertThat(i.source()).isEqualTo("declared");
        assertThat(i.runtime()).isEqualTo("docker");
        assertThat(i.controls()).as("no control agent configured, so no controls").isEmpty();
    }

    @Test
    void with_nothing_declared_it_is_detected_and_says_so() {
        assertThat(detect("", "", true, true, false).lane()).isEqualTo("cluster");
        assertThat(detect("", "", false, true, false).lane()).isEqualTo("compose");
        assertThat(detect("", "", false, false, false).lane()).isEqualTo("device");
        assertThat(detect(null, null, false, false, false).source()).isEqualTo("detected");
    }

    @Test
    void an_unknown_declared_lane_is_ignored_not_trusted() {
        LaneInfo i = detect("mainframe", "", false, true, false);
        assertThat(i.lane()).isEqualTo("compose");
        assertThat(i.source()).isEqualTo("detected");
    }

    @Test
    void a_cluster_with_argo_offers_the_controls_that_exist_and_without_argo_none() {
        LaneInfo on = detect("cluster", "kind", true, true, true);
        assertThat(on.controller()).isEqualTo("argocd");
        assertThat(on.runtime()).isEqualTo("kind");
        assertThat(on.controls()).containsExactlyElementsOf(ControlLane.CLUSTER_CONTROLS);
        LaneInfo off = detect("cluster", "", true, true, false);
        assertThat(off.controller()).isEqualTo("none");
        assertThat(off.controls()).isEmpty();
    }

    @Test
    void argo_never_makes_a_non_cluster_lane_look_controllable() {
        assertThat(detect("compose", "", false, true, true).controls()).isEmpty();
        assertThat(detect("device", "", false, false, true).controller()).isEqualTo("none");
    }

    @Test
    void the_compose_lane_offers_start_stop_restart_only_with_its_control_agent() {
        LaneInfo on = detect("compose", "docker", false, true, false, true);
        assertThat(on.controls()).containsExactly("start", "stop", "restart");
        assertThat(on.controller()).isEqualTo("control-agent");
        assertThat(detect("compose", "", false, true, false, false).controls()).isEmpty();
        assertThat(detect("compose", "", false, true, false, false).controller()).isEqualTo("none");
    }

    @Test
    void a_control_agent_never_makes_another_lane_offer_docker_controls() {
        assertThat(detect("cluster", "", true, true, false, true).controls()).isEmpty();
        assertThat(detect("device", "", false, false, false, true).controls()).isEmpty();
        assertThat(detect("cluster", "", true, true, true, true).controls())
                .containsExactlyElementsOf(ControlLane.CLUSTER_CONTROLS);
    }

    @Test
    void the_runtime_label_is_short_plain_and_one_line() {
        assertThat(detect("cluster", "  K3S\n<script>", true, true, false).runtime()).isEqualTo("k3sscript");
        assertThat(detect("cluster", "x".repeat(80), true, true, false).runtime()).hasSize(32);
    }

    @Test
    void the_route_is_admin_guarded() {
        Method[] routes = Arrays.stream(ControlLaneController.class.getDeclaredMethods())
                .filter(m -> m.isAnnotationPresent(GetMapping.class)).toArray(Method[]::new);
        assertThat(routes).hasSize(1);
        assertThat(routes[0].getAnnotation(PreAuthorize.class).value()).isEqualTo("hasAnyRole('ADMIN','SUPERADMIN')");
    }
}

package net.hugmesh.adminbff.control;

import java.util.List;
import java.util.Locale;

/**
 * Which deployment lane this admin API is running in, decided in ONE place so the console never
 * guesses from an error (hugmesh-generator#1626).
 *
 * <ul>
 *   <li>{@code cluster}: Kubernetes (kind, k3s or a managed cluster), usually with Argo CD;</li>
 *   <li>{@code compose}: the Docker lane, containers started by compose;</li>
 *   <li>{@code device}: a node image with neither.</li>
 * </ul>
 *
 * A deployment DECLARES its lane ({@code app.control.lane}); only when that is empty or not one of
 * the three is it detected, and the answer says which it was.
 */
public final class ControlLane {

    public static final List<String> LANES = List.of("cluster", "compose", "device");

    /** Every control the console can offer on a lane that has it. */
    public static final List<String> CLUSTER_CONTROLS =
            List.of("sync", "restart", "stop", "start", "scale", "delete-pod", "logs", "resources");

    /** The Docker lane's controls, served by its control agent ({@link ComposeControlController}). */
    public static final List<String> COMPOSE_CONTROLS = List.of("start", "stop", "restart");

    /** What the host tells us. */
    public record Inputs(String declaredLane, String declaredRuntime, boolean kubernetesApi,
                         boolean insideContainer, boolean argoAvailable, boolean composeAgent) {
    }

    /** The answer the console renders. {@code controls} is what is IMPLEMENTED for this lane today. */
    public record LaneInfo(String lane, String source, String runtime, String controller, List<String> controls) {
        public LaneInfo {
            controls = List.copyOf(controls);
        }

        @Override
        public List<String> controls() {
            return List.copyOf(controls);
        }
    }

    private ControlLane() {
    }

    public static LaneInfo detect(Inputs in) {
        String declared = in.declaredLane() == null ? "" : in.declaredLane().trim().toLowerCase(Locale.ROOT);
        boolean wasDeclared = LANES.contains(declared);
        String lane = wasDeclared ? declared : guess(in);
        String runtime = clean(in.declaredRuntime());
        if (runtime.isEmpty()) {
            runtime = switch (lane) {
                case "cluster" -> "kubernetes";
                case "compose" -> "docker";
                default -> "node";
            };
        }
        boolean argo = "cluster".equals(lane) && in.argoAvailable();
        boolean agent = "compose".equals(lane) && in.composeAgent();
        List<String> controls = argo ? CLUSTER_CONTROLS : agent ? COMPOSE_CONTROLS : List.of();
        String controller = argo ? "argocd" : agent ? "control-agent" : "none";
        return new LaneInfo(lane, wasDeclared ? "declared" : "detected", runtime, controller, controls);
    }

    private static String guess(Inputs in) {
        if (in.kubernetesApi()) {
            return "cluster";
        }
        return in.insideContainer() ? "compose" : "device";
    }

    /** A runtime label is shown on a badge, so keep it short, plain and one line. */
    private static String clean(String s) {
        if (s == null) {
            return "";
        }
        String t = s.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._ -]", "");
        return t.length() > 32 ? t.substring(0, 32) : t;
    }
}

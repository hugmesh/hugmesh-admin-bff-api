package net.hugmesh.adminbff.control;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

/**
 * What the Docker lane's control agent (hugmesh-generator tests/stack/control-agent) answers, as
 * the console renders it (hugmesh-generator#1626). Only the fields the agent sends: no environment,
 * mounts or labels ever reach this tier.
 */
public final class ComposeControlModels {

    private ComposeControlModels() {
    }

    /** One container of a compose service. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ComposeContainer(String name, String image, String state, String status, String health,
                                   String startedAt, int restartCount) {
    }

    /**
     * A compose service. {@code kind} is {@code service} (long-running) or {@code job} (one-shot,
     * listed but not controllable); {@code verbs} is what the agent will do for it.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ComposeUnit(String service, String kind, @JsonProperty("protected") boolean protectedService,
                              List<String> verbs, List<ComposeContainer> containers) {
        public ComposeUnit {
            verbs = verbs == null ? List.of() : List.copyOf(verbs);
            containers = containers == null ? List.of() : List.copyOf(containers);
        }

        @Override
        public List<String> verbs() {
            return List.copyOf(verbs);
        }

        @Override
        public List<ComposeContainer> containers() {
            return List.copyOf(containers);
        }
    }

    /** The mesh's services. {@code unavailable} when no agent is configured (not an error). */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ComposeUnits(String project, List<ComposeUnit> units, boolean unavailable) {
        public ComposeUnits {
            units = units == null ? List.of() : List.copyOf(units);
        }

        @Override
        public List<ComposeUnit> units() {
            return List.copyOf(units);
        }
    }

    /** The typed confirmation: the service's name. */
    public record ComposeActRequest(String confirm) {
    }

    /** What was done. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ComposeActResult(String service, String verb, int containers) {
    }
}

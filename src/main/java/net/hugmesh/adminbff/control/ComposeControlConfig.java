package net.hugmesh.adminbff.control;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * The Docker lane's control agent (hugmesh-generator#1626). Wired only when
 * {@code app.control.compose.agent-url} is set, which the generator's compose stack does; on
 * every other lane nothing dials anything and the tab offers no Docker controls.
 */
@Configuration(proxyBeanMethods = false)
public class ComposeControlConfig {

    /** The agent, or {@code client() == null} when none is configured. */
    public record Agent(ComposeAgentClient client) {
        public boolean configured() {
            return client != null;
        }
    }

    @Bean
    Agent composeControlAgent(@Value("${app.control.compose.agent-url:}") String url,
                              @Value("${app.control.compose.token-file:/run/hugmesh-control/token}") String tokenFile) {
        return new Agent(url == null || url.isBlank() ? null : new ComposeAgentClient(url.trim(), tokenFile));
    }
}

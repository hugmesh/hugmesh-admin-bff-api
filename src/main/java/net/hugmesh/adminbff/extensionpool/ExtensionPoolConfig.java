package net.hugmesh.adminbff.extensionpool;

import io.fabric8.kubernetes.client.KubernetesClientBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Which {@link ExtensionPoolEffector} runs. SHIPS DARK: {@code app.extension-pools.enabled}
 * defaults false, so the no-op answers and the console says pools are not enabled. Turn it
 * on (env {@code APP_EXTENSIONPOOLS_ENABLED=true}) once admin-bff's service account is
 * bound to the generator's {@code hugmesh-extension-pools} ClusterRole.
 */
@Configuration(proxyBeanMethods = false)
public class ExtensionPoolConfig {

    private static final Logger log = LoggerFactory.getLogger(ExtensionPoolConfig.class);
    static final String ENABLED = "app.extension-pools.enabled";

    @Bean
    @ConditionalOnProperty(name = ENABLED, havingValue = "false", matchIfMissing = true)
    @ConditionalOnMissingBean
    ExtensionPoolEffector noopExtensionPoolEffector() {
        return new NoopExtensionPoolEffector();
    }

    @Bean
    @ConditionalOnProperty(name = ENABLED, havingValue = "true")
    ExtensionPoolEffector fabric8ExtensionPoolEffector() {
        log.info("[extension-pools] ENABLED: node pool labels are changed through the Kubernetes API");
        return new Fabric8ExtensionPoolEffector(() -> new KubernetesClientBuilder().build());
    }
}

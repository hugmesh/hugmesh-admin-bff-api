package net.hugmesh.adminbff.argocd;

import io.fabric8.kubernetes.client.KubernetesClientBuilder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * The Argo tab's backend. {@code app.argocd.admin.enabled} (default false) wires the fabric8-backed
 * service; otherwise the controller answers {@code unavailable} / 503 and nothing dials a cluster.
 */
@Configuration(proxyBeanMethods = false)
public class ArgoAdminConfig {
    @Bean
    ArgoAdminService argoAdminService(@Value("${app.argocd.admin.enabled:false}") boolean enabled,
                                      @Value("${app.argocd.admin.namespace:devops}") String namespace) {
        return new ArgoAdminService(enabled ? () -> new KubernetesClientBuilder().build() : null, namespace);
    }
}

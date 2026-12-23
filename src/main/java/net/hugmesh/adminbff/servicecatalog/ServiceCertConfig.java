package net.hugmesh.adminbff.servicecatalog;

import net.hugmesh.adminbff.config.OutboundMtlsClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the App-Store certificate leg (service-catalog-ui#3, second slice). One flag,
 * {@code app.appstore.certs.enabled} (default false): false creates no {@link ServiceCertIssuer}
 * and the effector keeps a profile's {@code certs} recorded only; true builds the Vault role
 * client on the outbound cluster-CA-trusting connector, as the ArgoCD and domain-CA clients
 * are. A blank token, address or mount fails the context instead.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties({ServiceCertProperties.class, OutboundMtlsClient.class})
public class ServiceCertConfig {

    static final String ENABLED = "app.appstore.certs.enabled";

    @Bean
    @ConditionalOnProperty(name = ENABLED, havingValue = "true")
    ServiceCertIssuer serviceCertIssuer(ServiceCertProperties props, OutboundMtlsClient mtls) {
        requireConfigured(props);
        return new ServiceCertIssuer(props, new VaultCertRoleWriter(props.getVaultAddr().trim(),
                props.getVaultToken().trim(), props.getTimeoutMs(), mtls.httpClient()));
    }

    /** The enabled path's boot gate. Never echoes the token value. */
    static void requireConfigured(ServiceCertProperties props) {
        if (blank(props.getVaultAddr())) {
            throw new IllegalStateException("[appstore-certs] " + ENABLED
                    + "=true but app.appstore.certs.vault-addr is empty");
        }
        if (blank(props.getVaultToken())) {
            throw new IllegalStateException("[appstore-certs] " + ENABLED + "=true but no Vault token"
                    + " is configured (app.appstore.certs.vault-token / APPSTORE_CERTS_VAULT_TOKEN)");
        }
        if (blank(props.getPkiMount()) || blank(props.getTemplateRepoUrl()) || blank(props.getTemplatePath())) {
            throw new IllegalStateException("[appstore-certs] " + ENABLED + "=true but the PKI mount"
                    + " or the certificate template location is empty");
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}

package net.hugmesh.adminbff.federationpolicy;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * Adapters for the admin federation console. Akkoma reuses the {@code homeserver.admin.*} settings
 * (URL and the admin bearer from the {@code akkoma-admin} secret, as an env var read at start
 * and, on a cluster, as a mounted file read on every call); with no token the adapter reports
 * itself unconfigured, and which link is missing, rather than pretending.
 */
@Configuration(proxyBeanMethods = false)
public class FederationPolicyConfig {

    @Bean
    FederationAdapter akkomaFederationAdapter(
            WebClient.Builder builder,
            @Value("${homeserver.admin.akkoma-url:http://akkoma.hugmesh-backend.svc.cluster.local:4000}") String url,
            @Value("${homeserver.admin.akkoma-token:}") String token,
            @Value("${homeserver.admin.akkoma-token-file:}") String tokenFile) {
        return new AkkomaFederationAdapter(builder.clone().baseUrl(url).build(), new AkkomaAdminToken(token, tokenFile));
    }

    @Bean
    FederationAdapter matrixFederationAdapter() {
        return new MatrixPendingFederationAdapter();
    }
}

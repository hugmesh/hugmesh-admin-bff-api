package net.hugmesh.adminbff.federationpolicy;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * Adapters for the admin federation console. Akkoma reuses the {@code homeserver.admin.*} settings
 * (URL and the admin bearer from the {@code akkoma-admin} secret); with no token the adapter reports
 * itself unconfigured and the console says so rather than pretending.
 */
@Configuration(proxyBeanMethods = false)
public class FederationPolicyConfig {

    @Bean
    FederationAdapter akkomaFederationAdapter(
            WebClient.Builder builder,
            @Value("${homeserver.admin.akkoma-url:http://akkoma.hugmesh-backend.svc.cluster.local:4000}") String url,
            @Value("${homeserver.admin.akkoma-token:}") String token) {
        WebClient.Builder b = builder.clone().baseUrl(url);
        boolean configured = token != null && !token.isBlank();
        if (configured) {
            b.defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token.trim());
        }
        return new AkkomaFederationAdapter(b.build(), configured);
    }

    @Bean
    FederationAdapter matrixFederationAdapter() {
        return new MatrixPendingFederationAdapter();
    }
}

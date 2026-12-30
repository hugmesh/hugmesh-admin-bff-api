package net.hugmesh.adminbff.wikioffline;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.web.reactive.function.client.WebClient;
import net.hugmesh.adminbff.config.OutboundMtlsClient;

import java.time.Duration;

/**
 * Wires {@link WikiOfflineClient}, the admin console's leg to wiki-bff's offline wiki
 * controls (hugmesh-generator#1607).
 *
 * <p>wiki-bff runs {@code client-auth=need}, so the client is built on
 * {@link OutboundMtlsClient#httpClient()}: it presents this BFF's PKI identity and trusts only
 * the cluster CA once {@code HUGMESH_MTLS_CLIENT_ENABLED=true} (the in-cluster deployment).
 * {@code app.wiki-offline.enabled} (default false) is set by the generator where the wiki is
 * deployed; off, the console is told the wiki is not installed.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(OutboundMtlsClient.class)
public class WikiOfflineAdminConfig {

    @Bean
    WikiOfflineClient wikiOfflineClient(
            WebClient.Builder builder,
            @Value("${app.wiki-offline.base-url:https://hugmesh-wiki-bff-api.hugmesh-backend.svc.cluster.local:8080}")
            String baseUrl,
            @Value("${app.wiki-offline.enabled:false}") boolean enabled,
            @Value("${app.wiki-offline.timeout-ms:10000}") long timeoutMs,
            OutboundMtlsClient mtls) {
        WebClient http = builder.clone()
                .baseUrl(baseUrl)
                .clientConnector(new ReactorClientHttpConnector(mtls.httpClient()))
                .build();
        return new WikiOfflineClient(http, enabled, Duration.ofMillis(timeoutMs));
    }
}

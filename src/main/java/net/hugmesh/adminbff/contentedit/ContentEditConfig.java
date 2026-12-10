package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.nio.file.Path;

/**
 * Wires the {@link RepoWriter} behind the web editors for public pages and app settings.
 * {@code app.contentedit.mode}: {@code none} (DEFAULT: ships dark, writes say so),
 * {@code pull-request} (GitHub; the token comes from a Kubernetes secret via the environment,
 * never from git) or {@code local-folder} (the Docker lane's by-Host folder).
 *
 * <p>Transport note: the GitHub API is a public service, so its client is NOT the cluster-CA-only
 * mTLS client the in-cluster calls use; a deployment that enables {@code pull-request} must allow
 * that one egress (the netpol egress allowlist).
 */
@Configuration(proxyBeanMethods = false)
public class ContentEditConfig {

    @Bean
    @ConditionalOnProperty(name = "app.contentedit.mode", havingValue = "none", matchIfMissing = true)
    RepoWriter noopRepoWriter() {
        return new NoopRepoWriter();
    }

    @Bean
    @ConditionalOnProperty(name = "app.contentedit.mode", havingValue = "pull-request")
    RepoWriter gitHubPrWriter(
            @Value("${app.contentedit.github.base-url:https://api.github.com}") String baseUrl,
            @Value("${app.contentedit.github.token:}") String token, ObjectMapper mapper) {
        if (token == null || token.isBlank()) {
            throw new IllegalStateException(
                    "app.contentedit.mode=pull-request needs app.contentedit.github.token (a repo-scoped token from a secret)");
        }
        return new GitHubPrWriter(GitHubPrWriter.client(baseUrl, token), mapper);
    }

    @Bean
    @ConditionalOnProperty(name = "app.contentedit.mode", havingValue = "local-folder")
    RepoWriter localFolderWriter(@Value("${app.contentedit.local-root:}") String root) {
        if (root == null || root.isBlank()) {
            throw new IllegalStateException("app.contentedit.mode=local-folder needs app.contentedit.local-root");
        }
        return new LocalFolderWriter(Path.of(root));
    }

    @Bean
    AppAttributeCatalog appAttributeCatalog(ObjectMapper mapper) {
        return AppAttributeCatalog.load(mapper);
    }
}

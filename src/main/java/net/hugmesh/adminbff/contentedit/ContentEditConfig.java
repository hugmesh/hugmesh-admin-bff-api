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
 * {@code pull-request} (GitHub; the token comes from a Kubernetes secret via the environment, or
 * from the file named by {@code app.contentedit.github.token-file}, never from git) or
 * {@code local-folder} (the Docker lane's by-Host folder). {@code ContentEditCheck} says whether
 * the token can reach both repositories (generator #1609).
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

    /**
     * The GitHub client and where its token came from (generator #1609): the
     * {@code app.contentedit.github.token} value (the cluster Secret) or the file named by
     * {@code app.contentedit.github.token-file} (the Docker lane's compose secret). Defined in
     * every mode so the token check can always say what is set; no request is ever sent outside
     * {@code pull-request} mode.
     */
    @Bean
    GitHubContentAccess gitHubContentAccess(
            @Value("${app.contentedit.github.base-url:https://api.github.com}") String baseUrl,
            @Value("${app.contentedit.github.token:}") String token,
            @Value("${app.contentedit.github.token-file:}") String tokenFile) {
        return new GitHubContentAccess(baseUrl, GitHubToken.resolve(token, tokenFile));
    }

    /**
     * {@code pull-request} mode. With no usable token the admin service still starts: a build can
     * turn the editors on before the operator has put the token in place, and every edit then
     * says what is missing (it used to refuse to start, which took the whole admin console down).
     * Either writer sits behind the Disconnect switch ({@link DisconnectableRepoWriter}).
     */
    @Bean
    @ConditionalOnProperty(name = "app.contentedit.mode", havingValue = "pull-request")
    RepoWriter gitHubPrWriter(GitHubContentAccess access, ContentEditConnection connection, ObjectMapper mapper) {
        RepoWriter w = access.client().<RepoWriter>map(c -> new GitHubPrWriter(c, mapper))
                .orElseGet(() -> new MissingTokenRepoWriter(access.tokenProblem()));
        return new DisconnectableRepoWriter(w, connection);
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

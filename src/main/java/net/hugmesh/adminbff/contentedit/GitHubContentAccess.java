package net.hugmesh.adminbff.contentedit;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.Optional;

/**
 * The page editors' one GitHub client and where its token came from (generator #1609). Built
 * once from the configuration; the writer and the token check share it, so they always use the
 * same token. {@link #client()} is empty when there is no usable token.
 */
@SuppressFBWarnings(value = {"EI_EXPOSE_REP", "EI_EXPOSE_REP2"},
        justification = "The WebClient is a shared, thread-safe, immutable collaborator; a defensive copy of it is meaningless.")
public final class GitHubContentAccess {

    private final GitHubToken.Source token;
    private final WebClient client;

    public GitHubContentAccess(String baseUrl, GitHubToken.Source token) {
        this.token = token;
        this.client = token.present() ? GitHubPrWriter.client(baseUrl, token.token()) : null;
    }

    /** For tests: a prepared client (a stub host) with a present token. */
    GitHubContentAccess(WebClient client) {
        this.token = new GitHubToken.Source("test", GitHubToken.Origin.SECRET, "");
        this.client = client;
    }

    /** Where the token came from, and why a named file could not be used. Never the value. */
    public GitHubToken.Origin origin() {
        return token.origin();
    }

    public boolean tokenPresent() {
        return client != null;
    }

    public String tokenProblem() {
        return token.problem();
    }

    public Optional<WebClient> client() {
        return Optional.ofNullable(client);
    }
}

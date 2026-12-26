package net.hugmesh.adminbff.contentedit;

import net.hugmesh.commons.web.ApiException;
import reactor.core.publisher.Mono;

import java.util.Collection;
import java.util.Map;
import java.util.Optional;

/**
 * {@code app.contentedit.mode=pull-request} with no usable token (generator #1609). A build can
 * turn the editors on before the operator has put the token in place, so this is a normal state
 * of a new mesh, not a reason for the admin service to refuse to start. Every read and write says
 * what is missing; the token check endpoint says the same.
 */
public class MissingTokenRepoWriter implements RepoWriter {

    private final String why;

    public MissingTokenRepoWriter(String problem) {
        String p = problem == null ? "" : problem.strip();
        this.why = "The page editors are set to open pull requests on GitHub, but no access token is set"
                + (p.isEmpty() ? "" : " (" + p + ")") + ". Put a fine-grained token in the "
                + "admin-bff-contentedit-token secret under the key token, or point "
                + "app.contentedit.github.token-file at a file that holds it.";
    }

    @Override
    public String mode() {
        return "pull-request";
    }

    String why() {
        return why;
    }

    @Override
    public Mono<Optional<String>> read(Location where, String logicalPath) {
        return Mono.error(ApiException.conflict(why));
    }

    @Override
    public Mono<Result> propose(Location where, Map<String, String> files, Collection<String> deletes,
                                String title, String body) {
        return Mono.error(ApiException.conflict(why));
    }
}

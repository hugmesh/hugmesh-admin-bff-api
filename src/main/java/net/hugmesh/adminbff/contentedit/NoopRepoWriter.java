package net.hugmesh.adminbff.contentedit;

import net.hugmesh.commons.web.ApiException;
import reactor.core.publisher.Mono;

import java.util.Collection;
import java.util.Map;
import java.util.Optional;

/** The ships-dark default: no writer is configured, so reads are empty and writes say so. */
public class NoopRepoWriter implements RepoWriter {

    @Override
    public String mode() {
        return "none";
    }

    @Override
    public Mono<Optional<String>> read(Location where, String logicalPath) {
        return Mono.just(Optional.empty());
    }

    @Override
    public Mono<Result> propose(Location where, Map<String, String> files, Collection<String> deletes,
                                String title, String body) {
        return Mono.error(ApiException.conflict(
                "Editing from the web is not set up on this deployment: no repository writer is "
                        + "configured (set app.contentedit.mode and its credential)."));
    }
}

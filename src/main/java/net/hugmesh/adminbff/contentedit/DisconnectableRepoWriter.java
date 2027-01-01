package net.hugmesh.adminbff.contentedit;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import net.hugmesh.commons.web.ApiException;
import reactor.core.publisher.Mono;

import java.util.Collection;
import java.util.Map;
import java.util.Optional;

/**
 * The {@code pull-request} writer behind the Disconnect switch (generator #1609). While GitHub
 * is disconnected, a read or a proposal is answered 409 with the reason and never reaches
 * GitHub; otherwise it goes to the wrapped writer unchanged.
 */
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Constructor injection of shared collaborators this class never mutates.")
public class DisconnectableRepoWriter implements RepoWriter {

    private final RepoWriter delegate;
    private final ContentEditConnection connection;

    public DisconnectableRepoWriter(RepoWriter delegate, ContentEditConnection connection) {
        this.delegate = delegate;
        this.connection = connection;
    }

    RepoWriter delegate() {
        return delegate;
    }

    @Override
    public String mode() {
        return delegate.mode();
    }

    @Override
    public Mono<Optional<String>> read(Location where, String logicalPath) {
        return connection.state().flatMap(s -> s.disconnected()
                ? Mono.<Optional<String>>error(ApiException.conflict(ContentEditConnection.why(s)))
                : delegate.read(where, logicalPath));
    }

    @Override
    public Mono<Result> propose(Location where, Map<String, String> files, Collection<String> deletes,
                                String title, String body) {
        return connection.state().flatMap(s -> s.disconnected()
                ? Mono.<Result>error(ApiException.conflict(ContentEditConnection.why(s)))
                : delegate.propose(where, files, deletes, title, body));
    }
}

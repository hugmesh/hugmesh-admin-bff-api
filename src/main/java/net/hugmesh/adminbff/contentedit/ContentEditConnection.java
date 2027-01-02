package net.hugmesh.adminbff.contentedit;

import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The page editors' Disconnect switch (generator #1609, "disconnect"). While it is on, the
 * editors send nothing to GitHub: every read and proposal says GitHub is disconnected, the token
 * check and the proposed-changes list make no request. The token itself is left where it is (the
 * cluster secret or the Docker lane's token file); Reconnect turns the editors back on without
 * putting a token in again. The switch is kept in the config store, so a restart keeps it.
 *
 * <p>When the store cannot be read, the last state this instance saw is used, so a brief store
 * outage never silently turns a disconnected deployment back on.
 */
@Service
public class ContentEditConnection {

    /** Whether GitHub is disconnected, and who last changed that and when (null when never). */
    public record State(boolean disconnected, String by, Instant at) {

        static final State CONNECTED = new State(false, null, null);

        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("disconnected", disconnected);
            m.put("by", by);
            m.put("at", at == null ? null : at.toString());
            return m;
        }
    }

    private final ContentEditConnectionStore store;
    private final AtomicReference<State> last = new AtomicReference<>(State.CONNECTED);

    public ContentEditConnection(ContentEditConnectionStore store) {
        this.store = store;
    }

    /** The current state, read from the store. */
    public Mono<State> state() {
        return store.load()
                .map(o -> o.orElse(State.CONNECTED))
                .doOnNext(last::set)
                .onErrorResume(e -> Mono.just(last.get()));
    }

    /** Stop the editors from using GitHub. {@code by} is the admin who pressed Disconnect. */
    public Mono<State> disconnect(String by) {
        return set(true, by);
    }

    /** Let the editors use GitHub again. */
    public Mono<State> reconnect(String by) {
        return set(false, by);
    }

    private Mono<State> set(boolean disconnected, String by) {
        State s = new State(disconnected, by == null || by.isBlank() ? "admin" : by, Instant.now());
        return store.save(s).thenReturn(s).doOnNext(last::set);
    }

    /** What an admin sees when an editor is used while GitHub is disconnected. */
    static String why(State s) {
        return "GitHub is disconnected on this deployment" + (s.by() == null ? "" : " (by " + s.by() + ")")
                + ", so the editors send nothing to GitHub. A superadmin can press Reconnect on the GitHub "
                + "connection page of the admin console.";
    }
}

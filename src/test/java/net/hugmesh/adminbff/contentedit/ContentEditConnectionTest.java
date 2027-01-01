package net.hugmesh.adminbff.contentedit;

import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The Disconnect switch (generator #1609) and the writer behind it. */
class ContentEditConnectionTest {

    private final MemoryConnectionStore store = new MemoryConnectionStore();
    private final ContentEditConnection connection = new ContentEditConnection(store);
    private final AtomicInteger reached = new AtomicInteger();

    /** A writer that only counts how often it is reached. */
    private final RepoWriter github = new RepoWriter() {
        @Override
        public String mode() {
            return "pull-request";
        }

        @Override
        public Mono<Optional<String>> read(Location where, String logicalPath) {
            reached.incrementAndGet();
            return Mono.just(Optional.of("text"));
        }

        @Override
        public Mono<Result> propose(Location where, Map<String, String> files, Collection<String> deletes,
                                    String title, String body) {
            reached.incrementAndGet();
            return Mono.just(new Result("pull-request", "https://github.com/o/a/pull/1"));
        }
    };

    private final RepoWriter.Location at = new RepoWriter.Location("o/a", "src/", "");

    @Test
    void connectedUntilSomeonePressesDisconnect() {
        ContentEditConnection.State s = connection.state().block();
        assertThat(s.disconnected()).isFalse();
        assertThat(s.by()).isNull();
    }

    @Test
    void disconnectIsKeptAndSaysWhoAndWhen() {
        connection.disconnect("root").block();
        ContentEditConnection.State s = new ContentEditConnection(store).state().block();
        assertThat(s.disconnected()).isTrue();
        assertThat(s.by()).isEqualTo("root");
        assertThat(s.at()).isNotNull();
        assertThat(s.toMap()).containsEntry("disconnected", true).containsKey("at");
        connection.reconnect(" ").block();
        assertThat(connection.state().block()).satisfies(x -> {
            assertThat(x.disconnected()).isFalse();
            assertThat(x.by()).isEqualTo("admin");
        });
    }

    @Test
    void whenTheStoreCannotBeReadTheLastSeenStateHolds() {
        connection.disconnect("root").block();
        connection.state().block();
        store.failing = true;
        assertThat(connection.state().block().disconnected()).isTrue();
        assertThatThrownBy(() -> connection.reconnect("root").block()).isInstanceOf(IllegalStateException.class);
        assertThat(connection.state().block().disconnected()).isTrue();
    }

    @Test
    void whileDisconnectedTheWriterNeverReachesGithub() {
        DisconnectableRepoWriter w = new DisconnectableRepoWriter(github, connection);
        assertThat(w.mode()).isEqualTo("pull-request");
        assertThat(w.read(at, "x").block()).contains("text");
        connection.disconnect("root").block();
        assertThatThrownBy(() -> w.read(at, "x").block()).isInstanceOfSatisfying(ApiException.class,
                e -> assertThat(e.status().value()).isEqualTo(409)).hasMessageContainingAll("disconnected", "Reconnect");
        assertThatThrownBy(() -> w.propose(at, Map.of("a", "b"), List.of(), "t", "b").block())
                .isInstanceOf(ApiException.class);
        assertThat(reached).hasValue(1);
        connection.reconnect("root").block();
        assertThat(w.propose(at, Map.of("a", "b"), List.of(), "t", "b").block().reference()).endsWith("/pull/1");
        assertThat(reached).hasValue(2);
    }
}

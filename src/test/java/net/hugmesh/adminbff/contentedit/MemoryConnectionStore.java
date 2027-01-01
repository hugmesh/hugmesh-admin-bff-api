package net.hugmesh.adminbff.contentedit;

import reactor.core.publisher.Mono;

import java.util.Optional;

/** The Disconnect switch's store in memory, for tests that need no database. */
class MemoryConnectionStore extends ContentEditConnectionStore {

    private ContentEditConnection.State saved;
    boolean failing;

    MemoryConnectionStore() {
        super(null);
    }

    @Override
    public Mono<Optional<ContentEditConnection.State>> load() {
        return failing ? Mono.error(new IllegalStateException("store down")) : Mono.just(Optional.ofNullable(saved));
    }

    @Override
    public Mono<Void> save(ContentEditConnection.State s) {
        if (failing) {
            return Mono.error(new IllegalStateException("store down"));
        }
        saved = s;
        return Mono.empty();
    }
}

package net.hugmesh.adminbff.federationpolicy;

import reactor.core.publisher.Mono;

import java.util.List;

/**
 * tuwunel (Matrix) allows/forbids remote servers through STATIC config
 * ({@code forbidden_remote_server_names} / {@code allowed_remote_server_names}); there is no runtime
 * verb and the homeserver must restart to read a change. So this adapter never claims a rule is
 * live: every change is stored by the service as {@code pending} and the console shows it as such
 * until an operator applies it (config render plus a short, explicit homeserver restart). That
 * apply step is NOT automated yet.
 */
public class MatrixPendingFederationAdapter implements FederationAdapter {

    static final String WHY = "Matrix server lists are static homeserver config: stored as pending until "
            + "the homeserver config is re-rendered and the homeserver restarted (not automated yet).";

    @Override public FedService service() { return FedService.MATRIX; }

    @Override public boolean configured() { return true; }

    @Override public Mono<List<String>> peers() { return Mono.just(List.of()); }

    @Override public Mono<List<Live>> live() { return Mono.just(List.of()); }

    @Override public Mono<Outcome> apply(String kind, String domain, boolean add) {
        return Mono.just(Outcome.pending(WHY));
    }
}

package net.hugmesh.adminbff.federationpolicy;

import reactor.core.publisher.Mono;

import java.util.List;

/**
 * tuwunel (Matrix) refuses remote servers through static config, read at start; there is no runtime verb. So a change
 * is stored as {@code pending}. On Kubernetes the CronJob tuwunel-instance-block-sync (hugmesh-generator) reads the
 * blocks from {@link FederationPolicyInternalController}, writes them next to the moderators' approved blocks,
 * restarts the homeserver when the list changed, and reports back; only that report makes a rule {@code applied}.
 */
public class MatrixPendingFederationAdapter implements FederationAdapter {

    static final String FORBID = "forbid";
    static final String WHY = "Waiting for the chat server. A Kubernetes mesh applies this within about ten minutes, "
            + "with a short chat restart; a Docker mesh within about two minutes.";
    static final String NO_PORT = "Write the server name without a port.";

    @Override public FedService service() { return FedService.MATRIX; }

    @Override public boolean configured() { return true; }

    @Override public Mono<List<String>> peers() { return Mono.just(List.of()); }

    /** Not readable here: an error (not an empty list) keeps the stored status, which the sync job maintains. */
    @Override public Mono<List<Live>> live() {
        return Mono.error(new UnsupportedOperationException("tuwunel has no API that lists its blocked servers"));
    }

    @Override public Mono<Outcome> apply(String kind, String domain, boolean add) {
        return Mono.just(add && domain.contains(":") ? Outcome.failed(NO_PORT) : Outcome.pending(WHY));
    }
}

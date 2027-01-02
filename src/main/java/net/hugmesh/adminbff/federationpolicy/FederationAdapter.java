package net.hugmesh.adminbff.federationpolicy;

import reactor.core.publisher.Mono;

import java.util.List;

/** One service's side of the federation console: what is live now, and how to change it. */
public interface FederationAdapter {

    FedService service();

    String CREDENTIAL_SET = "set";
    /** A credential is set but the service refused it on the last admin call (revoked or expired). */
    String CREDENTIAL_REJECTED = "rejected";
    /** Nothing hands admin-bff a credential: not set, and the Secret it comes from is not mounted. */
    String CREDENTIAL_NOT_MOUNTED = "not-mounted";
    /** The Secret is mounted but holds no credential yet (not minted into Vault, or not synced). */
    String CREDENTIAL_NOT_DELIVERED = "not-delivered";
    String CREDENTIAL_MISSING = "missing";

    /** False when this deployment has no admin credential for the service (the console says so). */
    boolean configured();

    /**
     * Where the admin credential stands: {@link #CREDENTIAL_SET}, {@link #CREDENTIAL_REJECTED},
     * {@link #CREDENTIAL_NOT_MOUNTED}, {@link #CREDENTIAL_NOT_DELIVERED}, or
     * {@link #CREDENTIAL_MISSING} when the adapter cannot tell which link is missing.
     */
    default String credential() {
        return configured() ? CREDENTIAL_SET : CREDENTIAL_MISSING;
    }

    /** Servers this service currently federates with (empty when it cannot tell). */
    Mono<List<String>> peers();

    /** Rules that are LIVE on the service right now: (kind, domain) pairs. */
    Mono<List<Live>> live();

    /** Make (kind, domain) live. Never throws for a backend refusal: returns the outcome. */
    Mono<Outcome> apply(String kind, String domain, boolean add);

    /** As {@link #apply(String, String, boolean)}, with the admin's reason (may be blank) for services that keep one. */
    default Mono<Outcome> apply(String kind, String domain, String reason, boolean add) {
        return apply(kind, domain, add);
    }

    /** Relays this service follows (Akkoma only). */
    default Mono<List<String>> relays() { return Mono.just(List.of()); }

    default Mono<Outcome> relay(String url, boolean add) {
        return Mono.just(Outcome.failed("relays are not a concept for " + service().id()));
    }

    /** True when the policy engine that enforces the rules is switched on (else rules do nothing). */
    default Mono<Boolean> enforcing() { return Mono.just(true); }

    /** Switch the policy engine that enforces the rules on or off (keeping every other policy). */
    default Mono<Outcome> setEnforcing(boolean on) {
        return Mono.just(Outcome.failed("not applicable for " + service().id()));
    }

    record Live(String kind, String domain) {}

    /** applied = live now; pending = stored, goes live later; failed = the backend refused. */
    record Outcome(String status, String detail) {
        public static Outcome applied() { return new Outcome("applied", null); }
        public static Outcome pending(String why) { return new Outcome("pending", why); }
        public static Outcome failed(String why) { return new Outcome("failed", why); }
        public boolean isApplied() { return "applied".equals(status); }
    }
}

package net.hugmesh.adminbff.federationpolicy;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;

/** Desired rules plus the append-only audit trail (changeset 430). */
public interface FederationPolicyStore {

    record Rule(String service, String domain, String kind, String reason, String status,
                String lastError, String createdBy, Instant createdAt, Instant updatedAt) {}

    record Audit(String id, Instant at, String actor, String service, String action, String domain,
                 String kind, String outcome, String detail) {}

    Flux<Rule> rules(String service);

    Mono<Void> upsert(Rule rule);

    /** Change only the status of a rule that still exists (a rule removed meanwhile stays removed). */
    Mono<Void> setStatus(String service, String domain, String kind, String status, String detail);

    Mono<Void> delete(String service, String domain, String kind);

    Mono<Void> audit(Audit entry);

    Flux<Audit> recentAudit(int limit);
}

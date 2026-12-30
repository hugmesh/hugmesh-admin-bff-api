package net.hugmesh.adminbff.federationpolicy;

import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;

@Repository
public class R2dbcFederationPolicyStore implements FederationPolicyStore {

    private final DatabaseClient db;

    public R2dbcFederationPolicyStore(DatabaseClient db) {
        this.db = db;
    }

    private static Instant ts(Object o) {
        return o instanceof OffsetDateTime odt ? odt.toInstant() : o instanceof Instant i ? i : null;
    }

    private static OffsetDateTime odt(Instant i) {
        return i.atOffset(ZoneOffset.UTC);
    }

    @Override
    public Flux<Rule> rules(String service) {
        return db.sql("SELECT service, domain, kind, reason, status, last_error, created_by, created_at, updated_at "
                        + "FROM federation_policy_rule WHERE service = :s ORDER BY domain, kind")
                .bind("s", service)
                .map((r, m) -> new Rule(r.get("service", String.class), r.get("domain", String.class),
                        r.get("kind", String.class), r.get("reason", String.class), r.get("status", String.class),
                        r.get("last_error", String.class), r.get("created_by", String.class),
                        ts(r.get("created_at", OffsetDateTime.class)), ts(r.get("updated_at", OffsetDateTime.class))))
                .all();
    }

    @Override
    public Mono<Void> upsert(Rule x) {
        return delete(x.service(), x.domain(), x.kind()).then(
                db.sql("INSERT INTO federation_policy_rule (service, domain, kind, reason, status, last_error, "
                                + "created_by, created_at, updated_at) VALUES (:s,:d,:k,:r,:st,:e,:by,:c,:u)")
                        .bind("s", x.service()).bind("d", x.domain()).bind("k", x.kind())
                        .bind("st", x.status()).bind("by", x.createdBy())
                        .bind("c", odt(x.createdAt())).bind("u", odt(x.updatedAt()))
                        .bind("r", x.reason() == null ? "" : x.reason())
                        .bind("e", x.lastError() == null ? "" : x.lastError())
                        .then());
    }

    @Override
    public Mono<Void> setStatus(String service, String domain, String kind, String status, String detail) {
        return db.sql("UPDATE federation_policy_rule SET status=:st, last_error=:e "
                        + "WHERE service=:s AND domain=:d AND kind=:k")
                .bind("st", status).bind("e", detail == null ? "" : detail)
                .bind("s", service).bind("d", domain).bind("k", kind).then();
    }

    @Override
    public Mono<Void> delete(String service, String domain, String kind) {
        return db.sql("DELETE FROM federation_policy_rule WHERE service=:s AND domain=:d AND kind=:k")
                .bind("s", service).bind("d", domain).bind("k", kind).then();
    }

    @Override
    public Mono<Void> audit(Audit a) {
        return db.sql("INSERT INTO federation_policy_audit (id, at, actor, service, action, domain, kind, outcome, detail) "
                        + "VALUES (:id,:at,:actor,:s,:a,:d,:k,:o,:det)")
                .bind("id", a.id()).bind("at", odt(a.at())).bind("actor", a.actor()).bind("s", a.service())
                .bind("a", a.action()).bind("d", a.domain() == null ? "" : a.domain())
                .bind("k", a.kind() == null ? "" : a.kind()).bind("o", a.outcome())
                .bind("det", a.detail() == null ? "" : a.detail())
                .then();
    }

    @Override
    public Flux<Audit> recentAudit(int limit) {
        return db.sql("SELECT id, at, actor, service, action, domain, kind, outcome, detail "
                        + "FROM federation_policy_audit ORDER BY at DESC LIMIT " + Math.max(1, Math.min(limit, 500)))
                .map((r, m) -> new Audit(r.get("id", String.class), ts(r.get("at", OffsetDateTime.class)),
                        r.get("actor", String.class), r.get("service", String.class), r.get("action", String.class),
                        r.get("domain", String.class), r.get("kind", String.class), r.get("outcome", String.class),
                        r.get("detail", String.class)))
                .all();
    }
}

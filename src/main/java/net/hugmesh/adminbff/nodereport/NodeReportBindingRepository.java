package net.hugmesh.adminbff.nodereport;

import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Mono;

/**
 * {@code node_report_binding} (changelog 440): which machine key each per-device report client
 * is bound to. Written once per client, on its first report; never updated.
 */
@Repository
public class NodeReportBindingRepository {

    private final DatabaseClient db;

    public NodeReportBindingRepository(DatabaseClient db) {
        this.db = db;
    }

    /** The machine key this client is bound to, if it has reported before. */
    public Mono<String> machineKeyOf(String clientId) {
        return db.sql("SELECT machine_key_fp FROM node_report_binding WHERE client_id = :c")
                .bind("c", clientId)
                .map((r, m) -> r.get("machine_key_fp", String.class))
                .first();
    }

    /** The client bound to this machine key, if any. */
    public Mono<String> clientOf(String machineKeyFp) {
        return db.sql("SELECT client_id FROM node_report_binding WHERE machine_key_fp = :f")
                .bind("f", machineKeyFp)
                .map((r, m) -> r.get("client_id", String.class))
                .first();
    }

    /** Bind a client to a machine key. Fails on a duplicate client or machine key. */
    public Mono<Void> bind(String clientId, String machineKeyFp) {
        return db.sql("INSERT INTO node_report_binding (client_id, machine_key_fp) VALUES (:c, :f)")
                .bind("c", clientId)
                .bind("f", machineKeyFp)
                .then();
    }
}

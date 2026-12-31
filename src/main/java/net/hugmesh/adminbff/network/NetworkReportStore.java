package net.hugmesh.adminbff.network;

import io.r2dbc.spi.Row;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;

/**
 * The telemetry tables of the admin Network page (hugmesh-generator#1575): changeset 510's
 * {@code tor_node_health} and {@code vpn_node_report} and changeset 530's
 * {@code node_link_report}, one row per fingerprint that each report REPLACES (stamping
 * {@code reported_at}), and changeset 530's append-only {@code network_sample} history.
 */
@Repository
public class NetworkReportStore {

    private final DatabaseClient db;

    public NetworkReportStore(DatabaseClient db) {
        this.db = db;
    }

    static final String UPSERT_TOR = """
            INSERT INTO tor_node_health (machine_key_fp, socks_up, onion_checks, checked_at) \
            VALUES (:fp, :socksUp, :checks, :checkedAt) \
            ON CONFLICT (machine_key_fp) DO UPDATE SET \
              socks_up = EXCLUDED.socks_up, \
              onion_checks = EXCLUDED.onion_checks, \
              checked_at = EXCLUDED.checked_at, \
              reported_at = now()""";

    static final String UPSERT_VPN = """
            INSERT INTO vpn_node_report \
              (machine_key_fp, state, iface, tunnel_up, last_handshake_at, rx_bytes, tx_bytes) \
            VALUES (:fp, :state, :iface, :up, :handshake, :rx, :tx) \
            ON CONFLICT (machine_key_fp) DO UPDATE SET \
              state = EXCLUDED.state, \
              iface = EXCLUDED.iface, \
              tunnel_up = EXCLUDED.tunnel_up, \
              last_handshake_at = EXCLUDED.last_handshake_at, \
              rx_bytes = EXCLUDED.rx_bytes, \
              tx_bytes = EXCLUDED.tx_bytes, \
              reported_at = now()""";

    static final String UPSERT_LINKS = """
            INSERT INTO node_link_report (machine_key_fp, links, probes, checked_at) \
            VALUES (:fp, :links, :probes, :checkedAt) \
            ON CONFLICT (machine_key_fp) DO UPDATE SET \
              links = EXCLUDED.links, \
              probes = EXCLUDED.probes, \
              checked_at = EXCLUDED.checked_at, \
              reported_at = now()""";

    static final String INSERT_SAMPLE = """
            INSERT INTO network_sample (kind, subject, sampled_at, up, rx_bytes, tx_bytes, errors, rtt_ms, loss_pct) \
            VALUES (:kind, :subject, :at, :up, :rx, :tx, :errors, :rtt, :loss) \
            ON CONFLICT (kind, subject, sampled_at) DO NOTHING""";

    /** Store (or replace) a node's Tor health. */
    public Mono<Void> upsertTor(TorHealth h) {
        DatabaseClient.GenericExecuteSpec spec = db.sql(UPSERT_TOR)
                .bind("fp", h.machineKeyFp())
                .bind("checks", TorHealth.encode(h.onions()));
        spec = bindOrNull(spec, "socksUp", h.socksUp(), Boolean.class);
        spec = bindOrNull(spec, "checkedAt", utc(h.checkedAt()), OffsetDateTime.class);
        return spec.then();
    }

    /** Store (or replace) a node's egress VPN report. */
    public Mono<Void> upsertVpn(VpnTunnelReport r) {
        DatabaseClient.GenericExecuteSpec spec = db.sql(UPSERT_VPN)
                .bind("fp", r.machineKeyFp())
                .bind("state", r.state());
        spec = bindOrNull(spec, "iface", r.iface(), String.class);
        spec = bindOrNull(spec, "up", r.up(), Boolean.class);
        spec = bindOrNull(spec, "handshake", utc(r.lastHandshakeAt()), OffsetDateTime.class);
        spec = bindOrNull(spec, "rx", r.rxBytes(), Long.class);
        spec = bindOrNull(spec, "tx", r.txBytes(), Long.class);
        return spec.then();
    }

    /** Store (or replace) a node's interfaces and probes. */
    public Mono<Void> upsertLinks(NodeLinkReport r) {
        DatabaseClient.GenericExecuteSpec spec = db.sql(UPSERT_LINKS)
                .bind("fp", r.machineKeyFp())
                .bind("links", NodeLinkReport.encodeLinks(r.links()))
                .bind("probes", NodeLinkReport.encodeProbes(r.probes()));
        spec = bindOrNull(spec, "checkedAt", utc(r.checkedAt()), OffsetDateTime.class);
        return spec.then();
    }

    /** Every node's interfaces and probes, by fingerprint. */
    public Flux<NodeLinkReport> listLinks() {
        return db.sql("SELECT machine_key_fp, links, probes, checked_at, reported_at "
                        + "FROM node_link_report ORDER BY machine_key_fp")
                .map((row, meta) -> new NodeLinkReport(
                        row.get("machine_key_fp", String.class),
                        NodeLinkReport.decodeLinks(row.get("links", String.class)),
                        NodeLinkReport.decodeProbes(row.get("probes", String.class)),
                        instant(row, "checked_at"),
                        instant(row, "reported_at")))
                .all();
    }

    /** Append history rows, each stamped {@code sampledAt} (this BFF's clock). */
    public Mono<Void> appendSamples(List<NetworkSample> samples) {
        return Flux.fromIterable(samples).concatMap(this::appendSample).then();
    }

    private Mono<Void> appendSample(NetworkSample s) {
        DatabaseClient.GenericExecuteSpec spec = db.sql(INSERT_SAMPLE)
                .bind("kind", s.kind())
                .bind("subject", s.subject())
                .bind("at", utc(s.sampledAt()));
        spec = bindOrNull(spec, "up", s.up(), Boolean.class);
        spec = bindOrNull(spec, "rx", s.rxBytes(), Long.class);
        spec = bindOrNull(spec, "tx", s.txBytes(), Long.class);
        spec = bindOrNull(spec, "errors", s.errors(), Long.class);
        spec = bindOrNull(spec, "rtt", s.rttMs(), Double.class);
        spec = bindOrNull(spec, "loss", s.lossPct(), Double.class);
        return spec.then();
    }

    /** The history of one kind since {@code since} (inclusive), oldest first. */
    public Flux<NetworkSample> samples(String kind, Instant since) {
        return db.sql("SELECT kind, subject, sampled_at, up, rx_bytes, tx_bytes, errors, rtt_ms, loss_pct "
                        + "FROM network_sample WHERE kind = :kind AND sampled_at >= :since "
                        + "ORDER BY subject, sampled_at")
                .bind("kind", kind)
                .bind("since", utc(since))
                .map((row, meta) -> new NetworkSample(
                        row.get("kind", String.class),
                        row.get("subject", String.class),
                        instant(row, "sampled_at"),
                        row.get("up", Boolean.class),
                        row.get("rx_bytes", Long.class),
                        row.get("tx_bytes", Long.class),
                        row.get("errors", Long.class),
                        row.get("rtt_ms", Double.class),
                        row.get("loss_pct", Double.class)))
                .all();
    }

    /** Delete history older than {@code before}; the count deleted. */
    public Mono<Long> purgeBefore(Instant before) {
        return db.sql("DELETE FROM network_sample WHERE sampled_at < :before")
                .bind("before", utc(before))
                .fetch().rowsUpdated();
    }

    /** Every node's Tor health, by fingerprint. */
    public Flux<TorHealth> listTor() {
        return db.sql("SELECT machine_key_fp, socks_up, onion_checks, checked_at, reported_at "
                        + "FROM tor_node_health ORDER BY machine_key_fp")
                .map((row, meta) -> torRow(row))
                .all();
    }

    /** Every node's egress VPN report, by fingerprint. */
    public Flux<VpnTunnelReport> listVpn() {
        return db.sql("SELECT machine_key_fp, state, iface, tunnel_up, last_handshake_at, rx_bytes, "
                        + "tx_bytes, reported_at FROM vpn_node_report ORDER BY machine_key_fp")
                .map((row, meta) -> vpnRow(row))
                .all();
    }

    private static TorHealth torRow(Row row) {
        return new TorHealth(
                row.get("machine_key_fp", String.class),
                row.get("socks_up", Boolean.class),
                TorHealth.decode(row.get("onion_checks", String.class)),
                instant(row, "checked_at"),
                instant(row, "reported_at"));
    }

    private static VpnTunnelReport vpnRow(Row row) {
        return new VpnTunnelReport(
                row.get("machine_key_fp", String.class),
                row.get("state", String.class),
                row.get("iface", String.class),
                row.get("tunnel_up", Boolean.class),
                instant(row, "last_handshake_at"),
                row.get("rx_bytes", Long.class),
                row.get("tx_bytes", Long.class),
                instant(row, "reported_at"));
    }

    private static <T> DatabaseClient.GenericExecuteSpec bindOrNull(DatabaseClient.GenericExecuteSpec spec,
                                                                    String name, T value, Class<T> type) {
        return value == null ? spec.bindNull(name, type) : spec.bind(name, value);
    }

    private static OffsetDateTime utc(Instant t) {
        return t == null ? null : t.atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(Row row, String column) {
        OffsetDateTime t = row.get(column, OffsetDateTime.class);
        return t == null ? null : t.toInstant();
    }
}

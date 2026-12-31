package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.ActiveProfiles;
import net.hugmesh.adminbff.support.TestDatabaseConfig;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Changeset 510 over the real Postgres test store (hugmesh-generator#1575): both tables apply,
 * each report REPLACES the node's row (one row per fingerprint), and every optional value
 * survives as NULL rather than a made-up zero.
 */
@DataR2dbcTest
@Import(TestDatabaseConfig.class)
@ActiveProfiles("test")
class NetworkReportStoreTest {

    @Autowired DatabaseClient db;

    NetworkReportStore store;

    @BeforeEach
    void clear() {
        db.sql("DELETE FROM tor_node_health").fetch().rowsUpdated().block();
        db.sql("DELETE FROM vpn_node_report").fetch().rowsUpdated().block();
        db.sql("DELETE FROM node_link_report").fetch().rowsUpdated().block();
        db.sql("DELETE FROM network_sample").fetch().rowsUpdated().block();
        store = new NetworkReportStore(db);
    }

    @Test
    void tor_insertThenReplace_oneRow_checksRoundTrip() {
        Instant t1 = Instant.parse("2026-12-30T11:00:00Z");
        store.upsertTor(new TorHealth("fp-1", true, Map.of("@primary", true, "brandb", false), t1, null)).block();
        store.upsertTor(new TorHealth("fp-1", false, Map.of("brandc", true), null, null)).block();
        List<TorHealth> all = store.listTor().collectList().block();
        assertThat(all).hasSize(1);
        TorHealth h = all.get(0);
        assertThat(h.socksUp()).isFalse();
        assertThat(h.onions()).containsExactly(Map.entry("brandc", true));
        assertThat(h.checkedAt()).isNull();
        assertThat(h.reportedAt()).isNotNull();
    }

    @Test
    void tor_unknownSocksState_staysNull() {
        store.upsertTor(new TorHealth("fp-2", null, Map.of(), null, null)).block();
        assertThat(store.listTor().blockFirst().socksUp()).isNull();
    }

    @Test
    void vpn_insertThenReplace_oneRow_nullsKept() {
        Instant hs = Instant.parse("2026-12-30T11:59:00Z");
        store.upsertVpn(new VpnTunnelReport("fp-1", "applied", "wg0", true, hs, 10L, 20L, null)).block();
        assertThat(store.listVpn().blockFirst().lastHandshakeAt()).isEqualTo(hs);
        store.upsertVpn(new VpnTunnelReport("fp-1", "failed", null, null, null, null, null, null)).block();
        List<VpnTunnelReport> all = store.listVpn().collectList().block();
        assertThat(all).hasSize(1);
        VpnTunnelReport r = all.get(0);
        assertThat(r.state()).isEqualTo("failed");
        assertThat(r.iface()).isNull();
        assertThat(r.up()).isNull();
        assertThat(r.lastHandshakeAt()).isNull();
        assertThat(r.rxBytes()).isNull();
        assertThat(r.txBytes()).isNull();
        assertThat(r.reportedAt()).isNotNull();
    }

    // ── changeset 520 ──────────────────────────────────────────────────────────

    @Test
    void links_insertThenReplace_oneRow_listsRoundTrip() {
        NodeLinkReport first = new NodeLinkReport("fp-1",
                List.of(new NodeLinkReport.Iface("eth0", "up", List.of("192.168.1.20/24"), 1000L, 1L, 2L, 0L, 0L)),
                List.of(new NodeLinkReport.Probe("192.168.1.1", "gateway", 3, 3, 0.4)),
                Instant.parse("2026-12-31T11:59:00Z"), null);
        store.upsertLinks(first).block();
        NodeLinkReport second = new NodeLinkReport("fp-1",
                List.of(new NodeLinkReport.Iface("end0", null, List.of(), null, null, null, null, null)),
                List.of(), null, null);
        store.upsertLinks(second).block();
        List<NodeLinkReport> all = store.listLinks().collectList().block();
        assertThat(all).hasSize(1);
        NodeLinkReport r = all.get(0);
        assertThat(r.links()).isEqualTo(second.links());
        assertThat(r.probes()).isEmpty();
        assertThat(r.checkedAt()).isNull();
        assertThat(r.reportedAt()).isNotNull();
    }

    @Test
    void samples_appendQueryByKindAndTime_duplicateDropped_purgeOld() {
        Instant t = Instant.parse("2026-12-31T12:00:00Z");
        store.appendSamples(List.of(
                new NetworkSample("link", "fp-1 eth0", t.minusSeconds(7200), true, 1L, 2L, 0L, null, null),
                new NetworkSample("link", "fp-1 eth0", t.minusSeconds(60), true, 10L, 20L, 1L, null, null),
                new NetworkSample("link", "fp-1 eth0", t.minusSeconds(60), false, 99L, 99L, 9L, null, null),
                new NetworkSample("probe", "fp-1 10.0.0.1", t, true, null, null, null, 1.5, 33.3))).block();
        List<NetworkSample> links = store.samples("link", t.minusSeconds(3600)).collectList().block();
        assertThat(links).hasSize(1);
        assertThat(links.get(0).rxBytes()).as("the first row at that instant is kept").isEqualTo(10L);
        assertThat(links.get(0).up()).isTrue();
        NetworkSample probe = store.samples("probe", t.minusSeconds(3600)).blockFirst();
        assertThat(probe.rttMs()).isEqualTo(1.5);
        assertThat(probe.lossPct()).isEqualTo(33.3);
        assertThat(probe.rxBytes()).isNull();
        assertThat(store.purgeBefore(t.minusSeconds(3600)).block()).isEqualTo(1L);
        assertThat(store.samples("link", t.minusSeconds(86400)).collectList().block()).hasSize(1);
    }
}

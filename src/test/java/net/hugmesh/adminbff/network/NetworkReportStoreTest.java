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
}

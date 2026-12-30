package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.Test;
import net.hugmesh.adminbff.device.DeviceRegistryRepository;
import net.hugmesh.adminbff.web.dto.TorHealthReport;
import net.hugmesh.adminbff.web.dto.VpnTunnelStats;
import reactor.core.publisher.Mono;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The write rules for node network telemetry (hugmesh-generator#1575): a health part that
 * breaks a rule is dropped (never a refusal), a node clock ahead of ours cannot keep checks
 * looking fresh, and a VPN report from an unknown node stores nothing.
 */
class NetworkReportServiceTest {

    static final Instant NOW = Instant.parse("2026-12-30T12:00:00Z");

    @Test
    void torHealth_primaryAndSlugs_upAndDown_areStored() {
        TorHealth h = NetworkReportService.torHealth("fp-1",
                new TorHealthReport(true, "2026-12-30T11:58:00Z", Map.of("@primary", "up", "brandb", "down")), NOW);
        assertThat(h).isNotNull();
        assertThat(h.socksUp()).isTrue();
        assertThat(h.onions()).containsEntry("@primary", true).containsEntry("brandb", false);
        assertThat(h.checkedAt()).isEqualTo(Instant.parse("2026-12-30T11:58:00Z"));
    }

    @Test
    void torHealth_breakingARule_isDropped() {
        assertThat(NetworkReportService.torHealth("fp-1",
                new TorHealthReport(true, null, Map.of("Bad Slug", "up")), NOW)).isNull();
        assertThat(NetworkReportService.torHealth("fp-1",
                new TorHealthReport(true, null, Map.of("brandb", "maybe")), NOW)).isNull();
        assertThat(NetworkReportService.torHealth("fp-1",
                new TorHealthReport(true, "yesterday", Map.of()), NOW)).isNull();
        Map<String, String> many = new HashMap<>();
        for (int i = 0; i < 66; i++) many.put("d" + i, "up");
        assertThat(NetworkReportService.torHealth("fp-1", new TorHealthReport(true, null, many), NOW)).isNull();
    }

    @Test
    void torHealth_aFutureCheck_isStoredAsNow() {
        TorHealth h = NetworkReportService.torHealth("fp-1",
                new TorHealthReport(true, "2027-06-01T00:00:00Z", Map.of()), NOW);
        assertThat(h.checkedAt()).isEqualTo(NOW);
    }

    @Test
    void recordTor_badHealth_neverReachesTheStore_andNeverErrors() {
        NetworkReportStore store = mock(NetworkReportStore.class);
        NetworkReportService svc = new NetworkReportService(store, mock(DeviceRegistryRepository.class),
                Clock.fixed(NOW, ZoneOffset.UTC));
        svc.recordTor("fp-1", new TorHealthReport(true, null, Map.of("x y", "up"))).block();
        svc.recordTor("fp-1", null).block();
        verify(store, never()).upsertTor(any());
    }

    @Test
    void recordTor_aStoreFailure_doesNotFailTheReport() {
        NetworkReportStore store = mock(NetworkReportStore.class);
        when(store.upsertTor(any())).thenReturn(Mono.error(new IllegalStateException("db down")));
        NetworkReportService svc = new NetworkReportService(store, mock(DeviceRegistryRepository.class),
                Clock.fixed(NOW, ZoneOffset.UTC));
        svc.recordTor("fp-1", new TorHealthReport(true, null, Map.of("@primary", "up"))).block();
        verify(store).upsertTor(any());
    }

    @Test
    void recordVpn_unknownNode_storesNothing() {
        NetworkReportStore store = mock(NetworkReportStore.class);
        DeviceRegistryRepository devices = mock(DeviceRegistryRepository.class);
        when(devices.findByMachineKey("fp-x")).thenReturn(Mono.empty());
        new NetworkReportService(store, devices).recordVpn("fp-x", "applied", null).block();
        verify(store, never()).upsertVpn(any());
    }

    @Test
    void vpnReport_handshakeZero_isNone_countersKept() {
        VpnTunnelReport r = NetworkReportService.vpnReport("fp-1", "applied",
                new VpnTunnelStats("wg0", true, 0L, 5L, 7L));
        assertThat(r.lastHandshakeAt()).isNull();
        assertThat(r.iface()).isEqualTo("wg0");
        assertThat(r.rxBytes()).isEqualTo(5L);
        assertThat(r.txBytes()).isEqualTo(7L);
        assertThat(NetworkReportService.vpnReport("fp-1", "applied",
                new VpnTunnelStats("wg0", true, 1_767_096_000L, 0L, 0L)).lastHandshakeAt())
                .isEqualTo(Instant.ofEpochSecond(1_767_096_000L));
        assertThat(NetworkReportService.vpnReport("fp-1", "failed", null).iface()).isNull();
    }
}

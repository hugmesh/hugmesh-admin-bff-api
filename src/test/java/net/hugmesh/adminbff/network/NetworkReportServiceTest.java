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

    // ── link reports and history rows (#1575 phase 2) ─────────────────────────

    static net.hugmesh.adminbff.web.dto.NodeLinkReportRequest linkBody(String checkedAt,
            java.util.List<net.hugmesh.adminbff.web.dto.ProbeResult> probes) {
        return new net.hugmesh.adminbff.web.dto.NodeLinkReportRequest("fp-1", checkedAt, java.util.List.of(
                new net.hugmesh.adminbff.web.dto.LinkStats("eth0", "up", java.util.List.of("192.168.1.20/24"), 1000L,
                        10L, 20L, 1L, 2L)), probes);
    }

    @Test
    void linkReport_aFutureCheck_isStoredAsNow_andABadOneIs422() {
        assertThat(NetworkReportService.linkReport(linkBody("2027-06-01T00:00:00Z", null), NOW).checkedAt()).isEqualTo(NOW);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> NetworkReportService.linkReport(linkBody("noon", null), NOW))
                .isInstanceOf(net.hugmesh.commons.web.ApiException.class);
    }

    @Test
    void linkReport_moreAnsweredThanSent_is422_andNoAnswerDropsTheRoundTrip() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> NetworkReportService.linkReport(linkBody(null,
                java.util.List.of(new net.hugmesh.adminbff.web.dto.ProbeResult("10.0.0.1", "gateway", 3, 4, 1.0))), NOW))
                .isInstanceOf(net.hugmesh.commons.web.ApiException.class);
        NodeLinkReport r = NetworkReportService.linkReport(linkBody(null,
                java.util.List.of(new net.hugmesh.adminbff.web.dto.ProbeResult("10.0.0.1", "gateway", 3, 0, 9.0))), NOW);
        assertThat(r.probes().get(0).rttMs()).isNull();
    }

    @Test
    void linkSamples_oneRowPerInterfaceAndProbe() {
        NodeLinkReport r = NetworkReportService.linkReport(linkBody(null, java.util.List.of(
                new net.hugmesh.adminbff.web.dto.ProbeResult("10.0.0.1", "gateway", 3, 2, 1.5))), NOW);
        java.util.List<NetworkSample> rows = NetworkReportService.linkSamples(r, NOW);
        assertThat(rows).extracting(NetworkSample::kind).containsExactly(NetworkSample.LINK, NetworkSample.PROBE);
        assertThat(rows.get(0).subject()).isEqualTo("fp-1 eth0");
        assertThat(rows.get(0).up()).isTrue();
        assertThat(rows.get(0).errors()).isEqualTo(3L);
        assertThat(rows.get(1).subject()).isEqualTo("fp-1 10.0.0.1");
        assertThat(rows.get(1).up()).isTrue();
        assertThat(rows.get(1).lossPct()).isCloseTo(33.33, org.assertj.core.api.Assertions.within(0.01));
    }

    @Test
    void vpnAndTorSamples_followTheirJudgement() {
        assertThat(NetworkReportService.vpnSample(new VpnTunnelReport("fp", "failed", "wg0", true, null, 1L, 2L, null), NOW).up())
                .isFalse();
        assertThat(NetworkReportService.vpnSample(new VpnTunnelReport("fp", "applied", "wg0", false, null, 1L, 2L, null), NOW).up())
                .isFalse();
        NetworkSample ok = NetworkReportService.vpnSample(new VpnTunnelReport("fp", "applied", "wg0", null, null, 1L, 2L, null), NOW);
        assertThat(ok.up()).isTrue();
        assertThat(ok.subject()).isEqualTo("fp");
        assertThat(NetworkReportService.torSamples("fp", new TorHealth("fp", true, Map.of("@primary", true, "brandb", false),
                NOW, null), NOW)).extracting(NetworkSample::subject, NetworkSample::up)
                .containsExactly(org.assertj.core.groups.Tuple.tuple("fp @primary", true),
                        org.assertj.core.groups.Tuple.tuple("fp brandb", false));
    }

    @Test
    void recordLocal_unknownNode_storesNothing_registeredNode_storesReportAndHistory() {
        NetworkReportStore store = mock(NetworkReportStore.class);
        DeviceRegistryRepository devices = mock(DeviceRegistryRepository.class);
        when(devices.findByMachineKey("fp-1")).thenReturn(Mono.empty());
        NetworkReportService svc = new NetworkReportService(store, devices, Clock.fixed(NOW, ZoneOffset.UTC));
        assertThat(svc.recordLocal(linkBody(null, null)).block()).isFalse();
        verify(store, never()).upsertLinks(any());

        when(devices.findByMachineKey("fp-1")).thenReturn(Mono.just(NetworkServiceTest.device("fp-1", "node-1", "brandb")));
        when(store.upsertLinks(any())).thenReturn(Mono.empty());
        when(store.appendSamples(any())).thenReturn(Mono.empty());
        assertThat(svc.recordLocal(linkBody(null, null)).block()).isTrue();
        verify(store).upsertLinks(any());
        verify(store).appendSamples(any());
    }

    @Test
    void recordLocal_aHistoryFailure_neverFailsTheReport() {
        NetworkReportStore store = mock(NetworkReportStore.class);
        DeviceRegistryRepository devices = mock(DeviceRegistryRepository.class);
        when(devices.findByMachineKey("fp-1")).thenReturn(Mono.just(NetworkServiceTest.device("fp-1", "node-1", "brandb")));
        when(store.upsertLinks(any())).thenReturn(Mono.empty());
        when(store.appendSamples(any())).thenReturn(Mono.error(new IllegalStateException("disk full")));
        NetworkReportService svc = new NetworkReportService(store, devices, Clock.fixed(NOW, ZoneOffset.UTC));
        assertThat(svc.recordLocal(linkBody(null, null)).block()).isTrue();
    }
}

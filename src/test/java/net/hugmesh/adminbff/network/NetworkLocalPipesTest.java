package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.Test;
import net.hugmesh.adminbff.device.Device;
import net.hugmesh.adminbff.network.NetworkViews.Local;
import net.hugmesh.adminbff.network.NetworkViews.NodeLinks;
import net.hugmesh.adminbff.network.NetworkViews.Pipe;
import net.hugmesh.adminbff.network.NetworkViews.Pipes;
import net.hugmesh.commons.security.PrincipalDomain;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The Local and Service pipes views (hugmesh-generator#1575): who sees which node, how an
 * interface, a probe, a node and a pipe are judged, and the window's history on each item.
 */
class NetworkLocalPipesTest {

    static final Instant NOW = Instant.parse("2026-12-31T12:00:00Z");
    static final PrincipalDomain SUPER = PrincipalDomain.superadminFor("default");
    static final PrincipalDomain BRANDB = PrincipalDomain.forDomain("brandb");

    static Device device(String fp, String host, String domain) {
        return new Device("id-" + fp, fp, host, null, Device.IMAGE_PRIMARY, null, Device.OWNER_ADMIN, null,
                domain, "mesh-1", NOW, NOW);
    }

    static final List<Device> REGISTRY = List.of(device("fp-b", "node-b", "brandb"), device("fp-c", "node-c", "brandc"));

    static NodeLinkReport.Iface eth(String name, String op, String addr) {
        return new NodeLinkReport.Iface(name, op, addr == null ? List.of() : List.of(addr), 1000L, 10L, 20L, 0L, 0L);
    }

    static NodeLinkReport report(String fp, Instant reported, List<NodeLinkReport.Iface> links,
                                 List<NodeLinkReport.Probe> probes) {
        return new NodeLinkReport(fp, links, probes, reported, reported);
    }

    static Local view(List<NodeLinkReport> reports, PrincipalDomain scope) {
        return NetworkService.localView(reports, REGISTRY, scope, NOW, NetworkWindow.ONE_HOUR, Map.of(), Map.of());
    }

    // ── scope ─────────────────────────────────────────────────────────────────

    @Test
    void local_noReport_isNotConnected_withTheReason() {
        Local l = view(List.of(), SUPER);
        assertThat(l.nodes().connected()).isFalse();
        assertThat(l.nodes().reason()).isEqualTo(NetworkService.LOCAL_REASON);
        assertThat(l.window()).isEqualTo("1h");
    }

    @Test
    void local_admin_seesOnlyOwnDomain_unregisteredNeverShown() {
        List<NodeLinkReport> rs = List.of(
                report("fp-b", NOW, List.of(eth("eth0", "up", "192.168.1.20/24")), List.of()),
                report("fp-c", NOW, List.of(eth("eth0", "up", "192.168.1.30/24")), List.of()),
                report("fp-x", NOW, List.of(eth("eth0", "up", "192.168.1.40/24")), List.of()));
        assertThat(view(rs, BRANDB).nodes().items()).extracting(NodeLinks::hostname).containsExactly("node-b");
        assertThat(view(rs, SUPER).nodes().items()).extracting(NodeLinks::hostname).containsExactly("node-b", "node-c");
    }

    @Test
    void local_aProbeTarget_isNamedByTheNodeThatHoldsIt_onlyWithinScope() {
        List<NodeLinkReport> rs = List.of(
                report("fp-b", NOW, List.of(eth("eth0", "up", "192.168.1.20/24")),
                        List.of(new NodeLinkReport.Probe("192.168.1.30", "operator", 3, 3, 1.0),
                                new NodeLinkReport.Probe("192.168.1.20", "operator", 3, 3, 0.1))),
                report("fp-c", NOW, List.of(eth("eth0", "up", "192.168.1.30/24")), List.of()));
        NodeLinks b = view(rs, SUPER).nodes().items().get(0);
        assertThat(b.probes().get(0).peerHostname()).isEqualTo("node-c");
        assertThat(b.probes().get(1).peerHostname()).as("its own address is not 'another node'").isNull();
        // a domain admin never learns another domain's node name
        assertThat(view(rs, BRANDB).nodes().items().get(0).probes().get(0).peerHostname()).isNull();
    }

    // ── judging ─────────────────────────────────────────────────────────────────

    @Test
    void local_node_upWhenEveryLinkUpAndEveryProbeAnswered() {
        NodeLinks n = view(List.of(report("fp-b", NOW, List.of(eth("eth0", "up", "192.168.1.20/24")),
                List.of(new NodeLinkReport.Probe("192.168.1.1", "gateway", 3, 3, 0.4)))), SUPER).nodes().items().get(0);
        assertThat(n.state()).isEqualTo(NetworkViews.UP);
        assertThat(n.label()).isEqualTo("1 interface up; every probe answered");
        assertThat(n.probes().get(0).label()).isEqualTo("Answered in 0.4 ms");
    }

    @Test
    void local_node_staleReport_isDegraded_neverUp() {
        NodeLinks n = view(List.of(report("fp-b", NOW.minusSeconds(600), List.of(eth("eth0", "up", null)), List.of())),
                SUPER).nodes().items().get(0);
        assertThat(n.state()).isEqualTo(NetworkViews.DEGRADED);
        assertThat(n.label()).isEqualTo("No recent report from this node");
    }

    @Test
    void local_node_noLinkUp_isDown_andNoProbeAnswered_isDown() {
        NodeLinks noLink = view(List.of(report("fp-b", NOW, List.of(eth("eth0", "down", null)), List.of())), SUPER)
                .nodes().items().get(0);
        assertThat(noLink.state()).isEqualTo(NetworkViews.DOWN);
        assertThat(noLink.label()).isEqualTo("No interface is up");
        NodeLinks noProbe = view(List.of(report("fp-b", NOW, List.of(eth("eth0", "up", null)),
                List.of(new NodeLinkReport.Probe("192.168.1.1", "gateway", 3, 0, null)))), SUPER).nodes().items().get(0);
        assertThat(noProbe.state()).isEqualTo(NetworkViews.DOWN);
        assertThat(noProbe.probes().get(0).state()).isEqualTo(NetworkViews.DOWN);
        assertThat(noProbe.probes().get(0).label()).isEqualTo("No answer");
    }

    @Test
    void local_someLoss_orASpareLinkDown_isDegraded() {
        NodeLinks n = view(List.of(report("fp-b", NOW, List.of(eth("eth0", "up", null), eth("wlan0", "down", null)),
                List.of(new NodeLinkReport.Probe("192.168.1.1", "gateway", 3, 2, 4.0)))), SUPER).nodes().items().get(0);
        assertThat(n.state()).isEqualTo(NetworkViews.DEGRADED);
        assertThat(n.label()).isEqualTo("2 items need a look");
        assertThat(n.probes().get(0).label()).isEqualTo("33% of packets lost");
    }

    @Test
    void link_unknownOperstateWithAnAddress_isUp_withoutOne_isDegraded() {
        NodeLinks n = view(List.of(report("fp-b", NOW, List.of(eth("eth0", "unknown", "10.0.0.9/24"),
                eth("eth1", "unknown", null), eth("eth2", null, null)), List.of())), SUPER).nodes().items().get(0);
        assertThat(n.links()).extracting(NetworkViews.LocalLink::state)
                .containsExactly(NetworkViews.UP, NetworkViews.DEGRADED, NetworkViews.DEGRADED);
        assertThat(n.links().get(2).label()).isEqualTo("State not reported");
    }

    @Test
    void link_newErrorsInTheWindow_makeAnUpLinkDegraded() {
        Map<String, List<NetworkSample>> hist = Map.of("fp-b eth0", List.of(
                new NetworkSample("link", "fp-b eth0", NOW.minusSeconds(120), true, 0L, 0L, 3L, null, null),
                new NetworkSample("link", "fp-b eth0", NOW.minusSeconds(60), true, 6000L, 600L, 7L, null, null)));
        Local l = NetworkService.localView(List.of(report("fp-b", NOW, List.of(eth("eth0", "up", null)), List.of())),
                REGISTRY, SUPER, NOW, NetworkWindow.ONE_HOUR, hist, Map.of());
        NetworkViews.LocalLink link = l.nodes().items().get(0).links().get(0);
        assertThat(link.state()).isEqualTo(NetworkViews.DEGRADED);
        assertThat(link.label()).isEqualTo("Up, 4 new error(s) in the window");
        assertThat(link.history().rxBytesPerSec()).isEqualTo(100.0);
        assertThat(link.history().samples()).isEqualTo(2);
    }

    // ── service pipes ──────────────────────────────────────────────────────────

    @Test
    void pipes_judgedByTheirFailedShare_noTrafficIsDegraded_neverUp() {
        Pipes p = NetworkService.pipesView(List.of("a", "b", "c", "d", "e"), Map.of(
                "a", new PipeMetricsClient.Rates(10.0, 0.0, 0.05),
                "b", new PipeMetricsClient.Rates(10.0, 0.5, 0.05),
                "c", new PipeMetricsClient.Rates(10.0, 5.0, 0.05),
                "d", new PipeMetricsClient.Rates(0.0, 0.0, null)), NOW, NetworkWindow.ONE_HOUR);
        assertThat(p.pipes().connected()).isTrue();
        assertThat(p.pipes().items()).extracting(Pipe::state).containsExactly(
                NetworkViews.UP, NetworkViews.DEGRADED, NetworkViews.DOWN, NetworkViews.DEGRADED, NetworkViews.DEGRADED);
        Pipe a = p.pipes().items().get(0);
        assertThat(a.meanLatencyMs()).isEqualTo(50.0);
        assertThat(a.errorRatio()).isZero();
        assertThat(p.pipes().items().get(1).label()).isEqualTo("5.0% of requests failed");
        assertThat(p.pipes().items().get(2).label()).isEqualTo("50% of requests failed");
        Pipe e = p.pipes().items().get(4);
        assertThat(e.label()).isEqualTo("No requests seen in the last hour");
        assertThat(e.requestsPerSec()).isNull();
        assertThat(e.errorRatio()).isNull();
    }

    @Test
    void pipes_admin_isToldTheyAreMeshWide_superadminWithoutAddress_isNotConnected() {
        PipeMetricsClient dark = new PipeMetricsClient(org.springframework.web.reactive.function.client.WebClient.builder(),
                "", "", "", List.of(), "app");
        NetworkService svc = new NetworkService(null, null, null, null, dark,
                java.time.Clock.fixed(NOW, java.time.ZoneOffset.UTC));
        Pipes admin = svc.pipes(BRANDB, NetworkWindow.FIVE_MINUTES).block();
        assertThat(admin.pipes().connected()).isFalse();
        assertThat(admin.pipes().reason()).isEqualTo(NetworkService.PIPES_SUPERADMIN);
        assertThat(admin.window()).isEqualTo("5m");
        Pipes sup = svc.pipes(SUPER, NetworkWindow.ONE_DAY).block();
        assertThat(sup.pipes().reason()).isEqualTo(NetworkService.PIPES_REASON);
    }

    @Test
    void overview_localAndPipesLinks_summariseTheirViews() {
        Local l = view(List.of(report("fp-b", NOW, List.of(eth("eth0", "down", null)), List.of()),
                report("fp-c", NOW, List.of(eth("eth0", "up", null)), List.of())), SUPER);
        NetworkViews.Link local = NetworkService.localLinkOf(l);
        assertThat(local.state()).isEqualTo(NetworkViews.DOWN);
        assertThat(local.label()).isEqualTo("1 of 2 node(s) cut off");
        assertThat(local.lastCheckedAt()).isEqualTo(NOW);
        Pipes p = NetworkService.pipesView(List.of("a"), Map.of("a", new PipeMetricsClient.Rates(1.0, 0.0, 0.01)),
                NOW, NetworkWindow.FIVE_MINUTES);
        assertThat(NetworkService.pipesLink(p).label()).isEqualTo("All 1 service(s) answering");
        assertThat(NetworkService.pipesLink(new Pipes(NOW, "5m", NetworkViews.Source.notConnected("why"))).state())
                .isEqualTo(NetworkViews.NOT_CONNECTED);
    }
}

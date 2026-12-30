package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.Test;
import net.hugmesh.adminbff.device.Device;
import net.hugmesh.adminbff.device.HeadscalePeer;
import net.hugmesh.adminbff.device.HeadscalePeers;
import net.hugmesh.adminbff.network.NetworkViews.Link;
import net.hugmesh.adminbff.network.NetworkViews.Onion;
import net.hugmesh.adminbff.network.NetworkViews.Overview;
import net.hugmesh.adminbff.network.NetworkViews.Peer;
import net.hugmesh.adminbff.network.NetworkViews.Tor;
import net.hugmesh.adminbff.network.NetworkViews.Tunnel;
import net.hugmesh.adminbff.network.NetworkViews.Vpn;
import net.hugmesh.adminbff.tor.TorNodeView;
import net.hugmesh.commons.security.PrincipalDomain;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The admin Network page's read rules (hugmesh-generator#1575): who sees which node, how each
 * link is judged, and that a missing source is "not connected" and never an empty "up".
 */
class NetworkServiceTest {

    static final Instant NOW = Instant.parse("2026-12-30T12:00:00Z");
    static final String A = "a".repeat(56) + ".onion";
    static final String B = "b".repeat(56) + ".onion";
    static final String C = "c".repeat(56) + ".onion";

    static final PrincipalDomain SUPER = PrincipalDomain.superadminFor("default");
    static final PrincipalDomain BRANDB = PrincipalDomain.forDomain("brandb");

    static Device device(String fp, String host, String domain) {
        return new Device("id-" + fp, fp, host, null, Device.IMAGE_PRIMARY, null, Device.OWNER_ADMIN, null,
                domain, "mesh-1", NOW, NOW);
    }

    static final List<Device> REGISTRY = List.of(
            device("fp-b", "node-b", "brandb"),
            device("fp-c", "node-c", "brandc"));

    static HeadscalePeer peer(String fp, String host, Boolean online) {
        return new HeadscalePeer(fp, host, "u", online, NOW.minusSeconds(30), null, List.of("100.64.0.1"));
    }

    static final HeadscalePeers PEERS = new HeadscalePeers(true, List.of(
            peer("fp-b", "hs-b", true), peer("fp-c", "hs-c", false), peer("fp-x", "stranger", true)));

    static VpnTunnelReport tunnel(String fp, String state, Boolean up, Instant handshake, Instant reported) {
        return new VpnTunnelReport(fp, state, "wg0", up, handshake, 10L, 20L, reported);
    }

    // ── VPN scope ──────────────────────────────────────────────────────────────

    @Test
    void vpn_superadmin_seesEveryPeer_registryNameWins_unregisteredFlagged() {
        Vpn v = NetworkService.vpnView(PEERS, true, List.of(), REGISTRY, SUPER, NOW);
        assertThat(v.headscale().connected()).isTrue();
        assertThat(v.headscale().items()).extracting(Peer::hostname).containsExactly("node-b", "node-c", "stranger");
        assertThat(v.headscale().items()).extracting(Peer::registered).containsExactly(true, true, false);
    }

    @Test
    void vpn_domainAdmin_seesOnlyOwnRegisteredPeers_andOwnTunnels() {
        List<VpnTunnelReport> reports = List.of(
                tunnel("fp-b", "applied", true, NOW.minusSeconds(60), NOW),
                tunnel("fp-c", "applied", true, NOW.minusSeconds(60), NOW),
                tunnel("fp-x", "applied", true, NOW.minusSeconds(60), NOW));
        Vpn v = NetworkService.vpnView(PEERS, true, reports, REGISTRY, BRANDB, NOW);
        assertThat(v.headscale().items()).extracting(Peer::hostname).containsExactly("node-b");
        assertThat(v.tunnels().items()).extracting(Tunnel::hostname).containsExactly("node-b");
    }

    @Test
    void vpn_unregisteredReport_isShownToNobody() {
        Vpn v = NetworkService.vpnView(PEERS, true, List.of(tunnel("fp-x", "applied", true, NOW, NOW)),
                REGISTRY, SUPER, NOW);
        assertThat(v.tunnels().connected()).isFalse();
        assertThat(v.tunnels().reason()).isEqualTo(NetworkService.NO_TUNNELS);
    }

    @Test
    void vpn_headscaleOff_or_silent_isNotConnected_withTheReason() {
        Vpn off = NetworkService.vpnView(HeadscalePeers.notConnected(), false, List.of(), REGISTRY, SUPER, NOW);
        assertThat(off.headscale().connected()).isFalse();
        assertThat(off.headscale().reason()).isEqualTo(NetworkService.HEADSCALE_OFF);
        assertThat(off.headscale().items()).isEmpty();
        Vpn silent = NetworkService.vpnView(HeadscalePeers.notConnected(), true, List.of(), REGISTRY, SUPER, NOW);
        assertThat(silent.headscale().reason()).isEqualTo(NetworkService.HEADSCALE_SILENT);
    }

    // ── tunnel judgement ───────────────────────────────────────────────────────

    @Test
    void tunnel_states() {
        Device d = REGISTRY.get(0);
        assertThat(NetworkService.tunnel(tunnel("fp-b", "applied", true, NOW.minusSeconds(60), NOW), d, NOW).state())
                .isEqualTo(NetworkViews.UP);
        assertThat(NetworkService.tunnel(tunnel("fp-b", "failed", true, NOW, NOW), d, NOW).state())
                .isEqualTo(NetworkViews.DOWN);
        assertThat(NetworkService.tunnel(tunnel("fp-b", "applied", false, null, NOW), d, NOW).state())
                .isEqualTo(NetworkViews.DOWN);
        // an old report is never shown as up, however good it was
        assertThat(NetworkService.tunnel(tunnel("fp-b", "applied", true, NOW,
                NOW.minus(Duration.ofMinutes(6))), d, NOW).state()).isEqualTo(NetworkViews.DEGRADED);
        Tunnel quiet = NetworkService.tunnel(tunnel("fp-b", "applied", true, NOW.minus(Duration.ofMinutes(10)), NOW),
                d, NOW);
        assertThat(quiet.state()).isEqualTo(NetworkViews.DEGRADED);
        assertThat(quiet.label()).contains("10 min");
        assertThat(NetworkService.tunnel(tunnel("fp-b", "degraded", true, NOW, NOW), d, NOW).state())
                .isEqualTo(NetworkViews.DEGRADED);
        // an older agent sends no counters: its "applied" is shown as applied
        Tunnel old = NetworkService.tunnel(new VpnTunnelReport("fp-b", "applied", null, null, null, null, null, NOW),
                d, NOW);
        assertThat(old.state()).isEqualTo(NetworkViews.UP);
        assertThat(old.label()).isEqualTo("Applied");
        // today's agent sends counters without a handshake: up, not "no handshake"
        Tunnel sysfs = NetworkService.tunnel(tunnel("fp-b", "applied", true, null, NOW), d, NOW);
        assertThat(sysfs.state()).isEqualTo(NetworkViews.UP);
        assertThat(sysfs.label()).isEqualTo("Up");
    }

    // ── Tor ────────────────────────────────────────────────────────────────────

    static TorNodeView torNode(String fp, String host, String domain, boolean registered, String primary,
                               Map<String, String> domains) {
        return new TorNodeView(fp, host, domain, registered, primary, domains, false, null, 0L, NOW, 1L);
    }

    static final List<TorNodeView> TOR_NODES = List.of(
            torNode("fp-b", "node-b", "brandb", true, A, new TreeMap<>(Map.of("brandb", B, "brandc", C))),
            torNode("fp-x", null, null, false, null, Map.of("brandb", C)));

    static final List<TorHealth> HEALTH = List.of(
            new TorHealth("fp-b", true, Map.of(TorHealth.PRIMARY_KEY, true, "brandb", false, "brandc", true),
                    NOW.minusSeconds(120), NOW));

    @Test
    void tor_superadmin_seesEveryOnion_withEachNodesOwnCheck_andTheClients() {
        Tor t = NetworkService.torView(TOR_NODES, HEALTH, REGISTRY, SUPER, NOW);
        assertThat(t.onions().items()).extracting(Onion::onion).containsExactly(A, B, C, C);
        assertThat(t.onions().items()).extracting(Onion::state).containsExactly(
                NetworkViews.UP, NetworkViews.DOWN, NetworkViews.UP, NetworkViews.DEGRADED);
        assertThat(t.clients().connected()).isTrue();
        assertThat(t.clients().items().get(0).hostname()).isEqualTo("node-b");
    }

    @Test
    void tor_domainAdmin_seesOwnOnionOnly_noNodeIdentity_noClients() {
        Tor t = NetworkService.torView(TOR_NODES, HEALTH, REGISTRY, BRANDB, NOW);
        assertThat(t.onions().items()).hasSize(1);
        Onion own = t.onions().items().get(0);
        assertThat(own.onion()).isEqualTo(B);
        assertThat(own.domain()).isEqualTo("brandb");
        assertThat(own.hostname()).isNull();
        assertThat(own.state()).isEqualTo(NetworkViews.DOWN);
        // the unregistered node's brandb onion is unverified telemetry: not shown to the admin
        assertThat(t.onions().items()).extracting(Onion::onion).doesNotContain(C, A);
        assertThat(t.clients().connected()).isFalse();
        assertThat(t.clients().items()).isEmpty();
    }

    @Test
    void tor_oldCheck_isDegraded_neverUp() {
        List<TorHealth> old = List.of(new TorHealth("fp-b", true, Map.of(TorHealth.PRIMARY_KEY, true),
                NOW.minus(Duration.ofMinutes(20)), NOW));
        Tor t = NetworkService.torView(List.of(TOR_NODES.get(0)), old, REGISTRY, SUPER, NOW);
        assertThat(t.onions().items().get(0).state()).isEqualTo(NetworkViews.DEGRADED);
        assertThat(t.onions().items().get(0).label()).isEqualTo("No recent check");
    }

    @Test
    void tor_noOnions_isNotConnected() {
        Tor t = NetworkService.torView(List.of(), List.of(), REGISTRY, SUPER, NOW);
        assertThat(t.onions().connected()).isFalse();
        assertThat(t.onions().reason()).isEqualTo(NetworkService.NO_ONIONS);
    }

    // ── overview ───────────────────────────────────────────────────────────────

    @Test
    void overview_fourLinks_inOrder_localAndPipesNotConnected() {
        Vpn vpn = NetworkService.vpnView(HeadscalePeers.notConnected(), false, List.of(), REGISTRY, SUPER, NOW);
        Tor tor = NetworkService.torView(List.of(), List.of(), REGISTRY, SUPER, NOW);
        Overview o = NetworkService.overviewOf(vpn, tor, NOW);
        assertThat(o.links()).extracting(Link::kind).containsExactly("local", "vpn", "tor", "pipes");
        assertThat(o.links()).extracting(Link::state).containsOnly(NetworkViews.NOT_CONNECTED);
        assertThat(o.links()).extracting(Link::lastCheckedAt).containsOnlyNulls();
        assertThat(o.links()).allSatisfy(l -> assertThat(l.label()).startsWith("Not connected: "));
    }

    @Test
    void overview_vpnAndTor_takeTheWorstState() {
        Vpn vpn = NetworkService.vpnView(PEERS, true, List.of(
                tunnel("fp-b", "applied", true, NOW, NOW), tunnel("fp-c", "failed", false, null, NOW)),
                REGISTRY, SUPER, NOW);
        Link v = NetworkService.vpnLink(vpn);
        assertThat(v.state()).isEqualTo(NetworkViews.DOWN);
        assertThat(v.label()).contains("1 egress tunnel(s) down").contains("2 of 3 mesh devices online");
        Link t = NetworkService.torLink(NetworkService.torView(TOR_NODES, HEALTH, REGISTRY, SUPER, NOW));
        assertThat(t.state()).isEqualTo(NetworkViews.DOWN);
        assertThat(t.label()).isEqualTo("1 of 4 onion(s) not reachable");
    }

    @Test
    void overview_allGood_isUp() {
        Vpn vpn = NetworkService.vpnView(PEERS, true, List.of(tunnel("fp-b", "applied", true, NOW, NOW)),
                REGISTRY, SUPER, NOW);
        assertThat(NetworkService.vpnLink(vpn).state()).isEqualTo(NetworkViews.UP);
        List<TorHealth> good = List.of(new TorHealth("fp-b", true,
                Map.of(TorHealth.PRIMARY_KEY, true, "brandb", true, "brandc", true), NOW, NOW));
        Link t = NetworkService.torLink(NetworkService.torView(List.of(TOR_NODES.get(0)), good, REGISTRY, SUPER, NOW));
        assertThat(t.state()).isEqualTo(NetworkViews.UP);
        assertThat(t.label()).isEqualTo("All 3 onion(s) reachable");
    }
}

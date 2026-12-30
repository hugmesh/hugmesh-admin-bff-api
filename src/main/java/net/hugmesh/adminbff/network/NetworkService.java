package net.hugmesh.adminbff.network;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.device.Device;
import net.hugmesh.adminbff.device.DeviceRegistryRepository;
import net.hugmesh.adminbff.device.HeadscaleNodesClient;
import net.hugmesh.adminbff.device.HeadscalePeer;
import net.hugmesh.adminbff.device.HeadscalePeers;
import net.hugmesh.adminbff.network.NetworkViews.Link;
import net.hugmesh.adminbff.network.NetworkViews.Onion;
import net.hugmesh.adminbff.network.NetworkViews.Overview;
import net.hugmesh.adminbff.network.NetworkViews.Peer;
import net.hugmesh.adminbff.network.NetworkViews.Pending;
import net.hugmesh.adminbff.network.NetworkViews.Source;
import net.hugmesh.adminbff.network.NetworkViews.Tor;
import net.hugmesh.adminbff.network.NetworkViews.TorClient;
import net.hugmesh.adminbff.network.NetworkViews.Tunnel;
import net.hugmesh.adminbff.network.NetworkViews.Vpn;
import net.hugmesh.adminbff.tor.TorNodeService;
import net.hugmesh.adminbff.tor.TorNodeView;
import net.hugmesh.commons.security.PrincipalDomain;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * The read half of the admin Network page (hugmesh-generator#1575): one view per link type,
 * built from what the nodes and headscale say, and the health strip over them. Read-only.
 *
 * <h3>Scope (the user-directory rule)</h3>
 * A SUPERADMIN sees every node. A domain ADMIN sees only REGISTERED nodes whose residency is
 * their domain (mesh VPN peers, VPN tunnels), and on Tor only the onions {@link TorNodeService}
 * already shows them, with no node identity and no node client rows. An unregistered peer or
 * report is unverified telemetry and is shown to a SUPERADMIN only.
 *
 * <h3>Honest states</h3>
 * A source that did not answer, or has nothing in scope, is {@code not-connected} with the
 * reason in words; a report older than its freshness window is {@code degraded}, never shown
 * as up. Local links and service pipes have no source yet and say so.
 */
@Service
public class NetworkService {

    /** The VPN agent runs every minute; five missed runs is stale. */
    static final Duration VPN_FRESH = Duration.ofMinutes(5);
    /** Tor nodes check their onions every five minutes; three missed checks is stale. */
    static final Duration TOR_FRESH = Duration.ofMinutes(15);
    /** WireGuard re-handshakes about every two minutes on a tunnel that carries traffic. */
    static final Duration HANDSHAKE_FRESH = Duration.ofMinutes(3);

    static final String LOCAL_REASON = "The nodes do not report their own links and probes yet.";
    static final String PIPES_REASON = "Service pipe rates need the metrics query endpoint, "
            + "which is not connected to the admin service yet.";
    static final String HEADSCALE_OFF = "The mesh VPN server is not connected to the admin service.";
    static final String HEADSCALE_SILENT = "The mesh VPN server did not answer.";
    static final String NO_TUNNELS = "No node has reported an egress VPN tunnel.";
    static final String NO_ONIONS = "No Tor node has reported an onion address.";
    static final String NO_CHECKS = "No Tor node has reported its own checks yet.";
    static final String CLIENTS_SUPERADMIN = "Each Tor node's own state is shown to a superadmin.";

    private final NetworkReportStore store;
    private final DeviceRegistryRepository devices;
    private final HeadscaleNodesClient headscale;
    private final TorNodeService tor;
    private final Clock clock;

    @Autowired
    public NetworkService(NetworkReportStore store, DeviceRegistryRepository devices,
                          HeadscaleNodesClient headscale, TorNodeService tor) {
        this(store, devices, headscale, tor, Clock.systemUTC());
    }

    NetworkService(NetworkReportStore store, DeviceRegistryRepository devices,
                   HeadscaleNodesClient headscale, TorNodeService tor, Clock clock) {
        this.store = store;
        this.devices = devices;
        this.headscale = headscale;
        this.tor = tor;
        this.clock = clock;
    }

    // ── VPN ────────────────────────────────────────────────────────────────────

    public Mono<Vpn> vpn(PrincipalDomain scope) {
        return Mono.zip(headscale.listPeers(), store.listVpn().collectList(), devices.listAll().collectList())
                .map(t -> vpnView(t.getT1(), headscale.enabled(), t.getT2(), t.getT3(), scope, clock.instant()));
    }

    static Vpn vpnView(HeadscalePeers peers, boolean headscaleOn, List<VpnTunnelReport> reports,
                       List<Device> registry, PrincipalDomain scope, Instant now) {
        Map<String, Device> byFp = byFp(registry);
        Source<Peer> hs;
        if (!peers.answered()) {
            hs = Source.notConnected(headscaleOn ? HEADSCALE_SILENT : HEADSCALE_OFF);
        } else {
            List<Peer> items = new ArrayList<>();
            for (HeadscalePeer p : peers.peers()) {
                Device d = byFp.get(p.machineKeyFp());
                if (visible(d, scope)) {
                    items.add(new Peer(d == null ? p.hostname() : d.hostname(), d == null ? null : d.domain(),
                            d != null, p.online(), p.lastSeen(), p.expiry(), p.addresses()));
                }
            }
            items.sort(Comparator.comparing(Peer::hostname, Comparator.nullsLast(Comparator.naturalOrder())));
            hs = Source.connected(items);
        }
        List<Tunnel> tunnels = new ArrayList<>();
        for (VpnTunnelReport r : reports) {
            Device d = byFp.get(r.machineKeyFp());
            if (d != null && visible(d, scope)) {
                tunnels.add(tunnel(r, d, now));
            }
        }
        Source<Tunnel> tn = tunnels.isEmpty() ? Source.notConnected(NO_TUNNELS) : Source.connected(tunnels);
        return new Vpn(now, hs, tn);
    }

    /** Judge one tunnel: down if the agent failed or the interface is down, else by freshness. */
    static Tunnel tunnel(VpnTunnelReport r, Device d, Instant now) {
        String state;
        String label;
        boolean stale = r.reportedAt() == null || r.reportedAt().isBefore(now.minus(VPN_FRESH));
        if ("failed".equals(r.state()) || Boolean.FALSE.equals(r.up())) {
            state = NetworkViews.DOWN;
            label = Boolean.FALSE.equals(r.up()) ? "Down: the tunnel is not up" : "Down: the VPN agent reports a failure";
        } else if (stale) {
            state = NetworkViews.DEGRADED;
            label = "No recent report from this node";
        } else if ("degraded".equals(r.state())) {
            state = NetworkViews.DEGRADED;
            label = "Degraded: the VPN agent reports a problem";
        } else if (r.lastHandshakeAt() == null) {
            // Today's agent reads the counters from sysfs and sends no handshake (it would need
            // CAP_NET_ADMIN for `wg show`), so a missing handshake is no sign of trouble.
            state = NetworkViews.UP;
            label = r.up() == null ? "Applied" : "Up";
        } else if (r.lastHandshakeAt().isBefore(now.minus(HANDSHAKE_FRESH))) {
            state = NetworkViews.DEGRADED;
            label = "Up, no handshake for " + Duration.between(r.lastHandshakeAt(), now).toMinutes() + " min";
        } else {
            state = NetworkViews.UP;
            label = "Up";
        }
        return new Tunnel(d.hostname(), d.domain(), state, label, r.state(), r.iface(), r.lastHandshakeAt(),
                r.rxBytes(), r.txBytes(), r.reportedAt());
    }

    // ── Tor ────────────────────────────────────────────────────────────────────

    public Mono<Tor> tor(PrincipalDomain scope) {
        return Mono.zip(tor.listUnredacted().collectList(), store.listTor().collectList(),
                        devices.listAll().collectList())
                .map(t -> torView(t.getT1(), t.getT2(), t.getT3(), scope, clock.instant()));
    }

    /**
     * Join each node's onions with that node's own checks. {@code nodes} is UNREDACTED (it
     * carries the fingerprint the join needs); for a domain ADMIN each row first goes through
     * {@link TorNodeService#redactFor}, and only the onions it leaves are shown, with no node
     * identity, exactly as on the Tor addresses page.
     */
    static Tor torView(List<TorNodeView> nodes, List<TorHealth> health, List<Device> registry,
                       PrincipalDomain scope, Instant now) {
        Map<String, TorHealth> byNode = health.stream()
                .collect(Collectors.toMap(TorHealth::machineKeyFp, Function.identity(), (a, b) -> a));
        List<Onion> onions = new ArrayList<>();
        for (TorNodeView full : nodes) {
            TorNodeView v = scope.superadmin() ? full : TorNodeService.redactFor(full, scope.domain());
            if (v == null) {
                continue;
            }
            TorHealth h = byNode.get(full.node());
            if (v.primary() != null) {
                onions.add(onion(v.hostname(), null, true, v.primary(), h, TorHealth.PRIMARY_KEY, now));
            }
            for (Map.Entry<String, String> e : v.domains().entrySet()) {
                onions.add(onion(v.hostname(), e.getKey(), false, e.getValue(), h, e.getKey(), now));
            }
        }
        Source<Onion> os = onions.isEmpty() ? Source.notConnected(NO_ONIONS) : Source.connected(onions);
        return new Tor(now, os, clients(health, registry, scope));
    }

    /** Each Tor node's client, for a SUPERADMIN only (it names the node). */
    private static Source<TorClient> clients(List<TorHealth> health, List<Device> registry, PrincipalDomain scope) {
        if (!scope.superadmin()) {
            return Source.notConnected(CLIENTS_SUPERADMIN);
        }
        Map<String, Device> byFp = byFp(registry);
        List<TorClient> list = health.stream()
                .map(h -> new TorClient(hostnameOf(byFp.get(h.machineKeyFp())), h.socksUp(), h.checkedAt(),
                        h.reportedAt()))
                .toList();
        return list.isEmpty() ? Source.notConnected(NO_CHECKS) : Source.connected(list);
    }

    static Onion onion(String host, String domain, boolean primary, String address, TorHealth h, String key,
                       Instant now) {
        Boolean reachable = h == null ? null : h.onions().get(key);
        boolean fresh = h != null && h.checkedAt() != null && !h.checkedAt().isBefore(now.minus(TOR_FRESH));
        String state;
        String label;
        if (reachable == null) {
            state = NetworkViews.DEGRADED;
            label = "Not checked yet";
        } else if (!fresh) {
            state = NetworkViews.DEGRADED;
            label = "No recent check";
        } else if (reachable) {
            state = NetworkViews.UP;
            label = "Reachable over Tor";
        } else {
            state = NetworkViews.DOWN;
            label = "Not reachable over Tor";
        }
        return new Onion(host, domain, primary, address, state, label, h == null ? null : h.checkedAt());
    }

    // ── Local and service pipes (no source yet) ───────────────────────────────

    public Mono<Pending> local() {
        return Mono.just(new Pending(clock.instant(), Source.notConnected(LOCAL_REASON)));
    }

    public Mono<Pending> pipes() {
        return Mono.just(new Pending(clock.instant(), Source.notConnected(PIPES_REASON)));
    }

    // ── Overview ───────────────────────────────────────────────────────────────

    public Mono<Overview> overview(PrincipalDomain scope) {
        return Mono.zip(vpn(scope), tor(scope))
                .map(t -> overviewOf(t.getT1(), t.getT2(), clock.instant()));
    }

    static Overview overviewOf(Vpn vpn, Tor tor, Instant now) {
        return new Overview(now, List.of(
                new Link("local", NetworkViews.NOT_CONNECTED, "Not connected: " + LOCAL_REASON, null),
                vpnLink(vpn),
                torLink(tor),
                new Link("pipes", NetworkViews.NOT_CONNECTED, "Not connected: " + PIPES_REASON, null)));
    }

    static Link vpnLink(Vpn vpn) {
        if (!vpn.headscale().connected() && !vpn.tunnels().connected()) {
            return new Link("vpn", NetworkViews.NOT_CONNECTED, "Not connected: " + vpn.headscale().reason(), null);
        }
        List<Tunnel> tunnels = vpn.tunnels().items();
        long down = tunnels.stream().filter(t -> NetworkViews.DOWN.equals(t.state())).count();
        long degraded = tunnels.stream().filter(t -> NetworkViews.DEGRADED.equals(t.state())).count();
        List<Peer> peers = vpn.headscale().items();
        long online = peers.stream().filter(p -> Boolean.TRUE.equals(p.online())).count();
        String peerWords = vpn.headscale().connected()
                ? online + " of " + peers.size() + " mesh devices online" : "mesh VPN server not connected";
        Instant newest = tunnels.stream().map(Tunnel::reportedAt).filter(Objects::nonNull)
                .max(Comparator.naturalOrder()).orElse(vpn.headscale().connected() ? vpn.checkedAt() : null);
        if (down > 0) {
            return new Link("vpn", NetworkViews.DOWN, down + " egress tunnel(s) down; " + peerWords, newest);
        }
        if (degraded > 0) {
            return new Link("vpn", NetworkViews.DEGRADED, degraded + " egress tunnel(s) need a look; " + peerWords,
                    newest);
        }
        String tunnelWords = tunnels.isEmpty() ? "no egress tunnels" : tunnels.size() + " egress tunnel(s) up";
        return new Link("vpn", NetworkViews.UP, tunnelWords + "; " + peerWords, newest);
    }

    static Link torLink(Tor tor) {
        if (!tor.onions().connected()) {
            return new Link("tor", NetworkViews.NOT_CONNECTED, "Not connected: " + tor.onions().reason(), null);
        }
        List<Onion> onions = tor.onions().items();
        long down = onions.stream().filter(o -> NetworkViews.DOWN.equals(o.state())).count();
        long unknown = onions.stream().filter(o -> NetworkViews.DEGRADED.equals(o.state())).count();
        Instant newest = onions.stream().map(Onion::checkedAt).filter(Objects::nonNull)
                .max(Comparator.naturalOrder()).orElse(null);
        if (down > 0) {
            return new Link("tor", NetworkViews.DOWN, down + " of " + onions.size() + " onion(s) not reachable", newest);
        }
        if (unknown > 0) {
            return new Link("tor", NetworkViews.DEGRADED, unknown + " of " + onions.size()
                    + " onion(s) without a recent check", newest);
        }
        return new Link("tor", NetworkViews.UP, "All " + onions.size() + " onion(s) reachable", newest);
    }

    // ── helpers ────────────────────────────────────────────────────────────────

    /** SUPERADMIN: everything. ADMIN: a registered device of their own domain only. */
    static boolean visible(Device d, PrincipalDomain scope) {
        if (scope.superadmin()) {
            return true;
        }
        return d != null && scope.domain() != null && scope.domain().equals(d.domain());
    }

    private static Map<String, Device> byFp(List<Device> registry) {
        return registry.stream()
                .collect(Collectors.toMap(Device::machineKeyFp, Function.identity(), (a, b) -> a));
    }

    private static String hostnameOf(Device d) {
        return d == null ? null : d.hostname();
    }
}

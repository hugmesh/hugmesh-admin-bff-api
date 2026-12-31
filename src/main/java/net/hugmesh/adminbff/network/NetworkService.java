package net.hugmesh.adminbff.network;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.device.Device;
import net.hugmesh.adminbff.device.DeviceRegistryRepository;
import net.hugmesh.adminbff.device.HeadscaleNodesClient;
import net.hugmesh.adminbff.device.HeadscalePeer;
import net.hugmesh.adminbff.device.HeadscalePeers;
import net.hugmesh.adminbff.network.NetworkViews.History;
import net.hugmesh.adminbff.network.NetworkViews.Link;
import net.hugmesh.adminbff.network.NetworkViews.Local;
import net.hugmesh.adminbff.network.NetworkViews.LocalLink;
import net.hugmesh.adminbff.network.NetworkViews.LocalProbe;
import net.hugmesh.adminbff.network.NetworkViews.NodeLinks;
import net.hugmesh.adminbff.network.NetworkViews.Onion;
import net.hugmesh.adminbff.network.NetworkViews.Overview;
import net.hugmesh.adminbff.network.NetworkViews.Peer;
import net.hugmesh.adminbff.network.NetworkViews.Pipe;
import net.hugmesh.adminbff.network.NetworkViews.Pipes;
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
import java.util.HashMap;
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
 * as up. A figure the history cannot give (too few samples) is {@code null}, never 0.
 *
 * <h3>Time window</h3>
 * The VPN, Tor and Local views take a window ({@link NetworkWindow}: 5 min, 1 h, 24 h) and add
 * each item's {@link History} from {@code network_sample}; the Service pipes view asks the
 * metrics query endpoint over the same window.
 *
 * <h3>Service pipes</h3>
 * The rates are mesh-wide (every domain's requests together), so they are shown to a
 * SUPERADMIN only; a domain ADMIN is told so.
 */
@Service
public class NetworkService {

    /** The VPN agent runs every minute; five missed runs is stale. */
    static final Duration VPN_FRESH = Duration.ofMinutes(5);
    /** Tor nodes check their onions every five minutes; three missed checks is stale. */
    static final Duration TOR_FRESH = Duration.ofMinutes(15);
    /** WireGuard re-handshakes about every two minutes on a tunnel that carries traffic. */
    static final Duration HANDSHAKE_FRESH = Duration.ofMinutes(3);

    /** The link agent runs every minute; three missed runs is stale. */
    static final Duration LOCAL_FRESH = Duration.ofMinutes(3);
    /** A pipe whose 5xx share reaches this is degraded; {@link #PIPE_DOWN} or more is down. */
    static final double PIPE_DEGRADED = 0.01;
    static final double PIPE_DOWN = 0.25;

    static final String LOCAL_REASON = "No node has reported its own links and probes yet.";
    static final String PIPES_REASON = "Service pipe rates need the metrics query endpoint, "
            + "which is not connected to the admin service yet.";
    static final String PIPES_SILENT = "The metrics query endpoint did not answer.";
    static final String PIPES_SUPERADMIN = "Service pipe rates cover the whole mesh and are shown to a superadmin.";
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
    private final PipeMetricsClient metrics;
    private final Clock clock;

    @Autowired
    public NetworkService(NetworkReportStore store, DeviceRegistryRepository devices,
                          HeadscaleNodesClient headscale, TorNodeService tor, PipeMetricsClient metrics) {
        this(store, devices, headscale, tor, metrics, Clock.systemUTC());
    }

    NetworkService(NetworkReportStore store, DeviceRegistryRepository devices,
                   HeadscaleNodesClient headscale, TorNodeService tor, PipeMetricsClient metrics, Clock clock) {
        this.store = store;
        this.devices = devices;
        this.headscale = headscale;
        this.tor = tor;
        this.metrics = metrics;
        this.clock = clock;
    }

    // ── VPN ────────────────────────────────────────────────────────────────────

    public Mono<Vpn> vpn(PrincipalDomain scope, NetworkWindow window) {
        Instant now = clock.instant();
        return Mono.zip(headscale.listPeers(), store.listVpn().collectList(), devices.listAll().collectList(),
                        history(NetworkSample.VPN, window, now))
                .map(t -> vpnView(t.getT1(), headscale.enabled(), t.getT2(), t.getT3(), scope, now, window,
                        t.getT4()));
    }

    static Vpn vpnView(HeadscalePeers peers, boolean headscaleOn, List<VpnTunnelReport> reports,
                       List<Device> registry, PrincipalDomain scope, Instant now) {
        return vpnView(peers, headscaleOn, reports, registry, scope, now, NetworkWindow.DEFAULT, Map.of());
    }

    static Vpn vpnView(HeadscalePeers peers, boolean headscaleOn, List<VpnTunnelReport> reports,
                       List<Device> registry, PrincipalDomain scope, Instant now, NetworkWindow window,
                       Map<String, List<NetworkSample>> history) {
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
                History h = NetworkHistory.of(window,
                        history.getOrDefault(NetworkSample.subject(r.machineKeyFp(), null), List.of()));
                tunnels.add(tunnel(r, d, now, h));
            }
        }
        Source<Tunnel> tn = tunnels.isEmpty() ? Source.notConnected(NO_TUNNELS) : Source.connected(tunnels);
        return new Vpn(now, window.key(), hs, tn);
    }

    static Tunnel tunnel(VpnTunnelReport r, Device d, Instant now) {
        return tunnel(r, d, now, NetworkHistory.of(NetworkWindow.DEFAULT, List.of()));
    }

    /** Judge one tunnel: down if the agent failed or the interface is down, else by freshness. */
    static Tunnel tunnel(VpnTunnelReport r, Device d, Instant now, History history) {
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
                r.rxBytes(), r.txBytes(), r.reportedAt(), history);
    }

    // ── Tor ────────────────────────────────────────────────────────────────────

    public Mono<Tor> tor(PrincipalDomain scope, NetworkWindow window) {
        Instant now = clock.instant();
        return Mono.zip(tor.listUnredacted().collectList(), store.listTor().collectList(),
                        devices.listAll().collectList(), history(NetworkSample.TOR, window, now))
                .map(t -> torView(t.getT1(), t.getT2(), t.getT3(), scope, now, window, t.getT4()));
    }

    /**
     * Join each node's onions with that node's own checks. {@code nodes} is UNREDACTED (it
     * carries the fingerprint the join needs); for a domain ADMIN each row first goes through
     * {@link TorNodeService#redactFor}, and only the onions it leaves are shown, with no node
     * identity, exactly as on the Tor addresses page.
     */
    static Tor torView(List<TorNodeView> nodes, List<TorHealth> health, List<Device> registry,
                       PrincipalDomain scope, Instant now) {
        return torView(nodes, health, registry, scope, now, NetworkWindow.DEFAULT, Map.of());
    }

    static Tor torView(List<TorNodeView> nodes, List<TorHealth> health, List<Device> registry,
                       PrincipalDomain scope, Instant now, NetworkWindow window,
                       Map<String, List<NetworkSample>> history) {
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
                onions.add(onion(v.hostname(), null, true, v.primary(), h, TorHealth.PRIMARY_KEY, now,
                        NetworkHistory.of(window, history.getOrDefault(
                                NetworkSample.subject(full.node(), TorHealth.PRIMARY_KEY), List.of()))));
            }
            for (Map.Entry<String, String> e : v.domains().entrySet()) {
                onions.add(onion(v.hostname(), e.getKey(), false, e.getValue(), h, e.getKey(), now,
                        NetworkHistory.of(window, history.getOrDefault(
                                NetworkSample.subject(full.node(), e.getKey()), List.of()))));
            }
        }
        Source<Onion> os = onions.isEmpty() ? Source.notConnected(NO_ONIONS) : Source.connected(onions);
        return new Tor(now, window.key(), os, clients(health, registry, scope));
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
        return onion(host, domain, primary, address, h, key, now, NetworkHistory.of(NetworkWindow.DEFAULT, List.of()));
    }

    static Onion onion(String host, String domain, boolean primary, String address, TorHealth h, String key,
                       Instant now, History history) {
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
        return new Onion(host, domain, primary, address, state, label, h == null ? null : h.checkedAt(), history);
    }

    // ── Local ──────────────────────────────────────────────────────────────────

    public Mono<Local> local(PrincipalDomain scope, NetworkWindow window) {
        Instant now = clock.instant();
        return Mono.zip(store.listLinks().collectList(), devices.listAll().collectList(),
                        history(NetworkSample.LINK, window, now), history(NetworkSample.PROBE, window, now))
                .map(t -> localView(t.getT1(), t.getT2(), scope, now, window, t.getT3(), t.getT4()));
    }

    /**
     * Each node's interfaces and probes, scoped like the VPN tunnels (a registered node of the
     * admin's own domain; a SUPERADMIN sees all). A probe target that is an address another
     * node in scope reported is named by that node's hostname.
     */
    static Local localView(List<NodeLinkReport> reports, List<Device> registry, PrincipalDomain scope, Instant now,
                           NetworkWindow window, Map<String, List<NetworkSample>> links,
                           Map<String, List<NetworkSample>> probes) {
        Map<String, Device> byFp = byFp(registry);
        List<NodeLinkReport> inScope = new ArrayList<>();
        for (NodeLinkReport r : reports) {
            Device d = byFp.get(r.machineKeyFp());
            if (d != null && visible(d, scope)) {
                inScope.add(r);
            }
        }
        Map<String, String> hostByAddress = new HashMap<>();
        for (NodeLinkReport r : inScope) {
            for (NodeLinkReport.Iface i : r.links()) {
                for (String a : i.addresses()) {
                    hostByAddress.putIfAbsent(bare(a), byFp.get(r.machineKeyFp()).hostname());
                }
            }
        }
        List<NodeLinks> nodes = new ArrayList<>();
        for (NodeLinkReport r : inScope) {
            nodes.add(nodeLinks(r, byFp.get(r.machineKeyFp()), now, window, links, probes, hostByAddress));
        }
        nodes.sort(Comparator.comparing(NodeLinks::hostname, Comparator.nullsLast(Comparator.naturalOrder())));
        return new Local(now, window.key(), nodes.isEmpty() ? Source.notConnected(LOCAL_REASON) : Source.connected(nodes));
    }

    static NodeLinks nodeLinks(NodeLinkReport r, Device d, Instant now, NetworkWindow window,
                               Map<String, List<NetworkSample>> linkHistory,
                               Map<String, List<NetworkSample>> probeHistory, Map<String, String> hostByAddress) {
        List<LocalLink> links = new ArrayList<>();
        for (NodeLinkReport.Iface i : r.links()) {
            History h = NetworkHistory.of(window,
                    linkHistory.getOrDefault(NetworkSample.subject(r.machineKeyFp(), i.name()), List.of()));
            links.add(localLink(i, h));
        }
        List<LocalProbe> probes = new ArrayList<>();
        for (NodeLinkReport.Probe p : r.probes()) {
            History h = NetworkHistory.of(window,
                    probeHistory.getOrDefault(NetworkSample.subject(r.machineKeyFp(), p.target()), List.of()));
            String peer = hostByAddress.get(p.target());
            probes.add(localProbe(p, d.hostname().equals(peer) ? null : peer, h));
        }
        boolean stale = r.reportedAt() == null || r.reportedAt().isBefore(now.minus(LOCAL_FRESH));
        long linksUp = links.stream().filter(l -> NetworkViews.UP.equals(l.state())).count();
        long probesDown = probes.stream().filter(p -> NetworkViews.DOWN.equals(p.state())).count();
        long needLook = links.stream().filter(l -> !NetworkViews.UP.equals(l.state())).count()
                + probes.stream().filter(p -> !NetworkViews.UP.equals(p.state())).count();
        String state;
        String label;
        if (stale) {
            state = NetworkViews.DEGRADED;
            label = "No recent report from this node";
        } else if (links.isEmpty() && probes.isEmpty()) {
            state = NetworkViews.DEGRADED;
            label = "The node reported no interfaces";
        } else if (!links.isEmpty() && linksUp == 0) {
            state = NetworkViews.DOWN;
            label = "No interface is up";
        } else if (!probes.isEmpty() && probesDown == probes.size()) {
            state = NetworkViews.DOWN;
            label = "No probe got an answer";
        } else if (needLook > 0) {
            state = NetworkViews.DEGRADED;
            label = needLook + (needLook == 1 ? " item needs" : " items need") + " a look";
        } else {
            state = NetworkViews.UP;
            label = linksUp + (linksUp == 1 ? " interface" : " interfaces") + " up"
                    + (probes.isEmpty() ? "" : "; every probe answered");
        }
        return new NodeLinks(d.hostname(), d.domain(), state, label, r.checkedAt(), r.reportedAt(), links, probes);
    }

    /** Judge one interface by its operstate, then by new errors in the window. */
    static LocalLink localLink(NodeLinkReport.Iface i, History h) {
        String op = i.operState();
        String state;
        String label;
        if ("up".equals(op) || ("unknown".equals(op) && !i.addresses().isEmpty())) {
            if (h.errors() != null && h.errors() > 0) {
                state = NetworkViews.DEGRADED;
                label = "Up, " + h.errors() + " new error(s) in the window";
            } else {
                state = NetworkViews.UP;
                label = "up".equals(op) ? "Up" : "Up (the driver does not report its state)";
            }
        } else if ("down".equals(op) || "lowerlayerdown".equals(op) || "notpresent".equals(op)) {
            state = NetworkViews.DOWN;
            label = "Down";
        } else {
            state = NetworkViews.DEGRADED;
            label = op == null ? "State not reported" : "State: " + op;
        }
        return new LocalLink(i.name(), op, state, label, i.addresses(), i.speedMbps(), i.rxBytes(), i.txBytes(),
                i.rxErrors(), i.txErrors(), h);
    }

    /** Judge one probe: no answer is down, some loss is degraded. */
    static LocalProbe localProbe(NodeLinkReport.Probe p, String peer, History h) {
        double loss = p.lossPct();
        String state;
        String label;
        if (p.received() <= 0) {
            state = NetworkViews.DOWN;
            label = "No answer";
        } else if (loss > 0) {
            state = NetworkViews.DEGRADED;
            label = Math.round(loss) + "% of packets lost";
        } else {
            state = NetworkViews.UP;
            label = p.rttMs() == null ? "Answered" : "Answered in " + ms(p.rttMs());
        }
        return new LocalProbe(p.target(), p.label(), peer, state, label, p.sent(), p.received(), loss, p.rttMs(), h);
    }

    private static String ms(double v) {
        return v < 10 ? String.format(java.util.Locale.ROOT, "%.1f ms", v) : Math.round(v) + " ms";
    }

    /** An address without its prefix length. */
    static String bare(String cidr) {
        int slash = cidr.indexOf('/');
        return slash < 0 ? cidr : cidr.substring(0, slash);
    }

    // ── Service pipes ──────────────────────────────────────────────────────────

    public Mono<Pipes> pipes(PrincipalDomain scope, NetworkWindow window) {
        Instant now = clock.instant();
        if (!scope.superadmin()) {
            return Mono.just(new Pipes(now, window.key(), Source.notConnected(PIPES_SUPERADMIN)));
        }
        if (!metrics.configured()) {
            return Mono.just(new Pipes(now, window.key(), Source.notConnected(PIPES_REASON)));
        }
        return metrics.rates(window)
                .map(rates -> pipesView(metrics.services(), rates, now, window))
                .onErrorResume(e -> Mono.just(new Pipes(now, window.key(), Source.notConnected(PIPES_SILENT))));
    }

    static Pipes pipesView(List<String> services, Map<String, PipeMetricsClient.Rates> rates, Instant now,
                           NetworkWindow window) {
        List<Pipe> pipes = new ArrayList<>();
        for (String app : services) {
            pipes.add(pipe(app, rates.get(app), window));
        }
        return new Pipes(now, window.key(), Source.connected(pipes));
    }

    /** Judge one pipe by its 5xx share; no series or no requests is degraded ("nothing seen"). */
    static Pipe pipe(String app, PipeMetricsClient.Rates r, NetworkWindow window) {
        String to = PipeMetricsClient.nameOf(app);
        if (r == null || r.requestsPerSec() == null || r.requestsPerSec() <= 0) {
            return new Pipe(app, "Gateway", to, NetworkViews.DEGRADED, "No requests seen in the last " + words(window),
                    r == null ? null : r.requestsPerSec(), null, null);
        }
        Double ratio = r.errorsPerSec() == null ? null : Math.min(1.0, r.errorsPerSec() / r.requestsPerSec());
        Double latency = r.meanLatencySec() == null ? null : r.meanLatencySec() * 1000.0;
        String state;
        String label;
        if (ratio != null && ratio >= PIPE_DOWN) {
            state = NetworkViews.DOWN;
            label = Math.round(ratio * 100) + "% of requests failed";
        } else if (ratio != null && ratio >= PIPE_DEGRADED) {
            state = NetworkViews.DEGRADED;
            label = String.format(java.util.Locale.ROOT, "%.1f%% of requests failed", ratio * 100);
        } else {
            state = NetworkViews.UP;
            label = "Answering";
        }
        return new Pipe(app, "Gateway", to, state, label, r.requestsPerSec(), ratio, latency);
    }

    static String words(NetworkWindow w) {
        return switch (w) {
            case FIVE_MINUTES -> "5 minutes";
            case ONE_HOUR -> "hour";
            case ONE_DAY -> "24 hours";
        };
    }

    // ── Overview ───────────────────────────────────────────────────────────────

    public Mono<Overview> overview(PrincipalDomain scope) {
        NetworkWindow w = NetworkWindow.FIVE_MINUTES;
        return Mono.zip(vpn(scope, w), tor(scope, w), local(scope, w), pipes(scope, w))
                .map(t -> overviewOf(t.getT1(), t.getT2(), t.getT3(), t.getT4(), clock.instant()));
    }

    static Overview overviewOf(Vpn vpn, Tor tor, Instant now) {
        return overviewOf(vpn, tor, new Local(now, NetworkWindow.DEFAULT.key(), Source.notConnected(LOCAL_REASON)),
                new Pipes(now, NetworkWindow.DEFAULT.key(), Source.notConnected(PIPES_REASON)), now);
    }

    static Overview overviewOf(Vpn vpn, Tor tor, Local local, Pipes pipes, Instant now) {
        return new Overview(now, List.of(localLinkOf(local), vpnLink(vpn), torLink(tor), pipesLink(pipes)));
    }

    static Link localLinkOf(Local local) {
        if (!local.nodes().connected()) {
            return new Link("local", NetworkViews.NOT_CONNECTED, "Not connected: " + local.nodes().reason(), null);
        }
        List<NodeLinks> nodes = local.nodes().items();
        long down = nodes.stream().filter(n -> NetworkViews.DOWN.equals(n.state())).count();
        long degraded = nodes.stream().filter(n -> NetworkViews.DEGRADED.equals(n.state())).count();
        Instant newest = nodes.stream().map(NodeLinks::reportedAt).filter(Objects::nonNull)
                .max(Comparator.naturalOrder()).orElse(null);
        if (down > 0) {
            return new Link("local", NetworkViews.DOWN, down + " of " + nodes.size() + " node(s) cut off", newest);
        }
        if (degraded > 0) {
            return new Link("local", NetworkViews.DEGRADED, degraded + " of " + nodes.size() + " node(s) need a look",
                    newest);
        }
        return new Link("local", NetworkViews.UP, "All " + nodes.size() + " node(s) linked", newest);
    }

    static Link pipesLink(Pipes pipes) {
        if (!pipes.pipes().connected()) {
            return new Link("pipes", NetworkViews.NOT_CONNECTED, "Not connected: " + pipes.pipes().reason(), null);
        }
        List<Pipe> list = pipes.pipes().items();
        long down = list.stream().filter(p -> NetworkViews.DOWN.equals(p.state())).count();
        long degraded = list.stream().filter(p -> NetworkViews.DEGRADED.equals(p.state())).count();
        if (down > 0) {
            return new Link("pipes", NetworkViews.DOWN, down + " of " + list.size() + " service(s) failing",
                    pipes.checkedAt());
        }
        if (degraded > 0) {
            return new Link("pipes", NetworkViews.DEGRADED, degraded + " of " + list.size()
                    + " service(s) need a look", pipes.checkedAt());
        }
        return new Link("pipes", NetworkViews.UP, "All " + list.size() + " service(s) answering", pipes.checkedAt());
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

    /** One kind's history over the window, by subject; a store failure is no history, not an error. */
    private Mono<Map<String, List<NetworkSample>>> history(String kind, NetworkWindow window, Instant now) {
        return store.samples(kind, NetworkHistory.since(window, now)).collectList()
                .map(NetworkHistory::bySubject)
                .onErrorResume(e -> Mono.just(Map.of()));
    }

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

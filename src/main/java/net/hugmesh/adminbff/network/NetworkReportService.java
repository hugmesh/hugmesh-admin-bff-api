package net.hugmesh.adminbff.network;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.device.DeviceRegistryRepository;
import net.hugmesh.adminbff.tor.TorOnionRules;
import net.hugmesh.adminbff.web.dto.LinkStats;
import net.hugmesh.adminbff.web.dto.NodeLinkReportRequest;
import net.hugmesh.adminbff.web.dto.ProbeResult;
import net.hugmesh.adminbff.web.dto.TorHealthReport;
import net.hugmesh.adminbff.web.dto.VpnTunnelStats;
import net.hugmesh.commons.web.ApiException;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The write half of the Network page's node telemetry (hugmesh-generator#1575): the health
 * part of a Tor onion report, the tunnel part of an egress VPN report, and a node's own link
 * report. The first two are BEST-EFFORT: a part that breaks the rules is dropped and logged,
 * never a refusal of the report it rides on, and a store failure never fails that report
 * either. Every stored report also appends its history rows ({@code network_sample}), behind
 * the page's time window; a history failure is logged and never fails a report. Nothing
 * written here decides access.
 */
@Service
public class NetworkReportService {

    private static final Logger log = LoggerFactory.getLogger(NetworkReportService.class);

    private final NetworkReportStore store;
    private final DeviceRegistryRepository devices;
    private final Clock clock;

    @Autowired
    public NetworkReportService(NetworkReportStore store, DeviceRegistryRepository devices) {
        this(store, devices, Clock.systemUTC());
    }

    NetworkReportService(NetworkReportStore store, DeviceRegistryRepository devices, Clock clock) {
        this.store = store;
        this.devices = devices;
        this.clock = clock;
    }

    /** Store a node's Tor health, or nothing when it has none or it breaks the rules. */
    public Mono<Void> recordTor(String machineKeyFp, TorHealthReport health) {
        if (health == null) {
            return Mono.empty();
        }
        TorHealth h = torHealth(machineKeyFp, health, clock.instant());
        if (h == null) {
            log.warn("[network] Tor health from fp={} dropped: it breaks the report rules", machineKeyFp);
            return Mono.empty();
        }
        return store.upsertTor(h)
                .then(Mono.defer(() -> history(machineKeyFp, torSamples(machineKeyFp, h, clock.instant()))))
                .onErrorResume(e -> {
                    log.warn("[network] Tor health from fp={} not stored: {}", machineKeyFp, e.toString());
                    return Mono.empty();
                });
    }

    /**
     * Store a registered node's egress VPN outcome and tunnel counters. An unknown fingerprint
     * stores nothing (the same fail-closed rule as the propagation report it rides on).
     */
    public Mono<Void> recordVpn(String machineKeyFp, String state, VpnTunnelStats tunnel) {
        return devices.findByMachineKey(machineKeyFp)
                .flatMap(d -> {
                    VpnTunnelReport r = vpnReport(d.machineKeyFp(), state, tunnel);
                    return store.upsertVpn(r)
                            .then(Mono.defer(() -> history(d.machineKeyFp(), List.of(vpnSample(r, clock.instant())))));
                })
                .onErrorResume(e -> {
                    log.warn("[network] VPN report from fp={} not stored: {}", machineKeyFp, e.toString());
                    return Mono.empty();
                });
    }

    /**
     * Store a registered node's link report (interfaces and probes) and its history rows. An
     * unknown fingerprint stores nothing ({@code false}), the same fail-closed rule as the VPN
     * report: an unregistered node's view of the network is never shown. A {@code checkedAt}
     * that is not RFC 3339 is a 422 (this endpoint carries nothing else); one ahead of this
     * BFF's clock is stored as now.
     */
    public Mono<Boolean> recordLocal(NodeLinkReportRequest body) {
        return Mono.defer(() -> {
            Instant now = clock.instant();
            NodeLinkReport r = linkReport(body, now);
            return devices.findByMachineKey(body.machineKeyFp())
                    .flatMap(d -> store.upsertLinks(r)
                            .then(Mono.defer(() -> history(r.machineKeyFp(), linkSamples(r, now))))
                            .thenReturn(Boolean.TRUE))
                    .defaultIfEmpty(Boolean.FALSE);
        });
    }

    static NodeLinkReport linkReport(NodeLinkReportRequest body, Instant now) {
        Instant checkedAt = null;
        if (body.checkedAt() != null && !body.checkedAt().isBlank()) {
            try {
                checkedAt = OffsetDateTime.parse(body.checkedAt()).toInstant();
            } catch (DateTimeParseException ex) {
                throw ApiException.unprocessable("checkedAt is not an RFC 3339 time");
            }
            if (checkedAt.isAfter(now)) {
                checkedAt = now;
            }
        }
        List<NodeLinkReport.Iface> links = new ArrayList<>();
        if (body.links() != null) {
            for (LinkStats l : body.links()) {
                links.add(new NodeLinkReport.Iface(l.name(), l.operState(), l.addresses(), l.speedMbps(),
                        l.rxBytes(), l.txBytes(), l.rxErrors(), l.txErrors()));
            }
        }
        List<NodeLinkReport.Probe> probes = new ArrayList<>();
        if (body.probes() != null) {
            for (ProbeResult p : body.probes()) {
                if (p.received() > p.sent()) {
                    throw ApiException.unprocessable("a probe cannot receive more packets than it sent");
                }
                probes.add(new NodeLinkReport.Probe(p.target(), p.label(), p.sent(), p.received(),
                        p.received() == 0 ? null : p.rttMs()));
            }
        }
        return new NodeLinkReport(body.machineKeyFp(), links, probes, checkedAt, null);
    }

    // ── history rows ─────────────────────────────────────────────────────────────

    private Mono<Void> history(String machineKeyFp, List<NetworkSample> samples) {
        return store.appendSamples(samples)
                .onErrorResume(e -> {
                    log.warn("[network] history from fp={} not stored: {}", machineKeyFp, e.toString());
                    return Mono.empty();
                });
    }

    /** One row per onion the node checked: reachable or not. */
    static List<NetworkSample> torSamples(String machineKeyFp, TorHealth h, Instant now) {
        List<NetworkSample> out = new ArrayList<>();
        for (Map.Entry<String, Boolean> e : h.onions().entrySet()) {
            out.add(new NetworkSample(NetworkSample.TOR, NetworkSample.subject(machineKeyFp, e.getKey()), now,
                    e.getValue(), null, null, null, null, null));
        }
        return out;
    }

    /** One row for the tunnel: up unless the agent failed or the interface is down. */
    static NetworkSample vpnSample(VpnTunnelReport r, Instant now) {
        boolean up = !"failed".equals(r.state()) && !Boolean.FALSE.equals(r.up());
        return new NetworkSample(NetworkSample.VPN, NetworkSample.subject(r.machineKeyFp(), null), now, up,
                r.rxBytes(), r.txBytes(), null, null, null);
    }

    /** One row per interface (operstate up, counters) and per probe (answered, round trip, loss). */
    static List<NetworkSample> linkSamples(NodeLinkReport r, Instant now) {
        List<NetworkSample> out = new ArrayList<>();
        for (NodeLinkReport.Iface i : r.links()) {
            Boolean up = i.operState() == null ? null : "up".equals(i.operState());
            out.add(new NetworkSample(NetworkSample.LINK, NetworkSample.subject(r.machineKeyFp(), i.name()), now,
                    up, i.rxBytes(), i.txBytes(), i.errors(), null, null));
        }
        for (NodeLinkReport.Probe p : r.probes()) {
            out.add(new NetworkSample(NetworkSample.PROBE, NetworkSample.subject(r.machineKeyFp(), p.target()), now,
                    p.received() > 0, null, null, null, p.rttMs(), p.lossPct()));
        }
        return out;
    }

    /**
     * The stored form of a health part, or {@code null} when it breaks a rule: every key is
     * {@link TorHealth#PRIMARY_KEY} or a domain slug, every value {@code up} or {@code down}, at
     * most one more check than the domain limit, and {@code checkedAt} RFC 3339. A
     * {@code checkedAt} ahead of this BFF's clock is stored as now, so a node with a fast
     * clock cannot keep its checks looking fresh.
     */
    static TorHealth torHealth(String machineKeyFp, TorHealthReport health, Instant now) {
        Map<String, String> raw = health.onions() == null ? Map.of() : health.onions();
        if (raw.size() > TorOnionRules.MAX_DOMAINS + 1) {
            return null;
        }
        Map<String, Boolean> onions = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : raw.entrySet()) {
            boolean keyOk = TorHealth.PRIMARY_KEY.equals(e.getKey()) || TorOnionRules.isSlug(e.getKey());
            if (!keyOk || !("up".equals(e.getValue()) || "down".equals(e.getValue()))) {
                return null;
            }
            onions.put(e.getKey(), "up".equals(e.getValue()));
        }
        Instant checkedAt = null;
        if (health.checkedAt() != null && !health.checkedAt().isBlank()) {
            try {
                checkedAt = OffsetDateTime.parse(health.checkedAt()).toInstant();
            } catch (DateTimeParseException ex) {
                return null;
            }
            if (checkedAt.isAfter(now)) {
                checkedAt = now;
            }
        }
        return new TorHealth(machineKeyFp, health.socksUp(), onions, checkedAt, null);
    }

    /** The stored form of a VPN report; a handshake of 0 (WireGuard's "never") is none. */
    static VpnTunnelReport vpnReport(String machineKeyFp, String state, VpnTunnelStats t) {
        if (t == null) {
            return new VpnTunnelReport(machineKeyFp, state, null, null, null, null, null, null);
        }
        Instant handshake = t.lastHandshake() == null || t.lastHandshake() <= 0
                ? null : Instant.ofEpochSecond(t.lastHandshake());
        return new VpnTunnelReport(machineKeyFp, state, t.interfaceName(), t.up(), handshake,
                t.rxBytes(), t.txBytes(), null);
    }
}

package net.hugmesh.adminbff.network;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.device.DeviceRegistryRepository;
import net.hugmesh.adminbff.tor.TorOnionRules;
import net.hugmesh.adminbff.web.dto.TorHealthReport;
import net.hugmesh.adminbff.web.dto.VpnTunnelStats;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The write half of the Network page's node telemetry (hugmesh-generator#1575): the health
 * part of a Tor onion report and the tunnel part of an egress VPN report. Both are
 * BEST-EFFORT: a part that breaks the rules is dropped and logged, never a refusal of the
 * report it rides on, and a store failure never fails that report either. Nothing written
 * here decides access.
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
                .flatMap(d -> store.upsertVpn(vpnReport(d.machineKeyFp(), state, tunnel)))
                .onErrorResume(e -> {
                    log.warn("[network] VPN report from fp={} not stored: {}", machineKeyFp, e.toString());
                    return Mono.empty();
                });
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

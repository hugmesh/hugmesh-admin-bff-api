package net.hugmesh.adminbff.network;

import java.time.Instant;

/**
 * What one node's egress VPN agent last said (hugmesh-generator#1575): its outcome and the
 * tunnel's own counters. Telemetry, not authority.
 *
 * @param machineKeyFp    the fingerprint the node reports as its own
 * @param state           {@code applied} / {@code failed} / {@code degraded}
 * @param iface           the tunnel interface, e.g. {@code wg0}; {@code null} if unsaid
 * @param up              whether the interface was up; {@code null} if unsaid
 * @param lastHandshakeAt the tunnel's last WireGuard handshake; {@code null} if none
 * @param rxBytes         bytes received over the tunnel; {@code null} if unsaid
 * @param txBytes         bytes sent over the tunnel; {@code null} if unsaid
 * @param reportedAt      when this BFF stored the report
 */
public record VpnTunnelReport(
        String machineKeyFp,
        String state,
        String iface,
        Boolean up,
        Instant lastHandshakeAt,
        Long rxBytes,
        Long txBytes,
        Instant reportedAt) {
}

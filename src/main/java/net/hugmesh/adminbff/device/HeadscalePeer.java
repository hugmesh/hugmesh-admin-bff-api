package net.hugmesh.adminbff.device;

import java.time.Instant;
import java.util.List;

/**
 * One node of the mesh VPN as headscale reports it, with its live state, for the admin
 * Network page (hugmesh-generator#1575). Read-only telemetry: nothing here decides access.
 *
 * @param machineKeyFp the fingerprint in the configured field ({@code fp-field}), the key the
 *                     page joins {@code device_registry} on
 * @param hostname     headscale's given name (or name)
 * @param user         the headscale user the node enrolled under
 * @param online       whether headscale sees the node connected now; {@code null} if unsaid
 * @param lastSeen     when headscale last heard from it; {@code null} if never
 * @param expiry       when its node key expires; {@code null} if it does not
 * @param addresses    its tailnet addresses
 */
public record HeadscalePeer(
        String machineKeyFp,
        String hostname,
        String user,
        Boolean online,
        Instant lastSeen,
        Instant expiry,
        List<String> addresses) {

    public HeadscalePeer {
        addresses = addresses == null ? List.of() : List.copyOf(addresses);
    }
}

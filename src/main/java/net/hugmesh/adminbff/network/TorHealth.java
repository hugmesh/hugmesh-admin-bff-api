package net.hugmesh.adminbff.network;

import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

/**
 * What one Tor node last said about its live Tor state (hugmesh-generator#1575): whether its
 * SOCKS port answered, and for each onion it exports whether a request to it over Tor got an
 * answer. Telemetry, not authority.
 *
 * @param machineKeyFp the fingerprint the node reports as its own
 * @param socksUp      whether the node's Tor client answered on its SOCKS port; {@code null} if unsaid
 * @param onions       {@code key -> reachable}: key {@link #PRIMARY_KEY} for the mesh's own
 *                     onion, else the domain slug; sorted
 * @param checkedAt    when the node ran the checks (its clock); {@code null} if it sent none
 * @param reportedAt   when this BFF stored the report
 */
public record TorHealth(
        String machineKeyFp,
        Boolean socksUp,
        Map<String, Boolean> onions,
        Instant checkedAt,
        Instant reportedAt) {

    /** The key of the mesh's own onion; no domain slug can start with {@code @}. */
    public static final String PRIMARY_KEY = "@primary";

    public TorHealth {
        onions = Collections.unmodifiableMap(new TreeMap<>(onions == null ? Map.of() : onions));
    }

    /** One {@code <key> up|down} line per onion, sorted; empty map -> empty string. */
    static String encode(Map<String, Boolean> onions) {
        StringBuilder sb = new StringBuilder();
        if (onions != null) {
            for (Map.Entry<String, Boolean> e : new TreeMap<>(onions).entrySet()) {
                sb.append(e.getKey()).append(' ').append(Boolean.TRUE.equals(e.getValue()) ? "up" : "down")
                        .append('\n');
            }
        }
        return sb.toString();
    }

    /** Inverse of {@link #encode}; a line that is not {@code <key> up|down} is skipped. */
    static Map<String, Boolean> decode(String stored) {
        TreeMap<String, Boolean> out = new TreeMap<>();
        if (stored == null || stored.isEmpty()) {
            return out;
        }
        for (String line : stored.split("\n")) {
            String[] parts = line.split(" ");
            if (parts.length == 2 && !parts[0].isEmpty() && ("up".equals(parts[1]) || "down".equals(parts[1]))) {
                out.put(parts[0], "up".equals(parts[1]));
            }
        }
        return out;
    }
}

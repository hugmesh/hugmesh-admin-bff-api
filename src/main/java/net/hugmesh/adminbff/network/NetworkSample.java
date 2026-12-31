package net.hugmesh.adminbff.network;

import java.time.Instant;

/**
 * One row of the Network page's history (hugmesh-generator#1575): what one subject looked like
 * when a node reported it. Append-only; kept 25 hours.
 *
 * @param kind      {@link #VPN}, {@link #TOR}, {@link #LINK} or {@link #PROBE}
 * @param subject   what it is about: the node's fingerprint, then a space and the onion key,
 *                  interface or probe target ({@link #subject})
 * @param sampledAt when this BFF stored it
 * @param up        whether it was up / reachable / answered; {@code null} if unknown
 * @param rxBytes   a byte counter, received; {@code null} if unsaid
 * @param txBytes   a byte counter, sent; {@code null} if unsaid
 * @param errors    an error counter; {@code null} if unsaid
 * @param rttMs     a round trip; {@code null} if none
 * @param lossPct   packet loss, 0 to 100; {@code null} if not a probe
 */
public record NetworkSample(String kind, String subject, Instant sampledAt, Boolean up, Long rxBytes,
                            Long txBytes, Long errors, Double rttMs, Double lossPct) {

    public static final String VPN = "vpn";
    public static final String TOR = "tor";
    public static final String LINK = "link";
    public static final String PROBE = "probe";

    /** The subject of a part of a node's report: {@code "<fp> <part>"}. */
    static String subject(String machineKeyFp, String part) {
        return part == null ? machineKeyFp : machineKeyFp + " " + part;
    }
}

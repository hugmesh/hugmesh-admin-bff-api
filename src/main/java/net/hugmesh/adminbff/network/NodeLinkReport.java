package net.hugmesh.adminbff.network;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * What one node last said about its own network (hugmesh-generator#1575, the Local view): each
 * interface and each probe it ran. Telemetry, not authority.
 *
 * @param machineKeyFp the fingerprint the node reports as its own
 * @param links        its interfaces, in the order it sent them
 * @param probes       its probes, in the order it sent them
 * @param checkedAt    when the node read its counters (its clock, never later than this BFF's)
 * @param reportedAt   when this BFF stored the report
 */
public record NodeLinkReport(
        String machineKeyFp,
        List<Iface> links,
        List<Probe> probes,
        Instant checkedAt,
        Instant reportedAt) {

    public NodeLinkReport {
        links = links == null ? List.of() : List.copyOf(links);
        probes = probes == null ? List.of() : List.copyOf(probes);
    }

    /** One interface; every counter is {@code null} when the node did not say. */
    public record Iface(String name, String operState, List<String> addresses, Long speedMbps,
                        Long rxBytes, Long txBytes, Long rxErrors, Long txErrors) {
        public Iface {
            addresses = addresses == null ? List.of() : List.copyOf(addresses);
        }

        /** Errors both ways, or {@code null} when neither was said. */
        Long errors() {
            if (rxErrors == null && txErrors == null) {
                return null;
            }
            return (rxErrors == null ? 0 : rxErrors) + (txErrors == null ? 0 : txErrors);
        }
    }

    /** One probe: packets sent and answered and the mean round trip of the answered ones. */
    public record Probe(String target, String label, int sent, int received, Double rttMs) {
        /** The share of packets that got no answer, 0 to 100. */
        double lossPct() {
            return sent <= 0 ? 100.0 : 100.0 * (sent - Math.min(received, sent)) / sent;
        }
    }

    // ── stored form: one tab-separated line per entry, "-" for unsaid ─────────────
    // Every field was checked against a pattern without tabs, newlines or "," (addresses are
    // joined by ","), so the encoding needs no escaping.

    private static final String NONE = "-";

    static String encodeLinks(List<Iface> links) {
        StringBuilder sb = new StringBuilder();
        for (Iface i : links) {
            sb.append(i.name()).append('\t').append(or(i.operState())).append('\t')
                    .append(i.addresses().isEmpty() ? NONE : String.join(",", i.addresses())).append('\t')
                    .append(or(i.speedMbps())).append('\t').append(or(i.rxBytes())).append('\t')
                    .append(or(i.txBytes())).append('\t').append(or(i.rxErrors())).append('\t')
                    .append(or(i.txErrors())).append('\n');
        }
        return sb.toString();
    }

    static List<Iface> decodeLinks(String stored) {
        List<Iface> out = new ArrayList<>();
        for (String[] f : lines(stored, 8)) {
            out.add(new Iface(f[0], str(f[1]), NONE.equals(f[2]) ? List.of() : List.of(f[2].split(",")),
                    num(f[3]), num(f[4]), num(f[5]), num(f[6]), num(f[7])));
        }
        return out;
    }

    static String encodeProbes(List<Probe> probes) {
        StringBuilder sb = new StringBuilder();
        for (Probe p : probes) {
            sb.append(p.target()).append('\t').append(or(p.label())).append('\t').append(p.sent()).append('\t')
                    .append(p.received()).append('\t').append(p.rttMs() == null ? NONE : p.rttMs().toString())
                    .append('\n');
        }
        return sb.toString();
    }

    static List<Probe> decodeProbes(String stored) {
        List<Probe> out = new ArrayList<>();
        for (String[] f : lines(stored, 5)) {
            try {
                out.add(new Probe(f[0], str(f[1]), Integer.parseInt(f[2]), Integer.parseInt(f[3]),
                        NONE.equals(f[4]) ? null : Double.valueOf(f[4])));
            } catch (NumberFormatException e) {
                // a damaged line is skipped, never shown as a made-up number
            }
        }
        return out;
    }

    private static List<String[]> lines(String stored, int fields) {
        List<String[]> out = new ArrayList<>();
        if (stored == null || stored.isEmpty()) {
            return out;
        }
        for (String line : stored.split("\n")) {
            String[] f = line.split("\t", -1);
            if (f.length == fields && !f[0].isEmpty()) {
                out.add(f);
            }
        }
        return out;
    }

    private static String or(Object o) {
        return o == null ? NONE : o.toString();
    }

    private static String str(String f) {
        return NONE.equals(f) ? null : f;
    }

    private static Long num(String f) {
        if (NONE.equals(f)) {
            return null;
        }
        try {
            return Long.valueOf(f);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}

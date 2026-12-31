package net.hugmesh.adminbff.network;

import net.hugmesh.adminbff.network.NetworkViews.History;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Turns the samples of one subject into what the Network page shows for a time window
 * (hugmesh-generator#1575): the share of samples that were up, byte rates from the counters,
 * new errors, and the mean round trip and loss.
 *
 * <h3>Counters</h3>
 * Byte and error counters only grow until a node reboots or an interface comes back. A step
 * down is a reset: that one interval is left out of both the bytes and the time, so a reboot
 * never shows as a huge or negative rate. Rates need two samples at least a second apart;
 * otherwise they are {@code null} ("not enough history yet"), never 0.
 */
final class NetworkHistory {

    private NetworkHistory() {
    }

    /** Group samples by subject, each sorted oldest first. */
    static Map<String, List<NetworkSample>> bySubject(List<NetworkSample> samples) {
        Map<String, List<NetworkSample>> out = new LinkedHashMap<>();
        for (NetworkSample s : samples) {
            out.computeIfAbsent(s.subject(), k -> new ArrayList<>()).add(s);
        }
        for (List<NetworkSample> list : out.values()) {
            list.sort(Comparator.comparing(NetworkSample::sampledAt));
        }
        return out;
    }

    /** The window's figures for one subject; {@code samples} sorted oldest first, may be empty. */
    static History of(NetworkWindow window, List<NetworkSample> samples) {
        if (samples == null || samples.isEmpty()) {
            return new History(window.key(), 0, null, null, null, null, null, null);
        }
        int known = 0;
        int up = 0;
        double rttSum = 0;
        int rttN = 0;
        double lossSum = 0;
        int lossN = 0;
        for (NetworkSample s : samples) {
            if (s.up() != null) {
                known++;
                if (s.up()) {
                    up++;
                }
            }
            if (s.rttMs() != null) {
                rttSum += s.rttMs();
                rttN++;
            }
            if (s.lossPct() != null) {
                lossSum += s.lossPct();
                lossN++;
            }
        }
        Double upShare = known == 0 ? null : (double) up / known;
        Double rx = rate(samples, NetworkSample::rxBytes);
        Double tx = rate(samples, NetworkSample::txBytes);
        Long errors = growth(samples, NetworkSample::errors);
        return new History(window.key(), samples.size(), upShare, rx, tx, errors,
                rttN == 0 ? null : rttSum / rttN, lossN == 0 ? null : lossSum / lossN);
    }

    interface Counter {
        Long read(NetworkSample s);
    }

    /** Bytes per second over the intervals with no reset; {@code null} without enough history. */
    static Double rate(List<NetworkSample> samples, Counter counter) {
        long bytes = 0;
        long millis = 0;
        NetworkSample prev = null;
        for (NetworkSample s : samples) {
            Long v = counter.read(s);
            if (v == null) {
                continue;
            }
            if (prev != null) {
                long d = v - counter.read(prev);
                long dt = Duration.between(prev.sampledAt(), s.sampledAt()).toMillis();
                if (d >= 0 && dt > 0) {
                    bytes += d;
                    millis += dt;
                }
            }
            prev = s;
        }
        return millis < 1000 ? null : bytes * 1000.0 / millis;
    }

    /** How much a counter grew, resets left out; {@code null} with fewer than two readings. */
    static Long growth(List<NetworkSample> samples, Counter counter) {
        long total = 0;
        int readings = 0;
        Long prev = null;
        for (NetworkSample s : samples) {
            Long v = counter.read(s);
            if (v == null) {
                continue;
            }
            readings++;
            if (prev != null && v >= prev) {
                total += v - prev;
            }
            prev = v;
        }
        return readings < 2 ? null : total;
    }

    /** The start of a window ending at {@code now}. */
    static Instant since(NetworkWindow window, Instant now) {
        return now.minus(window.length());
    }
}

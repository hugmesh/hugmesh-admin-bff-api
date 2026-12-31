package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.Test;
import net.hugmesh.adminbff.network.NetworkViews.History;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

/**
 * The time window's figures (hugmesh-generator#1575): shares up, byte rates from counters with
 * resets left out, new errors, mean round trip and loss, and {@code null} (never 0) where the
 * history cannot say.
 */
class NetworkHistoryTest {

    static final Instant T0 = Instant.parse("2026-12-31T10:00:00Z");

    static NetworkSample s(int sec, Boolean up, Long rx, Long tx, Long errors, Double rtt, Double loss) {
        return new NetworkSample(NetworkSample.LINK, "fp eth0", T0.plusSeconds(sec), up, rx, tx, errors, rtt, loss);
    }

    @Test
    void noSamples_everyFigureIsNull_notZero() {
        History h = NetworkHistory.of(NetworkWindow.ONE_HOUR, List.of());
        assertThat(h.window()).isEqualTo("1h");
        assertThat(h.samples()).isZero();
        assertThat(h.upShare()).isNull();
        assertThat(h.rxBytesPerSec()).isNull();
        assertThat(h.txBytesPerSec()).isNull();
        assertThat(h.errors()).isNull();
        assertThat(h.rttMs()).isNull();
        assertThat(h.lossPct()).isNull();
    }

    @Test
    void oneSample_hasAShareButNoRate() {
        History h = NetworkHistory.of(NetworkWindow.FIVE_MINUTES, List.of(s(0, true, 100L, 50L, 1L, null, null)));
        assertThat(h.samples()).isEqualTo(1);
        assertThat(h.upShare()).isEqualTo(1.0);
        assertThat(h.rxBytesPerSec()).isNull();
        assertThat(h.errors()).isNull();
    }

    @Test
    void rates_fromCounterGrowth_overTheTimeBetweenSamples() {
        History h = NetworkHistory.of(NetworkWindow.ONE_HOUR, List.of(
                s(0, true, 1_000L, 0L, 0L, null, null),
                s(60, true, 7_000L, 600L, 2L, null, null),
                s(120, false, 13_000L, 1_200L, 5L, null, null)));
        assertThat(h.rxBytesPerSec()).isCloseTo(100.0, within(1e-9));
        assertThat(h.txBytesPerSec()).isCloseTo(10.0, within(1e-9));
        assertThat(h.errors()).isEqualTo(5L);
        assertThat(h.upShare()).isCloseTo(2.0 / 3, within(1e-9));
    }

    @Test
    void aCounterReset_leavesThatIntervalOut_ofBytesAndTime() {
        // 0..60 s: +6000 B; 60..120 s: reboot (counter drops); 120..180 s: +600 B.
        History h = NetworkHistory.of(NetworkWindow.ONE_HOUR, List.of(
                s(0, true, 1_000L, null, 10L, null, null),
                s(60, true, 7_000L, null, 12L, null, null),
                s(120, true, 100L, null, 0L, null, null),
                s(180, true, 700L, null, 1L, null, null)));
        assertThat(h.rxBytesPerSec()).isCloseTo(6_600.0 / 120, within(1e-9));
        assertThat(h.errors()).isEqualTo(3L);
        assertThat(h.txBytesPerSec()).isNull();
    }

    @Test
    void unknownStates_areLeftOutOfTheShare_andAnAllUnknownShareIsNull() {
        assertThat(NetworkHistory.of(NetworkWindow.ONE_HOUR, List.of(
                s(0, true, null, null, null, null, null), s(60, null, null, null, null, null, null),
                s(120, false, null, null, null, null, null))).upShare()).isEqualTo(0.5);
        assertThat(NetworkHistory.of(NetworkWindow.ONE_HOUR, List.of(
                s(0, null, null, null, null, null, null))).upShare()).isNull();
    }

    @Test
    void roundTripAndLoss_areMeansOfWhatWasSaid() {
        History h = NetworkHistory.of(NetworkWindow.ONE_DAY, List.of(
                s(0, true, null, null, null, 1.0, 0.0),
                s(60, false, null, null, null, null, 100.0),
                s(120, true, null, null, null, 3.0, 50.0)));
        assertThat(h.rttMs()).isEqualTo(2.0);
        assertThat(h.lossPct()).isEqualTo(50.0);
    }

    @Test
    void bySubject_groupsAndSortsOldestFirst() {
        List<NetworkSample> mixed = new ArrayList<>(List.of(
                new NetworkSample("link", "b", T0.plusSeconds(60), true, null, null, null, null, null),
                new NetworkSample("link", "a", T0.plusSeconds(60), true, null, null, null, null, null),
                new NetworkSample("link", "b", T0, false, null, null, null, null, null)));
        Map<String, List<NetworkSample>> by = NetworkHistory.bySubject(mixed);
        assertThat(by).containsOnlyKeys("a", "b");
        assertThat(by.get("b")).extracting(NetworkSample::up).containsExactly(false, true);
    }

    @Test
    void window_parse_knownKeysDefaultAndRefusal() {
        assertThat(NetworkWindow.parse(null)).isEqualTo(NetworkWindow.ONE_HOUR);
        assertThat(NetworkWindow.parse(" ")).isEqualTo(NetworkWindow.ONE_HOUR);
        assertThat(NetworkWindow.parse("5m")).isEqualTo(NetworkWindow.FIVE_MINUTES);
        assertThat(NetworkWindow.parse("24h")).isEqualTo(NetworkWindow.ONE_DAY);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> NetworkWindow.parse("7d"))
                .isInstanceOf(net.hugmesh.commons.web.ApiException.class);
    }
}

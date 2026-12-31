package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The stored form of a node's link report round-trips, unsaid values stay null, junk is skipped. */
class NodeLinkReportTest {

    @Test
    void links_roundTrip_withNullsKept() {
        List<NodeLinkReport.Iface> in = List.of(
                new NodeLinkReport.Iface("eth0", "up", List.of("192.168.1.20/24", "fd00::20/64"), 1000L, 10L, 20L, 0L, 1L),
                new NodeLinkReport.Iface("wlan0", null, List.of(), null, null, null, null, null));
        assertThat(NodeLinkReport.decodeLinks(NodeLinkReport.encodeLinks(in))).isEqualTo(in);
    }

    @Test
    void probes_roundTrip_noAnswerHasNoRoundTrip() {
        List<NodeLinkReport.Probe> in = List.of(
                new NodeLinkReport.Probe("192.168.1.1", "gateway", 3, 3, 0.402),
                new NodeLinkReport.Probe("10.0.0.3", null, 3, 0, null));
        assertThat(NodeLinkReport.decodeProbes(NodeLinkReport.encodeProbes(in))).isEqualTo(in);
    }

    @Test
    void damagedLines_areSkipped_neverMadeUp() {
        assertThat(NodeLinkReport.decodeLinks("eth0\tup\n\n\tup\t-\t-\t-\t-\t-\t-\n")).isEmpty();
        assertThat(NodeLinkReport.decodeProbes("1.1.1.1\t-\tthree\t3\t-\n1.1.1.2\t-\t3\t2\t1.5\n"))
                .containsExactly(new NodeLinkReport.Probe("1.1.1.2", null, 3, 2, 1.5));
        assertThat(NodeLinkReport.decodeLinks(null)).isEmpty();
    }

    @Test
    void lossAndErrors() {
        assertThat(new NodeLinkReport.Probe("x", null, 3, 2, 1.0).lossPct()).isCloseTo(33.333, org.assertj.core.api.Assertions.within(0.01));
        assertThat(new NodeLinkReport.Probe("x", null, 3, 3, 1.0).lossPct()).isZero();
        assertThat(new NodeLinkReport.Iface("e", null, null, null, null, null, 2L, null).errors()).isEqualTo(2L);
        assertThat(new NodeLinkReport.Iface("e", null, null, null, null, null, null, null).errors()).isNull();
    }
}

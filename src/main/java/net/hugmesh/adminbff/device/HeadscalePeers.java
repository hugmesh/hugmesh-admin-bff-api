package net.hugmesh.adminbff.device;

import java.util.List;

/**
 * The answer of {@link HeadscaleNodesClient#listPeers()}: {@code answered} is false when the
 * headscale read is switched off or headscale did not answer, so "no peers" and "not
 * connected" are never confused (hugmesh-generator#1575).
 */
public record HeadscalePeers(boolean answered, List<HeadscalePeer> peers) {

    public HeadscalePeers {
        peers = peers == null ? List.of() : List.copyOf(peers);
    }

    /** Switched off, or headscale did not answer. */
    public static HeadscalePeers notConnected() {
        return new HeadscalePeers(false, List.of());
    }
}

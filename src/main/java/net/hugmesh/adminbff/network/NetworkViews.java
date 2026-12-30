package net.hugmesh.adminbff.network;

import java.time.Instant;
import java.util.List;

/**
 * The shapes of {@code GET /bff/admin/network/*} (hugmesh-generator#1575). Every view says
 * whether its source is connected: "not connected" is an answer of its own and is never shown
 * as an empty list or an old number.
 */
public final class NetworkViews {

    private NetworkViews() {
    }

    /** A link's state on the health strip. */
    public static final String UP = "up";
    public static final String DEGRADED = "degraded";
    public static final String DOWN = "down";
    public static final String NOT_CONNECTED = "not-connected";

    /**
     * One link type on the health strip.
     *
     * @param kind          {@code local}, {@code vpn}, {@code tor} or {@code pipes}
     * @param state         {@link #UP}, {@link #DEGRADED}, {@link #DOWN} or {@link #NOT_CONNECTED}
     * @param label         the state in words, for people and screen readers
     * @param lastCheckedAt the newest report behind it; {@code null} when not connected
     */
    public record Link(String kind, String state, String label, Instant lastCheckedAt) {
    }

    /** The health strip: the four link types, in a fixed order. */
    public record Overview(Instant checkedAt, List<Link> links) {
        public Overview {
            links = List.copyOf(links);
        }
    }

    /**
     * A source a view reads from: whether it answered, why not, and what it said.
     *
     * @param connected whether the source answered at all
     * @param reason    when not connected, why, in words; otherwise {@code null}
     * @param items     what it said; empty when not connected
     */
    public record Source<T>(boolean connected, String reason, List<T> items) {
        public Source {
            items = items == null ? List.of() : List.copyOf(items);
        }

        public static <T> Source<T> connected(List<T> items) {
            return new Source<>(true, null, items);
        }

        public static <T> Source<T> notConnected(String reason) {
            return new Source<>(false, reason, List.of());
        }
    }

    /**
     * One mesh VPN (headscale) peer.
     *
     * @param hostname   the registry hostname, else headscale's name
     * @param domain     the registry residency domain; {@code null} if unregistered
     * @param registered whether the peer is in {@code device_registry}
     * @param online     headscale's online flag; {@code null} if it did not say
     * @param lastSeen   when headscale last heard from it
     * @param expiry     when its node key expires; {@code null} if it does not
     * @param addresses  its tailnet addresses
     */
    public record Peer(String hostname, String domain, boolean registered, Boolean online, Instant lastSeen,
                       Instant expiry, List<String> addresses) {
        public Peer {
            addresses = addresses == null ? List.of() : List.copyOf(addresses);
        }
    }

    /**
     * One node's egress VPN tunnel.
     *
     * @param hostname          the registry hostname
     * @param domain            the registry residency domain
     * @param state             {@link #UP}, {@link #DEGRADED} or {@link #DOWN}, judged here
     * @param label             the state in words
     * @param outcome           the agent's own outcome ({@code applied}/{@code failed}/{@code degraded})
     * @param interfaceName     the tunnel interface
     * @param lastHandshakeAt   the last handshake; {@code null} if none
     * @param rxBytes           bytes received; {@code null} if unsaid
     * @param txBytes           bytes sent; {@code null} if unsaid
     * @param reportedAt        when the node last reported
     */
    public record Tunnel(String hostname, String domain, String state, String label, String outcome,
                         String interfaceName, Instant lastHandshakeAt, Long rxBytes, Long txBytes,
                         Instant reportedAt) {
    }

    /** The VPN view: the mesh VPN's peers and the egress VPN tunnels. */
    public record Vpn(Instant checkedAt, Source<Peer> headscale, Source<Tunnel> tunnels) {
    }

    /**
     * One onion a node exports, with the node's own check of it.
     *
     * @param hostname  the node's registry hostname; {@code null} for a domain ADMIN
     * @param domain    the domain slug; {@code null} for the mesh's own onion
     * @param primary   whether this is the mesh's own onion
     * @param onion     the onion address
     * @param state     {@link #UP}, {@link #DEGRADED} (no fresh check) or {@link #DOWN}
     * @param label     the state in words
     * @param checkedAt when the node last checked it; {@code null} if never
     */
    public record Onion(String hostname, String domain, boolean primary, String onion, String state,
                        String label, Instant checkedAt) {
    }

    /**
     * One Tor node's client. Shown to a SUPERADMIN only (node identity).
     *
     * @param hostname   the registry hostname, {@code null} if unregistered
     * @param socksUp    whether its SOCKS port answered; {@code null} if unsaid
     * @param checkedAt  when it checked
     * @param reportedAt when it last reported
     */
    public record TorClient(String hostname, Boolean socksUp, Instant checkedAt, Instant reportedAt) {
    }

    /** The Tor view: each onion's reachability and, for a SUPERADMIN, each node's client. */
    public record Tor(Instant checkedAt, Source<Onion> onions, Source<TorClient> clients) {
    }

    /** A view whose source is not wired yet (Local, Service pipes). */
    public record Pending(Instant checkedAt, Source<Object> source) {
    }
}

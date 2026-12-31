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
     * @param history           the time window: share of reports up, bytes per second
     */
    public record Tunnel(String hostname, String domain, String state, String label, String outcome,
                         String interfaceName, Instant lastHandshakeAt, Long rxBytes, Long txBytes,
                         Instant reportedAt, History history) {
    }

    /**
     * The VPN view: the mesh VPN's peers and the egress VPN tunnels.
     *
     * @param window the time window the tunnels' {@link History} covers: {@code 5m}, {@code 1h}
     *               or {@code 24h}
     */
    public record Vpn(Instant checkedAt, String window, Source<Peer> headscale, Source<Tunnel> tunnels) {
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
     * @param history   the time window: the share of checks that reached it
     */
    public record Onion(String hostname, String domain, boolean primary, String onion, String state,
                        String label, Instant checkedAt, History history) {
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
    public record Tor(Instant checkedAt, String window, Source<Onion> onions, Source<TorClient> clients) {
    }

    /**
     * What a time window adds to an item: figures from the stored history, each {@code null}
     * when the history does not say (too few samples, or a source that does not report it).
     * Never a made-up zero.
     *
     * @param window       {@code 5m}, {@code 1h} or {@code 24h}
     * @param samples      how many reports the window holds
     * @param upShare      the share of those reports that were up, 0 to 1
     * @param rxBytesPerSec bytes received per second, from the counters
     * @param txBytesPerSec bytes sent per second, from the counters
     * @param errors       new errors counted in the window
     * @param rttMs        the mean round trip
     * @param lossPct      the mean packet loss, 0 to 100
     */
    public record History(String window, int samples, Double upShare, Double rxBytesPerSec,
                          Double txBytesPerSec, Long errors, Double rttMs, Double lossPct) {
    }

    /**
     * One interface of a node, as it last reported it.
     *
     * @param name       the interface
     * @param operState  the kernel's operstate; {@code null} if unsaid
     * @param state      {@link #UP}, {@link #DEGRADED} or {@link #DOWN}, judged here
     * @param label      the state in words
     * @param addresses  its addresses, CIDR form
     * @param speedMbps  the negotiated speed; {@code null} if the driver does not say
     * @param rxBytes    bytes received; {@code null} if unsaid
     * @param txBytes    bytes sent; {@code null} if unsaid
     * @param rxErrors   receive errors; {@code null} if unsaid
     * @param txErrors   send errors; {@code null} if unsaid
     * @param history    the time window: share of reports up, bytes per second, new errors
     */
    public record LocalLink(String name, String operState, String state, String label, List<String> addresses,
                            Long speedMbps, Long rxBytes, Long txBytes, Long rxErrors, Long txErrors,
                            History history) {
        public LocalLink {
            addresses = addresses == null ? List.of() : List.copyOf(addresses);
        }
    }

    /**
     * One probe a node ran.
     *
     * @param target       the address it pinged
     * @param kind         {@code gateway}, {@code server} or {@code operator}; {@code null} if unsaid
     * @param peerHostname the node that holds that address, when one in scope reported it
     * @param state        {@link #UP}, {@link #DEGRADED} (some loss) or {@link #DOWN} (no answer)
     * @param label        the state in words
     * @param sent         packets sent
     * @param received     packets answered
     * @param lossPct      the share lost, 0 to 100
     * @param rttMs        the mean round trip; {@code null} when nothing came back
     * @param history      the time window: share answered, mean round trip and loss
     */
    public record LocalProbe(String target, String kind, String peerHostname, String state, String label,
                             int sent, int received, double lossPct, Double rttMs, History history) {
    }

    /**
     * One node's local network.
     *
     * @param hostname   the registry hostname
     * @param domain     the registry residency domain
     * @param state      {@link #UP}, {@link #DEGRADED} or {@link #DOWN}, over its links and probes
     * @param label      the state in words
     * @param checkedAt  when the node read its counters
     * @param reportedAt when it last reported
     * @param links      its interfaces
     * @param probes     its probes
     */
    public record NodeLinks(String hostname, String domain, String state, String label, Instant checkedAt,
                            Instant reportedAt, List<LocalLink> links, List<LocalProbe> probes) {
        public NodeLinks {
            links = links == null ? List.of() : List.copyOf(links);
            probes = probes == null ? List.of() : List.copyOf(probes);
        }
    }

    /** The Local view: each node's interfaces and probes, with the time window. */
    public record Local(Instant checkedAt, String window, Source<NodeLinks> nodes) {
    }

    /**
     * One service pipe: requests into one core service, from the metrics query endpoint.
     *
     * @param id               the service's app label, e.g. {@code hugmesh-user-bff-api}
     * @param from             where the requests come from, in words (the gateway)
     * @param to               the service, in words
     * @param state            {@link #UP}, {@link #DEGRADED} (errors or no traffic) or {@link #DOWN}
     * @param label            the state in words
     * @param requestsPerSec   requests per second over the window; {@code null} if no series
     * @param errorRatio       the share of those that failed with a 5xx, 0 to 1
     * @param meanLatencyMs    the mean time to answer
     */
    public record Pipe(String id, String from, String to, String state, String label, Double requestsPerSec,
                       Double errorRatio, Double meanLatencyMs) {
    }

    /** The Service pipes view. */
    public record Pipes(Instant checkedAt, String window, Source<Pipe> pipes) {
    }
}

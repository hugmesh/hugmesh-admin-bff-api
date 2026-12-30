package net.hugmesh.adminbff.federationpolicy;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * The services an admin can set federation policy for, and the rule kinds each understands.
 * Mastodon is not listed: this stack's Mastodon-API service is Akkoma, and no Mastodon adapter
 * exists yet (its admin API is {@code /api/v1/admin/domain_blocks}).
 */
public enum FedService {
    /** Akkoma MRF SimplePolicy lists plus relays. */
    AKKOMA("akkoma", List.of("reject", "accept", "federated_timeline_removal", "media_removal", "media_nsfw", "followers_only"), List.of(), true),
    /**
     * tuwunel: a block goes live when the homeserver restarts. "allow" is no longer offered: tuwunel's allow list
     * refuses every server that is not on it, so one such rule would cut the mesh off. A stored one can be removed.
     */
    MATRIX("matrix", List.of("forbid"), List.of("allow"), false);

    private final String id;
    private final List<String> kinds;
    private final List<String> retiredKinds;
    private final boolean relays;

    FedService(String id, List<String> kinds, List<String> retiredKinds, boolean relays) {
        this.id = id;
        this.kinds = List.copyOf(kinds);
        this.retiredKinds = List.copyOf(retiredKinds);
        this.relays = relays;
    }

    public String id() { return id; }
    public List<String> kinds() { return List.copyOf(kinds); }
    /** True for the kinds an admin may still remove: the current ones and the retired ones. */
    public boolean removable(String kind) { return kinds.contains(kind) || retiredKinds.contains(kind); }
    public boolean supportsRelays() { return relays; }

    public static Optional<FedService> parse(String raw) {
        if (raw == null) {
            return Optional.empty();
        }
        String s = raw.trim().toLowerCase(Locale.ROOT);
        for (FedService f : values()) {
            if (f.id.equals(s)) {
                return Optional.of(f);
            }
        }
        return Optional.empty();
    }
}

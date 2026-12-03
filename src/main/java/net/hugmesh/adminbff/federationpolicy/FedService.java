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
    AKKOMA("akkoma", List.of("reject", "accept", "federated_timeline_removal", "media_removal", "media_nsfw", "followers_only"), true),
    /** tuwunel: static server-name lists; a change is stored as pending until the homeserver restarts. */
    MATRIX("matrix", List.of("forbid", "allow"), false);

    private final String id;
    private final List<String> kinds;
    private final boolean relays;

    FedService(String id, List<String> kinds, boolean relays) {
        this.id = id;
        this.kinds = List.copyOf(kinds);
        this.relays = relays;
    }

    public String id() { return id; }
    public List<String> kinds() { return List.copyOf(kinds); }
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

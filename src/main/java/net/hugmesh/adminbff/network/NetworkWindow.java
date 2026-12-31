package net.hugmesh.adminbff.network;

import net.hugmesh.commons.web.ApiException;

import java.time.Duration;

/**
 * The Network page's time window (hugmesh-generator#1575): how far back the rates, the share of
 * time up and the error counts reach. The history behind it is kept 25 hours.
 */
public enum NetworkWindow {
    FIVE_MINUTES("5m", Duration.ofMinutes(5)),
    ONE_HOUR("1h", Duration.ofHours(1)),
    ONE_DAY("24h", Duration.ofHours(24));

    public static final NetworkWindow DEFAULT = ONE_HOUR;

    private final String key;
    private final Duration length;

    NetworkWindow(String key, Duration length) {
        this.key = key;
        this.length = length;
    }

    public String key() {
        return key;
    }

    public Duration length() {
        return length;
    }

    /** {@code 5m}, {@code 1h} or {@code 24h}; absent is {@link #DEFAULT}; anything else is a 400. */
    public static NetworkWindow parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT;
        }
        for (NetworkWindow w : values()) {
            if (w.key.equals(raw)) {
                return w;
            }
        }
        throw ApiException.badRequest("window must be 5m, 1h or 24h");
    }
}

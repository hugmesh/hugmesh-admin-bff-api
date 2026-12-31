package net.hugmesh.adminbff.network;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.time.Clock;
import java.time.Duration;

/**
 * Keeps the Network page's history to what its longest window needs (hugmesh-generator#1575):
 * every hour, rows of {@code network_sample} older than 25 hours are deleted (24 h plus an hour
 * of slack, so the 24 h window never starts in a gap). Best-effort: a failed purge is logged
 * and the next hour tries again.
 */
@Component
public class NetworkHistoryPurge {

    private static final Logger log = LoggerFactory.getLogger(NetworkHistoryPurge.class);

    static final Duration KEEP = Duration.ofHours(25);

    private final NetworkReportStore store;
    private final Clock clock;

    @Autowired
    public NetworkHistoryPurge(NetworkReportStore store) {
        this(store, Clock.systemUTC());
    }

    NetworkHistoryPurge(NetworkReportStore store, Clock clock) {
        this.store = store;
        this.clock = clock;
    }

    @Scheduled(initialDelayString = "PT10M", fixedDelayString = "PT1H")
    public void runTick() {
        purge().subscribe();
    }

    Mono<Long> purge() {
        return store.purgeBefore(clock.instant().minus(KEEP))
                .doOnNext(n -> {
                    if (n > 0) {
                        log.info("[network] purged {} history row(s) older than {}", n, KEEP);
                    }
                })
                .onErrorResume(e -> {
                    log.warn("[network] history purge failed: {}", e.toString());
                    return Mono.empty();
                });
    }
}

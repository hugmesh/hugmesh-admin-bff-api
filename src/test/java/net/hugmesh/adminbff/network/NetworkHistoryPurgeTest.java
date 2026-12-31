package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import reactor.core.publisher.Mono;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The hourly purge of the Network page's history (hugmesh-generator#1575): Spring can build it
 * (it has two constructors, so the bean one must be marked), it keeps 25 hours, and a failed
 * purge never throws out of the scheduled tick.
 */
class NetworkHistoryPurgeTest {

    static final Instant NOW = Instant.parse("2026-12-31T12:00:00Z");

    @Test
    void springBuildsTheBean_fromTheStoreAlone() {
        new ApplicationContextRunner()
                .withBean(NetworkReportStore.class, () -> mock(NetworkReportStore.class))
                .withBean(NetworkHistoryPurge.class)
                .run(ctx -> assertThat(ctx).hasNotFailed().hasSingleBean(NetworkHistoryPurge.class));
    }

    @Test
    void deletesWhatIsOlderThan25Hours() {
        NetworkReportStore store = mock(NetworkReportStore.class);
        when(store.purgeBefore(any())).thenReturn(Mono.just(3L));
        new NetworkHistoryPurge(store, Clock.fixed(NOW, ZoneOffset.UTC)).purge().block();
        verify(store).purgeBefore(Instant.parse("2026-12-30T11:00:00Z"));
    }

    @Test
    void aFailedPurge_isSwallowed() {
        NetworkReportStore store = mock(NetworkReportStore.class);
        when(store.purgeBefore(any())).thenReturn(Mono.error(new IllegalStateException("db down")));
        assertThat(new NetworkHistoryPurge(store, Clock.fixed(NOW, ZoneOffset.UTC)).purge().block()).isNull();
    }
}

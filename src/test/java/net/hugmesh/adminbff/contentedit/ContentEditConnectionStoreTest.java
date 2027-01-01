package net.hugmesh.adminbff.contentedit;

import net.hugmesh.adminbff.support.TestDatabaseConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.ActiveProfiles;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/** Changeset 540 over the real Postgres test store: one row, replaced on every change (generator #1609). */
@DataR2dbcTest
@Import(TestDatabaseConfig.class)
@ActiveProfiles("test")
class ContentEditConnectionStoreTest {

    @Autowired DatabaseClient db;

    ContentEditConnectionStore store;

    @BeforeEach
    void clear() {
        db.sql("DELETE FROM content_editor_connection").fetch().rowsUpdated().block();
        store = new ContentEditConnectionStore(db);
    }

    @Test
    void noRowMeansNobodyEverDisconnected() {
        assertThat(store.load().block()).isEmpty();
    }

    @Test
    void eachChangeReplacesTheOneRow() {
        Instant t = Instant.parse("2027-01-01T12:00:00Z");
        store.save(new ContentEditConnection.State(true, "root", t)).block();
        store.save(new ContentEditConnection.State(false, "other", t.plusSeconds(60))).block();
        ContentEditConnection.State s = store.load().block().orElseThrow();
        assertThat(s.disconnected()).isFalse();
        assertThat(s.by()).isEqualTo("other");
        assertThat(s.at()).isEqualTo(t.plusSeconds(60));
        assertThat(db.sql("SELECT count(*) AS n FROM content_editor_connection").map(r -> r.get("n", Long.class))
                .one().block()).isEqualTo(1L);
    }
}

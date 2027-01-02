package net.hugmesh.adminbff.contentedit;

import io.r2dbc.spi.Parameters;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;

/**
 * The one row behind {@link ContentEditConnection} (changeset 540): whether the page editors
 * are disconnected from GitHub, who changed it and when. Never holds the token.
 */
@Repository
public class ContentEditConnectionStore {

    private static final String SELECT =
            "SELECT disconnected, changed_by, changed_at FROM content_editor_connection WHERE id = 1";
    private static final String UPSERT = """
            INSERT INTO content_editor_connection (id, disconnected, changed_by, changed_at)
            VALUES (1, :disconnected, :by, :at)
            ON CONFLICT (id) DO UPDATE SET disconnected = EXCLUDED.disconnected,
                changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at
            """;

    private final DatabaseClient db;

    public ContentEditConnectionStore(DatabaseClient db) {
        this.db = db;
    }

    /** The saved state; empty when nobody has ever pressed Disconnect. */
    public Mono<Optional<ContentEditConnection.State>> load() {
        return db.sql(SELECT)
                .map((row, meta) -> {
                    OffsetDateTime at = row.get("changed_at", OffsetDateTime.class);
                    return new ContentEditConnection.State(Boolean.TRUE.equals(row.get("disconnected", Boolean.class)),
                            row.get("changed_by", String.class), at == null ? null : at.toInstant());
                })
                .one()
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty());
    }

    public Mono<Void> save(ContentEditConnection.State s) {
        Instant at = s.at() == null ? Instant.now() : s.at();
        return db.sql(UPSERT)
                .bind("disconnected", s.disconnected())
                .bind("by", s.by() == null ? Parameters.in(String.class) : Parameters.in(s.by()))
                .bind("at", at.atOffset(ZoneOffset.UTC))
                .fetch().rowsUpdated().then();
    }
}

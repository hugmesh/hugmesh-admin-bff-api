package net.hugmesh.adminbff.discord;

import io.r2dbc.spi.Parameters;
import java.time.OffsetDateTime;
import java.util.List;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/** Persistence for {@code discord_person_invite} (520): accounts prepared for one Discord person each. */
@Repository
public class DiscordPersonInviteRepository {

    /** {@code joined}: the person has signed in. {@code messaged}: this mesh has written to them. */
    public record Row(String id, String name, String username, List<String> roles, boolean joined, boolean messaged,
                      OffsetDateTime invitedAt) {
        public Row {
            roles = List.copyOf(roles);
        }
    }

    private static final String WRITTEN = "EXISTS (SELECT 1 FROM discord_person_invite o WHERE o.discord_id = %s "
            + "AND o.messaged_at IS NOT NULL)";
    private static final String SELECT = "SELECT i.discord_id, i.discord_name, i.username, i.roles, i.invited_at, "
            + "EXISTS (SELECT 1 FROM account a WHERE a.casdoor_username = i.username) AS joined, "
            + WRITTEN.formatted("i.discord_id") + " AS messaged FROM discord_person_invite i "
            + "WHERE i.domain = :domain AND i.username IS NOT NULL ";

    private final DatabaseClient db;

    public DiscordPersonInviteRepository(R2dbcEntityTemplate template) {
        this.db = template.getDatabaseClient();
    }

    public Flux<Row> all(String domain) {
        return rows(db.sql(SELECT + "ORDER BY i.invited_at DESC, i.discord_id").bind("domain", domain));
    }

    public Mono<Row> one(String domain, String id) {
        return rows(db.sql(SELECT + "AND i.discord_id = :id").bind("domain", domain).bind("id", id)).next();
    }

    private static Flux<Row> rows(DatabaseClient.GenericExecuteSpec sql) {
        return sql.map((r, meta) -> new Row(r.get("discord_id", String.class), r.get("discord_name", String.class),
                r.get("username", String.class), List.of(r.get("roles", String.class).split(",")),
                Boolean.TRUE.equals(r.get("joined", Boolean.class)), Boolean.TRUE.equals(r.get("messaged", Boolean.class)),
                r.get("invited_at", OffsetDateTime.class))).all();
    }

    /** Take the person for this username; false when they are invited already, also when two administrators try at once. */
    public Mono<Boolean> take(String domain, String id, String name, String username, List<String> roles, String by) {
        return write("UPDATE discord_person_invite SET username = :username, discord_name = :name, roles = :roles, "
                        + "invited_by = :by, invited_at = now() WHERE domain = :domain AND discord_id = :id AND username IS NULL",
                domain, id, name, username, roles, by)
                .flatMap(n -> n > 0 ? Mono.just(true)
                        : write("INSERT INTO discord_person_invite (domain, discord_id, discord_name, username, roles, invited_by, "
                                + "invited_at) VALUES (:domain, :id, :name, :username, :roles, :by, now())",
                                domain, id, name, username, roles, by).thenReturn(true)
                        .onErrorResume(DuplicateKeyException.class, e -> Mono.just(false)));
    }

    private Mono<Long> write(String sql, String domain, String id, String name, String username, List<String> roles, String by) {
        return db.sql(sql).bind("domain", domain).bind("id", id).bind("name", name).bind("username", username)
                .bind("roles", String.join(",", roles))
                .bind("by", by == null ? Parameters.in(String.class) : Parameters.in(by)).fetch().rowsUpdated();
    }

    /** The person is not invited any more. That they were written to stays known. */
    public Mono<Void> release(String domain, String id) {
        return db.sql("UPDATE discord_person_invite SET username = NULL WHERE domain = :domain AND discord_id = :id")
                .bind("domain", domain).bind("id", id).fetch().rowsUpdated().then();
    }

    /** Whether that sign-in service account has been used here, by either thing an account row knows about it. */
    public Mono<Boolean> used(String username, String casdoorId) {
        return db.sql("SELECT count(*) AS n FROM account WHERE casdoor_username = :name OR casdoor_sub = :sub")
                .bind("name", username).bind("sub", casdoorId)
                .map((r, meta) -> r.get("n", Long.class) > 0).one();
    }

    /** Claim the one message this person may ever get, whichever domain asks. */
    public Mono<Boolean> claimMessage(String domain, String id) {
        return db.sql("UPDATE discord_person_invite SET messaged_at = now() WHERE domain = :domain AND discord_id = :id "
                        + "AND username IS NOT NULL AND messaged_at IS NULL AND NOT " + WRITTEN.formatted(":id"))
                .bind("domain", domain).bind("id", id).fetch().rowsUpdated().map(n -> n > 0);
    }

    /** Discord said that it was not delivered. */
    public Mono<Void> unclaimMessage(String domain, String id) {
        return db.sql("UPDATE discord_person_invite SET messaged_at = NULL WHERE domain = :domain AND discord_id = :id")
                .bind("domain", domain).bind("id", id).fetch().rowsUpdated().then();
    }
}

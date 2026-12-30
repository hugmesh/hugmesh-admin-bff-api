package net.hugmesh.adminbff.discord;

import io.r2dbc.spi.Parameters;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/** Persistence for {@code discord_server_invite} (500): the Discord servers whose members a domain invites. */
@Repository
public class DiscordServerInviteRepository {

    /** One open server, with the name it had when it was opened. */
    public record OpenServer(String serverId, String name) { }

    private final R2dbcEntityTemplate template;

    public DiscordServerInviteRepository(R2dbcEntityTemplate template) {
        this.template = template;
    }

    public Flux<OpenServer> openServers(String domain) {
        return template.getDatabaseClient()
                .sql("SELECT server_id, server_name FROM discord_server_invite WHERE domain = :domain ORDER BY server_name")
                .bind("domain", domain)
                .map((row, meta) -> new OpenServer(row.get("server_id", String.class), row.get("server_name", String.class)))
                .all();
    }

    /** Opening a server that is already open changes nothing. */
    public Mono<Void> open(String domain, String serverId, String name, String openedBy) {
        return template.getDatabaseClient()
                .sql("INSERT INTO discord_server_invite (server_id, domain, server_name, opened_by, opened_at) "
                        + "VALUES (:server, :domain, :name, :by, now())")
                .bind("server", serverId).bind("domain", domain).bind("name", name)
                .bind("by", openedBy == null ? Parameters.in(String.class) : Parameters.in(openedBy))
                .fetch().rowsUpdated().then()
                .onErrorResume(DuplicateKeyException.class, e -> Mono.empty());
    }

    public Mono<Void> close(String domain, String serverId) {
        return template.getDatabaseClient()
                .sql("DELETE FROM discord_server_invite WHERE domain = :domain AND server_id = :server")
                .bind("domain", domain).bind("server", serverId)
                .fetch().rowsUpdated().then();
    }
}

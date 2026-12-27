package net.hugmesh.adminbff.directory;

import io.r2dbc.spi.Parameters;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * R2DBC persistence for {@code member_directory_discovery} (490, hugmesh-generator#1565): one row per
 * domain, and NO ROW MEANS ON. Keys arrive already normalised by {@link MemberDirectoryDiscoveryService}.
 */
@Repository
public class MemberDirectoryDiscoveryRepository {

    static final String SELECT_ONE = "SELECT enabled FROM member_directory_discovery WHERE domain = :domain";
    static final String SELECT_OFF = "SELECT domain FROM member_directory_discovery WHERE enabled = FALSE";
    static final String UPDATE = "UPDATE member_directory_discovery SET enabled = :enabled, updated_by = :updatedBy, "
            + "updated_at = now() WHERE domain = :domain";
    static final String INSERT = "INSERT INTO member_directory_discovery (domain, enabled, updated_by, updated_at) "
            + "VALUES (:domain, :enabled, :updatedBy, now())";

    private final R2dbcEntityTemplate template;

    public MemberDirectoryDiscoveryRepository(R2dbcEntityTemplate template) {
        this.template = template;
    }

    /** The stored switch for one domain; EMPTY when the domain has no row (which means on). */
    public Mono<Boolean> findEnabled(String domain) {
        return template.getDatabaseClient().sql(SELECT_ONE).bind("domain", domain)
                .map((row, meta) -> Boolean.TRUE.equals(row.get("enabled", Boolean.class))).one();
    }

    /** Every domain whose switch is off. */
    public Flux<String> disabledDomains() {
        return template.getDatabaseClient().sql(SELECT_OFF)
                .map((row, meta) -> row.get("domain", String.class)).all();
    }

    /** Portable upsert (Postgres and H2): UPDATE first, INSERT only when no row was updated. */
    public Mono<Void> save(String domain, boolean enabled, String updatedBy) {
        var by = updatedBy == null ? Parameters.in(String.class) : Parameters.in(updatedBy);
        return template.getDatabaseClient().sql(UPDATE)
                .bind("domain", domain).bind("enabled", enabled).bind("updatedBy", by)
                .fetch().rowsUpdated()
                .flatMap(n -> n > 0 ? Mono.<Void>empty() : template.getDatabaseClient().sql(INSERT)
                        .bind("domain", domain).bind("enabled", enabled).bind("updatedBy", by)
                        .fetch().rowsUpdated().then());
    }
}

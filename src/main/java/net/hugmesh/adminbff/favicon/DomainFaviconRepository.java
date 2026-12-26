package net.hugmesh.adminbff.favicon;

import io.r2dbc.spi.Parameters;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Mono;

import java.nio.ByteBuffer;

/**
 * The favicon columns of {@code domain_registry} (Liquibase 480). Kept out of
 * {@code DomainRegistryRow} on purpose: that row is read for every registry list, export and
 * reconcile, and none of them should carry up to 64 KiB of icon per domain. Spring Data's
 * {@code save()} of that row writes only the columns it maps, so it never touches these.
 */
@Repository
public class DomainFaviconRepository {

    /** The domain's brand and whether a row exists at all (empty = unknown domain). */
    record Owner(String clusterDomain, String brand) {
    }

    /** The domain a request Host matched, with its icon (null columns = none set). */
    record HostMatch(String clusterDomain, boolean enabled, DomainFavicon favicon) {
    }

    /**
     * The domain a host belongs to: the host itself, or the longest registered domain it is a
     * subdomain of. Compared in lower case. {@code right(host, len + 1) = '.' || domain} is an
     * exact suffix test; LIKE would treat {@code _} in a stored name as a wildcard.
     */
    private static final String MATCH_HOST = """
            SELECT cluster_domain, enabled, favicon, favicon_type, favicon_etag
            FROM domain_registry
            WHERE lower(cluster_domain) = :host
               OR right(:host, length(cluster_domain) + 1) = '.' || lower(cluster_domain)
            ORDER BY length(cluster_domain) DESC
            LIMIT 1
            """;

    private final DatabaseClient db;

    public DomainFaviconRepository(DatabaseClient db) {
        this.db = db;
    }

    Mono<Owner> owner(String clusterDomain) {
        return db.sql("SELECT cluster_domain, brand FROM domain_registry "
                        + "WHERE cluster_domain = :d")
                .bind("d", clusterDomain)
                .map((row, meta) -> new Owner(row.get("cluster_domain", String.class),
                        row.get("brand", String.class)))
                .one();
    }

    Mono<Long> countDomains() {
        return db.sql("SELECT count(*) AS n FROM domain_registry")
                .map((row, meta) -> row.get("n", Long.class))
                .one();
    }

    Mono<DomainFavicon> find(String clusterDomain) {
        return db.sql("SELECT favicon, favicon_type, favicon_etag FROM domain_registry "
                        + "WHERE cluster_domain = :d AND favicon IS NOT NULL")
                .bind("d", clusterDomain)
                .map((row, meta) -> favicon(row))
                .one();
    }

    Mono<HostMatch> matchHost(String host) {
        return db.sql(MATCH_HOST)
                .bind("host", host)
                .map((row, meta) -> new HostMatch(row.get("cluster_domain", String.class),
                        Boolean.TRUE.equals(row.get("enabled", Boolean.class)), favicon(row)))
                .one();
    }

    /** @return rows updated: 1, or 0 when the domain is gone */
    Mono<Long> store(String clusterDomain, DomainFavicon icon, String actor) {
        return db.sql("UPDATE domain_registry SET favicon = :b, favicon_type = :t, "
                        + "favicon_etag = :e, favicon_updated_at = now(), "
                        + "favicon_updated_by = :by WHERE cluster_domain = :d")
                .bind("b", ByteBuffer.wrap(icon.bytes()))
                .bind("t", icon.contentType())
                .bind("e", icon.etag())
                .bind("by", actor == null ? Parameters.in(String.class) : Parameters.in(actor))
                .bind("d", clusterDomain)
                .fetch().rowsUpdated();
    }

    /**
     * Store {@code icon} only when the domain's icon has NEVER been set or removed
     * ({@code favicon_updated_at IS NULL}): the build's seed (#1587) lands once, and an icon an
     * admin set or removed afterwards is never overwritten. The test and the write are one
     * statement, so two replicas cannot both apply it.
     *
     * @return rows updated: 1, or 0 when the domain is unknown or its icon was already touched
     */
    Mono<Long> storeIfNeverSet(String clusterDomain, DomainFavicon icon, String actor) {
        return db.sql("UPDATE domain_registry SET favicon = :b, favicon_type = :t, "
                        + "favicon_etag = :e, favicon_updated_at = now(), "
                        + "favicon_updated_by = :by WHERE lower(cluster_domain) = :d "
                        + "AND favicon_updated_at IS NULL")
                .bind("b", ByteBuffer.wrap(icon.bytes()))
                .bind("t", icon.contentType())
                .bind("e", icon.etag())
                .bind("by", actor)
                .bind("d", clusterDomain)
                .fetch().rowsUpdated();
    }

    /** @return rows updated: 1, or 0 when the domain is gone */
    Mono<Long> clear(String clusterDomain, String actor) {
        return db.sql("UPDATE domain_registry SET favicon = NULL, favicon_type = NULL, "
                        + "favicon_etag = NULL, favicon_updated_at = now(), "
                        + "favicon_updated_by = :by WHERE cluster_domain = :d")
                .bind("by", actor == null ? Parameters.in(String.class) : Parameters.in(actor))
                .bind("d", clusterDomain)
                .fetch().rowsUpdated();
    }

    private static DomainFavicon favicon(io.r2dbc.spi.Readable row) {
        ByteBuffer buf = row.get("favicon", ByteBuffer.class);
        if (buf == null) {
            return null;
        }
        byte[] bytes = new byte[buf.remaining()];
        buf.get(bytes);
        return new DomainFavicon(bytes, row.get("favicon_type", String.class),
                row.get("favicon_etag", String.class));
    }
}

package net.hugmesh.adminbff.themepolicy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.r2dbc.spi.Parameters;
import io.r2dbc.spi.Row;
import java.util.Set;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/** R2DBC persistence for {@link ThemePolicyRule}: one row per (domain, scope, subject), upserted. */
@Repository
public class ThemePolicyRepository {

    private static final String UPSERT = """
            INSERT INTO theme_policy (domain, scope, subject, allowed, forced, default_theme, updated_by, updated_at)
            VALUES (:domain, :scope, :subject, :allowed, :forced, :defaultTheme, :updatedBy, now())
            ON CONFLICT (domain, scope, subject) DO UPDATE SET allowed = EXCLUDED.allowed,
                forced = EXCLUDED.forced, default_theme = EXCLUDED.default_theme,
                updated_by = EXCLUDED.updated_by, updated_at = now()
            """;
    private static final String SELECT = """
            SELECT domain, scope, subject, allowed, forced, default_theme, updated_by
            FROM theme_policy WHERE domain = :domain ORDER BY scope, subject
            """;

    private final R2dbcEntityTemplate template;
    private final ObjectMapper mapper;

    public ThemePolicyRepository(R2dbcEntityTemplate template, ObjectMapper mapper) {
        this.template = template;
        this.mapper = mapper;
    }

    /** Every rule of ONE domain. There is deliberately no method that reads across domains. */
    public Flux<ThemePolicyRule> findByDomain(String domain) {
        return template.getDatabaseClient().sql(SELECT).bind("domain", domain).map(this::map).all();
    }

    public Mono<Void> upsert(ThemePolicyRule r) {
        return template.getDatabaseClient().sql(UPSERT)
                .bind("domain", r.domain()).bind("scope", r.scope()).bind("subject", r.subject())
                .bind("allowed", opt(r.allowed() == null ? null : json(r.allowed())))
                .bind("forced", opt(r.forced())).bind("defaultTheme", opt(r.defaultTheme()))
                .bind("updatedBy", opt(r.updatedBy()))
                .fetch().rowsUpdated().then();
    }

    public Mono<Long> delete(String domain, String scope, String subject) {
        return template.getDatabaseClient()
                .sql("DELETE FROM theme_policy WHERE domain = :domain AND scope = :scope AND subject = :subject")
                .bind("domain", domain).bind("scope", scope).bind("subject", subject)
                .fetch().rowsUpdated();
    }

    private static io.r2dbc.spi.Parameter opt(String v) {
        return v == null ? Parameters.in(String.class) : Parameters.in(v);
    }

    private String json(Set<String> set) {
        try {
            return mapper.writeValueAsString(set.stream().sorted().toList());
        } catch (Exception e) {
            throw new IllegalStateException("could not store the theme set", e);
        }
    }

    private ThemePolicyRule map(Row row, io.r2dbc.spi.RowMetadata meta) {
        String allowed = row.get("allowed", String.class);
        Set<String> set = null;
        if (allowed != null) {
            try {
                set = Set.copyOf(mapper.readValue(allowed, new TypeReference<java.util.List<String>>() { }));
            } catch (Exception e) {
                set = Set.of();   // an unreadable set offers nothing rather than everything
            }
        }
        return new ThemePolicyRule(row.get("domain", String.class), row.get("scope", String.class),
                row.get("subject", String.class), set, row.get("forced", String.class),
                row.get("default_theme", String.class), row.get("updated_by", String.class));
    }
}

package net.hugmesh.adminbff.directory;

import static org.assertj.core.api.Assertions.assertThat;

import net.hugmesh.adminbff.support.AdminBffPostgresTestSupport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.test.context.ActiveProfiles;
import reactor.test.StepVerifier;

/**
 * The 490 changelog applies and the switch round-trips: no row reads as empty (the service's "on"),
 * a write inserts once and then updates in place, and the off list holds only domains that are off.
 */
@SpringBootTest(classes = MemberDirectoryDiscoveryRepositoryTest.Boot.class)
@ActiveProfiles("test")
class MemberDirectoryDiscoveryRepositoryTest extends AdminBffPostgresTestSupport {

    @org.springframework.boot.SpringBootConfiguration
    @org.springframework.boot.autoconfigure.EnableAutoConfiguration
    static class Boot { }

    @Autowired R2dbcEntityTemplate template;

    MemberDirectoryDiscoveryRepository repo;

    @BeforeEach
    void clear() {
        template.getDatabaseClient().sql("DELETE FROM member_directory_discovery").fetch().rowsUpdated().block();
        repo = new MemberDirectoryDiscoveryRepository(template);
    }

    @Test
    void a_domain_with_no_row_reads_as_empty() {
        StepVerifier.create(repo.findEnabled("brandx")).verifyComplete();
    }

    @Test
    void a_write_inserts_then_updates_in_place() {
        repo.save("brandx", false, "sub-admin").block();
        StepVerifier.create(repo.findEnabled("brandx")).expectNext(false).verifyComplete();

        repo.save("brandx", true, null).block();
        StepVerifier.create(repo.findEnabled("brandx")).expectNext(true).verifyComplete();

        Long rows = template.getDatabaseClient().sql("SELECT COUNT(*) AS n FROM member_directory_discovery")
                .map((row, meta) -> row.get("n", Long.class)).one().block();
        assertThat(rows).isEqualTo(1L);
    }

    @Test
    void the_off_list_holds_only_domains_that_are_off() {
        repo.save("brandx", false, "a").block();
        repo.save("brandy", true, "a").block();
        StepVerifier.create(repo.disabledDomains().collectList())
                .assertNext(l -> assertThat(l).containsExactly("brandx"))
                .verifyComplete();
    }
}

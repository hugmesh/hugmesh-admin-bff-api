package net.hugmesh.adminbff.favicon;

import net.hugmesh.adminbff.domainregistry.DomainCreateHook;
import net.hugmesh.adminbff.domainregistry.DomainRegistryRepository;
import net.hugmesh.adminbff.domainregistry.DomainRegistryRowRepository;
import net.hugmesh.adminbff.domainregistry.DomainRegistryService;
import net.hugmesh.adminbff.support.TestDatabaseConfig;
import net.hugmesh.adminbff.testutil.R2dbcRepos;
import net.hugmesh.adminbff.web.dto.CreateDomainRequest;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.ActiveProfiles;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The build's tab icons (hugmesh-generator#1587, "every domain, once") over the real
 * Liquibase-applied Postgres: each seeded icon lands on its domain the first time the domain
 * exists with an icon nobody has touched, and never after an admin set or removed one.
 */
@DataR2dbcTest
@Import(TestDatabaseConfig.class)
@ActiveProfiles("test")
class DomainFaviconSeedTest {

    private static final PrincipalDomain SUPERADMIN = PrincipalDomain.superadminFor("acme");

    @Autowired DatabaseClient db;

    @TempDir Path dir;

    @BeforeEach
    void clean() {
        db.sql("DELETE FROM domain_registry").fetch().rowsUpdated().block();
    }

    private DomainFaviconRepository faviconRepo() {
        return new DomainFaviconRepository(db);
    }

    private DomainFaviconSeed seed() {
        return new DomainFaviconSeed(faviconRepo(), dir.toString());
    }

    private DomainFaviconService icons() {
        return new DomainFaviconService(faviconRepo(), new DomainRegistry("", ""));
    }

    private DomainRegistryService registry(List<DomainCreateHook> hooks) {
        return new DomainRegistryService(new DomainRegistryRepository(
                R2dbcRepos.of(db, DomainRegistryRowRepository.class)), null, hooks);
    }

    private void register(DomainRegistryService registry, String clusterDomain, String brand) {
        registry.create(new CreateDomainRequest(clusterDomain, brand, "Org", null,
                brand, null, null, true, null, null, null), "sa").block();
    }

    private void seedFile(String name, byte[] body) throws IOException {
        Files.write(dir.resolve(name), body);
    }

    private DomainFavicon stored(String clusterDomain) {
        return icons().get(clusterDomain, SUPERADMIN).block();
    }

    private String updatedBy(String clusterDomain) {
        return db.sql("SELECT favicon_updated_by FROM domain_registry WHERE cluster_domain = :d")
                .bind("d", clusterDomain)
                .map((row, meta) -> row.get("favicon_updated_by", String.class))
                .one().block();
    }

    // ── at start ────────────────────────────────────────────────────────────

    @Test
    void atStart_anExistingDomainGetsItsSeededIcon() throws IOException {
        register(registry(List.of()), "acme.test", "acme");
        seedFile("acme.test", FaviconBytes.png(32, 32));

        DomainFaviconSeed seed = seed();
        assertThat(seed.applyAll().block()).isEqualTo(1L);

        DomainFavicon icon = stored("acme.test");
        assertThat(icon.bytes()).isEqualTo(FaviconBytes.png(32, 32));
        assertThat(icon.contentType()).isEqualTo("image/png");
        assertThat(updatedBy("acme.test")).isEqualTo(DomainFaviconSeed.SEED_SUBJECT);
        // and the public endpoint serves it for that host
        assertThat(icons().forHost("acme.test").block().bytes())
                .isEqualTo(FaviconBytes.png(32, 32));
    }

    @Test
    void atStart_aSeededNameWithNoDomainYetIsLeftForLater() throws IOException {
        seedFile("later.test", FaviconBytes.png(32, 32));
        assertThat(seed().applyAll().block()).isZero();
    }

    @Test
    void aSecondStart_changesNothing() throws IOException {
        register(registry(List.of()), "acme.test", "acme");
        seedFile("acme.test", FaviconBytes.png(32, 32));
        assertThat(seed().applyAll().block()).isEqualTo(1L);
        seedFile("acme.test", FaviconBytes.gif(16, 16));     // a later build, another icon
        assertThat(seed().applyAll().block()).isZero();
        assertThat(stored("acme.test").bytes()).isEqualTo(FaviconBytes.png(32, 32));
    }

    @Test
    void anIconAnAdminSet_isNeverOverwritten() throws IOException {
        register(registry(List.of()), "acme.test", "acme");
        icons().set("acme.test", FaviconBytes.gif(16, 16), SUPERADMIN, "root").block();
        seedFile("acme.test", FaviconBytes.png(32, 32));

        assertThat(seed().applyAll().block()).isZero();
        assertThat(stored("acme.test").bytes()).isEqualTo(FaviconBytes.gif(16, 16));
    }

    @Test
    void anIconAnAdminRemoved_staysRemovedAfterARestart() throws IOException {
        register(registry(List.of()), "acme.test", "acme");
        seedFile("acme.test", FaviconBytes.png(32, 32));
        assertThat(seed().applyAll().block()).isEqualTo(1L);
        icons().clear("acme.test", SUPERADMIN, "root").block();

        assertThat(seed().applyAll().block()).isZero();     // the restart
        assertThat(stored("acme.test")).isNull();
    }

    @Test
    void applyWhenReady_neverThrows_evenWhenTheDatabaseFails() throws IOException {
        seedFile("acme.test", FaviconBytes.png(32, 32));
        DomainFaviconRepository broken = new DomainFaviconRepository(db) {
            @Override
            Mono<Long> storeIfNeverSet(String d, DomainFavicon icon, String actor) {
                return Mono.error(new IllegalStateException("db down"));
            }
        };
        new DomainFaviconSeed(broken, dir.toString()).applyWhenReady();
    }

    // ── when a domain is registered later ───────────────────────────────────

    @Test
    void aDomainRegisteredLater_getsItsSeededIconOnCreate() throws IOException {
        seedFile("acme.test", FaviconBytes.png(48, 48));
        DomainFaviconSeed seed = seed();
        assertThat(seed.applyAll().block()).isZero();       // not there at start

        register(registry(List.of(seed)), "acme.test", "acme");

        assertThat(stored("acme.test").bytes()).isEqualTo(FaviconBytes.png(48, 48));
        assertThat(updatedBy("acme.test")).isEqualTo(DomainFaviconSeed.SEED_SUBJECT);
    }

    @Test
    void aDomainTheSeedDoesNotName_getsNoIcon() throws IOException {
        seedFile("acme.test", FaviconBytes.png(32, 32));
        register(registry(List.of(seed())), "globex.test", "globex");
        assertThat(stored("globex.test")).isNull();
    }

    @Test
    void aFailingCreateHook_neverLosesTheDomain() {
        DomainCreateHook boom = d -> Mono.error(new IllegalStateException("boom"));
        DomainCreateHook thrower = d -> {
            throw new IllegalStateException("thrown");
        };
        register(registry(List.of(boom, thrower)), "acme.test", "acme");
        assertThat(db.sql("SELECT count(*) AS n FROM domain_registry")
                .map((row, meta) -> row.get("n", Long.class)).one().block()).isEqualTo(1L);
    }

    // ── reading the seed ────────────────────────────────────────────────────

    @Test
    void load_keepsOnlyIconsTheUploadRulesAccept_underLowercaseDomainNames() throws IOException {
        seedFile("ok.test", FaviconBytes.ico(new int[] {16, 16}));
        seedFile("webp.test", FaviconBytes.webpLossless(64, 64));
        seedFile("Upper.test", FaviconBytes.png(32, 32));                       // not lowercase
        seedFile("svg.test", "<svg xmlns='http://www.w3.org/2000/svg'/>"
                .getBytes(StandardCharsets.UTF_8));                              // markup
        seedFile("oblong.test", FaviconBytes.png(32, 16));                      // not square
        seedFile("big.test", FaviconBytes.padded(FaviconBytes.png(32, 32),
                FaviconSniffer.MAX_BYTES + 1));                                  // too big
        seedFile("empty.test", new byte[0]);
        seedFile("..data", FaviconBytes.png(32, 32));                            // ConfigMap link
        Files.createDirectory(dir.resolve("sub.test"));

        Map<String, DomainFavicon> loaded = DomainFaviconSeed.load(dir);

        assertThat(loaded).containsOnlyKeys("ok.test", "webp.test");
        assertThat(loaded.get("ok.test").contentType()).isEqualTo("image/x-icon");
    }

    @Test
    void load_aMissingDirectoryIsNoSeed() {
        assertThat(DomainFaviconSeed.load(dir.resolve("nope"))).isEmpty();
    }

    @Test
    void anUnsetSeedDir_doesNothing() {
        register(registry(List.of()), "acme.test", "acme");
        DomainFaviconSeed off = new DomainFaviconSeed(faviconRepo(), "");
        off.applyWhenReady();
        assertThat(off.applyAll().block()).isZero();
        assertThat(off.onCreated("acme.test").block()).isNull();
        assertThat(stored("acme.test")).isNull();
    }
}

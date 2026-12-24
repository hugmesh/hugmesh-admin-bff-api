package net.hugmesh.adminbff.favicon;

import net.hugmesh.adminbff.domainregistry.DomainRegistryRepository;
import net.hugmesh.adminbff.domainregistry.DomainRegistryRowRepository;
import net.hugmesh.adminbff.domainregistry.DomainRegistryService;
import net.hugmesh.adminbff.support.TestDatabaseConfig;
import net.hugmesh.adminbff.testutil.R2dbcRepos;
import net.hugmesh.adminbff.web.dto.CreateDomainRequest;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.ActiveProfiles;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Phase 1 of hugmesh-generator#1587 over the real Liquibase-applied Postgres: changeset 480,
 * who may set an icon (tenant scope), what is stored, and what each host is served.
 */
@DataR2dbcTest
@Import(TestDatabaseConfig.class)
@ActiveProfiles("test")
class DomainFaviconServiceTest {

    private static final DomainRegistry SINGLE = new DomainRegistry("", "");
    private static final DomainRegistry MULTI =
            new DomainRegistry("", "https://cas-acme=acme,https://cas-globex=globex");

    private static final PrincipalDomain SUPERADMIN = PrincipalDomain.superadminFor("acme");
    private static final PrincipalDomain ACME_ADMIN = PrincipalDomain.forDomain("acme");
    private static final PrincipalDomain GLOBEX_ADMIN = PrincipalDomain.forDomain("globex");

    @Autowired DatabaseClient db;

    @BeforeEach
    void clean() {
        db.sql("DELETE FROM domain_registry").fetch().rowsUpdated().block();
    }

    private DomainFaviconService svc(DomainRegistry tenancy) {
        return new DomainFaviconService(new DomainFaviconRepository(db), tenancy);
    }

    private DomainFaviconService svc() {
        return svc(MULTI);
    }

    private void register(String clusterDomain, String brand, boolean enabled) {
        var registry = new DomainRegistryService(new DomainRegistryRepository(
                R2dbcRepos.of(db, DomainRegistryRowRepository.class)));
        registry.create(new CreateDomainRequest(clusterDomain, brand, "Org", null,
                brand, null, null, enabled, null, null, null), "sa").block();
    }

    private static int status(Throwable e) {
        return ((ApiException) e).status().value();
    }

    // ── who may set it ──────────────────────────────────────────────────────

    @Test
    void aDomainAdmin_setsTheirOwnDomainsIcon() {
        register("acme.test", "acme", true);
        FaviconInfo info = svc().set("acme.test", FaviconBytes.png(32, 32), ACME_ADMIN, "ann")
                .block();
        assertThat(info.contentType()).isEqualTo("image/png");
        assertThat(info.width()).isEqualTo(32);
        assertThat(svc().get("acme.test", ACME_ADMIN).block().bytes())
                .isEqualTo(FaviconBytes.png(32, 32));
    }

    @Test
    void aDomainAdmin_cannotSetAnotherDomainsIcon_andNothingIsStored() {
        register("acme.test", "acme", true);
        assertThatThrownBy(() -> svc().set("acme.test", FaviconBytes.png(32, 32),
                GLOBEX_ADMIN, "gus").block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
        assertThatThrownBy(() -> svc().clear("acme.test", GLOBEX_ADMIN, "gus").block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
        assertThat(svc().get("acme.test", SUPERADMIN).block()).isNull();
    }

    @Test
    void aDomainAdmin_getsTheSame403ForADomainThatDoesNotExist() {
        assertThatThrownBy(() -> svc().set("nowhere.test", FaviconBytes.png(32, 32),
                ACME_ADMIN, "ann").block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
    }

    @Test
    void aSuperadmin_setsAnyDomain_andGets404ForAnUnknownOne() {
        register("globex.test", "globex", true);
        assertThat(svc().set("globex.test", FaviconBytes.gif(16, 16), SUPERADMIN, "root")
                .block().contentType()).isEqualTo("image/gif");
        assertThatThrownBy(() -> svc().set("nowhere.test", FaviconBytes.png(32, 32),
                SUPERADMIN, "root").block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(404));
    }

    @Test
    void anUnresolvableAdmin_mayChangeNothing() {
        register("acme.test", "acme", true);
        PrincipalDomain none = PrincipalDomain.forDomain(null);
        assertThat(none.domain()).isEqualTo(PrincipalDomain.NO_DOMAIN);
        assertThatThrownBy(() -> svc().set("acme.test", FaviconBytes.png(32, 32), none, "x")
                .block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
        assertThatThrownBy(() -> svc().set("acme.test", FaviconBytes.png(32, 32), null, "x")
                .block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
    }

    @Test
    void singleBrandMesh_itsAdminOwnsTheOneDomain_butNotWhenThereAreTwo() {
        register("acme.test", "acme", true);
        PrincipalDomain admin = PrincipalDomain.forDomain("default");
        assertThat(svc(SINGLE).set("acme.test", FaviconBytes.png(32, 32), admin, "ann").block())
                .isNotNull();
        // The same "default" admin on a multi-brand mesh owns nothing it was not issued for.
        assertThatThrownBy(() -> svc(MULTI).set("acme.test", FaviconBytes.png(32, 32), admin,
                "ann").block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));

        register("globex.test", "globex", true);
        assertThatThrownBy(() -> svc(SINGLE).set("acme.test", FaviconBytes.png(32, 32), admin,
                "ann").block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(403));
    }

    // ── what is stored ──────────────────────────────────────────────────────

    @Test
    void anSvg_isRefused_andTheStoredIconIsKept() {
        register("acme.test", "acme", true);
        svc().set("acme.test", FaviconBytes.png(32, 32), ACME_ADMIN, "ann").block();
        byte[] svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"/>".getBytes(StandardCharsets.UTF_8);
        assertThatThrownBy(() -> svc().set("acme.test", svg, ACME_ADMIN, "ann").block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(415));
        assertThat(svc().get("acme.test", ACME_ADMIN).block().contentType())
                .isEqualTo("image/png");
    }

    @Test
    void tooBig_is413() {
        register("acme.test", "acme", true);
        byte[] big = FaviconBytes.padded(FaviconBytes.png(32, 32), FaviconSniffer.MAX_BYTES + 1);
        assertThatThrownBy(() -> svc().set("acme.test", big, ACME_ADMIN, "ann").block())
                .satisfies(e -> assertThat(status(e)).isEqualTo(413));
    }

    @Test
    void settingAnIcon_recordsWhoAndWhen_andLeavesTheRegistryUpdatedAtAlone() {
        register("acme.test", "acme", true);
        Instant before = db.sql("SELECT updated_at FROM domain_registry")
                .map((r, m) -> r.get("updated_at", Instant.class)).one().block();
        svc().set("acme.test", FaviconBytes.png(32, 32), ACME_ADMIN, "ann").block();
        var row = db.sql("SELECT updated_at, favicon_updated_by, favicon_updated_at, "
                        + "favicon_etag FROM domain_registry")
                .fetch().one().block();
        assertThat(row.get("updated_at")).isNotNull();
        assertThat(db.sql("SELECT updated_at FROM domain_registry")
                .map((r, m) -> r.get("updated_at", Instant.class)).one().block())
                .isEqualTo(before);
        assertThat(row.get("favicon_updated_by")).isEqualTo("ann");
        assertThat(row.get("favicon_updated_at")).isNotNull();
        assertThat((String) row.get("favicon_etag")).hasSize(32);
    }

    @Test
    void theDatabaseRefusesAnOversizeIcon_evenWithoutTheService() {
        register("acme.test", "acme", true);
        assertThatThrownBy(() -> db.sql("UPDATE domain_registry SET favicon = :b, "
                        + "favicon_type = 'image/png', favicon_etag = 'x'")
                .bind("b", ByteBuffer.wrap(new byte[FaviconSniffer.MAX_BYTES + 1]))
                .fetch().rowsUpdated().block())
                .hasMessageContaining("ck_domain_registry_favicon_size");
        assertThatThrownBy(() -> db.sql("UPDATE domain_registry SET favicon_type = 'image/svg+xml'")
                .fetch().rowsUpdated().block())
                .hasMessageContaining("ck_domain_registry_favicon");
    }

    @Test
    void clear_goesBackToTheDefault_andIsIdempotent() {
        register("acme.test", "acme", true);
        svc().set("acme.test", FaviconBytes.png(32, 32), ACME_ADMIN, "ann").block();
        svc().clear("acme.test", ACME_ADMIN, "ann").block();
        svc().clear("acme.test", ACME_ADMIN, "ann").block();
        assertThat(svc().get("acme.test", ACME_ADMIN).block()).isNull();
        assertThat(svc().forHost("acme.test").block()).isEqualTo(DefaultFavicons.icon());
    }

    // ── what each host is served ────────────────────────────────────────────

    @Test
    void theHost_andItsSubdomains_getTheDomainsIcon_inAnyCase_withAPort() {
        register("acme.test", "acme", true);
        byte[] png = FaviconBytes.png(64, 64);
        svc().set("acme.test", png, ACME_ADMIN, "ann").block();
        for (String host : new String[] {"acme.test", "login.acme.test", "Admin.ACME.test:8443",
                "acme.test.", "shell.acme.test, gateway.internal"}) {
            DomainFavicon f = svc().forHost(host).block();
            assertThat(f.bytes()).as(host).isEqualTo(png);
            assertThat(f.contentType()).as(host).isEqualTo("image/png");
        }
    }

    @Test
    void aLookalikeHost_isNotASubdomain() {
        register("acme.test", "acme", true);
        svc().set("acme.test", FaviconBytes.png(64, 64), ACME_ADMIN, "ann").block();
        assertThat(svc().forHost("notacme.test").block()).isEqualTo(DefaultFavicons.icon());
        assertThat(svc().forHost("acme.test.evil").block()).isEqualTo(DefaultFavicons.icon());
    }

    @Test
    void theLongestRegisteredDomainWins_evenWhenItHasNoIcon() {
        register("example.test", "parent", true);
        register("team.example.test", "team", true);
        svc().set("example.test", FaviconBytes.png(64, 64), SUPERADMIN, "root").block();
        assertThat(svc().forHost("login.example.test").block().contentType())
                .isEqualTo("image/png");
        assertThat(svc().forHost("login.team.example.test").block())
                .isEqualTo(DefaultFavicons.icon());
    }

    @Test
    void unknownHost_noIcon_disabledDomain_andGarbage_allGetTheSameDefault() {
        register("acme.test", "acme", true);
        register("off.test", "off", false);
        svc().set("off.test", FaviconBytes.png(64, 64), SUPERADMIN, "root").block();
        DomainFavicon d = DefaultFavicons.icon();
        assertThat(svc().forHost("nowhere.test").block()).isEqualTo(d);
        assertThat(svc().forHost("acme.test").block()).isEqualTo(d);
        assertThat(svc().forHost("off.test").block()).isEqualTo(d);
        assertThat(svc().forHost(null).block()).isEqualTo(d);
        assertThat(svc().forHost("[::1]:8443").block()).isEqualTo(d);
        assertThat(svc().forHost("a b'; --").block()).isEqualTo(d);
        assertThat(d.contentType()).isEqualTo("image/x-icon");
    }

    @Test
    void touchIcon_isTheDomainsPng_otherwiseTheDefaultPng() {
        register("acme.test", "acme", true);
        register("globex.test", "globex", true);
        byte[] png = FaviconBytes.png(180, 180);
        svc().set("acme.test", png, SUPERADMIN, "root").block();
        svc().set("globex.test", FaviconBytes.ico(new int[] {32, 32}), SUPERADMIN, "root").block();
        assertThat(svc().touchIconForHost("acme.test").block().bytes()).isEqualTo(png);
        assertThat(svc().touchIconForHost("globex.test").block())
                .isEqualTo(DefaultFavicons.touchIcon());
        assertThat(svc().touchIconForHost("nowhere.test").block())
                .isEqualTo(DefaultFavicons.touchIcon());
    }

    @Test
    void theRegistryRowStillReadsAndSaves_withAnIconStored() {
        register("acme.test", "acme", true);
        svc().set("acme.test", FaviconBytes.png(32, 32), ACME_ADMIN, "ann").block();
        var registry = new DomainRegistryService(new DomainRegistryRepository(
                R2dbcRepos.of(db, DomainRegistryRowRepository.class)));
        assertThat(registry.list().collectList().block()).hasSize(1);
        registry.update("acme.test", new net.hugmesh.adminbff.web.dto.UpdateDomainRequest(
                null, null, null, null, null, null, null, null, "Acme", null)).block();
        assertThat(svc().get("acme.test", ACME_ADMIN).block().bytes())
                .isEqualTo(FaviconBytes.png(32, 32));
    }
}

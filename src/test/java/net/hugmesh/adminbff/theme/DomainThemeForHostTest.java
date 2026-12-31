package net.hugmesh.adminbff.theme;

import net.hugmesh.adminbff.support.TestDatabaseConfig;
import net.hugmesh.commons.security.DomainRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.r2dbc.core.DatabaseClient;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Which saved theme a page gets, by the host it was opened on (hugmesh-host-shell#294), on a real database. */
@DataR2dbcTest
@Import({TestDatabaseConfig.class, DomainThemeRepository.class})
class DomainThemeForHostTest {

    private static final DomainRegistry SINGLE = new DomainRegistry("https://id.one.test", "");
    private static final DomainRegistry MULTI = new DomainRegistry("",
            "https://id.one.test=one,https://id.two.test=two");

    @Autowired DomainThemeRepository repo;
    @Autowired DatabaseClient db;

    @BeforeEach
    void seed() {
        clear();
        domain("one.test", "one", true);
        domain("sub.one.test", "subbrand", true);
        domain("two.test", "two", true);
        domain("off.test", "off", false);
    }

    @AfterEach
    void clear() {
        db.sql("DELETE FROM domain_theme").fetch().rowsUpdated().block();
        db.sql("DELETE FROM domain_registry WHERE cluster_domain IN "
                + "('one.test','sub.one.test','two.test','off.test')").fetch().rowsUpdated().block();
    }

    private void domain(String clusterDomain, String brand, boolean enabled) {
        db.sql("INSERT INTO domain_registry (id, cluster_domain, brand, enabled, created_at, updated_at) "
                        + "VALUES (:id, :d, :b, :e, now(), now())")
                .bind("id", UUID.randomUUID()).bind("d", clusterDomain).bind("b", brand).bind("e", enabled)
                .fetch().rowsUpdated().block();
    }

    private void theme(String key, String preset) {
        repo.upsert(new DomainTheme(key, preset, "dusk", "sharp", "none", null, null, null)).block();
    }

    private String presetFor(DomainRegistry tenancy, String host) {
        return new DomainThemeService(repo, tenancy).resolveForHost(host).map(DomainTheme::preset).block();
    }

    @Test
    void eachDomainGetsTheThemeItsAdminSavedUnderTheBrand() {
        theme("one", "nord");
        theme("two", "dracula");
        assertThat(presetFor(MULTI, "one.test")).isEqualTo("nord");
        assertThat(presetFor(MULTI, "Login.One.test:8443")).isEqualTo("nord");
        assertThat(presetFor(MULTI, "two.test")).isEqualTo("dracula");
    }

    @Test
    void aThemeSavedUnderTheWebDomainBeatsTheBrands() {
        theme("one", "nord");
        theme("one.test", "dracula");
        assertThat(presetFor(MULTI, "one.test")).isEqualTo("dracula");
    }

    @Test
    void theLongestDomainWinsAndALookalikeHostDoesNotMatch() {
        theme("one", "nord");
        theme("subbrand", "dracula");
        assertThat(presetFor(MULTI, "a.sub.one.test")).isEqualTo("dracula");
        assertThat(presetFor(MULTI, "notone.test")).isEqualTo("dark");
    }

    @Test
    void unknownHostsDisabledDomainsAndAddressesGetTheMeshDefault() {
        theme(DomainTheme.MESH_DEFAULT, "nord");
        theme("off", "dracula");
        for (String host : new String[]{"unknown.test", "off.test", "127.0.0.1:8488", "[::1]:8443", "", null}) {
            assertThat(presetFor(MULTI, host)).as("host %s", host).isEqualTo("nord");
        }
    }

    @Test
    void onAMeshWithOneIssuerTheDefaultBrandsThemeApplies() {
        // The only brand such a mesh's admins have is "default", so that is the key they save under.
        theme(DomainTheme.MESH_DEFAULT, "nord");
        theme("default", "dracula");
        assertThat(presetFor(SINGLE, "one.test")).isEqualTo("dracula");
        assertThat(presetFor(SINGLE, "unregistered.test")).isEqualTo("dracula");
        assertThat(presetFor(MULTI, "one.test")).isEqualTo("nord");

        theme("one", "gruvbox");
        assertThat(presetFor(SINGLE, "one.test")).isEqualTo("gruvbox");
    }
}

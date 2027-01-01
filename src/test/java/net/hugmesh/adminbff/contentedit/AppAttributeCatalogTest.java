package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Replays the vectors of hugmesh-generator's studio/tests/test_app_attributes.py. */
class AppAttributeCatalogTest {

    private final AppAttributeCatalog c = AppAttributeCatalog.load(new ObjectMapper());

    @Test
    void everyPerDomainAppIsDeclared() {
        assertThat(c.appNames()).contains("akkoma", "tuwunel", "phpbb", "games", "owncast", "tube",
                "character-studio", "character-forge");
        assertThat(c.schema("games").path("attributes")).isEmpty();
        assertThat(c.schema("games").path("note").asText()).isNotBlank();
    }

    @Test
    void knownSettingsValidateAndJunkIsRefusedInWords() {
        assertThat(c.problems("akkoma", Map.of("instance_name", "Our mesh", "admin_email", "a@b.example"))).isEmpty();
        assertThat(c.problems("akkoma", Map.of("nope", 1)).get(0)).contains("no setting");
        assertThat(c.problems("ghost", Map.of()).get(0)).contains("no declared settings");
        assertThat(c.problems("akkoma", Map.of("admin_email", "not-an-email")).get(0)).contains("expected form");
        assertThat(c.problems("akkoma", Map.of("admin_email", "")).get(0)).contains("expected form");
        assertThat(c.problems("akkoma", Map.of("instance_name", "x".repeat(61))).get(0)).contains("longer than 60");
        assertThat(c.problems("akkoma", Map.of("instance_name", "a\nb")).get(0)).contains("one line");
        assertThat(c.problems("tuwunel", Map.of("allow_federation", "yes")).get(0)).contains("on or off");
        assertThat(c.problems("tuwunel", Map.of("allow_federation", true))).isEmpty();
    }

    @Test
    void cleanKeepsOnlyValidNonDefaultKnownValues() {
        assertThat(c.clean("akkoma", Map.of("instance_name", "Ours", "admin_email", "bad", "nope", 1)))
                .isEqualTo(Map.of("instance_name", "Ours"));
        assertThat(c.clean("tuwunel", Map.of("allow_federation", false))).isEmpty();     // == default
        assertThat(c.clean("ghost", Map.of("x", 1))).isEmpty();
    }

    @Test
    void effectiveShowsDefaultsAndEdits() {
        assertThat(c.effective("tuwunel", Map.of("allow_federation", true)))
                .isEqualTo(Map.of("allow_federation", true, "new_user_displayname_suffix", ""));
        assertThat(c.effective("games", Map.of())).isEmpty();
    }
}

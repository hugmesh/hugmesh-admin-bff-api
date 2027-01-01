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
                "character-studio", "character-forge", "home", "shell");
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
    void theSignInAddressTakesOnlyThisSite() {
        for (String ok : new String[] {"", "/signin/remoteEntry.json", "https://mesh.example/a/remoteEntry.json",
                "https://login.mesh.example:8443/a/remoteEntry.json"}) {
            assertThat(c.problems("shell", Map.of("login_remote", ok), "mesh.example")).as(ok).isEmpty();
        }
        for (String bad : new String[] {"https://evil.example/a/remoteEntry.json",
                "https://evilmesh.example/a/remoteEntry.json", "https://mesh.example.evil.example/a/remoteEntry.json",
                "http://mesh.example/a/remoteEntry.json", "//evil.example/a/remoteEntry.json",
                "/a/../b/remoteEntry.json", "/a/other.js", "https://u@mesh.example/a/remoteEntry.json",
                "/a/remoteEntry.json?x=1"}) {
            assertThat(c.problems("shell", Map.of("login_remote", bad), "mesh.example")).as(bad).isNotEmpty();
        }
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
                .containsEntry("allow_federation", true)
                .containsEntry("new_user_displayname_suffix", "")
                .containsEntry("default_room", false)
                .containsEntry("default_room_name", "general");
        assertThat(c.effective("games", Map.of())).isEmpty();
    }
}

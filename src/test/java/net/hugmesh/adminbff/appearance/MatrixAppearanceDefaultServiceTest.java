package net.hugmesh.adminbff.appearance;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import net.hugmesh.adminbff.support.TestDatabaseConfig;
import net.hugmesh.commons.web.ApiException;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link MatrixAppearanceDefaultService} over the real repository slice
 * (hugmesh-generator#1582): an unconfigured domain is empty, the eight shared fields round-trip
 * typed, Mastodon-only and unknown fields are refused, and the two remotes' defaults never
 * leak into each other although they share one table.
 */
@DataR2dbcTest
@Import({TestDatabaseConfig.class, MastodonAppearanceDefaultRepository.class,
        MatrixAppearanceDefaultServiceTest.Cfg.class})
class MatrixAppearanceDefaultServiceTest {

    @TestConfiguration(proxyBeanMethods = false)
    static class Cfg {
        @Bean MatrixAppearanceDefaultService matrix(MastodonAppearanceDefaultRepository repo) {
            return new MatrixAppearanceDefaultService(repo);
        }

        @Bean MastodonAppearanceDefaultService mastodon(MastodonAppearanceDefaultRepository repo) {
            return new MastodonAppearanceDefaultService(repo);
        }
    }

    @Autowired MatrixAppearanceDefaultService matrix;
    @Autowired MastodonAppearanceDefaultService mastodon;

    @Test
    void unconfiguredDomain_isEmpty() {
        assertThat(matrix.get("mx-1").block()).isEmpty();
    }

    @Test
    void put_allEightFields_roundTripTyped() {
        Map<String, Object> valid = Map.of(
                "theme", "hug-neon",
                "accent", "mint",
                "appearance", "light",
                "density", "compact",
                "font", "dyslexic",
                "textSize", "lg",
                "highContrast", true,
                "reducedMotion", false);
        assertThat(matrix.put(valid, "mx-2", "admin@x").block()).containsAllEntriesOf(valid);
        assertThat(matrix.get("mx-2").block()).containsAllEntriesOf(valid).hasSize(8);
    }

    @Test
    void put_mastodonOnlyField_isBadRequest() {
        for (String field : new String[] {"layout", "mediaCorners", "chatBubbleShape"}) {
            assertThatThrownBy(() -> matrix.put(Map.of(field, "x"), "mx-3", "admin@x").block())
                    .withFailMessage("should refuse [%s]", field)
                    .isInstanceOf(ApiException.class)
                    .extracting(e -> ((ApiException) e).status().value()).isEqualTo(400);
        }
        assertThat(matrix.get("mx-3").block()).isEmpty();
    }

    @Test
    void put_badValue_isBadRequest_andWritesNothing() {
        assertThatThrownBy(() -> matrix.put(Map.of("theme", "mono", "accent", "plaid"), "mx-4", "admin@x").block())
                .isInstanceOf(ApiException.class);
        assertThat(matrix.get("mx-4").block()).as("the valid field in the same body was not written").isEmpty();
    }

    @Test
    void put_empty_isBadRequest() {
        assertThatThrownBy(() -> matrix.put(Map.of(), "mx-5", "admin@x").block())
                .isInstanceOf(ApiException.class);
    }

    @Test
    void theTwoRemotesDefaults_stayApart_inTheSharedTable() {
        mastodon.put(Map.of("theme", "pastel-sky", "layout", "multi"), "mx-6", "admin@x").block();
        matrix.put(Map.of("theme", "mono"), "mx-6", "admin@x").block();
        assertThat(mastodon.get("mx-6").block())
                .containsEntry("theme", "pastel-sky").containsEntry("layout", "multi").hasSize(2);
        assertThat(matrix.get("mx-6").block()).containsEntry("theme", "mono").hasSize(1);
    }

    @Test
    void domainIsolation() {
        matrix.put(Map.of("theme", "mono"), "mx-x", "admin@x").block();
        assertThat(matrix.get("mx-y").block()).isEmpty();
    }
}

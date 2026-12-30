package net.hugmesh.adminbff.appearance;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The user-bff read of a domain's look default (hugmesh-generator#1582). */
class AppearanceDefaultInternalControllerTest {

    private final MastodonAppearanceDefaultService mastodon = mock(MastodonAppearanceDefaultService.class);
    private final MatrixAppearanceDefaultService matrix = mock(MatrixAppearanceDefaultService.class);
    private final AppearanceDefaultInternalController controller =
            new AppearanceDefaultInternalController(mastodon, matrix);

    @Test
    void eachRemote_readsItsOwnDefault_forTheGivenDomain() {
        when(mastodon.get("dom-a")).thenReturn(Mono.just(Map.of("layout", "multi")));
        when(matrix.get("dom-a")).thenReturn(Mono.just(Map.of("theme", "mono")));
        assertThat(controller.get("mastodon", "dom-a").block()).containsEntry("layout", "multi");
        assertThat(controller.get("matrix", "dom-a").block()).containsEntry("theme", "mono");
    }

    @Test
    void noDomain_isAnEmptyDefault_notAnError() {
        assertThat(controller.get("matrix", "").block()).isEmpty();
        verify(matrix, never()).get(anyString());
    }

    @Test
    void unknownRemote_isNotFound() {
        assertThatThrownBy(() -> controller.get("wiki", "dom-a").block())
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).status().value()).isEqualTo(404);
    }
}

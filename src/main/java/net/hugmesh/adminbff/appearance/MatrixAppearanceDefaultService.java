package net.hugmesh.adminbff.appearance;

import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.web.ApiException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The per-domain default for the hugmesh-matrix-ui remote's general look
 * (hugmesh-generator#1582): theme, accent, light or dark, density, font, text size, high
 * contrast and reduced motion. A member who has not picked their own inherits it, ahead of the
 * client's built-in default; an ADMIN sets it for their own domain.
 *
 * <p>The fields and their values are the Mastodon panel's, minus Mastodon's column layout and
 * media corners, so the two remotes speak one vocabulary (validated by
 * {@link MastodonAppearanceDefaultService#normalizeValue}). Rows share the
 * {@code mastodon_appearance_default} table under a {@code matrix.} key prefix, so no new table
 * or migration is needed and each remote reads only its own rows. Matrix's chat look (presets,
 * bubble colours) is personal and never part of this default.
 */
@Service
public class MatrixAppearanceDefaultService {

    /** The stored-key prefix that keeps Matrix's rows apart from Mastodon's in the shared table. */
    static final String KEY_PREFIX = "matrix.";

    /** The fields a Matrix default may carry. */
    public static final Set<String> FIELDS = Set.of(
            MastodonAppearanceDefaultService.THEME,
            MastodonAppearanceDefaultService.ACCENT,
            MastodonAppearanceDefaultService.APPEARANCE,
            MastodonAppearanceDefaultService.DENSITY,
            MastodonAppearanceDefaultService.FONT,
            MastodonAppearanceDefaultService.TEXT_SIZE,
            MastodonAppearanceDefaultService.HIGH_CONTRAST,
            MastodonAppearanceDefaultService.REDUCED_MOTION);

    private final MastodonAppearanceDefaultRepository repo;

    public MatrixAppearanceDefaultService(MastodonAppearanceDefaultRepository repo) {
        this.repo = repo;
    }

    /** The domain's Matrix default, typed like the Mastodon one (booleans as booleans). Empty
     *  map = no admin default for this domain yet. */
    public Mono<Map<String, Object>> get(String domain) {
        String dom = MastodonAppearanceDefaultService.requireDomain(domain);
        return repo.findAll(dom).map(MatrixAppearanceDefaultService::ownRows)
                .map(MastodonAppearanceDefaultService::typed);
    }

    /** ADMIN-only: upsert each given field as the domain's Matrix default, then return it. An
     *  unknown field, a bad value or an empty body is a 400 and nothing is written. */
    public Mono<Map<String, Object>> put(Map<String, Object> prefs, String domain, String actor) {
        String dom = MastodonAppearanceDefaultService.requireDomain(domain);
        if (prefs == null || prefs.isEmpty()) {
            return Mono.error(ApiException.badRequest("prefs must contain at least one field"));
        }
        Map<String, String> validated = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : prefs.entrySet()) {
            String key = e.getKey() == null ? "" : e.getKey().trim();
            if (!FIELDS.contains(key)) {
                return Mono.error(ApiException.badRequest("unknown Matrix appearance field: " + key));
            }
            try {
                validated.put(key, MastodonAppearanceDefaultService.normalizeValue(key, e.getValue()));
            } catch (ApiException ex) {
                return Mono.error(ex);
            }
        }
        List<Mono<Void>> upserts = new ArrayList<>();
        String by = actor == null ? "admin" : actor;
        validated.forEach((k, v) -> upserts.add(repo.upsert(dom, KEY_PREFIX + k, v, by)));
        return Flux.merge(upserts).then(get(dom));
    }

    private static Map<String, String> ownRows(Map<String, String> stored) {
        Map<String, String> out = new LinkedHashMap<>();
        stored.forEach((k, v) -> {
            if (k.startsWith(KEY_PREFIX)) {
                out.put(k.substring(KEY_PREFIX.length()), v);
            }
        });
        return out;
    }
}

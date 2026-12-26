package net.hugmesh.adminbff.contentedit;

import net.hugmesh.commons.web.ApiException;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import org.springframework.web.reactive.function.client.WebClientResponseException;

/**
 * Plain reasons for what GitHub answers the page editors (generator #1609 phase 2, and the
 * "HTTP 502 on proposing changes" item on #1643). One wording, used by the writer's errors and
 * by the token check, so the editor and the check never tell an admin two different stories.
 *
 * <p>GitHub's 401, 403 and 404 are about the TOKEN, not about the admin who is signed in, so they
 * are passed on as {@code 424 Failed Dependency} with the reason. They are never answered as 401
 * or 403 (the admin console reads those as the admin's own sign-in or permission) and no longer
 * as a 502, which looked like a broken gateway and told the admin nothing. The token itself never
 * appears in any message.
 */
public final class GitHubReasons {

    private GitHubReasons() {
    }

    /** The organisation (owner) part of {@code owner/name}, or the whole string. */
    static String owner(String repo) {
        int i = repo == null ? -1 : repo.indexOf('/');
        return i > 0 ? repo.substring(0, i) : String.valueOf(repo);
    }

    /** True when a 403 is GitHub's rate limit and not a refusal of the token. */
    static boolean rateLimited(WebClientResponseException e) {
        return "0".equals(e.getHeaders().getFirst("X-RateLimit-Remaining"))
                || e.getHeaders().getFirst("Retry-After") != null;
    }

    /**
     * Why GitHub answered {@code code} for {@code repo}, or "" for a status that is not about the
     * token's access (the caller passes those on unchanged).
     */
    static String reason(String repo, int code, boolean rateLimited) {
        return switch (code) {
            case 401 -> "GitHub does not accept the access token: it is wrong, expired or revoked. "
                    + "Make a new fine-grained token and replace the old one.";
            case 403 -> rateLimited
                    ? "GitHub's rate limit for this token is used up. Try again in a few minutes."
                    : "GitHub refused the access token for " + repo + ". Check that the token's resource "
                    + "owner is " + owner(repo) + ", that the organisation has approved the token, and that "
                    + "it may write Contents and Pull requests.";
            case 404 -> "GitHub cannot find " + repo + " with this access token. Check the repository name, "
                    + "and that the repository is selected for the token: GitHub answers \"not found\" for a "
                    + "private repository the token cannot see.";
            default -> "";
        };
    }

    /**
     * The error an admin sees when {@code action} (for example "the page proposal") failed at
     * GitHub. A 401, 403 or 404 becomes a 424 with its reason; anything else is returned
     * unchanged.
     */
    public static RuntimeException explain(String action, String repo, WebClientResponseException e) {
        int code = e.getStatusCode().value();
        String why = reason(repo, code, code == 403 && rateLimited(e));
        if (why.isEmpty()) {
            return e;
        }
        return new ApiException(HttpStatus.FAILED_DEPENDENCY,
                "GitHub refused " + action + " for " + repo + " (HTTP " + code + "). " + why);
    }

    /** The error when the admin service cannot reach GitHub at all. */
    public static RuntimeException unreachable(String action, WebClientRequestException e) {
        return ApiException.serviceUnavailable("The admin service cannot reach GitHub for " + action
                + ". Check that it may connect to api.github.com on port 443.");
    }
}

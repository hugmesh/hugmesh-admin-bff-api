package net.hugmesh.adminbff.contentedit;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.WebClientResponseException;

class GitHubPrWriterExplainTest {

    private static WebClientResponseException status(int code) {
        return WebClientResponseException.create(code, "x", HttpHeaders.EMPTY, new byte[0], StandardCharsets.UTF_8);
    }

    private static WebClientResponseException rateLimited() {
        HttpHeaders h = new HttpHeaders();
        h.add("X-RateLimit-Remaining", "0");
        return WebClientResponseException.create(403, "x", h, new byte[0], StandardCharsets.UTF_8);
    }

    private static ApiException api(RuntimeException r) {
        assertThat(r).isInstanceOf(ApiException.class);
        return (ApiException) r;
    }

    @Test
    void a_404_from_github_names_the_token_access_checks_without_leaking_anything() {
        RuntimeException r = GitHubPrWriter.explain("Org/repo", status(404));
        assertThat(r.getMessage()).contains("Org/repo", "HTTP 404", "selected for the token");
    }

    @Test
    void the_token_statuses_are_a_424_with_a_reason_never_a_502_or_the_admins_own_401_or_403() {
        for (int code : new int[] {401, 403, 404}) {
            ApiException e = api(GitHubPrWriter.explain("Org/repo", status(code)));
            assertThat(e.status()).as("HTTP " + code).isEqualTo(HttpStatus.FAILED_DEPENDENCY);
            assertThat(e.getMessage()).contains("HTTP " + code, "Org/repo");
        }
    }

    @Test
    void each_status_gets_its_own_reason() {
        assertThat(GitHubPrWriter.explain("Org/repo", status(401)).getMessage()).contains("wrong, expired or revoked");
        assertThat(GitHubPrWriter.explain("Org/repo", status(403)).getMessage())
                .contains("resource owner is Org", "Contents and Pull requests");
        assertThat(GitHubPrWriter.explain("Org/repo", rateLimited()).getMessage()).contains("rate limit");
    }

    @Test
    void other_statuses_pass_through_unchanged() {
        WebClientResponseException e = status(500);
        assertThat(GitHubPrWriter.explain("Org/repo", e)).isSameAs(e);
    }
}

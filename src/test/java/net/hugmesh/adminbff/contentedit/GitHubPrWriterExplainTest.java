package net.hugmesh.adminbff.contentedit;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.function.client.WebClientResponseException;

class GitHubPrWriterExplainTest {

    private static WebClientResponseException status(int code) {
        return WebClientResponseException.create(code, "x", HttpHeaders.EMPTY, new byte[0], StandardCharsets.UTF_8);
    }

    @Test
    void a_404_from_github_names_the_token_access_checks_without_leaking_anything() {
        RuntimeException r = GitHubPrWriter.explain("Org/repo", status(404));
        assertThat(r.getMessage()).contains("Org/repo", "HTTP 404", "selected for the token");
    }

    @Test
    void other_statuses_pass_through_unchanged() {
        WebClientResponseException e = status(500);
        assertThat(GitHubPrWriter.explain("Org/repo", e)).isSameAs(e);
    }
}

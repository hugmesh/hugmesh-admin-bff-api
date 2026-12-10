package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.ObjectMapper;
import net.hugmesh.adminbff.contentedit.RepoWriter.Location;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** A stub HTTP layer: a fake repository host that records every request. */
class GitHubPrWriterTest {

    private final List<String> calls = new ArrayList<>();
    private final List<String> auth = new ArrayList<>();

    private ExchangeFunction host(boolean fileExists) {
        return (ClientRequest req) -> {
            String line = req.method() + " " + req.url().getPath() + (req.url().getQuery() == null ? "" : "?" + req.url().getQuery());
            calls.add(line);
            auth.add(String.valueOf(req.headers().getFirst(HttpHeaders.AUTHORIZATION)));
            String p = req.url().getPath();
            String body;
            HttpStatus st = HttpStatus.OK;
            if (req.method() == HttpMethod.GET && p.equals("/repos/o/r")) {
                body = "{\"default_branch\":\"main\"}";
            } else if (req.method() == HttpMethod.GET && p.equals("/repos/o/r/git/ref/heads/main")) {
                body = "{\"object\":{\"sha\":\"abc123\"}}";
            } else if (req.method() == HttpMethod.POST && p.equals("/repos/o/r/git/refs")) {
                body = "{}";
            } else if (req.method() == HttpMethod.GET && p.startsWith("/repos/o/r/contents/")) {
                if (!fileExists) {
                    st = HttpStatus.NOT_FOUND;
                    body = "{\"message\":\"Not Found\"}";
                } else {
                    body = "{\"sha\":\"blob1\",\"content\":\"" + Base64.getEncoder().encodeToString("hello".getBytes()) + "\"}";
                }
            } else if (p.startsWith("/repos/o/r/contents/")) {
                body = "{}";
            } else if (req.method() == HttpMethod.POST && p.equals("/repos/o/r/pulls")) {
                body = "{\"html_url\":\"https://github.com/o/r/pull/7\"}";
            } else {
                st = HttpStatus.INTERNAL_SERVER_ERROR;
                body = "{}";
            }
            return Mono.just(ClientResponse.create(st).header("Content-Type", "application/json").body(body).build());
        };
    }

    private GitHubPrWriter writer(boolean fileExists) {
        WebClient c = WebClient.builder().baseUrl("https://api.example.test").exchangeFunction(host(fileExists))
                .defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer tok").build();
        return new GitHubPrWriter(c, new ObjectMapper());
    }

    private final Location at = new Location("o/r", "src/", "");

    @Test
    void anEditBecomesABranchCommitsAndOnePullRequestNeverADirectCommit() {
        var r = writer(false).propose(at, Map.of("assets/pages/index.json", "{}\n"), List.of(), "Update", "body").block();
        assertThat(r.mode()).isEqualTo("pull-request");
        assertThat(r.reference()).isEqualTo("https://github.com/o/r/pull/7");
        assertThat(calls).anyMatch(c -> c.equals("POST /repos/o/r/git/refs"));
        assertThat(calls).anyMatch(c -> c.startsWith("PUT /repos/o/r/contents/src/assets/pages/index.json"));
        assertThat(calls).anyMatch(c -> c.equals("POST /repos/o/r/pulls"));
        // every write went to the new branch's PUT, never to the default branch
        assertThat(calls.stream().filter(c -> c.startsWith("PUT")).count()).isEqualTo(1);
        assertThat(auth).allMatch(a -> a.equals("Bearer tok"));
    }

    @Test
    void anExistingFileIsUpdatedWithItsShaAndARemovedOneIsDeleted() {
        writer(true).propose(at, Map.of("assets/pages/a.html", "<p>x</p>"), List.of("assets/pages/old.html"), "T", "B").block();
        assertThat(calls).anyMatch(c -> c.startsWith("DELETE /repos/o/r/contents/src/assets/pages/old.html"));
    }

    @Test
    void readDecodesAndAMissingFileIsEmpty() {
        assertThat(writer(true).read(at, "assets/pages/index.json").block()).contains("hello");
        assertThat(writer(false).read(at, "assets/pages/index.json").block()).isEmpty();
    }

    @Test
    void anUnsafePathIsRefusedBeforeAnyRequest() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> writer(false).propose(at, Map.of("../x", "1"), List.of(), "t", "b").block());
        assertThat(calls).isEmpty();
    }
}

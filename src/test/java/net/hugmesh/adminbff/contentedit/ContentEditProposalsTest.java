package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.ObjectMapper;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import reactor.core.publisher.Mono;

import java.net.ConnectException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The editors' open proposed changes (generator #1609), against a stub GitHub. */
class ContentEditProposalsTest {

    private final ObjectMapper m = new ObjectMapper();
    /** path -> {status, body}; anything not listed answers 500. */
    private final Map<String, Object[]> answers = new HashMap<>();
    private final List<String> calls = new ArrayList<>();
    private final ContentEditConnection connection = new ContentEditConnection(new MemoryConnectionStore());
    private boolean offline;

    private ExchangeFunction host() {
        return (ClientRequest req) -> {
            calls.add(req.method() + " " + req.url().getPath() + "?" + req.url().getQuery());
            if (offline) {
                return Mono.error(new WebClientRequestException(new ConnectException("refused"), req.method(),
                        req.url(), HttpHeaders.EMPTY));
            }
            Object[] a = answers.getOrDefault(req.url().getPath(), new Object[] {500, "{}"});
            return Mono.just(ClientResponse.create(HttpStatus.valueOf((Integer) a[0]))
                    .header("Content-Type", "application/json").body((String) a[1]).build());
        };
    }

    private ContentEditProposals proposals(RepoWriter writer, String pages, String settings, boolean token) {
        WebClient c = WebClient.builder().baseUrl("https://api.example.test").exchangeFunction(host()).build();
        GitHubContentAccess access = token ? new GitHubContentAccess(c)
                : new GitHubContentAccess("https://api.example.test", GitHubToken.resolve("", ""));
        ContentEditService svc = new ContentEditService(writer, AppAttributeCatalog.load(m), m,
                pages, "src/", settings, "domains/");
        return new ContentEditProposals(writer, access, svc, connection, m);
    }

    private ContentEditProposals pr(String pages, String settings) {
        return proposals(new MissingTokenRepoWriter(""), pages, settings, true);
    }

    private static String pull(int n, String ref, String headRepo, String title) {
        return "{\"number\":" + n + ",\"title\":\"" + title + "\",\"html_url\":\"https://github.com/o/pages/pull/" + n
                + "\",\"draft\":false,\"created_at\":\"2027-01-01T10:00:00Z\",\"updated_at\":\"2027-01-01T11:00:00Z\","
                + "\"user\":{\"login\":\"editor-bot\"},\"head\":{\"ref\":\"" + ref + "\",\"repo\":{\"full_name\":\""
                + headRepo + "\"}}}";
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> repo(Map<String, Object> out, int i) {
        return ((List<Map<String, Object>>) out.get("repos")).get(i);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> found(Map<String, Object> out, int i) {
        return (List<Map<String, Object>>) repo(out, i).get("proposals");
    }

    @Test
    void onlyTheEditorsOwnBranchesInTheRepositoryItselfAreListed() {
        answers.put("/repos/o/pages/pulls", new Object[] {200, "[" + pull(7, "hugmesh-edit-1767261600000", "o/pages",
                "Public pages for blog.example") + "," + pull(8, "feature/other", "o/pages", "Not an edit") + ","
                + pull(9, "hugmesh-edit-1", "someone/fork", "From a fork") + "]"});
        answers.put("/repos/o/settings/pulls", new Object[] {200, "[]"});
        Map<String, Object> out = pr("o/pages", "o/settings").list(null).block();
        assertThat(out).containsEntry("count", 1).containsEntry("mode", "pull-request");
        assertThat(repo(out, 0)).containsEntry("listed", true).containsEntry("problem", "").containsEntry("more", false);
        assertThat(found(out, 0)).singleElement().satisfies(p -> assertThat(p)
                .containsEntry("number", 7).containsEntry("title", "Public pages for blog.example")
                .containsEntry("url", "https://github.com/o/pages/pull/7").containsEntry("author", "editor-bot")
                .containsEntry("branch", "hugmesh-edit-1767261600000").containsEntry("createdAt", "2027-01-01T10:00:00Z"));
        assertThat(found(out, 1)).isEmpty();
        assertThat(calls).allMatch(c -> c.startsWith("GET ") && c.contains("state=open"));
    }

    @Test
    void aLinkThatIsNotHttpsIsDroppedAndALongTitleIsCut() {
        String longTitle = "x".repeat(400);
        answers.put("/repos/o/pages/pulls", new Object[] {200, "[" + pull(3, "hugmesh-edit-3", "o/pages", longTitle)
                .replace("https://github.com", "javascript://github.com") + "]"});
        answers.put("/repos/o/settings/pulls", new Object[] {200, "[]"});
        Map<String, Object> p = found(pr("o/pages", "o/settings").list(null).block(), 0).get(0);
        assertThat(p.get("url")).isNull();
        assertThat((String) p.get("title")).hasSize(ContentEditProposals.TITLE_MAX);
    }

    @Test
    void aRefusalOrNoNetworkSaysWhyPerRepository() {
        answers.put("/repos/o/pages/pulls", new Object[] {404, "{}"});
        answers.put("/repos/o/settings/pulls", new Object[] {403, "{}"});
        Map<String, Object> out = pr("o/pages", "o/settings").list(null).block();
        assertThat(repo(out, 0)).containsEntry("listed", false);
        assertThat((String) repo(out, 0).get("problem")).contains("cannot find o/pages");
        assertThat((String) repo(out, 1).get("problem")).contains("Pull requests read");
        offline = true;
        out = pr("o/pages", "o/settings").list(null).block();
        assertThat((String) repo(out, 0).get("problem")).contains("cannot reach GitHub");
    }

    @Test
    void nothingIsSentWhileDisconnectedWithoutATokenOrOutsidePullRequestMode() {
        connection.disconnect("root").block();
        Map<String, Object> off = pr("o/pages", "o/settings").list(null).block();
        assertThat((String) repo(off, 0).get("problem")).contains("disconnected");
        assertThat(off).containsEntry("count", 0);
        connection.reconnect("root").block();
        Map<String, Object> noToken = proposals(new MissingTokenRepoWriter(""), "o/a", "o/b", false).list(null).block();
        assertThat((String) repo(noToken, 0).get("problem")).contains("No access token");
        Map<String, Object> dark = proposals(new NoopRepoWriter(), "o/a", "", true).list(null).block();
        assertThat(dark).containsEntry("mode", "none");
        assertThat((String) repo(dark, 1).get("problem")).contains("No settings repository");
        assertThat(calls).isEmpty();
    }

    @Test
    void aPerDomainRepositoryNeedsAValidDomain() {
        answers.put("/repos/o/shell-blog-example/pulls", new Object[] {200, "[]"});
        answers.put("/repos/o/settings/pulls", new Object[] {200, "[]"});
        ContentEditProposals p = pr("o/shell-{domain}", "o/settings");
        assertThat((String) repo(p.list(null).block(), 0).get("problem")).contains("chosen per domain");
        assertThat(repo(p.list("blog.example").block(), 0)).containsEntry("repo", "o/shell-blog-example")
                .containsEntry("listed", true);
        assertThatThrownBy(() -> p.list("../etc").block()).isInstanceOf(ApiException.class);
    }
}

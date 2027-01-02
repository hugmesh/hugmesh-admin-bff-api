package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.ObjectMapper;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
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

/** The token and repository check (generator #1609 phase 2), against a stub GitHub. */
class ContentEditCheckTest {

    private final ObjectMapper m = new ObjectMapper();
    /** path -> {status, body}; anything not listed answers 500. */
    private final Map<String, Object[]> answers = new HashMap<>();
    private final List<String> calls = new ArrayList<>();
    private boolean offline;
    private final MemoryConnectionStore store = new MemoryConnectionStore();
    private final ContentEditConnection connection = new ContentEditConnection(store);

    private ExchangeFunction host() {
        return (ClientRequest req) -> {
            calls.add(req.method() + " " + req.url().getPath());
            if (offline) {
                return Mono.error(new WebClientRequestException(new ConnectException("refused"), req.method(),
                        req.url(), HttpHeaders.EMPTY));
            }
            Object[] a = answers.getOrDefault(req.url().getPath(), new Object[] {500, "{}"});
            ClientResponse.Builder b = ClientResponse.create(HttpStatus.valueOf((Integer) a[0]))
                    .header("Content-Type", "application/json").body((String) a[1]);
            if (a.length > 2) {
                b.header("X-RateLimit-Remaining", "0");
            }
            return Mono.just(b.build());
        };
    }

    private ContentEditCheck check(RepoWriter writer, String pages, String settings, boolean token) {
        WebClient c = WebClient.builder().baseUrl("https://api.example.test").exchangeFunction(host()).build();
        GitHubContentAccess access = token ? new GitHubContentAccess(c)
                : new GitHubContentAccess("https://api.example.test", GitHubToken.resolve("", ""));
        ContentEditService svc = new ContentEditService(writer, AppAttributeCatalog.load(m), m,
                pages, "src/", settings, "domains/");
        return new ContentEditCheck(writer, access, svc, connection, m);
    }

    private ContentEditCheck pr(String pages, String settings) {
        return check(new MissingTokenRepoWriter(""), pages, settings, true);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> repo(Map<String, Object> out, int i) {
        return ((List<Map<String, Object>>) out.get("repos")).get(i);
    }

    private void ok(String repo) {
        answers.put("/repos/" + repo, new Object[] {200, "{\"permissions\":{\"push\":true}}"});
        answers.put("/repos/" + repo + "/pulls", new Object[] {200, "[]"});
    }

    @Test
    void aTokenThatCanReadPushAndUsePullRequestsOnBothReposIsOk() {
        ok("o/pages");
        ok("o/settings");
        Map<String, Object> out = pr("o/pages", "o/settings").check(null).block();
        assertThat(out.get("ok")).isEqualTo(true);
        assertThat(repo(out, 0)).containsEntry("repo", "o/pages").containsEntry("read", true)
                .containsEntry("push", true).containsEntry("pullRequests", true).containsEntry("problem", "");
        assertThat(repo(out, 1)).containsEntry("use", "settings").containsEntry("ok", true);
        // read-only at GitHub: nothing but GETs
        assertThat(calls).allMatch(c -> c.startsWith("GET "));
    }

    @Test
    void theCredentialPartSaysWhereTheTokenCameFromAndNeverItsValue() throws Exception {
        ok("o/pages");
        ok("o/settings");
        Map<String, Object> out = pr("o/pages", "o/settings").check(null).block();
        @SuppressWarnings("unchecked")
        Map<String, Object> cred = (Map<String, Object>) out.get("credential");
        assertThat(cred).containsEntry("present", true).containsEntry("source", "secret");
        assertThat(m.writeValueAsString(out)).doesNotContain("\"test\"");
    }

    @Test
    void aPerDomainPagesRepoNeedsADomainAndUsesItsDashedName() {
        ok("o/shell-blog-example");
        ok("o/settings");
        ContentEditCheck c = pr("o/shell-{domain}", "o/settings");
        Map<String, Object> none = c.check(null).block();
        assertThat(repo(none, 0)).containsEntry("checked", false);
        assertThat((String) repo(none, 0).get("problem")).contains("chosen per domain", "Pick a domain");
        Map<String, Object> one = c.check("blog.example").block();
        assertThat(repo(one, 0)).containsEntry("repo", "o/shell-blog-example").containsEntry("ok", true);
        assertThatThrownBy(() -> c.check("../etc").block()).isInstanceOf(ApiException.class);
    }

    @Test
    void eachRefusalHasItsOwnPlainReason() {
        answers.put("/repos/o/a", new Object[] {401, "{}"});
        answers.put("/repos/o/b", new Object[] {404, "{}"});
        Map<String, Object> out = pr("o/a", "o/b").check(null).block();
        assertThat(out.get("ok")).isEqualTo(false);
        assertThat((String) repo(out, 0).get("problem")).contains("wrong, expired or revoked");
        assertThat((String) repo(out, 1).get("problem")).contains("cannot find o/b", "selected for the token");
        answers.put("/repos/o/a", new Object[] {403, "{}"});
        answers.put("/repos/o/b", new Object[] {403, "{}", "rate"});
        out = pr("o/a", "o/b").check(null).block();
        assertThat((String) repo(out, 0).get("problem")).contains("resource owner is o");
        assertThat((String) repo(out, 1).get("problem")).contains("rate limit");
    }

    @Test
    void readableButNoPushOrNoPullRequestsSaysWhichPermissionIsMissing() {
        answers.put("/repos/o/a", new Object[] {200, "{\"permissions\":{\"push\":false}}"});
        answers.put("/repos/o/a/pulls", new Object[] {200, "[]"});
        answers.put("/repos/o/b", new Object[] {200, "{\"permissions\":{\"push\":true}}"});
        answers.put("/repos/o/b/pulls", new Object[] {403, "{}"});
        Map<String, Object> out = pr("o/a", "o/b").check(null).block();
        assertThat(repo(out, 0)).containsEntry("read", true).containsEntry("push", false).containsEntry("ok", false);
        assertThat((String) repo(out, 0).get("problem")).contains("Contents read and write");
        assertThat(repo(out, 1)).containsEntry("pullRequests", false).containsEntry("ok", false);
        assertThat((String) repo(out, 1).get("problem")).contains("Pull requests read and write");
    }

    @Test
    void noNetworkToGithubSaysSo() {
        offline = true;
        Map<String, Object> out = pr("o/a", "o/b").check(null).block();
        assertThat((String) repo(out, 0).get("problem")).contains("cannot reach GitHub", "api.github.com");
    }

    @Test
    void withoutATokenOrOutsidePullRequestModeNothingIsSentToGithub() {
        Map<String, Object> out = check(new MissingTokenRepoWriter(""), "o/a", "o/b", false).check(null).block();
        assertThat(out.get("ok")).isEqualTo(false);
        assertThat((String) repo(out, 0).get("problem")).contains("No access token is set");
        Map<String, Object> dark = check(new NoopRepoWriter(), "o/a", "", true).check(null).block();
        assertThat(dark).containsEntry("mode", "none").containsEntry("ok", false);
        assertThat((String) repo(dark, 0).get("problem")).contains("not set up");
        assertThat((String) repo(dark, 1).get("problem")).contains("No settings repository");
        assertThat(calls).isEmpty();
    }

    @Test
    void aRepoNameThatIsNotOwnerSlashNameIsNeverSentToGithub() {
        Map<String, Object> out = pr("o/a/../../x", "noslash").check(null).block();
        assertThat((String) repo(out, 0).get("problem")).contains("not a GitHub repository name");
        assertThat((String) repo(out, 1).get("problem")).contains("not a GitHub repository name");
        assertThat(calls).isEmpty();
    }

    @Test
    void aMissingTokenNoLongerStopsTheServiceAndEveryEditSaysWhatIsMissing() {
        RepoWriter w = new MissingTokenRepoWriter("The token file is empty.");
        assertThat(w.mode()).isEqualTo("pull-request");
        RepoWriter.Location at = new RepoWriter.Location("o/a", "", "");
        assertThatThrownBy(() -> w.read(at, "x").block()).isInstanceOf(ApiException.class)
                .hasMessageContainingAll("no access token is set", "The token file is empty", "admin-bff-contentedit-token");
        assertThatThrownBy(() -> w.propose(at, Map.of(), List.of(), "t", "b").block())
                .isInstanceOf(ApiException.class);
    }

    @Test
    void aReadThatGithubRefusesIsA424WithItsReasonNotABare500() {
        answers.put("/repos/o/a/contents/src/x", new Object[] {403, "{}"});
        WebClient c = WebClient.builder().baseUrl("https://api.example.test").exchangeFunction(host()).build();
        GitHubPrWriter w = new GitHubPrWriter(c, m);
        assertThatThrownBy(() -> w.read(new RepoWriter.Location("o/a", "src/", ""), "x").block())
                .isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.status().value()).isEqualTo(424))
                .hasMessageContainingAll("HTTP 403", "o/a");
        assertThat(calls).allMatch(x -> x.startsWith(HttpMethod.GET.name()));
    }

    @Test
    void whileDisconnectedNothingIsSentToGithubAndTheAnswerSaysWhoDisconnected() {
        ok("o/pages");
        ok("o/settings");
        connection.disconnect("root").block();
        Map<String, Object> out = pr("o/pages", "o/settings").check(null).block();
        assertThat(out.get("ok")).isEqualTo(false);
        @SuppressWarnings("unchecked")
        Map<String, Object> conn = (Map<String, Object>) out.get("connection");
        assertThat(conn).containsEntry("disconnected", true).containsEntry("by", "root");
        assertThat((String) repo(out, 0).get("problem")).contains("disconnected", "Reconnect");
        assertThat(repo(out, 0)).containsEntry("checked", false).containsEntry("repo", "o/pages");
        assertThat(calls).isEmpty();
        connection.reconnect("root").block();
        assertThat(pr("o/pages", "o/settings").check(null).block().get("ok")).isEqualTo(true);
    }
}

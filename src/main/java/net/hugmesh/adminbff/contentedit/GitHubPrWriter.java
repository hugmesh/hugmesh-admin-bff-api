package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.JsonNode;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Writes an edit as a PULL REQUEST through the GitHub REST API: branch from the default branch,
 * one commit per file, one PR. The token is a fine-grained, repo-scoped credential injected by
 * the deployment from a Kubernetes secret; it is sent only as the Authorization header and
 * never logged. Nothing is ever committed to the default branch.
 */
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Constructor injection: the WebClient and ObjectMapper are shared, thread-safe collaborators this class never mutates; a defensive copy of either is meaningless (not caller-owned mutable data).")
public class GitHubPrWriter implements RepoWriter {

    private final WebClient http;
    private final ObjectMapper mapper;

    public GitHubPrWriter(WebClient http, ObjectMapper mapper) {
        this.http = http;
        this.mapper = mapper;
    }

    @Override
    public String mode() {
        return "pull-request";
    }

    private Mono<JsonNode> json(Mono<String> body) {
        return body.map(s -> {
            try {
                return mapper.readTree(s);
            } catch (Exception e) {
                throw new IllegalStateException("unreadable answer from the repository host", e);
            }
        });
    }

    private Mono<JsonNode> get(String uri) {
        return json(http.get().uri(uri).retrieve().bodyToMono(String.class));
    }

    private static String path(Location w, String logical) {
        if (!RepoWriter.safePath(logical)) {
            throw new IllegalArgumentException("unsafe path");
        }
        return w.pathPrefix() + logical;
    }

    @Override
    public Mono<Optional<String>> read(Location where, String logicalPath) {
        return Mono.defer(() -> get("/repos/" + where.repo() + "/contents/" + path(where, logicalPath)))
                .map(n -> Optional.of(new String(
                        Base64.getMimeDecoder().decode(n.path("content").asText("")), StandardCharsets.UTF_8)))
                .onErrorResume(WebClientResponseException.NotFound.class, e -> Mono.just(Optional.empty()));
    }

    @Override
    public Mono<Result> propose(Location where, Map<String, String> files, Collection<String> deletes,
                                String title, String body) {
        return Mono.defer(() -> {
            Map<String, String> writes = new LinkedHashMap<>();
            files.forEach((k, v) -> writes.put(path(where, k), v));
            java.util.List<String> removes = deletes.stream().map(d -> path(where, d)).toList();
            String repo = where.repo();
            return get("/repos/" + repo).flatMap(r -> openPullRequest(repo,
                    r.path("default_branch").asText("main"), writes, removes, title, body))
                    .onErrorMap(WebClientResponseException.class, e -> explain(repo, e));
        });
    }

    /** Branch off {@code base}, commit the writes and deletes there, and open the pull request. */
    private Mono<Result> openPullRequest(String repo, String base, Map<String, String> writes,
                                         java.util.List<String> removes, String title, String body) {
        String branch = "hugmesh-edit-" + Instant.now().toEpochMilli();
        return get("/repos/" + repo + "/git/ref/heads/" + base)
                .flatMap(ref -> json(http.post().uri("/repos/" + repo + "/git/refs")
                        .contentType(MediaType.APPLICATION_JSON)
                        .bodyValue(Map.of("ref", "refs/heads/" + branch,
                                "sha", ref.path("object").path("sha").asText()))
                        .retrieve().bodyToMono(String.class)))
                .thenMany(Flux.fromIterable(writes.entrySet()).concatMap(
                        e -> putFile(repo, branch, e.getKey(), e.getValue(), title)))
                .thenMany(Flux.fromIterable(removes).concatMap(p -> deleteFile(repo, branch, p, title)))
                .then(json(http.post().uri("/repos/" + repo + "/pulls")
                        .contentType(MediaType.APPLICATION_JSON)
                        .bodyValue(Map.of("title", title, "head", branch, "base", base, "body", body))
                        .retrieve().bodyToMono(String.class)))
                .map(pr -> new Result("pull-request", pr.path("html_url").asText()));
    }

    private Mono<String> existingSha(String repo, String branch, String path) {
        return get("/repos/" + repo + "/contents/" + path + "?ref=" + branch)
                .map(n -> n.path("sha").asText())
                .onErrorResume(WebClientResponseException.NotFound.class, e -> Mono.just(""));
    }

    private Mono<Void> putFile(String repo, String branch, String path, String text, String title) {
        return existingSha(repo, branch, path).flatMap(sha -> putContents(repo, branch, path, text, title, sha))
                .then();
    }

    /** PUT one file's contents on {@code branch}; {@code sha} names the blob it replaces ("" for a new file). */
    private Mono<String> putContents(String repo, String branch, String path, String text, String title, String sha) {
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("message", title);
        req.put("content", Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8)));
        req.put("branch", branch);
        if (!sha.isEmpty()) {
            req.put("sha", sha);
        }
        return http.put().uri("/repos/" + repo + "/contents/" + path)
                .contentType(MediaType.APPLICATION_JSON).bodyValue(req).retrieve().bodyToMono(String.class);
    }

    private Mono<Void> deleteFile(String repo, String branch, String path, String title) {
        return existingSha(repo, branch, path).flatMap(sha -> sha.isEmpty() ? Mono.<String>empty()
                : http.method(org.springframework.http.HttpMethod.DELETE).uri("/repos/" + repo + "/contents/" + path)
                        .contentType(MediaType.APPLICATION_JSON)
                        .bodyValue(Map.of("message", title, "sha", sha, "branch", branch))
                        .retrieve().bodyToMono(String.class)).then();
    }

    /** The client for the public GitHub API: the token as a Bearer header, nothing else. */
    public static WebClient client(String baseUrl, String token) {
        return WebClient.builder().baseUrl(baseUrl)
                .defaultHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .defaultHeader(HttpHeaders.ACCEPT, "application/vnd.github+json")
                .defaultHeader("X-GitHub-Api-Version", "2022-11-28")
                .build();
    }

    /** GitHub answers 404 for a private repository the token cannot see, so a bare 500 told the
     *  admin nothing. Say what to check; the token itself never appears in the message. */
    static RuntimeException explain(String repo, WebClientResponseException e) {
        int code = e.getStatusCode().value();
        if (code == 404 || code == 403 || code == 401) {
            return net.hugmesh.commons.web.ApiException.badGateway("GitHub refused the page proposal for "
                    + repo + " (HTTP " + code + "). The access token cannot reach that repository: check that "
                    + "the token's owner is the repository's organisation, that the repository is selected "
                    + "for the token, that the organisation has approved it, and that it may write contents "
                    + "and pull requests.");
        }
        return e;
    }
}

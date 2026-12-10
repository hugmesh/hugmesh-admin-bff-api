package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.JsonNode;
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
            return get("/repos/" + repo).flatMap(r -> {
                String base = r.path("default_branch").asText("main");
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
            });
        });
    }

    private Mono<String> existingSha(String repo, String branch, String path) {
        return get("/repos/" + repo + "/contents/" + path + "?ref=" + branch)
                .map(n -> n.path("sha").asText())
                .onErrorResume(WebClientResponseException.NotFound.class, e -> Mono.just(""));
    }

    private Mono<Void> putFile(String repo, String branch, String path, String text, String title) {
        return existingSha(repo, branch, path).flatMap(sha -> {
            Map<String, Object> req = new LinkedHashMap<>();
            req.put("message", title);
            req.put("content", Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8)));
            req.put("branch", branch);
            if (!sha.isEmpty()) {
                req.put("sha", sha);
            }
            return http.put().uri("/repos/" + repo + "/contents/" + path)
                    .contentType(MediaType.APPLICATION_JSON).bodyValue(req).retrieve().bodyToMono(String.class);
        }).then();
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
}

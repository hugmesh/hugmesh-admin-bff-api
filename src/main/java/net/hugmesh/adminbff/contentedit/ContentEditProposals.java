package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The editors' open proposed changes (generator #1609, "open proposed-change PRs"): the open pull
 * requests the page editors opened in the pages repository and the settings repository, so the
 * GitHub page of the admin console can list them instead of only linking to GitHub.
 *
 * <p>An editor's pull request is one whose branch starts with {@link #BRANCH_PREFIX} (the name
 * {@link GitHubPrWriter} gives every branch it makes) in the repository itself, not a fork. Other
 * pull requests in the same repository are left out. Read-only at GitHub: one GET per repository.
 * Nothing is sent while GitHub is disconnected or no token is set.
 */
@Service
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Constructor injection of shared, thread-safe collaborators this class never mutates.")
public class ContentEditProposals {

    /** The branch prefix of every pull request the editors open ({@link GitHubPrWriter}). */
    static final String BRANCH_PREFIX = "hugmesh-edit-";
    /** One page of open pull requests per repository; {@code more} says when there may be others. */
    static final int PAGE = 100;
    /** A title longer than this is cut, so one odd pull request cannot swell the answer. */
    static final int TITLE_MAX = 300;

    private final RepoWriter writer;
    private final GitHubContentAccess access;
    private final ContentEditService service;
    private final ContentEditConnection connection;
    private final ObjectMapper mapper;

    public ContentEditProposals(RepoWriter writer, GitHubContentAccess access, ContentEditService service,
                                ContentEditConnection connection, ObjectMapper mapper) {
        this.writer = writer;
        this.access = access;
        this.service = service;
        this.connection = connection;
        this.mapper = mapper;
    }

    /** The open proposed changes for {@code domain} (needed when the pages repository is chosen per domain). */
    public Mono<Map<String, Object>> list(String domain) {
        String d = ContentEditCheck.domainOrNull(domain);
        List<String[]> targets = List.of(new String[] {"pages", service.pagesRepoTemplate()},
                new String[] {"settings", service.settingsRepoTemplate()});
        return connection.state().flatMap(state -> Flux.fromIterable(targets)
                .map(t -> ContentEditCheck.target(t[0], t[1], d, writer.mode(), access, state))
                .concatMap(this::one)
                .collectList()
                .map(repos -> summary(d, state, repos)));
    }

    private Map<String, Object> summary(String domain, ContentEditConnection.State state,
                                        List<Map<String, Object>> repos) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", writer.mode());
        if (domain != null) {
            out.put("domain", domain);
        }
        out.put("connection", state.toMap());
        out.put("repos", repos);
        int count = 0;
        for (Map<String, Object> r : repos) {
            count += ((List<?>) r.get("proposals")).size();
        }
        out.put("count", count);
        return out;
    }

    private static Map<String, Object> repo(ContentEditCheck.Target t, boolean listed, List<Map<String, Object>> found,
                                            boolean more, String problem) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("use", t.use());
        m.put("repo", t.repo());
        m.put("listed", listed);
        m.put("proposals", found);
        m.put("more", more);
        m.put("problem", problem);
        return m;
    }

    private Mono<Map<String, Object>> one(ContentEditCheck.Target t) {
        if (!t.callable()) {
            return Mono.just(repo(t, false, List.of(), false, t.problem()));
        }
        return access.client().get().get()
                .uri("/repos/" + t.repo() + "/pulls?state=open&sort=created&direction=desc&per_page=" + PAGE)
                .retrieve().bodyToMono(String.class)
                .map(body -> listed(t, body))
                .onErrorResume(WebClientResponseException.class, e -> Mono.just(repo(t, false, List.of(), false,
                        refused(t.repo(), e))))
                .onErrorResume(WebClientRequestException.class, e -> Mono.just(repo(t, false, List.of(), false,
                        "The admin service cannot reach GitHub. Check that it may connect to api.github.com "
                        + "on port 443.")));
    }

    private Map<String, Object> listed(ContentEditCheck.Target t, String body) {
        JsonNode all = tree(body);
        List<Map<String, Object>> found = new ArrayList<>();
        for (JsonNode pr : all) {
            if (isEditors(t.repo(), pr)) {
                found.add(proposal(pr));
            }
        }
        return repo(t, true, found, all.size() >= PAGE, "");
    }

    /** An editor's pull request: its branch has the editors' prefix and lives in {@code repo} itself. */
    static boolean isEditors(String repo, JsonNode pr) {
        JsonNode head = pr.path("head");
        return head.path("ref").asText("").startsWith(BRANCH_PREFIX)
                && head.path("repo").path("full_name").asText("").toLowerCase(Locale.ROOT)
                        .equals(repo.toLowerCase(Locale.ROOT));
    }

    static Map<String, Object> proposal(JsonNode pr) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("number", pr.path("number").asInt());
        String title = pr.path("title").asText("");
        m.put("title", title.length() > TITLE_MAX ? title.substring(0, TITLE_MAX) : title);
        String url = pr.path("html_url").asText("");
        m.put("url", url.startsWith("https://") ? url : null);
        m.put("branch", pr.path("head").path("ref").asText(""));
        m.put("author", pr.path("user").path("login").asText(null));
        m.put("draft", pr.path("draft").asBoolean(false));
        m.put("createdAt", pr.path("created_at").asText(null));
        m.put("updatedAt", pr.path("updated_at").asText(null));
        return m;
    }

    private static String refused(String repo, WebClientResponseException e) {
        int code = e.getStatusCode().value();
        if (code == 403 && !GitHubReasons.rateLimited(e)) {
            return "The token may not list the pull requests of " + repo + ": it needs Pull requests read "
                    + "and write.";
        }
        String why = GitHubReasons.reason(repo, code, code == 403 && GitHubReasons.rateLimited(e));
        return why.isEmpty() ? "GitHub answered HTTP " + code + " for " + repo + "." : why;
    }

    private JsonNode tree(String body) {
        try {
            JsonNode n = mapper.readTree(body);
            return n != null && n.isArray() ? n : mapper.createArrayNode();
        } catch (Exception e) {
            return mapper.createArrayNode();
        }
    }
}

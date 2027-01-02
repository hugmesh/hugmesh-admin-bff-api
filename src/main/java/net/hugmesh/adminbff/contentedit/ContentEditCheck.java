package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The page editors' token and repository check (generator #1609 phase 2). It answers, for the
 * pages repository and the settings repository, whether the configured token can read it, push to
 * it and use its pull requests, and when it cannot, why, in plain words. It never shows the token;
 * the credential part says only whether one is present and where it came from.
 *
 * <p>Read-only at GitHub: two GETs per repository ({@code /repos/{repo}} and one page of its
 * pull requests). Nothing is created, so running the check is always safe.
 */
@Service
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Constructor injection of shared, thread-safe collaborators this class never mutates.")
public class ContentEditCheck {

    /** A GitHub {@code owner/name}: the only shape that is ever put into a request path. */
    static final Pattern REPO = Pattern.compile("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$");

    private final RepoWriter writer;
    private final GitHubContentAccess access;
    private final ContentEditService service;
    private final ContentEditConnection connection;
    private final ObjectMapper mapper;

    public ContentEditCheck(RepoWriter writer, GitHubContentAccess access, ContentEditService service,
                            ContentEditConnection connection, ObjectMapper mapper) {
        this.writer = writer;
        this.access = access;
        this.service = service;
        this.connection = connection;
        this.mapper = mapper;
    }

    /**
     * Which repository {@code use} names for {@code domain}, or why GitHub is not asked about it:
     * {@code problem} is "" when {@code repo} may be sent to GitHub. Shared with the proposed
     * changes list ({@link ContentEditProposals}), so both say the same thing.
     */
    record Target(String use, String repo, String problem) {

        boolean callable() {
            return problem.isEmpty();
        }
    }

    static Target target(String use, String template, String domain, String mode, GitHubContentAccess access,
                         ContentEditConnection.State state) {
        String t = template == null ? "" : template.strip();
        if (t.isEmpty()) {
            return new Target(use, "", "settings".equals(use)
                    ? "No settings repository is set, so app settings cannot be proposed from the web."
                    : "No pages repository is set.");
        }
        if (t.contains("{domain}") && domain == null) {
            return new Target(use, t, "This repository is chosen per domain (" + t + "). Pick a domain to check it.");
        }
        String repo = domain == null ? t : t.replace("{domain}", domain.replace('.', '-'));
        if (!REPO.matcher(repo).matches()) {
            return new Target(use, repo, repo + " is not a GitHub repository name of the form owner/name.");
        }
        if (!"pull-request".equals(mode)) {
            return new Target(use, repo, "local-folder".equals(mode)
                    ? "This deployment writes the local folder, not GitHub, so no token is needed."
                    : "Editing from the web is not set up on this deployment.");
        }
        if (state.disconnected()) {
            return new Target(use, repo, ContentEditConnection.why(state));
        }
        if (access.client().isEmpty()) {
            String p = access.tokenProblem();
            return new Target(use, repo, "No access token is set" + (p.isEmpty() ? "." : ": " + p));
        }
        return new Target(use, repo, "");
    }

    /** Validate and normalise the optional {@code domain} parameter: null when not given. */
    static String domainOrNull(String domain) {
        if (domain == null || domain.isBlank()) {
            return null;
        }
        ContentEditService.requireDomain(domain);
        return domain;
    }

    /** One repository's answer. {@code push} is null when GitHub did not say. */
    record RepoCheck(String use, String repo, boolean checked, boolean read, Boolean push,
                     boolean pullRequests, String problem) {

        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("use", use);
            m.put("repo", repo);
            m.put("checked", checked);
            m.put("read", read);
            m.put("push", push);
            m.put("pullRequests", pullRequests);
            m.put("ok", checked && read && !Boolean.FALSE.equals(push) && pullRequests);
            m.put("problem", problem);
            return m;
        }
    }

    /** The check for {@code domain} (needed when the pages repository is chosen per domain). */
    public Mono<Map<String, Object>> check(String domain) {
        String d = domainOrNull(domain);
        List<String[]> targets = new ArrayList<>();
        targets.add(new String[] {"pages", service.pagesRepoTemplate()});
        targets.add(new String[] {"settings", service.settingsRepoTemplate()});
        return connection.state().flatMap(state -> Flux.fromIterable(targets)
                .concatMap(t -> one(target(t[0], t[1], d, writer.mode(), access, state)))
                .map(RepoCheck::toMap)
                .collectList()
                .map(repos -> summary(d, state, repos)));
    }

    /** The whole answer: the mode, the credential (never its value) and each repository. */
    private Map<String, Object> summary(String domain, ContentEditConnection.State state,
                                        List<Map<String, Object>> repos) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", writer.mode());
        if (domain != null) {
            out.put("domain", domain);
        }
        Map<String, Object> cred = new LinkedHashMap<>();
        cred.put("present", access.tokenPresent());
        cred.put("source", access.origin().name().toLowerCase(Locale.ROOT));
        cred.put("problem", access.tokenProblem());
        out.put("credential", cred);
        out.put("connection", state.toMap());
        out.put("repos", repos);
        out.put("ok", "pull-request".equals(writer.mode()) && !state.disconnected() && access.tokenPresent()
                && repos.stream().allMatch(r -> Boolean.TRUE.equals(r.get("ok"))));
        return out;
    }

    private Mono<RepoCheck> one(Target target) {
        String use = target.use();
        String repo = target.repo();
        if (!target.callable()) {
            return Mono.just(new RepoCheck(use, repo, false, false, null, false, target.problem()));
        }
        WebClient http = access.client().get();
        return http.get().uri("/repos/" + repo).retrieve().bodyToMono(String.class)
                .map(this::tree)
                .flatMap(r -> pulls(http, use, repo, r))
                .onErrorResume(WebClientResponseException.class, e -> Mono.just(refused(use, repo, e)))
                .onErrorResume(WebClientRequestException.class, e -> Mono.just(new RepoCheck(use, repo, true,
                        false, null, false, "The admin service cannot reach GitHub. Check that it may connect "
                        + "to api.github.com on port 443.")));
    }

    /** The repository answered: now its pull requests, which need their own permission. */
    private Mono<RepoCheck> pulls(WebClient http, String use, String repo, JsonNode r) {
        JsonNode p = r.path("permissions").path("push");
        Boolean push = p.isBoolean() ? p.asBoolean() : null;
        String pushProblem = Boolean.FALSE.equals(push)
                ? "GitHub says the token cannot push to " + repo + ": it needs Contents read and write." : "";
        return http.get().uri("/repos/" + repo + "/pulls?state=open&per_page=1").retrieve().bodyToMono(String.class)
                .map(x -> new RepoCheck(use, repo, true, true, push, true, pushProblem))
                .onErrorResume(WebClientResponseException.class, e -> {
                    int code = e.getStatusCode().value();
                    String why = code == 403 && !GitHubReasons.rateLimited(e)
                            ? "The token can read " + repo + " but may not use its pull requests: it needs Pull "
                            + "requests read and write."
                            : refused(use, repo, e).problem();
                    return Mono.just(new RepoCheck(use, repo, true, true, push, false,
                            pushProblem.isEmpty() ? why : pushProblem + " " + why));
                });
    }

    private RepoCheck refused(String use, String repo, WebClientResponseException e) {
        int code = e.getStatusCode().value();
        String why = GitHubReasons.reason(repo, code, code == 403 && GitHubReasons.rateLimited(e));
        return new RepoCheck(use, repo, true, false, null, false,
                why.isEmpty() ? "GitHub answered HTTP " + code + " for " + repo + "." : why);
    }

    private JsonNode tree(String body) {
        try {
            return mapper.readTree(body);
        } catch (Exception e) {
            return mapper.createObjectNode();
        }
    }
}

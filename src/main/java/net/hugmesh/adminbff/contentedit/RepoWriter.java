package net.hugmesh.adminbff.contentedit;

import reactor.core.publisher.Mono;

import java.util.Collection;
import java.util.Map;
import java.util.Optional;

/**
 * Where an admin's edit to a domain's content (public pages, app settings) is written. The
 * decisions are generator issues #1318 / #1319: edits land as PULL REQUESTS, never direct
 * commits; the BFF writes with a fine-grained, repo-scoped token held as a Kubernetes secret;
 * the Docker lane (no repo, no ArgoCD) writes the by-Host folder the Studio already serves.
 */
public interface RepoWriter {

    /** {@code pull-request}, {@code local-folder} or {@code none}. */
    String mode();

    /**
     * Where one kind of content lives. {@code repo} ({@code owner/name}) and {@code pathPrefix}
     * are for the pull-request mode; {@code localSubdir} (for example {@code by-host/<domain>})
     * is for the local-folder mode. Logical paths never contain {@code ..} or a leading slash.
     */
    record Location(String repo, String pathPrefix, String localSubdir) {}

    /** What a write produced: how it was applied and where to look (a PR URL, or the folder). */
    record Result(String mode, String reference) {}

    /** The current text of {@code logicalPath}, empty when it does not exist yet. */
    Mono<Optional<String>> read(Location where, String logicalPath);

    /** Write {@code files} and remove {@code deletes} (logical paths) as one change. */
    Mono<Result> propose(Location where, Map<String, String> files, Collection<String> deletes,
                         String title, String body);

    /** A logical path is a plain relative path: no {@code ..}, no leading slash, no NUL. */
    static boolean safePath(String p) {
        if (p == null || p.isEmpty() || p.startsWith("/") || p.indexOf('\0') >= 0 || p.indexOf('\\') >= 0) {
            return false;
        }
        for (String part : p.split("/", -1)) {
            if (part.isEmpty() || part.equals("..") || part.equals(".")) {
                return false;
            }
        }
        return true;
    }
}

package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The ONE definition of a domain's public static page, as the BFF enforces it. These are the
 * rules of hugmesh-host-shell's {@code PagesService} (the slug becomes both a route and a file
 * name) and of hugmesh-generator's {@code core/public_pages.py}; the three must not drift, so a
 * test replays the same vectors the Studio's tests use.
 *
 * <p>Slug {@code ^[a-z0-9][a-z0-9-]{0,39}$}, at most {@value #MAX_PAGES} pages, a title of at
 * most {@value #TITLE_MAX} characters, a body of at most {@value #HTML_MAX} characters. The body
 * is HTML the operator wrote; the shell shows it in a fully sandboxed iframe, never inline.
 */
public final class PublicPagesRules {

    public static final Pattern SLUG = Pattern.compile("^[a-z0-9][a-z0-9-]{0,39}$");
    public static final int MAX_PAGES = 12;
    public static final int TITLE_MAX = 60;
    public static final int HTML_MAX = 64 * 1024;

    /** Who may open a page; the shell's own rule (pages.service.ts) and the Studio's. Navigation
     *  only: the page file is a static asset, so a page must hold nothing secret. */
    public static final List<String> AUDIENCES =
            List.of("public", "guests", "members", "mod", "admin", "superadmin");
    public static final String DEFAULT_AUDIENCE = "public";

    /** {@code audience} may be null (read as public) so older callers and index files still work. */
    public record Page(String slug, String title, String html, String audience) {
        public Page(String slug, String title, String html) {
            this(slug, title, html, null);
        }

        public String audienceOrDefault() {
            return audience == null || audience.isBlank() ? DEFAULT_AUDIENCE : audience;
        }
    }

    private PublicPagesRules() {}

    /** Every problem with {@code pages}, in words an admin can act on; empty when fine. */
    public static List<String> problems(List<Page> pages) {
        List<String> out = new ArrayList<>();
        List<Page> rows = pages == null ? List.of() : pages;
        if (rows.size() > MAX_PAGES) {
            out.add("at most " + MAX_PAGES + " pages per domain (this has " + rows.size() + ")");
        }
        Set<String> seen = new HashSet<>();
        for (Page p : rows) {
            String why = pageProblem(p);
            if (!why.isEmpty()) {
                out.add(why);
            } else if (!seen.add(p.slug())) {
                out.add("the page address '" + p.slug() + "' is used twice");
            }
        }
        return out;
    }

    static String pageProblem(Page p) {
        if (p == null || p.slug() == null || !SLUG.matcher(p.slug()).matches()) {
            return "the page address '" + (p == null ? null : p.slug())
                    + "' must be lowercase letters, digits and dashes, start with a letter or digit, "
                    + "and be at most 40 characters";
        }
        if (p.title() == null || p.title().isBlank()) {
            return "page '" + p.slug() + "' needs a title";
        }
        if (p.title().strip().length() > TITLE_MAX) {
            return "page '" + p.slug() + "': the title is longer than " + TITLE_MAX + " characters";
        }
        if (p.html() == null) {
            return "page '" + p.slug() + "': the body must be text";
        }
        if (p.html().length() > HTML_MAX) {
            return "page '" + p.slug() + "': the body is longer than " + (HTML_MAX / 1024) + " KiB";
        }
        if (p.html().indexOf('\0') >= 0) {
            return "page '" + p.slug() + "': the body has a NUL byte";
        }
        if (!AUDIENCES.contains(p.audienceOrDefault())) {
            return "page '" + p.slug() + "': the audience must be one of " + String.join(", ", AUDIENCES);
        }
        return "";
    }

    /** {@code assets/pages/index.json} as the shell reads it: slug, title and (when not public) audience, in order. */
    public static String indexJson(List<Page> pages, ObjectMapper mapper) {
        ObjectNode root = mapper.createObjectNode();
        ArrayNode arr = root.putArray("pages");
        for (Page p : pages) {
            ObjectNode row = arr.addObject().put("slug", p.slug()).put("title", p.title().strip());
            if (!DEFAULT_AUDIENCE.equals(p.audienceOrDefault())) {
                row.put("audience", p.audienceOrDefault());           // omit when default
            }
        }
        try {
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(root) + "\n";
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}

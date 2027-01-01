package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.ObjectMapper;
import net.hugmesh.adminbff.contentedit.PublicPagesRules.Page;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ContentEditServiceTest {

    /** An in-memory repository: remembers the last proposal. */
    static class Mem implements RepoWriter {
        final Map<String, String> files = new LinkedHashMap<>();
        Map<String, String> lastFiles;
        Collection<String> lastDeletes;
        Location lastAt;
        String mode = "pull-request";
        public String mode() { return mode; }
        public Mono<Optional<String>> read(Location w, String p) { return Mono.just(Optional.ofNullable(files.get(p))); }
        public Mono<Result> propose(Location w, Map<String, String> f, Collection<String> d, String t, String b) {
            lastFiles = f; lastDeletes = d; lastAt = w;
            return Mono.just(new Result(mode, "https://example.test/pr/1"));
        }
    }

    private final ObjectMapper m = new ObjectMapper();
    private final Mem mem = new Mem();
    private final ContentEditService svc = new ContentEditService(mem, AppAttributeCatalog.load(m), m,
            "hugmesh/hugmesh-host-shell-{domain}", "src/", "hugmesh/hugmesh-gitops", "domains/");

    @Test
    void pagesAreProposedAsIndexPlusOneFileEachAndRemovedOnesAreDeleted() {
        mem.files.put("assets/pages/index.json", "{\"pages\":[{\"slug\":\"old\",\"title\":\"Old\"},{\"slug\":\"keep\",\"title\":\"Keep\"}]}");
        mem.files.put("assets/pages/old.html", "<p>o</p>");
        mem.files.put("assets/pages/keep.html", "<p>k</p>");
        var r = svc.proposePages("blog.example", List.of(new Page("keep", "Keep", "<p>k2</p>"), new Page("new", "New", "<p>n</p>"))).block();
        assertThat(r.reference()).contains("pr/1");
        assertThat(mem.lastFiles.keySet()).containsExactly("assets/pages/index.json", "assets/pages/keep.html", "assets/pages/new.html");
        assertThat(mem.lastDeletes).containsExactly("assets/pages/old.html");
        assertThat(mem.lastAt.repo()).isEqualTo("hugmesh/hugmesh-host-shell-blog-example");
        assertThat(mem.lastAt.pathPrefix()).isEqualTo("src/");
        assertThat(mem.lastAt.localSubdir()).isEqualTo("by-host/blog.example");
    }

    @Test
    void readingReturnsPagesWithTheirBodiesAndAnEmptyRepoIsNoPages() {
        assertThat(svc.pages("blog.example").block()).isEmpty();
        mem.files.put("assets/pages/index.json", "{\"pages\":[{\"slug\":\"a\",\"title\":\"A\",\"audience\":\"members\"},{\"slug\":\"../bad\",\"title\":\"X\"}]}");
        mem.files.put("assets/pages/a.html", "<p>a</p>");
        assertThat(svc.pages("blog.example").block()).containsExactly(new Page("a", "A", "<p>a</p>", "members"));
        mem.files.put("assets/pages/index.json", "not json");
        assertThat(svc.pages("blog.example").block()).isEmpty();
    }

    @Test
    void badInputNeverReachesTheWriter() {
        assertThatThrownBy(() -> svc.proposePages("blog.example", List.of(new Page("Bad Slug", "T", "x"))).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("lowercase");
        assertThatThrownBy(() -> svc.proposePages("../etc", List.of()).block()).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> svc.pages("A B")).isInstanceOf(ApiException.class);
        assertThat(mem.lastFiles).isNull();
    }

    @Test
    void attributesAreValidatedCleanedAndProposedAsOneFile() {
        var r = svc.proposeAttributes("akkoma", "blog.example",
                Map.of("instance_name", "Ours", "notify_email", "admin@hugmesh.local")).block();
        assertThat(r.mode()).isEqualTo("pull-request");
        assertThat(mem.lastFiles).containsOnlyKeys("blog.example/akkoma.attributes.json");
        String text = mem.lastFiles.get("blog.example/akkoma.attributes.json");
        assertThat(text).contains("instance_name").doesNotContain("notify_email");       // default omitted
        assertThat(mem.lastAt.repo()).isEqualTo("hugmesh/hugmesh-gitops");
        assertThatThrownBy(() -> svc.proposeAttributes("akkoma", "blog.example", Map.of("admin_email", "nope")).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("expected form");
        assertThatThrownBy(() -> svc.proposeAttributes("shell", "blog.example",
                Map.of("login_remote", "https://evil.example/a/remoteEntry.json")).block())
                .hasMessageContaining("must be on blog.example");
        assertThatThrownBy(() -> svc.proposeAttributes("ghost", "blog.example", Map.of()).block())
                .isInstanceOf(ApiException.class);
    }

    @Test
    void storedValuesAreReadBackCleanedAndTheLocalLaneSaysWhyNotForSettings() {
        mem.files.put("blog.example/tuwunel.attributes.json", "{\"allow_federation\":true,\"junk\":1}");
        assertThat(svc.stored("tuwunel", "blog.example").block()).isEqualTo(Map.of("allow_federation", true));
        mem.mode = "local-folder";
        assertThatThrownBy(() -> svc.proposeAttributes("tuwunel", "blog.example", Map.of("allow_federation", true)).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("Studio");
    }

    @Test
    void theNoopWriterSaysItIsNotSetUp() {
        ContentEditService s = new ContentEditService(new NoopRepoWriter(), AppAttributeCatalog.load(m), m, "r", "", "", "");
        assertThatThrownBy(() -> s.proposePages("blog.example", List.of()).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("not set up");
        assertThat(s.mode()).isEqualTo("none");
    }

    @Test
    void shellOptionsDefaultWhenAbsentAndReadBackWhenPresent() {
        assertThat(svc.shellOptions("blog.example").block())
                .containsEntry("publicGreeter", false).containsEntry("menuPlacement", "top");
        mem.files.put("assets/shell-options.json", "{\"publicGreeter\":true,\"menuPlacement\":\"left\"}");
        assertThat(svc.shellOptions("blog.example").block())
                .containsEntry("publicGreeter", true).containsEntry("menuPlacement", "left");
        mem.files.put("assets/shell-options.json", "{\"publicGreeter\":\"true\",\"menuPlacement\":\"sideways\"}");
        assertThat(svc.shellOptions("blog.example").block())
                .containsEntry("publicGreeter", false).containsEntry("menuPlacement", "top");
    }

    @Test
    void shellOptionsAreProposedAsOneFileInTheDomainsShellCopy() {
        var r = svc.proposeShellOptions("blog.example", true, "Right").block();
        assertThat(r.reference()).contains("pr/1");
        assertThat(mem.lastFiles.keySet()).containsExactly("assets/shell-options.json");
        assertThat(mem.lastFiles.get("assets/shell-options.json"))
                .contains("\"publicGreeter\" : true").contains("\"menuPlacement\" : \"right\"");
        assertThat(mem.lastAt.repo()).isEqualTo("hugmesh/hugmesh-host-shell-blog-example");
        assertThat(mem.lastAt.localSubdir()).isEqualTo("by-host/blog.example");
    }

    @Test
    void anUnknownMenuPositionOrDomainIsRefusedBeforeTheWriter() {
        assertThatThrownBy(() -> svc.proposeShellOptions("blog.example", false, "sideways").block())
                .isInstanceOf(ApiException.class).hasMessageContaining("menu position");
        assertThatThrownBy(() -> svc.proposeShellOptions("Bad Domain", false, "top").block())
                .isInstanceOf(ApiException.class);
        assertThat(mem.lastFiles).isNull();
    }

    @Test
    void theHomeAppPlaceDefaultsToTheProfileMenuAndReadsBack() {
        assertThat(svc.shellOptions("blog.example").block()).containsEntry("homeApp", "profile");
        mem.files.put("assets/shell-options.json", "{\"homeApp\":\"menu\"}");
        assertThat(svc.shellOptions("blog.example").block()).containsEntry("homeApp", "menu");
        mem.files.put("assets/shell-options.json", "{\"homeApp\":\"hidden\"}");
        assertThat(svc.shellOptions("blog.example").block()).containsEntry("homeApp", "hidden");
        mem.files.put("assets/shell-options.json", "{\"homeApp\":\"sideways\"}");
        assertThat(svc.shellOptions("blog.example").block()).containsEntry("homeApp", "profile");
    }

    @Test
    void theHomeAppPlaceIsWrittenWithTheOtherOptions() {
        svc.proposeShellOptions("blog.example", false, "top", "Hidden").block();
        assertThat(mem.lastFiles.get("assets/shell-options.json"))
                .contains("\"publicGreeter\" : false").contains("\"menuPlacement\" : \"top\"")
                .contains("\"homeApp\" : \"hidden\"");
    }

    @Test
    void noHomeAppPlaceKeepsTheStoredOne() {
        mem.files.put("assets/shell-options.json", "{\"homeApp\":\"menu\"}");
        svc.proposeShellOptions("blog.example", true, "left", null).block();
        assertThat(mem.lastFiles.get("assets/shell-options.json")).contains("\"homeApp\" : \"menu\"");
        mem.files.remove("assets/shell-options.json");
        svc.proposeShellOptions("blog.example", true, "left").block();
        assertThat(mem.lastFiles.get("assets/shell-options.json")).contains("\"homeApp\" : \"profile\"");
    }

    @Test
    void anUnknownHomeAppPlaceIsRefusedBeforeTheWriter() {
        assertThatThrownBy(() -> svc.proposeShellOptions("blog.example", false, "top", "sidebar").block())
                .isInstanceOf(ApiException.class).hasMessageContaining("home app");
        assertThat(mem.lastFiles).isNull();
    }
}

package net.hugmesh.adminbff.contentedit;

import net.hugmesh.adminbff.contentedit.RepoWriter.Location;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LocalFolderWriterTest {

    @TempDir Path root;

    private Location at() {
        return new Location("", "", "by-host/a.example");
    }

    @Test
    void writesAtomicallyReadsBackAndDeletes() {
        LocalFolderWriter w = new LocalFolderWriter(root);
        assertThat(w.read(at(), "assets/pages/index.json").block()).isEmpty();
        var r = w.propose(at(), Map.of("assets/pages/index.json", "{}\n", "assets/pages/a.html", "<p>x</p>"),
                List.of(), "t", "b").block();
        assertThat(r.mode()).isEqualTo("local-folder");
        assertThat(w.read(at(), "assets/pages/a.html").block()).contains("<p>x</p>");
        w.propose(at(), Map.of(), List.of("assets/pages/a.html"), "t", "b").block();
        assertThat(Files.exists(root.resolve("by-host/a.example/assets/pages/a.html"))).isFalse();
        assertThat(w.mode()).isEqualTo("local-folder");
    }

    @Test
    void unsafePathsWriteNothingAtAll() throws Exception {
        LocalFolderWriter w = new LocalFolderWriter(root);
        for (String bad : List.of("../x", "a/../../x", "/etc/x", "a//b", "", "a\\b")) {
            assertThatThrownBy(() -> w.propose(at(), Map.of("ok.txt", "1", bad, "2"), List.of(), "t", "b").block())
                    .isInstanceOf(IllegalArgumentException.class);
        }
        try (var s = Files.walk(root)) {
            assertThat(s.filter(Files::isRegularFile)).isEmpty();      // not even the safe sibling
        }
        assertThatThrownBy(() -> w.read(new Location("", "", "../escape"), "a").block())
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void safePathRule() {
        assertThat(RepoWriter.safePath("assets/pages/a.html")).isTrue();
        for (String bad : new String[] {null, "", "/a", "a/", "a/../b", "./a", "a\0b", "a\\b"}) {
            assertThat(RepoWriter.safePath(bad)).as(String.valueOf(bad)).isFalse();
        }
    }
}

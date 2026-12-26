package net.hugmesh.adminbff.contentedit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/** Where the page editors' token comes from (generator #1609, credentials by reference). */
class GitHubTokenTest {

    @TempDir
    Path dir;

    @Test
    void theSecretValueWinsAndIsTrimmed() throws Exception {
        Path f = Files.writeString(dir.resolve("t"), "from-file\n");
        GitHubToken.Source s = GitHubToken.resolve("  from-secret \n", f.toString());
        assertThat(s.token()).isEqualTo("from-secret");
        assertThat(s.origin()).isEqualTo(GitHubToken.Origin.SECRET);
    }

    @Test
    void aFileIsReadWhenNoValueIsSet() throws Exception {
        Path f = Files.writeString(dir.resolve("t"), "github_pat_abc123\n", StandardCharsets.UTF_8);
        GitHubToken.Source s = GitHubToken.resolve("", f.toString());
        assertThat(s.present()).isTrue();
        assertThat(s.token()).isEqualTo("github_pat_abc123");
        assertThat(s.origin()).isEqualTo(GitHubToken.Origin.FILE);
    }

    @Test
    void nothingSetIsNoTokenAndNoProblem() {
        GitHubToken.Source s = GitHubToken.resolve(null, " ");
        assertThat(s.present()).isFalse();
        assertThat(s.origin()).isEqualTo(GitHubToken.Origin.NONE);
        assertThat(s.problem()).isEmpty();
    }

    @Test
    void anUnusableFileSaysWhyAndGivesNoToken() throws Exception {
        assertThat(GitHubToken.resolve("", dir.resolve("missing").toString()).problem()).contains("does not exist");
        assertThat(GitHubToken.resolve("", Files.writeString(dir.resolve("e"), " \n").toString()).problem())
                .contains("empty");
        assertThat(GitHubToken.resolve("", Files.writeString(dir.resolve("two"), "a\nb\n").toString()).problem())
                .contains("more than one line");
        assertThat(GitHubToken.resolve("", Files.write(dir.resolve("big"), new byte[5000]).toString()).problem())
                .contains("larger than");
        assertThat(GitHubToken.resolve("", dir.toString()).present()).isFalse();
    }

    @Test
    void theSourceNeverPrintsTheToken() {
        assertThat(GitHubToken.resolve("s3cret-value", "").toString()).doesNotContain("s3cret-value");
    }
}

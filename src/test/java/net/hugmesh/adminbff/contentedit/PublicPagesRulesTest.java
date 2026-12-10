package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.ObjectMapper;
import net.hugmesh.adminbff.contentedit.PublicPagesRules.Page;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

/** The same vectors hugmesh-generator's studio/tests/test_public_pages.py uses. */
class PublicPagesRulesTest {

    private static final Page OK = new Page("about-us", "About us", "<p>Hello</p>");

    @ParameterizedTest
    @ValueSource(strings = {"a", "about-us", "x1", "0", "a-b-c"})
    void goodSlugs(String slug) {
        assertThat(PublicPagesRules.SLUG.matcher(slug).matches()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "-a", "A", "a b", "a/b", "../x", "ünï", "a_b", "a.b", "a\n"})
    void badSlugs(String slug) {
        assertThat(PublicPagesRules.SLUG.matcher(slug).matches()).isFalse();
        assertThat(PublicPagesRules.problems(List.of(new Page(slug, "T", "x")))).isNotEmpty();
    }

    @Test
    void slugLengthBoundary() {
        assertThat(PublicPagesRules.SLUG.matcher("a".repeat(40)).matches()).isTrue();
        assertThat(PublicPagesRules.SLUG.matcher("a".repeat(41)).matches()).isFalse();
    }

    @Test
    void oneBadPageIsNamedInWords() {
        assertThat(PublicPagesRules.problems(List.of(new Page("a", " ", "x"))).get(0)).contains("needs a title");
        assertThat(PublicPagesRules.problems(List.of(new Page("a", "x".repeat(61), "x"))).get(0)).contains("longer than 60");
        assertThat(PublicPagesRules.problems(List.of(new Page("a", "t", null))).get(0)).contains("must be text");
        assertThat(PublicPagesRules.problems(List.of(new Page("a", "t", "x".repeat(PublicPagesRules.HTML_MAX + 1)))).get(0)).contains("KiB");
        assertThat(PublicPagesRules.problems(List.of(new Page("a", "t", "a\0b"))).get(0)).contains("NUL");
    }

    @Test
    void listRules() {
        assertThat(PublicPagesRules.problems(List.of(OK))).isEmpty();
        assertThat(PublicPagesRules.problems(List.of(OK, new Page("about-us", "Again", "x"))).get(0)).contains("used twice");
        List<Page> many = IntStream.range(0, 13).mapToObj(i -> new Page("p" + i, "P", "x")).toList();
        assertThat(PublicPagesRules.problems(many).get(0)).contains("at most 12");
        assertThat(PublicPagesRules.problems(many.subList(0, 12))).isEmpty();
        assertThat(PublicPagesRules.problems(null)).isEmpty();
    }

    @Test
    void indexIsSlugAndTitleOnlyInOrder() throws Exception {
        ObjectMapper m = new ObjectMapper();
        String text = PublicPagesRules.indexJson(List.of(OK, new Page("rules", " Rules ", "<p>x</p>")), m);
        assertThat(m.readTree(text).toString())
                .isEqualTo("{\"pages\":[{\"slug\":\"about-us\",\"title\":\"About us\"},{\"slug\":\"rules\",\"title\":\"Rules\"}]}");
        assertThat(text).doesNotContain("html").endsWith("\n");
        assertThat(m.readTree(PublicPagesRules.indexJson(List.of(), m)).toString()).isEqualTo("{\"pages\":[]}");
    }

    @Test
    void audienceIsValidatedOmittedWhenPublicAndWrittenToTheIndex() {
        for (String who : PublicPagesRules.AUDIENCES) {
            assertThat(PublicPagesRules.problems(List.of(new Page("a", "A", "x", who)))).as(who).isEmpty();
        }
        assertThat(PublicPagesRules.problems(List.of(new Page("a", "A", "x", "root"))).get(0))
                .contains("audience must be one of");
        assertThat(PublicPagesRules.problems(List.of(new Page("a", "A", "x")))).isEmpty();      // null = public
        com.fasterxml.jackson.databind.ObjectMapper m = new com.fasterxml.jackson.databind.ObjectMapper();
        String idx = PublicPagesRules.indexJson(List.of(new Page("a", "A", "x", "admin"), new Page("b", "B", "y", "public"),
                new Page("c", "C", "z")), m);
        assertThat(idx).contains("\"audience\" : \"admin\"");
        assertThat(idx.split("audience", -1).length - 1).isEqualTo(1);                       // only the admin one
    }
}

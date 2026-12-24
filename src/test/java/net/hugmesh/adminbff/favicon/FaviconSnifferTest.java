package net.hugmesh.adminbff.favicon;

import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The upload rules of hugmesh-generator#1587: PNG, ICO, GIF or WebP read from the bytes,
 * square, 16 to 512 px, at most 64 KiB, and never SVG.
 */
class FaviconSnifferTest {

    private static FaviconSniffer.Sniffed ok(byte[] b) {
        return FaviconSniffer.check(b);
    }

    private static int status(byte[] b) {
        try {
            FaviconSniffer.check(b);
        } catch (ApiException e) {
            return e.status().value();
        }
        throw new AssertionError("expected a refusal");
    }

    @Test
    void png_isReadFromItsHeader() {
        assertThat(ok(FaviconBytes.png(32, 32)))
                .isEqualTo(new FaviconSniffer.Sniffed(FaviconSniffer.Kind.PNG, 32, 32));
    }

    @Test
    void gif_isReadFromItsHeader() {
        assertThat(ok(FaviconBytes.gif(48, 48)).kind()).isEqualTo(FaviconSniffer.Kind.GIF);
    }

    @Test
    void ico_reportsItsLargestEntry_andZeroMeans256() {
        FaviconSniffer.Sniffed s = ok(FaviconBytes.ico(new int[] {16, 16}, new int[] {256, 256}));
        assertThat(s.kind()).isEqualTo(FaviconSniffer.Kind.ICO);
        assertThat(s.width()).isEqualTo(256);
    }

    @Test
    void webp_allThreeBitstreams() {
        assertThat(ok(FaviconBytes.webpLossy(64, 64)).width()).isEqualTo(64);
        assertThat(ok(FaviconBytes.webpLossless(100, 100)).width()).isEqualTo(100);
        assertThat(ok(FaviconBytes.webpExtended(512, 512)).width()).isEqualTo(512);
    }

    @Test
    void typesAreStoredAsWhatTheBytesAre() {
        assertThat(ok(FaviconBytes.png(16, 16)).kind().contentType()).isEqualTo("image/png");
        assertThat(ok(FaviconBytes.ico(new int[] {16, 16})).kind().contentType())
                .isEqualTo("image/x-icon");
        assertThat(ok(FaviconBytes.gif(16, 16)).kind().contentType()).isEqualTo("image/gif");
        assertThat(ok(FaviconBytes.webpLossy(16, 16)).kind().contentType())
                .isEqualTo("image/webp");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
            "<?xml version=\"1.0\"?><svg/>",
            "\n\t  <svg/>",
            "\uFEFF<svg/>",
            "<!DOCTYPE html><html></html>"})
    void svgAndOtherMarkup_isRefusedByName(String text) {
        byte[] b = text.getBytes(StandardCharsets.UTF_8);
        assertThatThrownBy(() -> FaviconSniffer.check(b))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("SVG")
                .satisfies(e -> assertThat(((ApiException) e).status().value()).isEqualTo(415));
    }

    @Test
    void anUnknownType_is415() {
        assertThat(status("hello, not an image".getBytes(StandardCharsets.US_ASCII)))
                .isEqualTo(415);
        assertThat(status(new byte[] {'B', 'M', 0, 0, 0, 0, 0, 0})).isEqualTo(415);
    }

    @Test
    void aCursorIsNotAnIcon() {
        byte[] cur = FaviconBytes.ico(new int[] {32, 32});
        cur[2] = 2;
        assertThat(status(cur)).isEqualTo(415);
    }

    @Test
    void empty_is400() {
        assertThat(status(new byte[0])).isEqualTo(400);
        assertThat(status(null)).isEqualTo(400);
    }

    @Test
    void sixtyFourKib_isTheLimit() {
        byte[] atLimit = FaviconBytes.padded(FaviconBytes.png(64, 64), FaviconSniffer.MAX_BYTES);
        assertThat(ok(atLimit).width()).isEqualTo(64);
        byte[] over = FaviconBytes.padded(FaviconBytes.png(64, 64), FaviconSniffer.MAX_BYTES + 1);
        assertThat(status(over)).isEqualTo(413);
    }

    @Test
    void sizeBounds_areSixteenToFiveTwelve() {
        assertThat(ok(FaviconBytes.png(16, 16)).width()).isEqualTo(16);
        assertThat(ok(FaviconBytes.png(512, 512)).width()).isEqualTo(512);
        assertThat(status(FaviconBytes.png(15, 15))).isEqualTo(400);
        assertThat(status(FaviconBytes.png(513, 513))).isEqualTo(400);
        assertThat(status(FaviconBytes.webpLossless(1024, 1024))).isEqualTo(400);
    }

    @Test
    void notSquare_is400() {
        assertThat(status(FaviconBytes.png(32, 16))).isEqualTo(400);
        assertThat(status(FaviconBytes.gif(16, 32))).isEqualTo(400);
        assertThat(status(FaviconBytes.ico(new int[] {32, 32}, new int[] {48, 32})))
                .isEqualTo(400);
    }

    @Test
    void aPngWidthBeyondIntRange_isRefusedNotWrapped() {
        byte[] b = FaviconBytes.png(16, 16);
        b[16] = (byte) 0xff;
        assertThat(status(b)).isEqualTo(400);
    }

    @Test
    void damagedFiles_are400() {
        byte[] cut = java.util.Arrays.copyOf(FaviconBytes.png(32, 32), 20);
        assertThat(status(cut)).isEqualTo(400);

        byte[] ico = FaviconBytes.ico(new int[] {32, 32});
        ico[6 + 12] = (byte) 0xff;                      // data offset far past the end
        assertThat(status(ico)).isEqualTo(400);

        byte[] noEntries = FaviconBytes.ico(new int[] {32, 32});
        noEntries[4] = 0;
        assertThat(status(noEntries)).isEqualTo(400);
    }

    @Test
    void theShippedDefaults_passTheirOwnRules() {
        FaviconSniffer.Sniffed ico = ok(DefaultFavicons.icon().bytes());
        assertThat(ico.kind()).isEqualTo(FaviconSniffer.Kind.ICO);
        assertThat(ico.width()).isEqualTo(48);
        FaviconSniffer.Sniffed touch = ok(DefaultFavicons.touchIcon().bytes());
        assertThat(touch.kind()).isEqualTo(FaviconSniffer.Kind.PNG);
        assertThat(touch.width()).isEqualTo(180);
    }
}

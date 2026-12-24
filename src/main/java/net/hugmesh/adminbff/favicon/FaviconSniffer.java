package net.hugmesh.adminbff.favicon;

import net.hugmesh.commons.web.ApiException;
import org.springframework.http.HttpStatus;

/**
 * What a domain may upload as its favicon (hugmesh-generator#1587, design points 1 and 2).
 *
 * <p>The type is READ FROM THE BYTES. Whatever {@code Content-Type} the uploader sent is ignored:
 * a browser or a script can label anything {@code image/png}, and the stored type is what the
 * public endpoint later serves the file as.
 *
 * <p>Accepted: PNG, ICO, GIF and WebP, square, 16 to 512 pixels on a side, at most
 * {@value #MAX_BYTES} bytes. <b>Never SVG</b>: an SVG is a document that can carry script, and
 * this file is served from the platform's own origin, so an uploaded SVG opened directly would
 * run in that origin. Anything that starts like markup is refused by name for that reason.
 *
 * <p>Pure Java on purpose (no ImageIO): the header fields needed are a few bytes each, and the
 * image is never decoded, only checked.
 */
public final class FaviconSniffer {

    /** Largest accepted file: 64 KiB. Matches {@code ck_domain_registry_favicon_size}. */
    public static final int MAX_BYTES = 64 * 1024;

    /** Smallest side, in pixels. */
    public static final int MIN_PX = 16;

    /** Largest side, in pixels. */
    public static final int MAX_PX = 512;

    /** The most entries an ICO may list. Real favicons have a handful. */
    static final int MAX_ICO_ENTRIES = 64;

    /** The accepted kinds and the type each is stored and served as. */
    public enum Kind {
        PNG("image/png"),
        ICO("image/x-icon"),
        GIF("image/gif"),
        WEBP("image/webp");

        private final String contentType;

        Kind(String contentType) {
            this.contentType = contentType;
        }

        public String contentType() {
            return contentType;
        }
    }

    /** What the bytes turned out to be. For an ICO, the size of its largest entry. */
    public record Sniffed(Kind kind, int width, int height) {
    }

    private FaviconSniffer() {
    }

    /**
     * Check an upload and say what it is.
     *
     * @throws ApiException 400 empty, damaged, not square or out of range; 413 too big;
     *                      415 not one of the accepted types (SVG named in the message)
     */
    public static Sniffed check(byte[] b) {
        if (b == null || b.length == 0) {
            throw ApiException.badRequest("the icon file is empty");
        }
        if (b.length > MAX_BYTES) {
            throw new ApiException(HttpStatus.CONTENT_TOO_LARGE, "the icon file is too big ("
                    + b.length + " bytes; the limit is " + MAX_BYTES + " bytes, 64 KiB)");
        }
        if (looksLikeMarkup(b)) {
            throw new ApiException(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "SVG and other markup "
                    + "files are not accepted, because they can carry script; upload a PNG, "
                    + "ICO, GIF or WebP instead");
        }
        Sniffed s = sniff(b);
        if (s == null) {
            throw new ApiException(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "only PNG, ICO, GIF or "
                    + "WebP files are accepted (the type is read from the file itself)");
        }
        return s;
    }

    private static Sniffed sniff(byte[] b) {
        if (startsWith(b, 0, 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a)) {
            return png(b);
        }
        if (startsWith(b, 0, 'G', 'I', 'F', '8', '7', 'a')
                || startsWith(b, 0, 'G', 'I', 'F', '8', '9', 'a')) {
            return gif(b);
        }
        if (startsWith(b, 0, 0, 0, 1, 0)) {
            return ico(b);
        }
        if (startsWith(b, 0, 'R', 'I', 'F', 'F') && startsWith(b, 8, 'W', 'E', 'B', 'P')) {
            return webp(b);
        }
        return null;
    }

    private static Sniffed png(byte[] b) {
        need(b, 24);
        if (!startsWith(b, 12, 'I', 'H', 'D', 'R')) {
            throw damaged();
        }
        return sized(Kind.PNG, be32(b, 16), be32(b, 20));
    }

    private static Sniffed gif(byte[] b) {
        need(b, 10);
        return sized(Kind.GIF, le16(b, 6), le16(b, 8));
    }

    /**
     * ICONDIR (6 bytes) then one 16-byte ICONDIRENTRY per image. A width or height byte of 0
     * means 256. Every entry must be square and in range, and its data must lie inside the file.
     */
    private static Sniffed ico(byte[] b) {
        need(b, 6);
        int count = le16(b, 4);
        if (count < 1 || count > MAX_ICO_ENTRIES) {
            throw damaged();
        }
        int dirEnd = 6 + 16 * count;
        need(b, dirEnd);
        int best = 0;
        for (int i = 0; i < count; i++) {
            int e = 6 + 16 * i;
            int w = b[e] == 0 ? 256 : b[e] & 0xff;
            int h = b[e + 1] == 0 ? 256 : b[e + 1] & 0xff;
            long size = le32(b, e + 8);
            long off = le32(b, e + 12);
            if (size == 0 || off < dirEnd || off + size > b.length) {
                throw damaged();
            }
            sized(Kind.ICO, w, h);
            best = Math.max(best, w);
        }
        return new Sniffed(Kind.ICO, best, best);
    }

    /** RIFF/WEBP, then the first chunk says which of the three bitstreams this is. */
    private static Sniffed webp(byte[] b) {
        need(b, 30);
        int d = 20;
        if (startsWith(b, 12, 'V', 'P', '8', ' ')) {
            if (!startsWith(b, d + 3, 0x9d, 0x01, 0x2a)) {
                throw damaged();
            }
            return sized(Kind.WEBP, le16(b, d + 6) & 0x3fff, le16(b, d + 8) & 0x3fff);
        }
        if (startsWith(b, 12, 'V', 'P', '8', 'L')) {
            if ((b[d] & 0xff) != 0x2f) {
                throw damaged();
            }
            long bits = le32(b, d + 1);
            return sized(Kind.WEBP, (int) (bits & 0x3fff) + 1, (int) ((bits >> 14) & 0x3fff) + 1);
        }
        if (startsWith(b, 12, 'V', 'P', '8', 'X')) {
            return sized(Kind.WEBP, le24(b, d + 4) + 1, le24(b, d + 7) + 1);
        }
        throw damaged();
    }

    private static Sniffed sized(Kind kind, int w, int h) {
        if (w != h) {
            throw ApiException.badRequest("the icon must be square (this one is " + w + " x "
                    + h + " pixels)");
        }
        if (w < MIN_PX || w > MAX_PX) {
            throw ApiException.badRequest("the icon must be " + MIN_PX + " to " + MAX_PX
                    + " pixels on a side (this one is " + w + " x " + h + ")");
        }
        return new Sniffed(kind, w, h);
    }

    /**
     * True when the file starts like XML, HTML or SVG: after an optional UTF-8 byte order mark
     * and whitespace, the first byte is {@code <}. No accepted format starts that way.
     */
    static boolean looksLikeMarkup(byte[] b) {
        int i = startsWith(b, 0, 0xef, 0xbb, 0xbf) ? 3 : 0;
        while (i < b.length && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n')) {
            i++;
        }
        return i < b.length && b[i] == '<';
    }

    private static boolean startsWith(byte[] b, int at, int... sig) {
        if (at + sig.length > b.length) {
            return false;
        }
        for (int i = 0; i < sig.length; i++) {
            if ((b[at + i] & 0xff) != sig[i]) {
                return false;
            }
        }
        return true;
    }

    private static void need(byte[] b, int len) {
        if (b.length < len) {
            throw damaged();
        }
    }

    private static ApiException damaged() {
        return ApiException.badRequest("the icon file is cut short or damaged");
    }

    private static int be32(byte[] b, int i) {
        long v = ((long) (b[i] & 0xff) << 24) | ((b[i + 1] & 0xff) << 16)
                | ((b[i + 2] & 0xff) << 8) | (b[i + 3] & 0xff);
        return v > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) v;
    }

    private static int le16(byte[] b, int i) {
        return (b[i] & 0xff) | ((b[i + 1] & 0xff) << 8);
    }

    private static int le24(byte[] b, int i) {
        return (b[i] & 0xff) | ((b[i + 1] & 0xff) << 8) | ((b[i + 2] & 0xff) << 16);
    }

    private static long le32(byte[] b, int i) {
        return (b[i] & 0xffL) | ((b[i + 1] & 0xffL) << 8) | ((b[i + 2] & 0xffL) << 16)
                | ((b[i + 3] & 0xffL) << 24);
    }
}

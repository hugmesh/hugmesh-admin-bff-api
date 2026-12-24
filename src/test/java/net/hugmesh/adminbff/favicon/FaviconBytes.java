package net.hugmesh.adminbff.favicon;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/** Small hand-built image headers for the favicon tests. Only the fields the sniffer reads. */
final class FaviconBytes {

    private FaviconBytes() {
    }

    static byte[] png(int w, int h) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes(new byte[] {(byte) 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a});
        be32(o, 13);
        o.writeBytes("IHDR".getBytes(StandardCharsets.US_ASCII));
        be32(o, w);
        be32(o, h);
        o.writeBytes(new byte[] {8, 6, 0, 0, 0, 0, 0, 0, 0});
        return o.toByteArray();
    }

    static byte[] gif(int w, int h) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes("GIF89a".getBytes(StandardCharsets.US_ASCII));
        le16(o, w);
        le16(o, h);
        o.writeBytes(new byte[] {0, 0, 0, ';'});
        return o.toByteArray();
    }

    /** An ICO with one PNG entry per size pair; a size of 256 is written as 0, as ICO does. */
    static byte[] ico(int[]... sizes) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        le16(o, 0);
        le16(o, 1);
        le16(o, sizes.length);
        int off = 6 + 16 * sizes.length;
        for (int[] s : sizes) {
            byte[] img = png(s[0], s[1]);
            o.write(s[0] == 256 ? 0 : s[0]);
            o.write(s[1] == 256 ? 0 : s[1]);
            o.writeBytes(new byte[] {0, 0});
            le16(o, 1);
            le16(o, 32);
            le32(o, img.length);
            le32(o, off);
            off += img.length;
        }
        for (int[] s : sizes) {
            o.writeBytes(png(s[0], s[1]));
        }
        return o.toByteArray();
    }

    static byte[] webpLossy(int w, int h) {
        byte[] data = {0, 0, 0, (byte) 0x9d, 0x01, 0x2a,
                (byte) (w & 0xff), (byte) (w >> 8), (byte) (h & 0xff), (byte) (h >> 8)};
        return riff("VP8 ", data);
    }

    static byte[] webpLossless(int w, int h) {
        long bits = (w - 1L) | ((h - 1L) << 14);
        byte[] data = {0x2f, (byte) bits, (byte) (bits >> 8), (byte) (bits >> 16),
                (byte) (bits >> 24), 0, 0, 0, 0, 0};
        return riff("VP8L", data);
    }

    static byte[] webpExtended(int w, int h) {
        int ww = w - 1;
        int hh = h - 1;
        byte[] data = {0, 0, 0, 0, (byte) ww, (byte) (ww >> 8), (byte) (ww >> 16),
                (byte) hh, (byte) (hh >> 8), (byte) (hh >> 16)};
        return riff("VP8X", data);
    }

    private static byte[] riff(String fourcc, byte[] data) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes("RIFF".getBytes(StandardCharsets.US_ASCII));
        le32(o, 4 + 8 + data.length);
        o.writeBytes("WEBP".getBytes(StandardCharsets.US_ASCII));
        o.writeBytes(fourcc.getBytes(StandardCharsets.US_ASCII));
        le32(o, data.length);
        o.writeBytes(data);
        return o.toByteArray();
    }

    /** {@code base} padded with zeros to exactly {@code len} bytes. */
    static byte[] padded(byte[] base, int len) {
        byte[] out = new byte[len];
        System.arraycopy(base, 0, out, 0, base.length);
        return out;
    }

    private static void be32(ByteArrayOutputStream o, int v) {
        o.write(v >>> 24);
        o.write(v >>> 16);
        o.write(v >>> 8);
        o.write(v);
    }

    private static void le16(ByteArrayOutputStream o, int v) {
        o.write(v);
        o.write(v >>> 8);
    }

    private static void le32(ByteArrayOutputStream o, int v) {
        o.write(v);
        o.write(v >>> 8);
        o.write(v >>> 16);
        o.write(v >>> 24);
    }
}

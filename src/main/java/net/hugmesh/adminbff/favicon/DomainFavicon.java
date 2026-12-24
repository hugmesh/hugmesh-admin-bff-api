package net.hugmesh.adminbff.favicon;

import java.util.Arrays;
import java.util.Objects;

/**
 * An icon ready to serve: its bytes, the type read from them, and its entity tag (unquoted).
 * Either a domain's stored favicon or one of the platform defaults ({@link DefaultFavicons}).
 *
 * <p>The bytes are copied in and out, so no caller can change an icon another request is
 * serving (the defaults are shared by every request). Equality compares the bytes' contents.
 */
public record DomainFavicon(byte[] bytes, String contentType, String etag) {

    public DomainFavicon {
        bytes = bytes == null ? new byte[0] : bytes.clone();
    }

    @Override
    public byte[] bytes() {
        return bytes.clone();
    }

    /** The size in bytes, without copying them. */
    public int size() {
        return bytes.length;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof DomainFavicon f && Arrays.equals(bytes, f.bytes)
                && Objects.equals(contentType, f.contentType) && Objects.equals(etag, f.etag);
    }

    @Override
    public int hashCode() {
        return 31 * (31 * Arrays.hashCode(bytes) + Objects.hashCode(contentType))
                + Objects.hashCode(etag);
    }

    @Override
    public String toString() {
        return "DomainFavicon[" + contentType + ", " + bytes.length + " bytes, etag=" + etag + "]";
    }
}

package net.hugmesh.adminbff.favicon;

/**
 * An icon ready to serve: its bytes, the type read from them, and its entity tag (unquoted).
 * Either a domain's stored favicon or one of the platform defaults ({@link DefaultFavicons}).
 */
public record DomainFavicon(byte[] bytes, String contentType, String etag) {
}

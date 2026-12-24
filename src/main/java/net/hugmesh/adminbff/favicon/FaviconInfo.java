package net.hugmesh.adminbff.favicon;

/**
 * What the admin set endpoint answers with: which domain, and what the stored file turned out
 * to be. Never the bytes themselves; the admin GET serves those.
 *
 * @param clusterDomain the domain the icon belongs to
 * @param contentType   the type read from the file
 * @param width         its width in pixels (an ICO's largest entry)
 * @param height        its height in pixels
 * @param bytes         its size in bytes
 * @param etag          its entity tag, as the public endpoint serves it (unquoted)
 */
public record FaviconInfo(String clusterDomain, String contentType, int width, int height,
                          int bytes, String etag) {
}

package net.hugmesh.adminbff.contentedit;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Where the page editors' GitHub token comes from (generator #1609, "credentials by reference").
 * Two references, never the value in a config file:
 *
 * <ul>
 *   <li>{@code app.contentedit.github.token}: the cluster's {@code admin-bff-contentedit-token}
 *       Secret, injected as an environment variable by the deployment;</li>
 *   <li>{@code app.contentedit.github.token-file}: a file that holds it, which the Docker lane
 *       mounts as a compose secret from the operator's own file.</li>
 * </ul>
 *
 * The value wins over the file when both are set. Nothing here ever prints the token: the
 * {@link #toString()} of a source names only where the token came from.
 */
public final class GitHubToken {

    /** A token file larger than this is not a token. */
    static final int MAX_FILE_BYTES = 4096;

    /** Where a token came from: {@code secret}, {@code file} or {@code none}. */
    public enum Origin { SECRET, FILE, NONE }

    /**
     * The resolved token (empty when there is none), where it came from, and, when a file was
     * named but could not be used, why, in words an operator can act on.
     */
    public record Source(String token, Origin origin, String problem) {

        public boolean present() {
            return !token.isEmpty();
        }

        @Override
        public String toString() {
            return "GitHubToken.Source[origin=" + origin + ", present=" + present() + "]";
        }
    }

    private GitHubToken() {
    }

    /** Resolve the token from the two references, value first. */
    public static Source resolve(String value, String file) {
        String v = value == null ? "" : value.strip();
        if (!v.isEmpty()) {
            return new Source(v, Origin.SECRET, "");
        }
        String f = file == null ? "" : file.strip();
        if (f.isEmpty()) {
            return new Source("", Origin.NONE, "");
        }
        Path p = Path.of(f);
        if (!Files.isRegularFile(p)) {
            return new Source("", Origin.NONE,
                    "The token file named by app.contentedit.github.token-file does not exist or is not a file.");
        }
        byte[] raw;
        try (InputStream in = Files.newInputStream(p)) {
            raw = in.readNBytes(MAX_FILE_BYTES + 1);
        } catch (IOException e) {
            return new Source("", Origin.NONE,
                    "The token file named by app.contentedit.github.token-file cannot be read by the admin service.");
        }
        if (raw.length > MAX_FILE_BYTES) {
            return new Source("", Origin.NONE,
                    "The token file is larger than " + MAX_FILE_BYTES + " bytes, so it does not hold a GitHub token.");
        }
        String t = new String(raw, StandardCharsets.UTF_8).strip();
        if (t.isEmpty()) {
            return new Source("", Origin.NONE, "The token file is empty.");
        }
        if (t.chars().anyMatch(c -> c < 0x21 || c > 0x7e)) {
            return new Source("", Origin.NONE,
                    "The token file holds more than one line or characters a GitHub token never has.");
        }
        return new Source(t, Origin.FILE, "");
    }
}

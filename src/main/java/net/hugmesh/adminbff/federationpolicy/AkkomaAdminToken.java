package net.hugmesh.adminbff.federationpolicy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Where admin-bff's Akkoma admin bearer comes from, read on every call, and, when there is none,
 * which link of the chain is missing (hugmesh-generator#1644).
 *
 * <p>Two sources, the file first: {@code homeserver.admin.akkoma-token-file}, a key of the
 * {@code akkoma-admin} Secret mounted as a directory (kubelet refreshes it when ESO re-syncs, so
 * a first mint or a re-mint reaches admin-bff without a restart), then
 * {@code homeserver.admin.akkoma-token} (an env var, read at start; the Docker stack's way).
 *
 * <p>With no token, the file tells the two missing links apart. No file path, or a path whose
 * directory does not exist: nothing hands admin-bff a token ({@link State#NOT_MOUNTED}). The
 * directory exists but the key is missing or empty: the mount is in place and the Secret holds no
 * token yet, because the mint Job has not stored one in Vault or ESO has not copied it
 * ({@link State#NOT_DELIVERED}). admin-bff cannot see Vault, the Job or ESO, so it cannot tell
 * those last two apart.
 *
 * <p>The token is never logged or echoed.
 */
public final class AkkomaAdminToken {

    public enum State { SET, NOT_MOUNTED, NOT_DELIVERED }

    /** An admin bearer is a few hundred bytes; anything much larger is not one. */
    static final int MAX_BYTES = 8192;

    private final String fromEnv;
    private final Path file;

    public AkkomaAdminToken(String fromEnv, String filePath) {
        this.fromEnv = blank(fromEnv) ? null : fromEnv.trim();
        this.file = blank(filePath) ? null : Path.of(filePath.trim());
    }

    /** A fixed token (or none), for tests and callers without a file. */
    public static AkkomaAdminToken fixed(String token) {
        return new AkkomaAdminToken(token, null);
    }

    /** The token to send now, or null when there is none. */
    public String current() {
        String f = readFile();
        return f != null ? f : fromEnv;
    }

    public State state() {
        if (current() != null) {
            return State.SET;
        }
        if (file == null) {
            return State.NOT_MOUNTED;
        }
        Path dir = file.toAbsolutePath().getParent();
        return dir != null && Files.isDirectory(dir) ? State.NOT_DELIVERED : State.NOT_MOUNTED;
    }

    private String readFile() {
        if (file == null || !Files.isRegularFile(file)) {
            return null;
        }
        try (InputStream in = Files.newInputStream(file)) {
            byte[] b = in.readNBytes(MAX_BYTES + 1);
            if (b.length > MAX_BYTES) {
                return null;
            }
            String s = new String(b, StandardCharsets.UTF_8).trim();
            return s.isEmpty() ? null : s;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}

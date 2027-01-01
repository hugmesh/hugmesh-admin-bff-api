package net.hugmesh.adminbff.federationpolicy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Which link is missing when admin-bff has no Akkoma admin token (hugmesh-generator#1644). */
class AkkomaAdminTokenTest {

    @TempDir Path dir;

    @Test
    void noTokenAndNoFileIsNotMounted() {
        var t = new AkkomaAdminToken("", "");
        assertNull(t.current());
        assertEquals(AkkomaAdminToken.State.NOT_MOUNTED, t.state());
    }

    @Test
    void aFileWhoseDirectoryIsMissingIsNotMounted() {
        var t = new AkkomaAdminToken(null, dir.resolve("akkoma-admin/token").toString());
        assertEquals(AkkomaAdminToken.State.NOT_MOUNTED, t.state());
    }

    @Test
    void aMountedDirectoryWithoutTheKeyIsNotDelivered() throws Exception {
        Path mount = Files.createDirectory(dir.resolve("akkoma-admin"));
        var t = new AkkomaAdminToken(null, mount.resolve("token").toString());
        assertEquals(AkkomaAdminToken.State.NOT_DELIVERED, t.state());
        Files.writeString(mount.resolve("token"), "  \n");
        assertEquals(AkkomaAdminToken.State.NOT_DELIVERED, t.state(), "an empty key is no token");
    }

    @Test
    void theEnvTokenAloneIsSet() {
        var t = new AkkomaAdminToken(" env-token \n", "");
        assertEquals("env-token", t.current());
        assertEquals(AkkomaAdminToken.State.SET, t.state());
    }

    @Test
    void theFileIsReadOnEveryCallAndWinsOverTheEnv() throws Exception {
        Path mount = Files.createDirectory(dir.resolve("akkoma-admin"));
        Path key = mount.resolve("token");
        var t = new AkkomaAdminToken("old-env-token", key.toString());
        assertEquals("old-env-token", t.current(), "before the Secret syncs, the env value is used");
        Files.writeString(key, "first-mint\n");
        assertEquals("first-mint", t.current());
        Files.writeString(key, "re-mint");
        assertEquals("re-mint", t.current(), "a re-mint reaches admin-bff without a restart");
        assertEquals(AkkomaAdminToken.State.SET, t.state());
    }

    @Test
    void anOversizedFileIsNoToken() throws Exception {
        Path mount = Files.createDirectory(dir.resolve("akkoma-admin"));
        Path key = mount.resolve("token");
        Files.writeString(key, "x".repeat(AkkomaAdminToken.MAX_BYTES + 1));
        var t = new AkkomaAdminToken(null, key.toString());
        assertNull(t.current());
        assertEquals(AkkomaAdminToken.State.NOT_DELIVERED, t.state());
    }
}

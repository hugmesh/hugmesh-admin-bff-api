package net.hugmesh.adminbff.imagegen;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

class HostKeyGeneratorTest {

    @Test
    void generate_producesAnOpensshPrivateKeyAndMatchingPublicLine() {
        HostKeyGenerator.HostKey k = HostKeyGenerator.generate("c");
        assertThat(k.privatePem()).startsWith("-----BEGIN OPENSSH PRIVATE KEY-----\n")
                .endsWith("-----END OPENSSH PRIVATE KEY-----\n");
        assertThat(k.publicLine()).matches("ecdsa-sha2-nistp384 [A-Za-z0-9+/]+=*");
        assertThat(HostKeyGenerator.generate("c").publicLine()).isNotEqualTo(k.publicLine());
    }

    @Test
    void generate_isReadableBySshKeygen_andDerivesTheSamePublicKey() throws Exception {
        Assumptions.assumeTrue(hasSshKeygen(), "ssh-keygen not installed here");
        HostKeyGenerator.HostKey k = HostKeyGenerator.generate("hugmesh-host-test");
        Path f = Files.createTempFile("hostkey", "",
                java.nio.file.attribute.PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.writeString(f, k.privatePem());
            Process p = new ProcessBuilder("ssh-keygen", "-y", "-f", f.toString()).redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes()).trim();
            assertThat(p.waitFor(10, TimeUnit.SECONDS)).isTrue();
            assertThat(p.exitValue()).as(out).isZero();
            assertThat(out.split(" ")[0] + " " + out.split(" ")[1]).isEqualTo(k.publicLine());
        } finally {
            Files.deleteIfExists(f);
        }
    }

    private static boolean hasSshKeygen() {
        try {
            Process p = new ProcessBuilder("ssh-keygen", "-?").redirectErrorStream(true).start();
            p.getInputStream().readAllBytes();
            p.waitFor(5, TimeUnit.SECONDS);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}

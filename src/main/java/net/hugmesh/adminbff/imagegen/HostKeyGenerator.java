package net.hugmesh.adminbff.imagegen;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.spec.NamedParameterSpec;
import java.util.Base64;

/**
 * Mints a per-build SSH HOST identity (hugmesh-generator#368): an Ed25519 keypair in the formats
 * the build worker and OpenSSH read — the PRIVATE key as an unencrypted {@code openssh-key-v1}
 * PEM ({@code ssh-keygen -y -f} derives its public half) and the public key as an
 * {@code ssh-ed25519 <base64>} line. Nothing here is logged or persisted; the caller puts the
 * private half into a per-build Kubernetes Secret and the public half is derived again by the
 * worker from the mount.
 */
final class HostKeyGenerator {

    record HostKey(String privatePem, String publicLine) { }

    private HostKeyGenerator() { }

    static HostKey generate(String comment) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");
            g.initialize(NamedParameterSpec.ED25519);
            KeyPair kp = g.generateKeyPair();
            byte[] pub = rawPublic((EdECPublicKey) kp.getPublic());
            byte[] seed = rawSeed((EdECPrivateKey) kp.getPrivate());
            return new HostKey(privatePem(pub, seed, comment), publicLine(pub));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 host key generation failed", e);
        }
    }

    /** RFC 8032 32-byte public key: little-endian y with the x sign bit in the top bit. */
    private static byte[] rawPublic(EdECPublicKey k) {
        byte[] y = k.getPoint().getY().toByteArray();           // big-endian, may carry a sign byte
        byte[] le = new byte[32];
        for (int i = 0; i < y.length && i < 32; i++) {
            le[i] = y[y.length - 1 - i];
        }
        if (k.getPoint().isXOdd()) {
            le[31] |= (byte) 0x80;
        }
        return le;
    }

    private static byte[] rawSeed(EdECPrivateKey k) {
        return k.getBytes().orElseThrow(() -> new IllegalStateException("Ed25519 private key bytes unavailable"));
    }

    private static byte[] string(byte[] b) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes(u32(b.length));
        o.writeBytes(b);
        return o.toByteArray();
    }

    private static byte[] u32(int v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    private static byte[] publicBlob(byte[] pub) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes(string("ssh-ed25519".getBytes(StandardCharsets.US_ASCII)));
        o.writeBytes(string(pub));
        return o.toByteArray();
    }

    static String publicLine(byte[] pub) {
        return "ssh-ed25519 " + Base64.getEncoder().encodeToString(publicBlob(pub));
    }

    private static String privatePem(byte[] pub, byte[] seed, String comment) {
        byte[] cmt = comment.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream priv = new ByteArrayOutputStream();
        int check = new java.security.SecureRandom().nextInt();
        priv.writeBytes(u32(check));
        priv.writeBytes(u32(check));
        priv.writeBytes(string("ssh-ed25519".getBytes(StandardCharsets.US_ASCII)));
        priv.writeBytes(string(pub));
        byte[] sk = new byte[64];
        System.arraycopy(seed, 0, sk, 0, 32);
        System.arraycopy(pub, 0, sk, 32, 32);
        priv.writeBytes(string(sk));
        priv.writeBytes(string(cmt));
        for (int i = 1; priv.size() % 8 != 0; i++) {            // pad to the (none) cipher block size 8
            priv.write(i);
        }
        ByteArrayOutputStream f = new ByteArrayOutputStream();
        f.writeBytes("openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII));
        f.writeBytes(string("none".getBytes(StandardCharsets.US_ASCII)));   // cipher
        f.writeBytes(string("none".getBytes(StandardCharsets.US_ASCII)));   // kdf
        f.writeBytes(string(new byte[0]));                                    // kdf options
        f.writeBytes(u32(1));                                                 // number of keys
        f.writeBytes(string(publicBlob(pub)));
        f.writeBytes(string(priv.toByteArray()));
        String b64 = Base64.getMimeEncoder(70, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(f.toByteArray());
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + b64 + "\n-----END OPENSSH PRIVATE KEY-----\n";
    }
}

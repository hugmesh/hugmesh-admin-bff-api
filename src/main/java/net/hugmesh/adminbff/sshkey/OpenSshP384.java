package net.hugmesh.adminbff.sshkey;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * A fresh ECDSA P-384 SSH keypair in OpenSSH's own formats: the unencrypted
 * {@code openssh-key-v1} PEM and the {@code ecdsa-sha2-nistp384 <base64>} public line.
 *
 * <p>Every SSH key this BFF mints is P-384, not Ed25519: NIST disallows the 128-bit curves after
 * 2027-12-31, and P-384 is the strongest type that the sshj dial and every OpenSSH both support.
 * Nothing here logs; the PEM is a {@code char[]} so that a caller can wipe it.
 */
public final class OpenSshP384 {

    public static final String KEY_TYPE = "ecdsa-sha2-nistp384";
    private static final String CURVE = "nistp384";
    private static final int FIELD_BYTES = 48;

    private final byte[] publicBlob;
    private final char[] privatePem;
    private boolean taken;

    private OpenSshP384(byte[] publicBlob, char[] privatePem) {
        this.publicBlob = publicBlob;
        this.privatePem = privatePem;
    }

    public static OpenSshP384 generate(String comment) {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp384r1"));
            KeyPair kp = g.generateKeyPair();
            byte[] q = point((ECPublicKey) kp.getPublic());
            return new OpenSshP384(publicBlob(q), pem(q, ((ECPrivateKey) kp.getPrivate()).getS(), comment));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ECDSA P-384 key generation failed", e);
        }
    }

    /** The SSH wire-format public key (what a {@code SHA256:} fingerprint hashes). */
    public byte[] publicBlob() {
        return publicBlob.clone();
    }

    /** {@code ecdsa-sha2-nistp384 <base64>}, no comment. */
    public String publicLine() {
        return KEY_TYPE + " " + Base64.getEncoder().encodeToString(publicBlob);
    }

    /** Hands the private PEM (the SECRET) to the caller, once, and wipes this object's copy. */
    public char[] takePrivatePem() {
        if (taken) {
            throw new IllegalStateException("the private key was already handed out");
        }
        taken = true;
        char[] out = privatePem.clone();
        Arrays.fill(privatePem, '\0');
        return out;
    }

    /** The wire-format public key for the uncompressed point {@code 04 || X || Y}. */
    public static byte[] publicBlob(byte[] uncompressedPoint) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        string(o, ascii(KEY_TYPE));
        string(o, ascii(CURVE));
        string(o, uncompressedPoint);
        return o.toByteArray();
    }

    private static byte[] point(ECPublicKey k) {
        byte[] out = new byte[1 + 2 * FIELD_BYTES];
        out[0] = 4;
        fixed(k.getW().getAffineX(), out, 1);
        fixed(k.getW().getAffineY(), out, 1 + FIELD_BYTES);
        return out;
    }

    private static void fixed(BigInteger v, byte[] out, int at) {
        byte[] b = v.toByteArray();                            // big-endian, may carry a sign byte
        int n = Math.min(b.length, FIELD_BYTES);
        System.arraycopy(b, b.length - n, out, at + FIELD_BYTES - n, n);
    }

    private static char[] pem(byte[] q, BigInteger d, String comment) {
        ByteArrayOutputStream priv = new ByteArrayOutputStream();
        int check = new SecureRandom().nextInt();
        u32(priv, check);
        u32(priv, check);
        string(priv, ascii(KEY_TYPE));
        string(priv, ascii(CURVE));
        string(priv, q);
        byte[] scalar = d.toByteArray();                       // an mpint is exactly this encoding
        string(priv, scalar);
        string(priv, comment.getBytes(StandardCharsets.UTF_8));
        for (int i = 1; priv.size() % 8 != 0; i++) {           // the "none" cipher's block size
            priv.write(i);
        }
        byte[] section = priv.toByteArray();
        ByteArrayOutputStream f = new ByteArrayOutputStream();
        f.writeBytes(ascii("openssh-key-v1\0"));
        string(f, ascii("none"));                              // cipher
        string(f, ascii("none"));                              // kdf
        string(f, new byte[0]);                                // kdf options
        u32(f, 1);                                             // number of keys
        string(f, publicBlob(q));
        string(f, section);
        byte[] body = f.toByteArray();
        byte[] b64 = Base64.getMimeEncoder(70, ascii("\n")).encode(body);
        byte[] head = ascii("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        byte[] tail = ascii("\n-----END OPENSSH PRIVATE KEY-----\n");
        char[] out = new char[head.length + b64.length + tail.length];
        int o = 0;
        for (byte[] part : new byte[][] {head, b64, tail}) {
            for (byte b : part) {
                out[o++] = (char) b;
            }
        }
        for (byte[] secret : new byte[][] {scalar, section, body, b64}) {
            Arrays.fill(secret, (byte) 0);
        }
        return out;
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static void string(ByteArrayOutputStream o, byte[] b) {
        u32(o, b.length);
        o.writeBytes(b);
    }

    private static void u32(ByteArrayOutputStream o, int v) {
        o.writeBytes(new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v});
    }
}

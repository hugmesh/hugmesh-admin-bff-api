package net.hugmesh.adminbff.sshissue;

import net.hugmesh.adminbff.sshkey.OpenSshP384;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * In-memory ECDSA P-384 SSH key material for admin SSH key-ISSUANCE (SSH PR-4, Option B). Mints a
 * keypair and derives the THREE artefacts the issuance leg needs — all NON-SECRET except the
 * private PEM, which is held only transiently and never logged/persisted:
 *
 * <ul>
 *   <li>the SHA256 {@link #fingerprint()} — the EXACT {@code %f} form the node's
 *       {@code AuthorizedKeysCommand} computes from the OFFERED key and matches against
 *       {@code device_ssh_license.key_fingerprints}. This is {@code "SHA256:" +
 *       base64-nopad(SHA-256(ssh-wire-format-public-key))}, byte-identical to
 *       {@code ssh-keygen -lf} and the node's {@code %f} — the FINGERPRINT-FORMAT EQUIVALENCE
 *       the export depends on (a mismatch is a silently-dead credential).</li>
 *   <li>the NON-SECRET {@link #publicOpenSshLine()} — {@code "ecdsa-sha2-nistp384 AAAA..."} stored on
 *       the audit row;</li>
 *   <li>the {@link #privateOpenSshPem()} — the {@code -----BEGIN OPENSSH PRIVATE KEY-----} PEM
 *       streamed ONCE to the operator, then dropped.</li>
 * </ul>
 *
 * <p><b>Why not {@code SecurityUtils.getFingerprint}.</b> sshj's
 * {@code SecurityUtils.getFingerprint(PublicKey)} returns the LEGACY MD5 colon-hex form
 * ({@code 99:89:...}), NOT the {@code SHA256:...} form the node pins. Using it would mint a
 * credential whose fingerprint never matches the node's {@code %f} — a silently-dead key. We
 * therefore compute the SHA256 form directly over the wire-encoded public key (the same
 * bytes {@code ssh-keygen} hashes). The {@code SshKeyMaterialTest} pins this equivalence.
 */
public final class SshKeyMaterial {

    private final String fingerprint;
    private final String publicOpenSshLine;
    private final char[] privateOpenSshPem;

    private SshKeyMaterial(String fingerprint, String publicOpenSshLine, char[] privateOpenSshPem) {
        this.fingerprint = fingerprint;
        this.publicOpenSshLine = publicOpenSshLine;
        this.privateOpenSshPem = privateOpenSshPem;
    }

    /** Mint a fresh ECDSA P-384 keypair and derive all artefacts. The private key lives only in
     *  the returned PEM (and the transient generator state, which is GC'd). */
    public static SshKeyMaterial generate() {
        try {
            OpenSshP384 k = OpenSshP384.generate("");
            return new SshKeyMaterial(sha256Fingerprint(k.publicBlob()), k.publicLine(), k.takePrivatePem());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("failed to mint SSH key material", e);
        }
    }

    /** The SSH-key-algorithm token ({@code ecdsa-sha2-nistp384}). */
    public String keyType() {
        return OpenSshP384.KEY_TYPE;
    }

    /** The {@code SHA256:...} fingerprint — the {@code %f} the node pins. NON-SECRET. */
    public String fingerprint() {
        return fingerprint;
    }

    /** The NON-SECRET OpenSSH public line ({@code ecdsa-sha2-nistp384 AAAA...}). */
    public String publicOpenSshLine() {
        return publicOpenSshLine;
    }

    /** The OpenSSH private-key PEM as UTF-8 bytes — the SECRET, streamed ONCE then wiped by the
     *  caller's {@code doFinally}. A fresh array each call (the internal char[] is copied). */
    public byte[] privateKeyBytes() {
        // Encode the char[] PEM to UTF-8 without an intermediate String (which would be
        // immutable + un-wipeable). ASCII-only PEM, so a 1:1 char->byte holds for the body.
        byte[] out = new byte[privateOpenSshPem.length];
        for (int i = 0; i < privateOpenSshPem.length; i++) {
            out[i] = (byte) privateOpenSshPem[i];
        }
        return out;
    }

    /** The PEM as a String — TEST-ONLY convenience for the round-trip assertion (production
     *  streams {@link #privateKeyBytes()} so the secret is a wipeable array). */
    String privateOpenSshPemString() {
        return new String(privateOpenSshPem);
    }

    /** Best-effort wipe of the held private PEM (called after the single-use download). */
    public void wipe() {
        java.util.Arrays.fill(privateOpenSshPem, '\0');
    }

    // ── derivation ─────────────────────────────────────────────────────────────────

    /** {@code "SHA256:" + base64-nopad(SHA-256(wire))} — byte-identical to ssh-keygen -lf / %f. */
    static String sha256Fingerprint(byte[] pubKeyWireBytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(pubKeyWireBytes);
        return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest);
    }

    /** TEST-ONLY: compute the SHA256 fingerprint of an OpenSSH public line's key bytes — used by
     *  the equivalence test to cross-check against ssh-keygen without re-deriving by hand. */
    static byte[] decodePublicWire(String openSshLine) {
        String[] parts = openSshLine.trim().split("\\s+");
        return Base64.getDecoder().decode(parts[1].getBytes(StandardCharsets.US_ASCII));
    }
}

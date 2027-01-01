package net.hugmesh.adminbff.device;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The ML-DSA-87 signature served beside Ed25519 on every signed export. */
class RegistrySignerPqTest {

    private static final byte[] BODY = "v1\nmesh=m\ngeneration=1\n".getBytes(StandardCharsets.UTF_8);

    private static String b64(java.security.Key k) {
        return Base64.getEncoder().encodeToString(k.getEncoded());
    }

    private static KeyPair pq() throws Exception {
        return KeyPairGenerator.getInstance("ML-DSA-87").generateKeyPair();
    }

    @Test
    void bothSignaturesCoverTheSameBytes() throws Exception {
        KeyPair ed = RegistrySigner.ephemeral();
        KeyPair pq = pq();
        RegistrySigner s = new RegistrySigner(b64(ed.getPrivate()), "", b64(ed.getPublic()),
                b64(pq.getPrivate()), "", b64(pq.getPublic()));
        assertThat(RegistrySigner.verify(BODY, s.sign(BODY), s.publicKeyBase64())).isTrue();
        assertThat(RegistrySigner.verifyPq(BODY, s.signPq(BODY), s.pqPublicKeyBase64())).isTrue();
        assertThat(RegistrySigner.verifyPq("other".getBytes(StandardCharsets.UTF_8), s.signPq(BODY),
                s.pqPublicKeyBase64())).isFalse();
        assertThat(RegistrySigner.verifyPq(BODY, s.signPq(BODY), b64(pq().getPublic()))).isFalse();
        // the two never stand in for each other
        assertThat(RegistrySigner.verifyPq(BODY, s.sign(BODY), s.pqPublicKeyBase64())).isFalse();
    }

    @Test
    void noPqKey_orAnUnusableOne_servesNoPqSignature_andKeepsEd25519() throws Exception {
        KeyPair ed = RegistrySigner.ephemeral();
        RegistrySigner none = new RegistrySigner(b64(ed.getPrivate()), "", b64(ed.getPublic()));
        // an Ed25519 key in the ML-DSA slot must not be used
        RegistrySigner wrong = new RegistrySigner(b64(ed.getPrivate()), "", b64(ed.getPublic()),
                b64(ed.getPrivate()), "", b64(ed.getPublic()));
        for (RegistrySigner s : List.of(none, wrong)) {
            assertThat(s.signPq(BODY)).isNull();
            assertThat(s.pqPublicKeyBase64()).isNull();
            assertThat(s.sign(BODY)).isNotNull();
        }
    }

    @Test
    void envelopeCarriesThePqFields() throws Exception {
        String json = new ObjectMapper().writeValueAsString(new ExportModels.SignedExport(
                new ExportModels.ExportBody("m", 1L, List.of()), "h", "s", "p", true, "pqs", "pqp"));
        assertThat(json).contains("\"signaturePq\":\"pqs\"", "\"publicKeyPq\":\"pqp\"", "\"signature\":\"s\"");
    }
}

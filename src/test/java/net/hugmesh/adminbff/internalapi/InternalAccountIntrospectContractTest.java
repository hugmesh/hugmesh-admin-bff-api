package net.hugmesh.adminbff.internalapi;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import net.hugmesh.adminbff.internalapi.InternalAccountController.IntrospectResponse;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The session-introspect contract between admin-bff and the gateway (hugmesh-gateway#45).
 *
 * <p>The gateway's {@code BffSessionAuthFilter} decodes {@code GET
 * /bff/internal/session/introspect} into its own {@code MeResponse} record, without a shared
 * DTO. Its compact constructor turns a missing {@code status} into {@code "active"}, so a
 * renamed field here would not fail there: a banned account would read as active. This test
 * pins the wire shape of {@link IntrospectResponse} to {@code contract/bff-session-introspect.json},
 * a byte-identical copy of the file hugmesh-gateway's {@code BffSessionIntrospectContractTest}
 * decodes. Both tests pin the file's sha256, so changing the shape in one repo fails that
 * repo's test until the twin is updated too.
 *
 * <p>Serialized with a default {@link JsonMapper}: admin-bff customizes only deserialization
 * ({@code LegacyJacksonObjectMapperConfig}), so this is the shape the endpoint writes.
 */
class InternalAccountIntrospectContractTest {

    /** sha256 of contract/bff-session-introspect.json; the gateway twin pins the same value. */
    static final String GOLDEN_SHA256 =
            "20433f6bc58daa54c889cdf7656b3c8e26285ce4a874a43154b695cd8e1d214a";

    static final JsonMapper JSON = JsonMapper.builder().build();

    static String golden() throws IOException {
        try (InputStream in = InternalAccountIntrospectContractTest.class
                .getResourceAsStream("/contract/bff-session-introspect.json")) {
            assertThat(in).as("contract/bff-session-introspect.json on the test classpath").isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    void goldenFileIsTheOneBothReposPin() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(golden().getBytes(StandardCharsets.UTF_8));
        assertThat(HexFormat.of().formatHex(digest))
                .as("contract/bff-session-introspect.json changed: change the copy in "
                        + "hugmesh-gateway the same way, then update GOLDEN_SHA256 in both repos")
                .isEqualTo(GOLDEN_SHA256);
    }

    @Test
    void introspectResponseSerializesToExactlyTheGoldenBody() throws Exception {
        IntrospectResponse sent = new IntrospectResponse(
                "casdoor:alice@example.test", "casdoor", List.of("user", "mod"), true, "active",
                true, "2f3a9c1e-7b4d-4e08-9a21-5c6d7e8f9a0b", "https://id.example.test");

        JsonNode wire = JSON.readTree(JSON.writeValueAsString(sent));

        assertThat(wire).isEqualTo(JSON.readTree(golden()));
    }

    @Test
    void theRecordsFieldsAreExactlyTheGoldenFields() throws Exception {
        Set<String> fields = Arrays.stream(IntrospectResponse.class.getRecordComponents())
                .map(c -> c.getName()).collect(Collectors.toCollection(TreeSet::new));
        Set<String> golden = new TreeSet<>(JSON.readTree(golden()).propertyNames());

        assertThat(fields)
                .as("IntrospectResponse gained or lost a field: the gateway decodes this body, "
                        + "so change contract/bff-session-introspect.json here and in hugmesh-gateway")
                .isEqualTo(golden);
    }

    @Test
    void nullableFieldsAreWrittenAsNullNotDropped() throws Exception {
        // A legacy row has no casdoorSub and no validated issuer. The gateway reads an absent
        // field and a null the same way today; writing the key keeps the wire shape fixed.
        IntrospectResponse legacy = new IntrospectResponse(
                "casdoor:bob@example.test", "casdoor", List.of("user"), true, "banned",
                false, null, null);

        JsonNode wire = JSON.readTree(JSON.writeValueAsString(legacy));

        assertThat(new TreeSet<>(wire.propertyNames()))
                .isEqualTo(new TreeSet<>(JSON.readTree(golden()).propertyNames()));
        assertThat(wire.get("status").asString()).isEqualTo("banned");
        assertThat(wire.get("casdoorSub").isNull()).isTrue();
        assertThat(wire.get("issuer").isNull()).isTrue();
    }
}

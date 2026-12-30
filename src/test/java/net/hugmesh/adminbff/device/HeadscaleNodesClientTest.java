package net.hugmesh.adminbff.device;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Unit tests for {@link HeadscaleNodesClient#parse(String)} — the load-bearing, live-binary-free
 * bit: which JSON field the canonical fingerprint comes from ({@code fp-field}, machineKey vs
 * nodeKey), the empty-fp skip (a node we cannot key is never a candidate), and the array vs
 * {@code {"nodes":[…]}} envelope tolerance. The actual {@code headscale} CLI is NEVER invoked
 * here (mocked at the JSON layer), per the verify contract.
 */
class HeadscaleNodesClientTest {

    private final ObjectMapper mapper = new ObjectMapper();

    private HeadscaleNodesClient client(String fpField) {
        RegistryHeadscaleProperties p = new RegistryHeadscaleProperties();
        p.setEnabled(true);
        p.setFpField(fpField);
        return new HeadscaleNodesClient(p, mapper);
    }

    @Test
    void parse_usesConfiguredFpField_nodeKeyDefault() {
        // The default fp-field is the design's best guess matching provision.sh's baked
        // .Self.PublicKey == nodeKey. With fp-field=nodeKey the nodeKey value is the fp.
        String json = "[{\"machineKey\":\"mkey:AAA\",\"nodeKey\":\"nodekey:BBB\","
                + "\"givenName\":\"node-1\",\"user\":{\"name\":\"brandx\"},"
                + "\"forcedTags\":[\"tag:mesh_1\"]}]";
        List<HeadscaleNode> nodes = client(RegistryHeadscaleProperties.DEFAULT_FP_FIELD).parse(json);
        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).machineKeyFp()).isEqualTo("nodekey:BBB");
        assertThat(nodes.get(0).hostname()).isEqualTo("node-1");
        assertThat(nodes.get(0).user()).isEqualTo("brandx");
        assertThat(nodes.get(0).meshId()).isEqualTo("tag:mesh_1");
    }

    @Test
    void parse_fpFieldMachineKey_picksMachineKey() {
        // If a live control node confirms machineKey is canonical, flipping the config flips
        // which field the opaque fp is read from — NO code change. This proves the parameter.
        String json = "[{\"machineKey\":\"mkey:AAA\",\"nodeKey\":\"nodekey:BBB\",\"givenName\":\"n\"}]";
        List<HeadscaleNode> nodes = client("machineKey").parse(json);
        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).machineKeyFp()).isEqualTo("mkey:AAA");
    }

    @Test
    void parse_skipsNodeWithNoFingerprintInAnyField() {
        // A node with no value in the configured field NOR the known fallbacks is skipped —
        // a node we cannot key is never a registrable candidate (fail-closed, never blank fp).
        String json = "[{\"givenName\":\"unkeyable\"},"
                + "{\"nodeKey\":\"nodekey:OK\",\"givenName\":\"keyable\"}]";
        List<HeadscaleNode> nodes = client("nodeKey").parse(json);
        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).machineKeyFp()).isEqualTo("nodekey:OK");
    }

    @Test
    void parse_tolerantOfNodesEnvelope() {
        String json = "{\"nodes\":[{\"nodeKey\":\"nodekey:X\",\"name\":\"n\"}]}";
        List<HeadscaleNode> nodes = client("nodeKey").parse(json);
        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).machineKeyFp()).isEqualTo("nodekey:X");
    }

    @Test
    void parse_garbageJson_isEmptyNotError() {
        assertThat(client("nodeKey").parse("not json at all")).isEmpty();
        assertThat(client("nodeKey").parse("")).isEmpty();
    }

    // ── listPeers / parsePeers (hugmesh-generator#1575) ─────────────────────────

    @Test
    void parsePeers_camelCase_rfc3339_readsLiveState() {
        String json = "[{\"nodeKey\":\"nodekey:BBB\",\"givenName\":\"node-1\",\"online\":true,"
                + "\"lastSeen\":\"2026-12-30T11:59:00Z\",\"expiry\":\"0001-01-01T00:00:00Z\","
                + "\"ipAddresses\":[\"100.64.0.1\",\"fd7a::1\"]}]";
        HeadscalePeers peers = client(RegistryHeadscaleProperties.DEFAULT_FP_FIELD).parsePeers(json);
        assertThat(peers.answered()).isTrue();
        assertThat(peers.peers()).hasSize(1);
        HeadscalePeer p = peers.peers().get(0);
        assertThat(p.machineKeyFp()).isEqualTo("nodekey:BBB");
        assertThat(p.hostname()).isEqualTo("node-1");
        assertThat(p.online()).isTrue();
        assertThat(p.lastSeen()).isEqualTo(java.time.Instant.parse("2026-12-30T11:59:00Z"));
        // headscale's zero time means "no expiry"
        assertThat(p.expiry()).isNull();
        assertThat(p.addresses()).containsExactly("100.64.0.1", "fd7a::1");
    }

    @Test
    void parsePeers_snakeCase_secondsObjects_envelope() {
        String json = "{\"nodes\":[{\"node_key\":\"nodekey:CCC\",\"given_name\":\"node-2\",\"online\":false,"
                + "\"last_seen\":{\"seconds\":1767095940},\"expiry\":{\"seconds\":1767182400},"
                + "\"ip_addresses\":[\"100.64.0.2\"]}]}";
        HeadscalePeer p = client(RegistryHeadscaleProperties.DEFAULT_FP_FIELD).parsePeers(json).peers().get(0);
        assertThat(p.machineKeyFp()).isEqualTo("nodekey:CCC");
        assertThat(p.hostname()).isEqualTo("node-2");
        assertThat(p.online()).isFalse();
        assertThat(p.lastSeen()).isEqualTo(java.time.Instant.ofEpochSecond(1767095940L));
        assertThat(p.expiry()).isEqualTo(java.time.Instant.ofEpochSecond(1767182400L));
        assertThat(p.addresses()).containsExactly("100.64.0.2");
    }

    @Test
    void parsePeers_garbage_isNotConnected_notAnEmptyMesh() {
        HeadscalePeers peers = client(RegistryHeadscaleProperties.DEFAULT_FP_FIELD).parsePeers("not json");
        assertThat(peers.answered()).isFalse();
        assertThat(peers.peers()).isEmpty();
    }

    @Test
    void listPeers_disabled_isNotConnected_andNeverShellsOut() {
        RegistryHeadscaleProperties p = new RegistryHeadscaleProperties();
        p.setEnabled(false);
        p.setBinary("/nonexistent/headscale-must-not-run");
        HeadscalePeers peers = new HeadscaleNodesClient(p, mapper).listPeers().block();
        assertThat(peers.answered()).isFalse();
    }

    @Test
    void snake_turnsTheConfiguredFieldIntoHeadscalesOtherSpelling() {
        assertThat(HeadscaleNodesClient.snake("nodeKey")).isEqualTo("node_key");
        assertThat(HeadscaleNodesClient.snake("machineKey")).isEqualTo("machine_key");
    }
}

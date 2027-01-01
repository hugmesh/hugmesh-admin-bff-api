package net.hugmesh.adminbff.imagegen;

import io.fabric8.kubernetes.api.model.Secret;
import io.fabric8.kubernetes.client.KubernetesClient;
import io.fabric8.kubernetes.client.server.mock.EnableKubernetesMockClient;
import io.fabric8.kubernetes.client.server.mock.KubernetesMockServer;
import net.hugmesh.adminbff.sshterminal.ImageBuild;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** generator#368: the optional per-build host-key Secret the launcher creates before the Job. */
@EnableKubernetesMockClient(crud = true)
class Fabric8ImageJobLauncherHostKeyTest {

    private static final String NS = "hugmesh-backend";
    private static final String BUILD_ID = "00000000-0000-0000-0000-000000000043";

    KubernetesMockServer server;
    KubernetesClient client;

    private final ImageBuildOrchestrator renderer =
            new ImageBuildOrchestrator(null, new NoopImageJobLauncher(), 8);

    private String manifest() {
        return renderer.renderManifest(new ImageBuild(BUILD_ID, null, "admin@x", "brandx/alice",
                "brandx", ImageBuild.IMAGE_PRIMARY, "rpi5", null, ImageBuild.STATUS_QUEUED, true,
                null, null, null, null, null, null, null));
    }

    @Test
    void enabled_createsTheSecretBeforeTheJob_withPrivateAndPublicKey() {
        new Fabric8ImageJobLauncher(() -> server.createClient(), NS, true).apply(manifest(), BUILD_ID).block();

        Secret s = client.secrets().inNamespace(NS).withName("image-gen-host-" + BUILD_ID).get();
        assertThat(s).isNotNull();
        assertThat(s.getStringData()).containsKeys("host_private_key", "host_public_key");
        assertThat(s.getStringData().get("host_private_key")).startsWith("-----BEGIN OPENSSH PRIVATE KEY-----");
        assertThat(s.getStringData().get("host_public_key")).startsWith("ecdsa-sha2-nistp384 ");
        assertThat(client.batch().v1().jobs().inNamespace(NS).list().getItems()).hasSize(1);
    }

    @Test
    void disabled_createsNoSecret() {
        new Fabric8ImageJobLauncher(() -> server.createClient(), NS).apply(manifest(), BUILD_ID).block();
        assertThat(client.secrets().inNamespace(NS).list().getItems()).isEmpty();
        assertThat(client.batch().v1().jobs().inNamespace(NS).list().getItems()).hasSize(1);
    }
}

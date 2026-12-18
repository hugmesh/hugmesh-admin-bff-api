package net.hugmesh.adminbff.argocd;

import net.hugmesh.adminbff.argocd.ArgoAdminModels.*;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;
import reactor.test.StepVerifier;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ArgoAdminControllerTest {

    private final ArgoAdminController dark = new ArgoAdminController(new ArgoAdminService(null, "devops"));

    @Test
    void listIsUnavailableNotAnErrorWhenArgoAccessIsOff() {
        StepVerifier.create(dark.list())
                .assertNext(l -> { assertEquals(true, l.unavailable()); assertEquals(0, l.items().size()); })
                .verifyComplete();
    }

    @Test
    void detailIs503WhenArgoAccessIsOff() {
        StepVerifier.create(dark.get("x")).expectErrorSatisfies(e ->
                assertEquals(503, ((ResponseStatusException) e).getStatusCode().value())).verify();
    }

    @Test
    void syncNeedsTheApplicationNameTyped() {
        StepVerifier.create(dark.sync("tuwunel", new SyncRequest("other"))).expectErrorSatisfies(e ->
                assertEquals(400, ((ResponseStatusException) e).getStatusCode().value())).verify();
    }

    @Test
    void resourceEditRefusesKindsOtherThanDeploymentAndStatefulSet() {
        StepVerifier.create(dark.setResources("a", "Pod", "p", new ResourcesUpdate(List.of()))).expectErrorSatisfies(e ->
                assertEquals(400, ((ResponseStatusException) e).getStatusCode().value())).verify();
    }

    @Test
    void qosFollowsKubernetesRules() {
        assertEquals("BestEffort", ArgoAdminService.qos(List.of(new ContainerResources("a", null, null, null, null))));
        assertEquals("Burstable", ArgoAdminService.qos(List.of(new ContainerResources("a", "100m", "64Mi", null, "128Mi"))));
        assertEquals("Guaranteed", ArgoAdminService.qos(List.of(new ContainerResources("a", "100m", "64Mi", "100m", "64Mi"))));
        assertEquals("Burstable", ArgoAdminService.qos(List.of(
                new ContainerResources("a", "100m", "64Mi", "100m", "64Mi"), new ContainerResources("b", null, null, null, null))));
    }
}

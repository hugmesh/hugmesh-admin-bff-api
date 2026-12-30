package net.hugmesh.adminbff.federationpolicy;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

/** The wire shape the homeserver sync job reads and writes (InternalSurfaceRoleMatrixTest holds the role gate). */
class FederationPolicyInternalControllerTest {

    final FederationPolicyService service = Mockito.mock(FederationPolicyService.class);
    final WebTestClient web = WebTestClient.bindToController(new FederationPolicyInternalController(service)).build();

    @Test
    void blocksReadLikeFederationApisAnswer() {
        when(service.matrixBlocked()).thenReturn(Mono.just(List.of("evil.example")));
        web.get().uri("/bff/internal/federation-policy/matrix").exchange().expectStatus().isOk()
                .expectBody().json("[{\"server\":\"evil.example\"}]");
    }

    @Test
    void aReportIsPassedOnAndAnIncompleteOneRefused() {
        when(service.matrixReport(any(), any())).thenReturn(Mono.empty());
        var post = web.post().uri("/bff/internal/federation-policy/matrix/report").contentType(MediaType.APPLICATION_JSON);
        post.bodyValue("{\"applied\":[\"a.example\"],\"refused\":[{\"server\":\"b.example\",\"reason\":\"no\"}]}")
                .exchange().expectStatus().isNoContent();
        verify(service).matrixReport(List.of("a.example"), Map.of("b.example", "no"));
        web.post().uri("/bff/internal/federation-policy/matrix/report").contentType(MediaType.APPLICATION_JSON)
                .bodyValue("{\"applied\":[]}").exchange().expectStatus().isBadRequest();
    }
}

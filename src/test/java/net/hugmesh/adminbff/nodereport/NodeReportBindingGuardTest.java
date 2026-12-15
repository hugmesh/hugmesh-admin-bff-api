package net.hugmesh.adminbff.nodereport;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The per-device report client binding (hugmesh-generator#748): a node report client is bound to
 * the machine key of its first report and may speak for no other node.
 */
class NodeReportBindingGuardTest {

    private final NodeReportBindingRepository repo = mock(NodeReportBindingRepository.class);
    private final NodeReportBindingGuard guard = new NodeReportBindingGuard(repo);

    static Authentication token(Map<String, Object> claims, String... roles) {
        Jwt.Builder b = Jwt.withTokenValue("t").header("alg", "RS256")
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).subject("x");
        claims.forEach(b::claim);
        return new JwtAuthenticationToken(b.build(),
                java.util.Arrays.stream(roles).map(SimpleGrantedAuthority::new).toList());
    }

    static Authentication nodeClient(String client) {
        return token(Map.of("azp", client), "ROLE_NODE_REPORT");
    }

    @Test
    void firstReport_bindsTheClientToThatMachineKey() {
        when(repo.machineKeyOf("node-report-dev-a1")).thenReturn(Mono.empty());
        when(repo.clientOf("fp-1")).thenReturn(Mono.empty());
        when(repo.bind("node-report-dev-a1", "fp-1")).thenReturn(Mono.empty());
        StepVerifier.create(guard.admit(nodeClient("node-report-dev-a1"), "fp-1")).verifyComplete();
        verify(repo).bind("node-report-dev-a1", "fp-1");
    }

    @Test
    void boundClient_reportingForItsOwnNode_isAdmitted_withoutRebinding() {
        when(repo.machineKeyOf("node-report-dev-a1")).thenReturn(Mono.just("fp-1"));
        StepVerifier.create(guard.admit(nodeClient("node-report-dev-a1"), "fp-1")).verifyComplete();
        verify(repo, never()).bind(anyString(), anyString());
    }

    @Test
    void boundClient_reportingForAnotherNode_isRefused() {
        when(repo.machineKeyOf("node-report-dev-a1")).thenReturn(Mono.just("fp-1"));
        StepVerifier.create(guard.admit(nodeClient("node-report-dev-a1"), "fp-OTHER"))
                .expectErrorSatisfies(e -> assertThat(e).isInstanceOf(ApiException.class)
                        .hasMessageContaining("another node"))
                .verify();
        verify(repo, never()).bind(anyString(), anyString());
    }

    @Test
    void newClient_claimingANodeAnotherClientHolds_isRefused() {
        when(repo.machineKeyOf("node-report-dev-b2")).thenReturn(Mono.empty());
        when(repo.clientOf("fp-1")).thenReturn(Mono.just("node-report-dev-a1"));
        StepVerifier.create(guard.admit(nodeClient("node-report-dev-b2"), "fp-1"))
                .expectError(ApiException.class).verify();
        verify(repo, never()).bind(anyString(), anyString());
    }

    @Test
    void racingFirstReports_theLoserIsAdmittedOnlyIfTheWinnerBoundTheSameNode() {
        when(repo.machineKeyOf("node-report-dev-a1"))
                .thenReturn(Mono.empty())            // the guard's first look
                .thenReturn(Mono.just("fp-1"));      // the re-read after the duplicate key
        when(repo.clientOf("fp-1")).thenReturn(Mono.empty());
        when(repo.bind("node-report-dev-a1", "fp-1"))
                .thenReturn(Mono.error(new RuntimeException("duplicate key")));
        StepVerifier.create(guard.admit(nodeClient("node-report-dev-a1"), "fp-1")).verifyComplete();

        when(repo.machineKeyOf("node-report-dev-a1"))
                .thenReturn(Mono.empty())
                .thenReturn(Mono.just("fp-OTHER"));
        StepVerifier.create(guard.admit(nodeClient("node-report-dev-a1"), "fp-1"))
                .expectError(ApiException.class).verify();
    }

    @Test
    void theClientComesFromAzp_elseASingleAudience_andMustHaveTheMintedShape() {
        assertThat(NodeReportBindingGuard.clientId(nodeClient("node-report-dev-a1"))).isEqualTo("node-report-dev-a1");
        assertThat(NodeReportBindingGuard.clientId(
                token(Map.of("aud", List.of("node-report-dev-a1")), "ROLE_NODE_REPORT"))).isEqualTo("node-report-dev-a1");
        assertThat(NodeReportBindingGuard.clientId(
                token(Map.of("aud", List.of("node-report-dev-a1", "other")), "ROLE_NODE_REPORT"))).isNull();
        assertThat(NodeReportBindingGuard.clientId(nodeClient("app-admin-bff"))).isNull();
        assertThat(NodeReportBindingGuard.clientId(nodeClient("node-report-DEV;drop"))).isNull();
    }

    @Test
    void aNodeReportTokenNamingNoReportClient_isRefused() {
        StepVerifier.create(guard.admit(token(Map.of("azp", "app-admin-bff"), "ROLE_NODE_REPORT"), "fp-1"))
                .expectError(ApiException.class).verify();
        verifyNoInteractions(repo);
    }

    @Test
    void serviceCallers_andNonNodeReportPrincipals_areNotChecked() {
        // the shared in-cluster token (ROLE_SERVICE) every node presents until its stick carries a client
        StepVerifier.create(guard.admit(new UsernamePasswordAuthenticationToken("internal", null,
                List.of(new SimpleGrantedAuthority("ROLE_SERVICE"))), "fp-1")).verifyComplete();
        // a token carrying both is a service caller
        StepVerifier.create(guard.admit(token(Map.of("azp", "node-report-dev-a1"),
                "ROLE_NODE_REPORT", "ROLE_SERVICE"), "fp-1")).verifyComplete();
        StepVerifier.create(guard.admit(null, "fp-1")).verifyComplete();
        verifyNoInteractions(repo);
    }
}

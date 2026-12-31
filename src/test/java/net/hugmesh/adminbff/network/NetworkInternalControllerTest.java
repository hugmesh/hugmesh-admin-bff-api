package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.nodereport.NodeReportBindingGuard;
import net.hugmesh.adminbff.web.ApiExceptionHandler;
import net.hugmesh.adminbff.web.ValidationExceptionHandler;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.web.ApiException;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * {@code POST /bff/internal/network/links} (hugmesh-generator#1575, phase 2): the node's link
 * report rides the Tor onion report's channel (this slice is the UNARMED parity branch; the
 * armed role rules are NodeReportRoleTest), the per-device binding is asked first, the ACK is
 * minimal, and a body that breaks the value rules never reaches the service.
 */
@WebFluxTest(controllers = NetworkInternalController.class)
@Import({SecurityConfig.class, DomainRegistry.class, ValidationExceptionHandler.class, ApiExceptionHandler.class})
class NetworkInternalControllerTest {

    @Autowired ApplicationContext context;

    WebTestClient web;

    @MockitoBean NetworkReportService network;
    @MockitoBean NodeReportBindingGuard reportClients;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    static final String GOOD = """
            {"machineKeyFp":"fp-1","checkedAt":"2026-12-31T11:59:00Z",
             "links":[{"name":"eth0","operState":"up","addresses":["192.168.1.20/24","fd00::20/64"],
                       "speedMbps":1000,"rxBytes":10,"txBytes":20,"rxErrors":0,"txErrors":0}],
             "probes":[{"target":"192.168.1.1","label":"gateway","sent":3,"received":3,"rttMs":0.4}]}""";

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
        when(reportClients.admit(anyString())).thenReturn(Mono.empty());
        when(network.recordLocal(any())).thenReturn(Mono.just(Boolean.TRUE));
    }

    private WebTestClient.ResponseSpec post(String body) {
        return web.post().uri("/bff/internal/network/links").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body).exchange();
    }

    @Test
    void goodReport_isAccepted_minimalAck() {
        post(GOOD).expectStatus().isOk().expectBody()
                .jsonPath("$.accepted").isEqualTo(true)
                .jsonPath("$.stored").isEqualTo(true)
                .jsonPath("$.links").doesNotExist();
        verify(reportClients).admit("fp-1");
    }

    @Test
    void unregisteredNode_isAccepted_butSaysNotStored() {
        when(network.recordLocal(any())).thenReturn(Mono.just(Boolean.FALSE));
        post(GOOD).expectStatus().isOk().expectBody().jsonPath("$.stored").isEqualTo(false);
    }

    @Test
    void aBoundClientSpeakingForAnotherNode_isRefused_beforeTheService() {
        when(reportClients.admit("fp-1")).thenReturn(Mono.error(ApiException.forbidden("not your node")));
        post(GOOD).expectStatus().isForbidden();
        verify(network, never()).recordLocal(any());
    }

    @Test
    void bodiesThatBreakTheRules_neverReachTheService() {
        for (String bad : new String[] {
                "{\"links\":[]}",
                "{\"machineKeyFp\":\"fp-1\",\"links\":[{\"name\":\"eth 0\"}]}",
                "{\"machineKeyFp\":\"fp-1\",\"links\":[{\"name\":\"eth0\",\"operState\":\"sideways\"}]}",
                "{\"machineKeyFp\":\"fp-1\",\"links\":[{\"name\":\"eth0\",\"rxBytes\":-1}]}",
                "{\"machineKeyFp\":\"fp-1\",\"links\":[{\"name\":\"eth0\",\"addresses\":[\"evil.example\"]}]}",
                "{\"machineKeyFp\":\"fp-1\",\"probes\":[{\"target\":\"evil.example\",\"sent\":3,\"received\":1}]}",
                "{\"machineKeyFp\":\"fp-1\",\"probes\":[{\"target\":\"10.0.0.1\",\"sent\":0,\"received\":0}]}",
                "{\"machineKeyFp\":\"fp-1\",\"probes\":[{\"target\":\"10.0.0.1\",\"sent\":3}]}",
                "{\"machineKeyFp\":\"fp-1\",\"probes\":[{\"target\":\"10.0.0.1\",\"label\":\"whatever\",\"sent\":3,\"received\":1}]}"}) {
            post(bad).expectStatus().value(code -> org.assertj.core.api.Assertions.assertThat(code)
                    .as(bad).isIn(400, 422));
        }
        verify(network, never()).recordLocal(any());
    }

    @Test
    void tooManyLinks_isRefused() {
        StringBuilder sb = new StringBuilder("{\"machineKeyFp\":\"fp-1\",\"links\":[");
        for (int i = 0; i < 17; i++) sb.append(i == 0 ? "" : ",").append("{\"name\":\"eth").append(i).append("\"}");
        post(sb.append("]}").toString()).expectStatus().value(code ->
                org.assertj.core.api.Assertions.assertThat(code).isIn(400, 422));
        verify(network, never()).recordLocal(any());
    }
}

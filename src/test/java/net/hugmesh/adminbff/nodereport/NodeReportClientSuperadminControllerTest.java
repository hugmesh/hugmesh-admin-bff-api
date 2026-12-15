package net.hugmesh.adminbff.nodereport;

import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.web.ApiExceptionHandler;
import net.hugmesh.adminbff.web.ValidationExceptionHandler;
import net.hugmesh.commons.security.DomainRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

/**
 * The admin action that creates a key-stick device's node report client (hugmesh-generator#748):
 * SUPERADMIN only, through both the {@code /bff/superadmin/**} path rule and the method rule, and
 * each refusal of the provisioner answered with its own status.
 */
@WebFluxTest(controllers = NodeReportClientSuperadminController.class)
@Import({SecurityConfig.class, DomainRegistry.class, ValidationExceptionHandler.class, ApiExceptionHandler.class})
class NodeReportClientSuperadminControllerTest {

    private static final String DEVICE = "dev-0a1b2c3d4e5f";
    private static final String PATH = "/bff/superadmin/node-report-clients/" + DEVICE;

    @Autowired ApplicationContext context;
    @MockitoBean NodeReportClientProvisioner provisioner;
    @MockitoBean ReactiveJwtDecoder jwtDecoder;

    WebTestClient web;

    @BeforeEach
    void setUp() {
        web = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
    }

    private WebTestClient as(String... roles) {
        SimpleGrantedAuthority[] a = new SimpleGrantedAuthority[roles.length + 1];
        a[0] = new SimpleGrantedAuthority("ROLE_USER");
        for (int i = 0; i < roles.length; i++) {
            a[i + 1] = new SimpleGrantedAuthority("ROLE_" + roles[i]);
        }
        return web.mutateWith(mockJwt().jwt(j -> j.subject("sa-1")).authorities(a));
    }

    private void refuses(NodeReportClientProvisioner.Refusal why) {
        when(provisioner.provisionDevice(DEVICE)).thenReturn(Mono.error(
                new NodeReportClientProvisioner.ProvisionRefused(why, "because " + why)));
    }

    @Test
    void superadmin_createsTheClient_andGetsItsId() {
        when(provisioner.provisionDevice(DEVICE)).thenReturn(Mono.just("node-report-" + DEVICE));
        as("SUPERADMIN").post().uri(PATH).exchange().expectStatus().isOk()
                .expectBody()
                .jsonPath("$.clientId").isEqualTo("node-report-" + DEVICE)
                .jsonPath("$.status").isEqualTo("ready")
                .jsonPath("$.clientSecret").doesNotExist();
        verify(provisioner).provisionDevice(DEVICE);
    }

    @Test
    void admin_mod_andUser_areForbidden_andNothingRuns() {
        as("ADMIN").post().uri(PATH).exchange().expectStatus().isForbidden();
        as("MOD").post().uri(PATH).exchange().expectStatus().isForbidden();
        as().post().uri(PATH).exchange().expectStatus().isForbidden();
        verify(provisioner, never()).provisionDevice(any());
    }

    @Test
    void unauthenticated_is401_andNothingRuns() {
        web.post().uri(PATH).exchange().expectStatus().isUnauthorized();
        verify(provisioner, never()).provisionDevice(any());
    }

    @Test
    void switchedOff_is409() {
        refuses(NodeReportClientProvisioner.Refusal.OFF);
        as("SUPERADMIN").post().uri(PATH).exchange().expectStatus().isEqualTo(409);
    }

    @Test
    void noSyncedSecret_is409() {
        refuses(NodeReportClientProvisioner.Refusal.NO_SECRET);
        as("SUPERADMIN").post().uri(PATH).exchange().expectStatus().isEqualTo(409);
    }

    @Test
    void aBadDeviceId_is400() {
        refuses(NodeReportClientProvisioner.Refusal.BAD_DEVICE_ID);
        as("SUPERADMIN").post().uri(PATH).exchange().expectStatus().isBadRequest();
    }

    @Test
    void casdoorRefusing_is502() {
        refuses(NodeReportClientProvisioner.Refusal.CASDOOR);
        as("SUPERADMIN").post().uri(PATH).exchange().expectStatus().isEqualTo(502);
    }
}

package net.hugmesh.adminbff.homeaccess;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockJwt;
import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.springSecurity;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;

import net.hugmesh.adminbff.config.SecurityConfig;
import net.hugmesh.adminbff.directory.MeshUser;
import net.hugmesh.adminbff.directory.MeshUserDirectoryService;
import net.hugmesh.adminbff.usage.UsageService;
import net.hugmesh.commons.security.DomainRegistry;
import reactor.core.publisher.Mono;

/** The room screen's paths through the real filter chain. */
@WebFluxTest(controllers = HomeAccessController.class)
@Import({SecurityConfig.class, DomainRegistry.class})
class HomeAccessPathTest {

    private static final String BOB = "/bff/home-access/main-house/rooms/kitchen/people/bob";

    @Autowired
    private ApplicationContext context;
    @MockitoBean
    private ReactiveJwtDecoder jwtDecoder;
    @MockitoBean
    private HomeAccessService access;
    @MockitoBean
    private MeshUserDirectoryService directory;
    @MockitoBean
    private UsageService usage;
    private WebTestClient client;

    @BeforeEach
    void setUp() {
        client = WebTestClient.bindToApplicationContext(context).apply(springSecurity()).build();
        when(access.add(any(), any(), anyString())).thenReturn(Mono.empty());
        when(usage.record(any(), any(), anyString())).thenReturn(Mono.empty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"ROLE_HOME_MANAGER", "ROLE_ADMIN", "ROLE_SUPERADMIN"})
    void managersAndAdministratorsReachIt(String role) {
        as(role).put().uri(BOB).exchange().expectStatus().isNoContent();
        verify(access).add(any(), eq(new HomeGroup("main-house", "kitchen")), eq("bob"));
        verify(usage).record(any(), eq(List.of(role.substring(5))), eq("home.room-grant"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ROLE_USER", "ROLE_HOME", "ROLE_HOME_KIOSK", "ROLE_MOD", "ROLE_SERVICE"})
    void nobodyElseDoes(String role) {
        as(role).put().uri(BOB).exchange().expectStatus().isForbidden();
        verify(access, never()).add(any(), any(), anyString());
    }

    @Test
    void anonymousIsRefused() {
        client.put().uri(BOB).exchange().expectStatus().isUnauthorized();
    }

    @Test
    void aManagerReachesNoAdminPath() {
        as("ROLE_HOME_MANAGER").get().uri("/bff/admin/users/search?q=bob").exchange().expectStatus().isForbidden();
    }

    @Test
    void aBadNameIsRefusedBeforeAnyLookup() {
        as("ROLE_ADMIN").put().uri("/bff/home-access/a--b/people/bob").exchange().expectStatus().isBadRequest();
        verify(access, never()).add(any(), any(), anyString());
    }

    @Test
    void aSearchReturnsUsernamesOnly() {
        when(access.requireAnyBuilding(any())).thenReturn(Mono.empty());
        when(directory.search(any(), eq("bo"), anyInt())).thenReturn(Mono.just(List.of(
                new MeshUser("bob", "bob", "default", "member", "sub-1", "google:bob@example.org"))));
        as("ROLE_HOME_MANAGER").get().uri("/bff/home-access/people?q=bo").exchange().expectStatus().isOk()
                .expectBody(String.class).isEqualTo("[{\"username\":\"bob\"}]");
    }

    private WebTestClient as(String role) {
        return client.mutateWith(mockJwt().authorities(AuthorityUtils.createAuthorityList(role)));
    }
}

package net.hugmesh.adminbff.discord;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import net.hugmesh.adminbff.support.TestDatabaseConfig;
import net.hugmesh.commons.security.PrincipalDomain;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;

/** The real table (Liquibase on H2) and the real client, against a stand-in for the bridge's HTTP answers. */
@DataR2dbcTest
@Import(TestDatabaseConfig.class)
@ActiveProfiles("test")
class DiscordServerInviteServiceTest {

    static final String SERVER = "111111111111111111";
    static final String OTHER = "222222222222222222";
    static final String MEMBER = "333333333333333333";

    @Autowired R2dbcEntityTemplate template;

    final List<String> asked = new ArrayList<>();
    boolean down;
    DiscordServerInviteService service;

    @BeforeEach
    void setUp() {
        template.getDatabaseClient().sql("DELETE FROM discord_server_invite").fetch().rowsUpdated().block();
        service = service("http://bridge");
    }

    private DiscordServerInviteService service(String baseUrl) {
        WebClient.Builder http = WebClient.builder().exchangeFunction(r -> {
            String call = r.method() + " " + r.url().getPath();
            asked.add(call);
            assertThat(r.headers().getFirst("Authorization")).isEqualTo("Bearer secret");
            if (down) {
                return Mono.error(new IllegalStateException("connection refused"));
            }
            return switch (call) {
                case "GET /admin/v1/servers" -> json(200, "{\"servers\":[{\"id\":\"" + SERVER
                        + "\",\"name\":\"Book club\",\"channels\":[{\"id\":\"5\",\"name\":\"general\"}]}],\"invite_url\":\"https://discord.example/add\"}");
                case "GET /admin/v1/servers/" + SERVER + "/members/" + MEMBER -> json(200, "{\"member\":true}");
                case "GET /admin/v1/servers/" + SERVER + "/members/444444444444444444" -> json(200, "{\"member\":false}");
                case "POST /admin/v1/messages" -> json(201, "{\"posted\":true}");
                default -> json(502, "{\"error\":\"Discord did not answer\"}");
            };
        });
        return new DiscordServerInviteService(new DiscordServerInviteRepository(template),
                new DiscordBridgeClient(http, baseUrl, "secret"));
    }

    private static Mono<ClientResponse> json(int status, String body) {
        return Mono.just(ClientResponse.create(HttpStatus.valueOf(status)).header("Content-Type", "application/json").body(body).build());
    }

    private static void refused(HttpStatus status, Mono<?> call) {
        assertThatThrownBy(call::block).isInstanceOfSatisfying(ResponseStatusException.class,
                e -> assertThat(e.getStatusCode()).isEqualTo(status));
    }

    @Test
    void nobody_is_admitted_until_an_admin_opens_a_server() {
        assertThat(service.admits(MEMBER, "brandx").block()).isFalse();
        assertThat(asked).isEmpty();
    }

    @Test
    void an_open_server_admits_its_members_to_that_domain_only() {
        var view = service.open("brandx", SERVER, "sub-admin").block();
        assertThat(view.servers()).singleElement().satisfies(s -> {
            assertThat(s.open()).isTrue();
            assertThat(s.name()).isEqualTo("Book club");
        });
        assertThat(service.admits(MEMBER, "brandx").block()).isTrue();
        assertThat(service.admits("444444444444444444", "brandx").block()).isFalse();
        assertThat(service.admits(MEMBER, "brandy").block()).isFalse();
        service.open("brandx", SERVER, "sub-admin").block();        // twice is fine

        assertThat(service.close("brandx", SERVER).block().servers()).singleElement().satisfies(s -> assertThat(s.open()).isFalse());
        assertThat(service.admits(MEMBER, "brandx").block()).isFalse();
    }

    @Test
    void no_answer_is_never_a_yes() {
        service.open("brandx", SERVER, null).block();
        assertThat(service.admits("555555555555555555", "brandx").block()).isFalse();
        down = true;
        assertThat(service.admits(MEMBER, "brandx").block()).isFalse();
        assertThat(service(" ").admits(MEMBER, "brandx").block()).isFalse();
        assertThat(service.admits(MEMBER, PrincipalDomain.NO_DOMAIN).block()).isFalse();
    }

    @Test
    void a_server_the_bot_left_is_still_listed_so_it_can_be_closed() {
        new DiscordServerInviteRepository(template).open("brandx", OTHER, "Old club", null).block();
        var view = service.view("brandx").block();
        assertThat(view.state()).isEqualTo("ok");
        assertThat(view.inviteUrl()).isEqualTo("https://discord.example/add");
        assertThat(view.servers()).extracting("id", "open", "present").containsExactly(
                org.assertj.core.groups.Tuple.tuple(SERVER, false, true), org.assertj.core.groups.Tuple.tuple(OTHER, true, false));
        down = true;
        assertThat(service.view("brandx").block().state()).isEqualTo("unreachable");
        assertThat(service(" ").view("brandx").block().state()).isEqualTo("not-set-up");
    }

    @Test
    void only_a_server_the_bot_is_in_can_be_opened() {
        refused(HttpStatus.UNPROCESSABLE_CONTENT, service.open("brandx", OTHER, null));
        refused(HttpStatus.CONFLICT, service.open(PrincipalDomain.NO_DOMAIN, SERVER, null));
        refused(HttpStatus.SERVICE_UNAVAILABLE, service(" ").open("brandx", SERVER, null));
        for (int i = 0; i < DiscordServerInviteService.MAX_OPEN; i++) {
            new DiscordServerInviteRepository(template).open("brandx", "9" + i, "s" + i, null).block();
        }
        refused(HttpStatus.CONFLICT, service.open("brandx", SERVER, null));
    }

    @Test
    void the_join_message_goes_only_to_a_channel_of_an_open_server() {
        refused(HttpStatus.CONFLICT, service.announce("brandx", SERVER, "5", "Join us"));
        service.open("brandx", SERVER, null).block();
        refused(HttpStatus.UNPROCESSABLE_CONTENT, service.announce("brandx", SERVER, "6", "Join us"));
        assertThat(asked).doesNotContain("POST /admin/v1/messages");
        service.announce("brandx", SERVER, "5", "Join us").block();
        assertThat(asked).contains("POST /admin/v1/messages");
    }
}

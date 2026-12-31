package net.hugmesh.adminbff.discord;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.hugmesh.adminbff.discord.DiscordPersonInviteService.Choice;
import net.hugmesh.adminbff.discord.DiscordPersonInviteService.Result;
import net.hugmesh.adminbff.member.StubMembers;
import net.hugmesh.adminbff.support.TestDatabaseConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.r2dbc.test.autoconfigure.DataR2dbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

/** The real table, bridge client and account service, against stand-ins for Discord's bridge and the sign-in service. */
@DataR2dbcTest
@Import(TestDatabaseConfig.class)
@ActiveProfiles("test")
class DiscordPersonInviteServiceTest {

    static final String NIN = "111111111111111111";
    static final String FAR = "222222222222222222";
    static final Set<String> ADMIN = Set.of("ADMIN");

    @Autowired R2dbcEntityTemplate template;

    final List<String> written = new ArrayList<>();
    /** Accounts of the sign-in service: name to linked Discord id. */
    final Map<String, String> accounts = new LinkedHashMap<>();
    final List<String> granted = new ArrayList<>();
    int discordSays = 200;
    boolean rolesBroken;
    DiscordPersonInviteService service;

    @BeforeEach
    void setUp() {
        sql("DELETE FROM discord_person_invite");
        sql("DELETE FROM account WHERE id = 'casdoor:nin'");
        DiscordBridgeClient bridge = new DiscordBridgeClient(WebClient.builder().exchangeFunction(this::bridge), "http://bridge", "secret");
        service = new DiscordPersonInviteService(new DiscordPersonInviteRepository(template), bridge,
                StubMembers.on(WebClient.builder().baseUrl("http://casdoor").exchangeFunction(this::casdoor).build()));
    }

    private void sql(String s) {
        template.getDatabaseClient().sql(s).fetch().rowsUpdated().block();
    }

    private static Mono<ClientResponse> json(int status, String body) {
        return Mono.just(ClientResponse.create(HttpStatus.valueOf(status)).header("Content-Type", "application/json").body(body).build());
    }

    private Mono<ClientResponse> bridge(ClientRequest r) {
        String path = r.url().getPath();
        if (path.endsWith("/message")) {
            written.add(path.replaceAll(".*/users/|/message", ""));
            return json(discordSays, discordSays == 200 ? "{\"sent\":true}" : "{\"error\":\"Discord refused it\"}");
        }
        String id = path.replaceAll(".*/", "");
        return switch (id) {
            case NIN -> json(200, "{\"id\":\"" + NIN + "\",\"name\":\"Nin\",\"username\":\"nin_.x\",\"avatar\":\"https://cdn.discordapp.com/a.png\"}");
            case FAR -> json(200, "{\"id\":\"" + FAR + "\",\"name\":\"Far\",\"username\":\"_9\",\"avatar\":\"\"}");
            default -> json(404, "{\"error\":\"there is no person with that Discord id\"}");
        };
    }

    private Mono<ClientResponse> casdoor(ClientRequest r) {
        var q = UriComponentsBuilder.fromUri(r.url()).build().getQueryParams();
        String name = q.getFirst("id") == null ? "" : q.getFirst("id").replaceAll(".*/", "");
        return switch (r.url().getPath()) {
            case "/api/get-users" -> json(200, "{\"status\":\"ok\",\"data\":[" + accounts.entrySet().stream()
                    .filter(e -> e.getValue().equals(q.getFirst("value")))
                    .map(e -> "{\"name\":\"" + e.getKey() + "\",\"custom\":\"" + e.getValue() + "\"}")
                    .collect(java.util.stream.Collectors.joining(",")) + "]}");
            case "/api/get-user" -> json(200, accounts.containsKey(name) ? "{\"status\":\"ok\",\"data\":{\"id\":\"uuid-" + name
                    + "\",\"name\":\"" + name + "\",\"custom\":\"" + accounts.get(name) + "\"}}" : "{\"status\":\"ok\",\"data\":null}");
            case "/api/add-user" -> body(r).flatMap(b -> {
                assertThat(b).contains("\"needUpdatePassword\":true").doesNotContain("\"password\":");
                accounts.put(b.replaceAll(".*\"name\":\"([^\"]*)\".*", "$1"), b.replaceAll(".*\"custom\":\"([^\"]*)\".*", "$1"));
                return json(200, "{\"status\":\"ok\"}");
            });
            case "/api/delete-user" -> body(r).flatMap(b -> {
                accounts.remove(b.replaceAll(".*\"name\":\"([^\"]*)\".*", "$1"));
                return json(200, "{\"status\":\"ok\"}");
            });
            case "/api/get-role" -> json(200, "{\"status\":\"ok\",\"data\":{\"name\":\"" + name + "\",\"users\":[]}}");
            case "/api/update-role" -> {
                granted.add(name);
                yield json(200, rolesBroken ? "{\"status\":\"error\",\"msg\":\"no\"}" : "{\"status\":\"ok\"}");
            }
            default -> json(500, "{}");
        };
    }

    private static Mono<String> body(ClientRequest r) {
        var out = new org.springframework.mock.http.client.reactive.MockClientHttpRequest(r.method(), r.url());
        return r.writeTo(out, org.springframework.web.reactive.function.client.ExchangeStrategies.withDefaults())
                .then(Mono.defer(out::getBodyAsString));
    }

    private Result prepare(String id, String username, String... roles) {
        return service.prepare("default", ADMIN, "boss", List.of(new Choice(id, username)), List.of(roles)).block().get(0);
    }

    private DiscordPersonInviteRepository.Row row() {
        return service.invited("default").block().get(0);
    }

    @Test
    void preparesAnAccountOnlyThatPersonOpensAndTellsNobody() {
        assertThat(prepare(NIN, null, "MATRIX", "MOD")).isEqualTo(new Result(NIN, "Nin", "nin-x", null));
        assertThat(accounts).containsExactly(Map.entry("nin-x", NIN));
        assertThat(granted).containsExactlyInAnyOrder("ROLE_USER", "ROLE_MATRIX", "ROLE_MOD");
        assertThat(written).isEmpty();
        assertThat(row().roles()).containsExactly("MATRIX", "MOD");
        assertThat(row().joined()).isFalse();
        assertThat(service.invited("elsewhere").block()).isEmpty();
        assertThat(prepare(NIN, "other").error()).contains("invited already");
        assertThat(accounts).hasSize(1);
    }

    @Test
    void neverTouchesAnAccountThatExists() {
        accounts.put("nin", "999");
        assertThat(prepare(NIN, "nin").error()).contains("already exists");
        assertThat(accounts).containsExactly(Map.entry("nin", "999"));
        accounts.put("old", NIN);
        assertThat(prepare(NIN, "new-one").error()).contains("already has the account 'old'");
        assertThat(service.invited("default").block()).isEmpty();
    }

    @Test
    void oneProblemDoesNotStopTheOthersAndLeavesNothingBehind() {
        var all = service.prepare("default", ADMIN, "boss", List.of(new Choice("404", null), new Choice(FAR, null), new Choice(NIN, "nin")),
                List.of()).block();
        assertThat(all).extracting(Result::error).satisfiesExactly(e -> assertThat(e).contains("no person"),
                e -> assertThat(e).contains("choose a username"), e -> assertThat(e).isNull());
        assertThat(accounts).containsOnlyKeys("nin");
        assertThat(service.invited("default").block()).hasSize(1);
        assertThat(prepare(FAR, "far-one").error()).isNull();
    }

    @Test
    void refusesARoleTheAdministratorMayNotGiveAndUndoesAHalfMadeAccount() {
        assertThat(prepare(NIN, "nin", "SUPERADMIN").error()).contains("may not give");
        rolesBroken = true;
        assertThat(prepare(NIN, "nin").error()).contains("refused");
        assertThat(accounts).isEmpty();
        assertThat(service.invited("default").block()).isEmpty();
    }

    @Test
    void writesToOnePersonOnceAndNeverAgainAlsoAfterTakingItBack() {
        assertThatThrownBy(() -> service.write("default", NIN, "Hi").block()).hasMessageContaining("not invited");
        prepare(NIN, "nin");
        service.write("default", NIN, "Hi").block();
        assertThat(row().messaged()).isTrue();
        assertThatThrownBy(() -> service.write("default", NIN, "Hi").block()).hasMessageContaining("nobody gets a second");
        service.withdraw("default", NIN).block();
        prepare(NIN, "nin");
        assertThatThrownBy(() -> service.write("default", NIN, "Hi").block()).hasMessageContaining("nobody gets a second");
        service.prepare("elsewhere", ADMIN, "boss", List.of(new Choice(NIN, "nin2")), List.of()).block();
        assertThatThrownBy(() -> service.write("elsewhere", NIN, "Hi").block()).isInstanceOf(RuntimeException.class);
        assertThat(written).containsExactly(NIN);
    }

    @Test
    void aMessageCountsUnlessDiscordClearlyDidNotDeliverIt() {
        prepare(NIN, "nin");
        discordSays = 422;
        assertThatThrownBy(() -> service.write("default", NIN, "Hi").block()).hasMessageContaining("refused");
        assertThat(row().messaged()).isFalse();
        discordSays = 502;
        assertThatThrownBy(() -> service.write("default", NIN, "Hi").block()).isInstanceOf(RuntimeException.class);
        assertThat(row().messaged()).isTrue();
    }

    @Test
    void takesBackOnlyWhatNobodyUsed() {
        prepare(NIN, "nin");
        sql("INSERT INTO account (id, provider, handle, roles, registration_complete, casdoor_sub) VALUES ('casdoor:nin','casdoor','nin','user',true,'uuid-nin')");
        assertThatThrownBy(() -> service.withdraw("default", NIN).block()).hasMessageContaining("signed in already");
        assertThat(accounts).containsOnlyKeys("nin");
        sql("DELETE FROM account WHERE id = 'casdoor:nin'");
        service.withdraw("default", NIN).block();
        assertThat(accounts).isEmpty();
        assertThat(service.invited("default").block()).isEmpty();
    }

    @Test
    void makesAUsernameOfADiscordName() {
        assertThat(DiscordPersonInviteService.usernameFrom("_Some.Body__9_")).isEqualTo("some-body-9");
        assertThat(DiscordPersonInviteService.usernameFrom("9lives")).isEqualTo("lives");
    }
}

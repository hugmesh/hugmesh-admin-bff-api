package net.hugmesh.adminbff.member;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.client.reactive.MockClientHttpRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeStrategies;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

/** The admin console's "reset a member's password": who may, what Casdoor is told, and what comes back. */
class MemberResetPasswordTest {

    /** One call the service made: path (with query) and the body it sent. */
    record Call(String path, String body) {}

    private final List<Call> calls = new CopyOnWriteArrayList<>();

    /** A Casdoor stub: {@code user} exists with {@code userJson}; {@code roleHolders} maps ROLE_X to its members. */
    private MemberCreateService service(String userJson, Map<String, String> roleHolders) {
        WebClient http = WebClient.builder().exchangeFunction(req -> {
            MockClientHttpRequest m = new MockClientHttpRequest(req.method(), req.url());
            String sent = "GET".equals(req.method().name()) ? ""
                    : req.writeTo(m, ExchangeStrategies.withDefaults()).then(Mono.defer(m::getBodyAsString))
                            .onErrorReturn("").defaultIfEmpty("").block();
            String path = req.url().getRawPath() + (req.url().getRawQuery() == null ? "" : "?" + req.url().getRawQuery());
            calls.add(new Call(path, sent));
            String body;
            if (path.startsWith("/api/get-user")) {
                body = userJson == null ? "{\"status\":\"ok\",\"data\":null}" : "{\"status\":\"ok\",\"data\":" + userJson + "}";
            } else if (path.startsWith("/api/get-role")) {
                String role = path.replaceAll(".*hugmesh%2F|.*hugmesh/", "");
                String members = roleHolders.getOrDefault(role, "");
                body = "{\"status\":\"ok\",\"data\":{\"name\":\"" + role + "\",\"users\":["
                        + (members.isEmpty() ? "" : "\"hugmesh/" + members + "\"") + "]}}";
            } else {
                body = "{\"status\":\"ok\"}";
            }
            return Mono.just(ClientResponse.create(HttpStatus.OK).header("Content-Type", "application/json").body(body).build());
        }).build();
        return new MemberCreateService(http, "hugmesh", "app-admin-bff", null);
    }

    private static final String LAVENDER =
            "{\"owner\":\"hugmesh\",\"name\":\"lavender\",\"isAdmin\":false,\"properties\":{\"theme\":\"dusk\"}}";

    private boolean passwordWasSet() {
        return calls.stream().anyMatch(c -> c.path().startsWith("/api/set-password"));
    }

    @Test
    void anAdminResetsAMember_casdoorGetsTheFormAndTheFlag_andTheGeneratedPasswordComesBack() {
        var r = service(LAVENDER, Map.of()).resetPassword(Set.of("ADMIN"), "magus", "Lavender", null).block();

        assertThat(r.username()).isEqualTo("lavender");
        assertThat(r.mustChangePassword()).isTrue();
        assertThat(r.password()).hasSize(20).doesNotContain(" ");
        Call set = calls.stream().filter(c -> c.path().startsWith("/api/set-password")).findFirst().orElseThrow();
        assertThat(set.body()).contains("userOwner=hugmesh", "userName=lavender", "oldPassword=&",
                "newPassword=" + r.password());
        Call flag = calls.stream().filter(c -> c.path().startsWith("/api/update-user")).findFirst().orElseThrow();
        assertThat(flag.path()).contains("columns=properties,need_update_password");
        assertThat(flag.body()).contains("\"must_change_password\":\"1\"", "\"theme\":\"dusk\"",
                "\"needUpdatePassword\":true");
    }

    @Test
    void aTypedPasswordIsUsedAndNotEchoedBack() {
        var r = service(LAVENDER, Map.of()).resetPassword(Set.of("ADMIN"), "magus", "lavender", "a-long-first-pass").block();
        assertThat(r.password()).isNull();
        assertThat(calls).anyMatch(c -> c.body().contains("newPassword=a-long-first-pass"));
    }

    @Test
    void aModeratorCannotTakeOverAnAdminsAccount() {
        var s = service(LAVENDER, Map.of("ROLE_ADMIN", "lavender"));
        assertThatThrownBy(() -> s.resetPassword(Set.of("MOD"), "mo", "lavender", null).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("ADMIN");
        assertThat(passwordWasSet()).isFalse();
    }

    @Test
    void anAdminCannotResetAnotherAdmin_butASuperadminCan() {
        assertThatThrownBy(() -> service(LAVENDER, Map.of("ROLE_ADMIN", "lavender"))
                .resetPassword(Set.of("ADMIN"), "magus", "lavender", null).block())
                .isInstanceOf(ApiException.class);
        assertThat(passwordWasSet()).isFalse();
        calls.clear();
        service(LAVENDER, Map.of("ROLE_ADMIN", "lavender")).resetPassword(Set.of("SUPERADMIN"), "magus", "lavender", null).block();
        assertThat(passwordWasSet()).isTrue();
    }

    @Test
    void aCasdoorAdministratorIsForSuperadminsOnly() {
        String admin = LAVENDER.replace("\"isAdmin\":false", "\"isAdmin\":true");
        assertThatThrownBy(() -> service(admin, Map.of()).resetPassword(Set.of("ADMIN"), "magus", "lavender", null).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("superadmin");
        assertThat(passwordWasSet()).isFalse();
    }

    @Test
    void nobodyResetsTheirOwnPasswordHere() {
        assertThatThrownBy(() -> service(LAVENDER, Map.of()).resetPassword(Set.of("SUPERADMIN"), "lavender", "lavender", null).block())
                .isInstanceOf(ApiException.class).hasMessageContaining("profile");
        assertThat(calls).isEmpty();
    }

    @Test
    void shortOrSpacedPasswordsAndUnknownMembersAreRefusedBeforeAnyWrite() {
        var s = service(LAVENDER, Map.of());
        assertThatThrownBy(() -> s.resetPassword(Set.of("ADMIN"), "magus", "lavender", "short").block())
                .hasMessageContaining("12 to 128");
        assertThatThrownBy(() -> s.resetPassword(Set.of("ADMIN"), "magus", "lavender", "has a space in it").block())
                .hasMessageContaining("spaces");
        assertThatThrownBy(() -> service(null, Map.of()).resetPassword(Set.of("ADMIN"), "magus", "nobody", null).block())
                .hasMessageContaining("no member named");
        assertThat(passwordWasSet()).isFalse();
    }

    @Test
    void darkCasdoorAdminSaysSo() {
        var s = new MemberCreateService((WebClient) null, "hugmesh", "app-admin-bff", null);
        assertThatThrownBy(() -> s.resetPassword(Set.of("ADMIN"), "magus", "lavender", null).block())
                .hasMessageContaining("not enabled");
    }
}

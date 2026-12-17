package net.hugmesh.adminbff.moderation;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * The below-them guard (hugmesh-admin-bff-api#110, answer B): a moderator may not act on a
 * SUPERADMIN, ADMIN or MOD, nor on themself, and an unreadable Casdoor refuses the write.
 */
class ModerationTargetGuardTest {

    private final List<String> asked = new ArrayList<>();

    /** A guard whose Casdoor answers get-role for {@code role} with {@code reply.apply(role)}. */
    private ModerationTargetGuard guard(Function<String, String> reply) {
        WebClient http = WebClient.builder().exchangeFunction(req -> respond(req, reply)).build();
        return new ModerationTargetGuard(http, "hugmesh");
    }

    private Mono<ClientResponse> respond(ClientRequest req, Function<String, String> reply) {
        String id = req.url().getQuery().replaceFirst("^id=", "").replace("%2F", "/");
        asked.add(id);
        String role = id.substring(id.indexOf('/') + 1);
        String body = reply.apply(role);
        if (body == null) {
            return Mono.just(ClientResponse.create(HttpStatus.BAD_GATEWAY).build());
        }
        return Mono.just(ClientResponse.create(HttpStatus.OK)
                .header("Content-Type", MediaType.APPLICATION_JSON_VALUE).body(body).build());
    }

    private static String members(String... users) {
        StringBuilder sb = new StringBuilder("{\"status\":\"ok\",\"data\":{\"users\":[");
        for (int i = 0; i < users.length; i++) {
            sb.append(i == 0 ? "" : ",").append('"').append(users[i]).append('"');
        }
        return sb.append("]}}").toString();
    }

    private static Function<String, String> roles(Map<String, String> byRole) {
        return role -> byRole.getOrDefault(role, members());
    }

    private static void refused(Mono<Void> check, HttpStatus status, String text) {
        StepVerifier.create(check).expectErrorSatisfies(e -> {
            assertThat(e).isInstanceOf(ApiException.class);
            assertThat(((ApiException) e).status()).isEqualTo(status);
            assertThat(e.getMessage()).contains(text);
        }).verify();
    }

    @Test
    void anOrdinaryMember_passes_afterAllThreeRolesAreRead() {
        StepVerifier.create(guard(roles(Map.of("ROLE_MOD", members("hugmesh/bob"))))
                .requireOrdinaryMember("alice", "bob")).verifyComplete();
        assertThat(asked).containsExactly("hugmesh/ROLE_SUPERADMIN", "hugmesh/ROLE_ADMIN", "hugmesh/ROLE_MOD");
    }

    @Test
    void anAdminTarget_isRefused() {
        refused(guard(roles(Map.of("ROLE_ADMIN", members("hugmesh/alice"))))
                .requireOrdinaryMember("alice", "bob"), HttpStatus.FORBIDDEN, "ROLE_ADMIN");
    }

    @Test
    void aSuperadminTarget_isRefused() {
        refused(guard(roles(Map.of("ROLE_SUPERADMIN", members("hugmesh/alice"))))
                .requireOrdinaryMember("alice", "bob"), HttpStatus.FORBIDDEN, "ROLE_SUPERADMIN");
    }

    @Test
    void aFellowModerator_isRefused() {
        refused(guard(roles(Map.of("ROLE_MOD", members("hugmesh/alice", "hugmesh/bob"))))
                .requireOrdinaryMember("alice", "bob"), HttpStatus.FORBIDDEN, "ROLE_MOD");
    }

    @Test
    void anotherSpellingOfAProtectedMember_isRefused() {
        Function<String, String> adminAlice = roles(Map.of("ROLE_ADMIN", members("hugmesh/alice")));
        for (String spelling : List.of("Alice", "hugmesh/alice", "google:alice@example.com", "discord:alice", "alice@example.com")) {
            refused(guard(adminAlice).requireOrdinaryMember(spelling, "bob"), HttpStatus.FORBIDDEN, "ROLE_ADMIN");
        }
    }

    @Test
    void theModeratorThemself_isRefused_withoutAskingCasdoor() {
        refused(guard(roles(Map.of())).requireOrdinaryMember("google:bob@example.com", "bob"),
                HttpStatus.FORBIDDEN, "their own account");
        assertThat(asked).isEmpty();
    }

    @Test
    void aCasdoorError_failsClosed() {
        refused(guard(role -> "ROLE_ADMIN".equals(role) ? null : members())
                .requireOrdinaryMember("alice", "bob"), HttpStatus.SERVICE_UNAVAILABLE, "could not be checked");
    }

    @Test
    void aNonOkAnswer_failsClosed() {
        refused(guard(role -> "ROLE_MOD".equals(role) ? "{\"status\":\"error\",\"msg\":\"no permission\"}" : members())
                .requireOrdinaryMember("alice", "bob"), HttpStatus.SERVICE_UNAVAILABLE, "could not be checked");
    }

    @Test
    void aMissingRole_failsClosed() {
        refused(guard(role -> "ROLE_SUPERADMIN".equals(role) ? "{\"status\":\"ok\",\"data\":null}" : members())
                .requireOrdinaryMember("alice", "bob"), HttpStatus.SERVICE_UNAVAILABLE, "could not be checked");
    }

    @Test
    void anUnconfiguredReader_failsClosed() {
        refused(new ModerationTargetGuard(null, "hugmesh").requireOrdinaryMember("alice", "bob"),
                HttpStatus.SERVICE_UNAVAILABLE, "not available");
    }

    @Test
    void candidates_coverEveryAcceptedSpelling() {
        assertThat(ModerationTargetGuard.candidates("hugmesh/google:Alice@Example.com"))
                .containsExactly("hugmesh/google:alice@example.com", "google:alice@example.com",
                        "alice@example.com", "alice");
        assertThat(ModerationTargetGuard.candidates(" ")).isEmpty();
    }
}

package net.hugmesh.adminbff.control;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import net.hugmesh.adminbff.control.ComposeControlModels.ComposeActRequest;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class ComposeControlControllerTest {

    @TempDir
    Path dir;

    private final List<ClientRequest> seen = new ArrayList<>();
    private final AtomicInteger status = new AtomicInteger(200);
    private String answer = "{}";

    private Path token(String value) throws Exception {
        Path f = dir.resolve("token");
        Files.writeString(f, value, StandardCharsets.US_ASCII);
        return f;
    }

    private ComposeControlController controller(Path tokenFile) {
        WebClient http = WebClient.builder().baseUrl("http://agent:8099").exchangeFunction(r -> {
            seen.add(r);
            return Mono.just(ClientResponse.create(HttpStatusCode.valueOf(status.get()))
                    .header("Content-Type", "application/json").body(answer).build());
        }).build();
        return new ComposeControlController(new ComposeControlConfig.Agent(new ComposeAgentClient(http, tokenFile)));
    }

    private static final ComposeControlController DARK =
            new ComposeControlController(new ComposeControlConfig.Agent(null));

    private static int code(Throwable e) {
        return ((ApiException) e).status().value();
    }

    private static final TestingAuthenticationToken SUPER = new TestingAuthenticationToken("root-admin", "x");

    @Test
    void without_an_agent_the_list_is_unavailable_not_an_error() {
        StepVerifier.create(DARK.units()).assertNext(u -> {
            assertThat(u.unavailable()).isTrue();
            assertThat(u.units()).isEmpty();
        }).verifyComplete();
        StepVerifier.create(DARK.act("hugmesh-wiki-bff-api", "stop", new ComposeActRequest("hugmesh-wiki-bff-api"), SUPER))
                .expectErrorSatisfies(e -> assertThat(code(e)).isEqualTo(503)).verify();
    }

    @Test
    void the_list_is_read_with_the_token_from_the_file() throws Exception {
        answer = "{\"project\":\"hugmesh-local\",\"units\":[{\"service\":\"hugmesh-wiki-bff-api\",\"kind\":\"service\","
                + "\"protected\":false,\"verbs\":[\"start\",\"stop\",\"restart\"],\"containers\":[{\"name\":\"w-1\","
                + "\"image\":\"wiki\",\"state\":\"running\",\"status\":\"Up 3 minutes\",\"health\":\"healthy\","
                + "\"startedAt\":\"2027-01-01T00:00:00Z\",\"restartCount\":2}]}]}";
        StepVerifier.create(controller(token("t0k3n\n")).units()).assertNext(u -> {
            assertThat(u.unavailable()).isFalse();
            assertThat(u.project()).isEqualTo("hugmesh-local");
            assertThat(u.units()).hasSize(1);
            assertThat(u.units().get(0).verbs()).containsExactly("start", "stop", "restart");
            assertThat(u.units().get(0).containers().get(0).restartCount()).isEqualTo(2);
        }).verifyComplete();
        assertThat(seen.get(0).url().getPath()).isEqualTo("/v1/units");
        assertThat(seen.get(0).headers().getFirst("Authorization")).isEqualTo("Bearer t0k3n");
    }

    @Test
    void an_action_needs_a_known_verb_a_plain_name_and_the_name_typed() throws Exception {
        ComposeControlController c = controller(token("t"));
        StepVerifier.create(c.act("hugmesh-wiki-bff-api", "kill", new ComposeActRequest("hugmesh-wiki-bff-api"), SUPER))
                .expectErrorSatisfies(e -> assertThat(code(e)).isEqualTo(400)).verify();
        StepVerifier.create(c.act("../x", "stop", new ComposeActRequest("../x"), SUPER))
                .expectErrorSatisfies(e -> assertThat(code(e)).isEqualTo(400)).verify();
        StepVerifier.create(c.act("hugmesh-wiki-bff-api", "stop", new ComposeActRequest("wiki"), SUPER))
                .expectErrorSatisfies(e -> assertThat(code(e)).isEqualTo(400)).verify();
        StepVerifier.create(c.act("hugmesh-wiki-bff-api", "stop", null, SUPER))
                .expectErrorSatisfies(e -> assertThat(code(e)).isEqualTo(400)).verify();
        assertThat(seen).as("nothing reached the agent").isEmpty();
    }

    @Test
    void a_confirmed_action_reaches_the_agent() throws Exception {
        answer = "{\"service\":\"hugmesh-wiki-bff-api\",\"verb\":\"restart\",\"containers\":1}";
        StepVerifier.create(controller(token("t")).act("hugmesh-wiki-bff-api", "restart",
                        new ComposeActRequest("hugmesh-wiki-bff-api"), SUPER))
                .assertNext(r -> assertThat(r.containers()).isEqualTo(1)).verifyComplete();
        assertThat(seen.get(0).method().name()).isEqualTo("POST");
        assertThat(seen.get(0).url().getPath()).isEqualTo("/v1/units/hugmesh-wiki-bff-api/restart");
    }

    @Test
    void the_agents_refusal_passes_through_in_its_own_words() throws Exception {
        status.set(409);
        answer = "{\"error\":\"this service carries the admin console, so it can be restarted but not stopped\"}";
        StepVerifier.create(controller(token("t")).act("hugmesh-admin-bff-api", "stop",
                        new ComposeActRequest("hugmesh-admin-bff-api"), SUPER))
                .expectErrorSatisfies(e -> {
                    assertThat(code(e)).isEqualTo(409);
                    assertThat(e.getMessage()).contains("restarted but not stopped");
                }).verify();
    }

    @Test
    void a_bad_token_or_a_broken_agent_is_a_plain_503() throws Exception {
        status.set(401);
        StepVerifier.create(controller(token("t")).units())
                .expectErrorSatisfies(e -> assertThat(code(e)).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE.value())).verify();
        status.set(502);
        StepVerifier.create(controller(token("t")).units())
                .expectErrorSatisfies(e -> assertThat(code(e)).isEqualTo(503)).verify();
    }

    @Test
    void no_token_file_yet_is_a_503_and_nothing_is_sent() {
        StepVerifier.create(controller(dir.resolve("missing")).units())
                .expectErrorSatisfies(e -> assertThat(code(e)).isEqualTo(503)).verify();
        assertThat(seen).isEmpty();
    }

    @Test
    void reading_is_admin_and_acting_is_superadmin_only() throws Exception {
        Method list = ComposeControlController.class.getMethod("units");
        assertThat(list.isAnnotationPresent(GetMapping.class)).isTrue();
        assertThat(list.getAnnotation(PreAuthorize.class).value()).isEqualTo("hasAnyRole('ADMIN','SUPERADMIN')");
        Method act = ComposeControlController.class.getMethod("act", String.class, String.class,
                ComposeActRequest.class, org.springframework.security.core.Authentication.class);
        assertThat(act.isAnnotationPresent(PostMapping.class)).isTrue();
        assertThat(act.getAnnotation(PreAuthorize.class).value()).isEqualTo("hasRole('SUPERADMIN')");
    }
}

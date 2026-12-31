package net.hugmesh.adminbff.discord;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

class DiscordRoomPeopleInternalControllerTest {

    final AtomicReference<URI> asked = new AtomicReference<>();

    private DiscordRoomPeopleInternalController answering(int status, String body, String baseUrl) {
        WebClient.Builder http = WebClient.builder().exchangeFunction(r -> {
            asked.set(r.url());
            return Mono.just(ClientResponse.create(HttpStatus.valueOf(status))
                    .header("Content-Type", "application/json").body(body).build());
        });
        return new DiscordRoomPeopleInternalController(new DiscordBridgeClient(http, baseUrl, "secret"));
    }

    @Test
    void passesOnWhatTheBridgeSaysAndEscapesTheRoom() {
        var r = answering(200, "{\"channel\":\"art\",\"people\":[{\"id\":\"8\"}]}", "http://bridge").people("!a&b=c:hs").block();
        assertThat(r.getBody()).containsEntry("channel", "art").containsKey("people");
        assertThat((List<?>) r.getBody().get("people")).hasSize(1);
        assertThat(asked.get().getRawQuery()).isEqualTo("room=%21a%26b%3Dc%3Ahs");
    }

    @Test
    void aRoomWithoutAChannelOrAMeshWithoutABridgeIsNotFound() {
        assertThat(answering(404, "{}", "http://bridge").people("!a:hs").block().getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(answering(200, "{}", "").people("!a:hs").block().getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    void aBridgeThatFailsIsAnErrorNotAnEmptyList() {
        assertThatThrownBy(() -> answering(403, "{}", "http://bridge").people("!a:hs").block()).isInstanceOf(ApiException.class);
    }
}

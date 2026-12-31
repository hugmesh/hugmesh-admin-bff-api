package net.hugmesh.adminbff.discord;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import net.hugmesh.commons.web.ApiException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

/**
 * The Discord bridge's admin API (hugmesh-discord-bridge): the servers its bot is in, whether a person is a member
 * of one, and posting a message as the bot. A blank address or token means this mesh has no bridge.
 */
@Component
public class DiscordBridgeClient {

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final ParameterizedTypeReference<Map<String, Object>> JSON = new ParameterizedTypeReference<>() { };

    public record Channel(String id, String name) { }

    public record Server(String id, String name, List<Channel> channels) {
        public Server {
            channels = List.copyOf(channels);
        }
    }

    /** {@code inviteUrl} is Discord's own page for adding the bot to a server; null until the bot has signed in. */
    public record Servers(List<Server> servers, String inviteUrl) {
        public Servers {
            servers = List.copyOf(servers);
        }
    }

    private final WebClient http;

    @Autowired
    public DiscordBridgeClient(WebClient.Builder builder,
                               @Value("${discord-bridge.base-url:}") String baseUrl,
                               @Value("${discord-bridge.admin-token:}") String adminToken) {
        this.http = baseUrl.isBlank() || adminToken.isBlank() ? null
                : builder.clone().codecs(c -> c.defaultCodecs().maxInMemorySize(4 * 1024 * 1024)).baseUrl(baseUrl).defaultHeader("Authorization", "Bearer " + adminToken).build();
    }

    public boolean configured() {
        return http != null;
    }

    public Mono<Servers> servers() {
        return http.get().uri("/admin/v1/servers").retrieve().bodyToMono(JSON).timeout(TIMEOUT).map(body -> {
            List<Server> out = new ArrayList<>();
            for (Map<?, ?> s : maps(body.get("servers"))) {
                out.add(new Server(text(s.get("id")), text(s.get("name")), maps(s.get("channels")).stream()
                        .map(c -> new Channel(text(c.get("id")), text(c.get("name")))).toList()));
            }
            return new Servers(out, body.get("invite_url") == null ? null : text(body.get("invite_url")));
        });
    }

    /** True only when the bridge says so; an error stays an error, so the caller decides what "unknown" means. */
    public Mono<Boolean> isMember(String serverId, String userId) {
        return http.get().uri("/admin/v1/servers/{s}/members/{u}", serverId, userId)
                .retrieve().bodyToMono(JSON).timeout(TIMEOUT)
                .map(body -> Boolean.TRUE.equals(body.get("member"))).defaultIfEmpty(false);
    }

    /**
     * Who on Discord can read the channel behind a Matrix room, as the bridge tells it. Empty when this mesh has no
     * bridge or the room is not connected to a channel.
     */
    public Mono<Map<String, Object>> roomPeople(String roomId) {
        if (!configured()) {
            return Mono.empty();
        }
        return http.get().uri(b -> b.path("/admin/v1/people").queryParam("room", "{room}").build(roomId))
                .exchangeToMono(r -> r.statusCode().is2xxSuccessful() ? r.bodyToMono(JSON)
                        : r.releaseBody().then(r.statusCode().value() == 404 ? Mono.empty()
                                : Mono.error(new ApiException(HttpStatus.BAD_GATEWAY, "the Discord bridge did not answer"))))
                .timeout(TIMEOUT);
    }

    /** One Discord account's public side. */
    public record Person(String id, String name, String username, String picture) { }

    /** The people of a server the bot is in, bots left out. */
    public Mono<List<Person>> people(String serverId) {
        return ask(http.get().uri("/admin/v1/servers/{s}/manage", serverId))
                .map(body -> maps(body.get("people")).stream().map(DiscordBridgeClient::person).toList());
    }

    /** Anybody by their Discord id, on a shared server or not. */
    public Mono<Person> person(String userId) {
        return ask(http.get().uri("/admin/v1/users/{u}", userId)).map(DiscordBridgeClient::person);
    }

    /** One personal message to one person. A 4xx error means it was not delivered; any other error says nothing. */
    public Mono<Void> write(String userId, String message) {
        return ask(http.post().uri("/admin/v1/users/{u}/message", userId).contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("text", message))).then();
    }

    private static Mono<Map<String, Object>> ask(WebClient.RequestHeadersSpec<?> call) {
        return call.exchangeToMono(r -> r.statusCode().is2xxSuccessful() ? r.bodyToMono(JSON)
                        : r.bodyToMono(JSON).onErrorReturn(Map.of()).defaultIfEmpty(Map.of()).flatMap(body -> {
                            int code = r.statusCode().value();
                            return Mono.<Map<String, Object>>error(new ApiException(code == 404 ? HttpStatus.NOT_FOUND
                                    : code == 422 || code == 400 ? HttpStatus.UNPROCESSABLE_CONTENT : HttpStatus.BAD_GATEWAY,
                                    text(body.getOrDefault("error", "the Discord bridge did not answer"))));
                        }))
                .timeout(TIMEOUT)
                .onErrorMap(e -> !(e instanceof ApiException),
                        e -> new ApiException(HttpStatus.BAD_GATEWAY, "the Discord bridge did not answer"));
    }

    private static Person person(Map<?, ?> p) {
        return new Person(text(p.get("id")), text(p.get("name")), text(p.get("username")), text(p.get("avatar")));
    }

    /** Post one message as the bot. The bridge's own reason is passed on when it refuses. */
    public Mono<Void> post(String channelId, String message) {
        return http.post().uri("/admin/v1/messages").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Map.of("discord_channel_id", channelId, "text", message))
                .exchangeToMono(r -> r.statusCode().is2xxSuccessful() ? r.releaseBody()
                        : r.bodyToMono(JSON).defaultIfEmpty(Map.of()).flatMap(body -> Mono.<Void>error(
                                new ApiException(r.statusCode().value() == 422
                                        ? HttpStatus.UNPROCESSABLE_CONTENT : HttpStatus.BAD_GATEWAY,
                                        text(body.getOrDefault("error", "the Discord bridge refused the message"))))))
                .timeout(TIMEOUT);
    }

    private static List<Map<?, ?>> maps(Object raw) {
        List<Map<?, ?>> out = new ArrayList<>();
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) {
                    out.add(m);
                }
            }
        }
        return out;
    }

    private static String text(Object o) {
        return o == null ? "" : o.toString();
    }
}

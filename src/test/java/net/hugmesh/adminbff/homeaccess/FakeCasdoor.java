package net.hugmesh.adminbff.homeaccess;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.client.reactive.MockClientHttpRequest;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeStrategies;
import org.springframework.web.reactive.function.client.WebClient;

import com.fasterxml.jackson.databind.ObjectMapper;
import reactor.core.publisher.Mono;

/** Casdoor 3.80.0 as far as the room screen uses it, answering the shapes the real one was seen to give. */
class FakeCasdoor {

    private static final ObjectMapper JSON = new ObjectMapper();

    final Map<String, Map<String, Object>> users = new LinkedHashMap<>();
    final Set<String> groups = new LinkedHashSet<>();
    final Map<String, List<String>> roles = new LinkedHashMap<>();
    final List<String> writes = new ArrayList<>();
    /** Runs just before a user update is stored, to play another writer. */
    Runnable beforeUserWrite = () -> { };
    /** Runs just before a group is deleted, to play another writer. */
    Runnable beforeGroupDelete = () -> { };
    boolean loseUserWrites;
    boolean refuseGroupDeletes;
    boolean refuseAll;

    FakeCasdoor user(String name, String... userGroups) {
        Map<String, Object> u = new LinkedHashMap<>();
        u.put("owner", "hugmesh");
        u.put("name", name);
        u.put("id", "id-" + name);
        u.put("displayName", name.toUpperCase(java.util.Locale.ROOT));
        u.put("isForbidden", false);
        u.put("groups", new ArrayList<>(List.of(userGroups)));
        users.put(name, u);
        return this;
    }

    @SuppressWarnings("unchecked")
    List<String> groupsOf(String name) {
        return (List<String>) users.get(name).get("groups");
    }

    HomeCasdoorClient client() {
        return new HomeCasdoorClient(WebClient.builder().baseUrl("http://casdoor.test").exchangeFunction(this::answer)
                .build(), "hugmesh");
    }

    private Mono<ClientResponse> answer(ClientRequest request) {
        if (refuseAll) {
            return reply(Map.of("status", "error", "msg", "Please login first"));
        }
        Map<String, String> q = query(request.url());
        String path = request.url().getPath();
        if (request.method() == HttpMethod.POST) {
            return body(request).flatMap(b -> write(path, q, b));
        }
        return switch (path) {
            case "/api/get-user" -> data(q.containsKey("userId") ? byId(q.get("userId")) : users.get(bare(q.get("id"))));
            case "/api/get-users" -> data(users.values().stream()
                    .filter(u -> ((List<?>) u.get("groups")).contains("hugmesh/" + q.get("groupName"))).toList());
            case "/api/get-group" -> data(groups.contains(bare(q.get("id"))) ? Map.of("name", bare(q.get("id"))) : null);
            case "/api/get-roles" -> data(roles.entrySet().stream()
                    .map(e -> Map.of("name", e.getKey(), "users", e.getValue())).toList());
            default -> throw new IllegalStateException("unexpected GET " + path);
        };
    }

    private Mono<ClientResponse> write(String path, Map<String, String> q, Map<String, Object> body) {
        writes.add(path + "?" + q);
        if (path.equals("/api/add-group")) {
            return groups.add((String) body.get("name")) ? data("Affected")
                    : reply(Map.of("status", "error", "msg", "UNIQUE constraint failed"));
        }
        if (path.equals("/api/delete-group")) {
            beforeGroupDelete.run();
            String id = body.get("owner") + "/" + body.get("name");
            if (refuseGroupDeletes || users.values().stream().anyMatch(u -> ((List<?>) u.get("groups")).contains(id))) {
                return reply(Map.of("status", "error", "msg", "group has users"));
            }
            return data(groups.remove((String) body.get("name")) ? "Affected" : "Unaffected");
        }
        if (!path.equals("/api/update-user") || !"groups".equals(q.get("columns"))) {
            throw new IllegalStateException("only the groups column may be written, got " + path + q);
        }
        beforeUserWrite.run();
        if (!loseUserWrites) {
            users.get(bare(q.get("id"))).put("groups", body.get("groups"));
        }
        return data("Affected");
    }

    private Map<String, Object> byId(String id) {
        return users.values().stream().filter(u -> id.equals(u.get("id"))).findFirst().orElse(null);
    }

    private static Mono<ClientResponse> data(Object data) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "ok");
        body.put("data", data);
        return reply(body);
    }

    private static Mono<ClientResponse> reply(Map<String, Object> body) {
        try {
            return Mono.just(ClientResponse.create(HttpStatus.OK)
                    .header("Content-Type", MediaType.APPLICATION_JSON_VALUE).body(JSON.writeValueAsString(body)).build());
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Mono<Map<String, Object>> body(ClientRequest request) {
        MockClientHttpRequest out = new MockClientHttpRequest(request.method(), request.url());
        return request.writeTo(out, ExchangeStrategies.withDefaults()).then(Mono.defer(out::getBodyAsString))
                .map(s -> {
                    try {
                        return (Map<String, Object>) JSON.readValue(s, Map.class);
                    } catch (java.io.IOException e) {
                        throw new IllegalStateException(e);
                    }
                });
    }

    private static Map<String, String> query(URI uri) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String pair : uri.getRawQuery() == null ? new String[0] : uri.getRawQuery().split("&")) {
            String[] kv = pair.split("=", 2);
            out.put(kv[0], URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        return out;
    }

    private static String bare(String id) {
        return id.substring(id.indexOf('/') + 1);
    }
}

package net.hugmesh.adminbff.wikioffline;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * admin-bff's leg to wiki-bff's offline wiki controls ({@code /bff/wiki/admin/offline/**},
 * hugmesh-generator#1607). It re-presents the admin's own JWT, so wiki-bff derives the role
 * and the brand from the verified token itself, and relays wiki-bff's answer: the status JSON
 * on success, and wiki-bff's own 400 / 403 / 409 with its message, so the console can show
 * why a request was refused.
 *
 * <p>Bodies cross as JSON text, parsed here with Jackson 2: the WebFlux codecs are Jackson 3,
 * which this service's other JSON code does not use.
 *
 * <p>Two answers are this service's own. When the leg is off ({@code app.wiki-offline.enabled}
 * false), or wiki-bff's host name does not resolve (the optional wiki is not deployed on this
 * mesh), every call is a 404 with {@code code: wiki_not_installed},
 * which the console reads as "no wiki on this mesh" and hides the page. When wiki-bff cannot
 * be reached or answers 5xx, the call is a 503 with {@code code: wiki_unreachable}.
 */
public class WikiOfflineClient {

    private static final Logger log = LoggerFactory.getLogger(WikiOfflineClient.class);

    /** wiki-bff's controls prefix. */
    static final String BASE_PATH = "/bff/wiki/admin/offline";

    /** wiki-bff answers relayed as they are; anything else is this service's 503. */
    private static final Set<Integer> RELAYED = Set.of(400, 401, 403, 404, 409);

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() { };

    private final WebClient http;
    private final boolean enabled;
    private final Duration timeout;

    public WikiOfflineClient(WebClient http, boolean enabled, Duration timeout) {
        this.http = http;
        this.enabled = enabled;
        this.timeout = timeout;
    }

    public boolean isEnabled() {
        return enabled;
    }

    /**
     * One call to wiki-bff.
     *
     * @param method HTTP method
     * @param path   path under {@link #BASE_PATH}, starting with "/" or empty
     * @param query  the {@code targetDomain} query value, or null
     * @param body   a JSON body, or null
     * @param jwt    the admin's token
     * @return wiki-bff's status and JSON body, or this service's own refusal
     */
    public Mono<ResponseEntity<Map<String, Object>>> call(HttpMethod method, String path, String query,
                                                          Map<String, Object> body, String jwt) {
        if (!enabled) {
            return Mono.just(notInstalled());
        }
        WebClient.RequestBodySpec req = http.method(method)
                .uri(u -> {
                    u.path(BASE_PATH + path);
                    if (query != null && !query.isBlank()) {
                        u.queryParam("targetDomain", "{targetDomain}");
                        return u.build(query);
                    }
                    return u.build();
                })
                .headers(h -> {
                    if (jwt != null && !jwt.isBlank()) {
                        h.set(HttpHeaders.AUTHORIZATION, "Bearer " + jwt);
                    }
                    h.setAccept(List.of(MediaType.APPLICATION_JSON));
                });
        WebClient.RequestHeadersSpec<?> send;
        try {
            send = body == null ? req : req.contentType(MediaType.APPLICATION_JSON).bodyValue(JSON.writeValueAsString(body));
        } catch (JsonProcessingException e) {
            return Mono.just(error(HttpStatus.BAD_REQUEST, "bad_body", "The request body is not JSON."));
        }
        return send.retrieve().toEntity(String.class)
                .timeout(timeout)
                .map(e -> ResponseEntity.status(e.getStatusCode()).body(parse(e.getBody())))
                .onErrorResume(WebClientResponseException.class, e -> {
                    if (RELAYED.contains(e.getStatusCode().value())) {
                        return Mono.just(ResponseEntity.status(e.getStatusCode()).body(relayedBody(e)));
                    }
                    log.warn("[wiki-offline] {} {} answered {}", method, path, e.getStatusCode().value());
                    return Mono.just(unreachable());
                })
                .onErrorResume(e -> !(e instanceof WebClientResponseException), e -> {
                    if (unknownHost(e)) {
                        // wiki-bff's Service name does not resolve: the wiki slug is not deployed.
                        return Mono.just(notInstalled());
                    }
                    log.warn("[wiki-offline] {} {} failed: {}", method, path, e.toString());
                    return Mono.just(unreachable());
                });
    }

    /** wiki-bff's JSON object; anything else (empty, not an object) reads as an empty object. */
    static Map<String, Object> parse(String text) {
        if (text == null || text.isBlank()) {
            return new LinkedHashMap<>();
        }
        try {
            return JSON.readValue(text, MAP);
        } catch (JsonProcessingException | RuntimeException e) {
            return new LinkedHashMap<>();
        }
    }

    private static Map<String, Object> relayedBody(WebClientResponseException e) {
        Map<String, Object> m = parse(e.getResponseBodyAsString());
        if (m.isEmpty()) {
            m.put("error", "The wiki service refused the request.");
        }
        return m;
    }

    /** Whether the failure is wiki-bff's host name not resolving (no wiki on this mesh). */
    static boolean unknownHost(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof java.net.UnknownHostException) {
                return true;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return false;
    }

    private static ResponseEntity<Map<String, Object>> notInstalled() {
        return error(HttpStatus.NOT_FOUND, "wiki_not_installed", "The wiki is not installed on this mesh.");
    }

    private static ResponseEntity<Map<String, Object>> unreachable() {
        return error(HttpStatus.SERVICE_UNAVAILABLE, "wiki_unreachable",
                "The wiki service could not be reached. Try again in a minute.");
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String code, String message) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("code", code);
        o.put("error", message);
        return ResponseEntity.status(status).body(o);
    }
}

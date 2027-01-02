package net.hugmesh.adminbff.control;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import net.hugmesh.adminbff.control.ComposeControlModels.ComposeActResult;
import net.hugmesh.adminbff.control.ComposeControlModels.ComposeUnit;
import net.hugmesh.adminbff.control.ComposeControlModels.ComposeUnits;
import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

/**
 * The Docker lane's control agent, seen from admin-bff (hugmesh-generator#1626). The agent is the
 * only container with the Docker socket; this tier only calls its two routes, with the bearer
 * token the agent mints into a file admin-bff mounts read-only. The token is read at every call,
 * so a restarted agent (which mints a new one) is picked up without restarting admin-bff.
 *
 * <p>Errors: the agent's own refusals (400 bad input, 404 no such service, 409 not allowed for this
 * service) pass through with the agent's plain sentence; anything else (no agent, no token, a bad
 * token, Docker down) is a 503 that names no internals.
 */
public class ComposeAgentClient {

    private static final Logger log = LoggerFactory.getLogger(ComposeAgentClient.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(90);

    /** What the agent sends for a listing (no {@code unavailable}: that is this tier's word). */
    @JsonIgnoreProperties(ignoreUnknown = true)
    record AgentUnits(String project, List<ComposeUnit> units) {
        AgentUnits {
            units = units == null ? List.of() : List.copyOf(units);
        }
    }

    private final WebClient http;
    private final Path tokenFile;

    public ComposeAgentClient(String baseUrl, String tokenFile) {
        this(WebClient.builder().baseUrl(baseUrl).build(), Path.of(tokenFile));
    }

    /** Test seam. */
    ComposeAgentClient(WebClient http, Path tokenFile) {
        this.http = http;
        this.tokenFile = tokenFile;
    }

    public Mono<ComposeUnits> units() {
        return Mono.fromCallable(this::token)
                .flatMap(t -> http.get().uri("/v1/units").header("Authorization", "Bearer " + t)
                        .exchangeToMono(r -> read(r, AgentUnits.class)))
                .map(a -> new ComposeUnits(a.project(), a.units(), false))
                .timeout(TIMEOUT)
                .onErrorMap(ComposeAgentClient::unreachable);
    }

    public Mono<ComposeActResult> act(String service, String verb) {
        return Mono.fromCallable(this::token)
                .flatMap(t -> http.post().uri("/v1/units/{service}/{verb}", service, verb)
                        .header("Authorization", "Bearer " + t)
                        .exchangeToMono(r -> read(r, ComposeActResult.class)))
                .timeout(TIMEOUT)
                .onErrorMap(ComposeAgentClient::unreachable);
    }

    private String token() throws IOException {
        String t = Files.readString(tokenFile, StandardCharsets.US_ASCII).trim();
        if (t.isEmpty()) {
            throw new IOException("empty token file");
        }
        return t;
    }

    private static <T> Mono<T> read(ClientResponse r, Class<T> type) {
        HttpStatusCode code = r.statusCode();
        if (code.is2xxSuccessful()) {
            return r.bodyToMono(type);
        }
        if (code.value() == 400 || code.value() == 404 || code.value() == 409) {
            return r.bodyToMono(Map.class).defaultIfEmpty(Map.of())
                    .flatMap(b -> Mono.error(new ApiException(HttpStatus.valueOf(code.value()), message(b))));
        }
        return r.releaseBody().then(Mono.error(new IllegalStateException("agent answered " + code.value())));
    }

    private static String message(Map<?, ?> body) {
        Object m = body.get("error");
        String s = m == null ? "" : m.toString();
        // The agent's sentences are short and plain; keep whatever it sends to one short line.
        s = s.replaceAll("[\\r\\n\\t]", " ").trim();
        return s.isEmpty() ? "the control agent refused the request" : s.substring(0, Math.min(s.length(), 160));
    }

    private static Throwable unreachable(Throwable e) {
        if (e instanceof ApiException) {
            return e;
        }
        log.warn("[compose-control] agent call failed: {}", e.getClass().getSimpleName());
        return ApiException.serviceUnavailable("The Docker lane's control agent is not reachable");
    }
}

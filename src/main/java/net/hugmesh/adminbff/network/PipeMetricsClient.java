package net.hugmesh.adminbff.network;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The metrics query endpoint behind the Network page's Service pipes view
 * (hugmesh-generator#1575, phase 3): a Prometheus-compatible HTTP query API
 * ({@code GET <base>/api/v1/query}), read by this BFF and never exposed to the browser.
 *
 * <h3>Dark by default</h3>
 * {@code network.pipes.query-url} is blank unless a deployment sets it, and then the view
 * says "not connected" with the reason. The mesh has no Prometheus today; the observability
 * stack (Uptrace) is an optional heavy-tier app, and whether and where it serves this API is a
 * live check. {@code network.pipes.header-name} / {@code header-value} add one header to every
 * query, for an endpoint that wants a token.
 *
 * <h3>What it asks</h3>
 * Spring's {@code http_server_requests_seconds} series, by the configured app label, for the
 * configured services ({@code network.pipes.services}): requests per second, the 5xx share and
 * the mean time to answer, over the page's window. Service names are checked against
 * {@link #APP}, so nothing from a request ever reaches a query.
 */
@Component
public class PipeMetricsClient {

    static final Pattern APP = Pattern.compile("^[a-z0-9][a-z0-9-]{0,62}$");
    static final Pattern LABEL = Pattern.compile("^[a-zA-Z_][a-zA-Z0-9_]{0,62}$");
    static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final ParameterizedTypeReference<Map<String, Object>> JSON = new ParameterizedTypeReference<>() { };

    /** The core services the gateway sends requests to, with their names in words. */
    static final Map<String, String> DEFAULT_SERVICES = defaults();

    private static Map<String, String> defaults() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("hugmesh-user-bff-api", "Member service");
        m.put("hugmesh-admin-bff-api", "Admin service");
        m.put("hugmesh-federation-api", "Federation service");
        m.put("hugmesh-mesh-bff-api", "Mesh service");
        m.put("hugmesh-forum-bff-api", "Forum service");
        m.put("hugmesh-wiki-bff-api", "Wiki service");
        m.put("hugmesh-tube-bff-api", "Video service");
        m.put("hugmesh-mod-bff-api", "Moderation service");
        return m;
    }

    /** What the endpoint said for one service over a window; each {@code null} when it had no series. */
    public record Rates(Double requestsPerSec, Double errorsPerSec, Double meanLatencySec) {
    }

    private final WebClient http;
    private final List<String> services;
    private final String appLabel;

    @Autowired
    public PipeMetricsClient(WebClient.Builder builder,
                             @Value("${network.pipes.query-url:}") String queryUrl,
                             @Value("${network.pipes.header-name:}") String headerName,
                             @Value("${network.pipes.header-value:}") String headerValue,
                             @Value("${network.pipes.services:}") List<String> services,
                             @Value("${network.pipes.app-label:app}") String appLabel) {
        if (queryUrl == null || queryUrl.isBlank()) {
            this.http = null;
        } else {
            WebClient.Builder b = builder.clone().baseUrl(queryUrl.replaceAll("/+$", ""));
            if (headerName != null && !headerName.isBlank() && headerValue != null && !headerValue.isBlank()) {
                b = b.defaultHeader(headerName, headerValue);
            }
            this.http = b.build();
        }
        List<String> chosen = new ArrayList<>();
        for (String s : services == null ? List.<String>of() : services) {
            String t = s == null ? "" : s.trim();
            if (APP.matcher(t).matches() && !chosen.contains(t)) {
                chosen.add(t);
            }
        }
        this.services = chosen.isEmpty() ? List.copyOf(DEFAULT_SERVICES.keySet()) : List.copyOf(chosen);
        this.appLabel = appLabel != null && LABEL.matcher(appLabel).matches() ? appLabel : "app";
    }

    public boolean configured() {
        return http != null;
    }

    /** The services shown as pipes, in order. */
    public List<String> services() {
        return services;
    }

    /** The name of a service in words; its app label when it is not one of the defaults. */
    public static String nameOf(String app) {
        return DEFAULT_SERVICES.getOrDefault(app, app);
    }

    /** Each service's rates over {@code window}; a service with no series is absent. */
    public Mono<Map<String, Rates>> rates(NetworkWindow window) {
        if (http == null || services.isEmpty()) {
            return Mono.just(Map.of());
        }
        String sel = appLabel + "=~\"" + String.join("|", services) + "\"";
        String w = "[" + window.key() + "]";
        String by = "sum by (" + appLabel + ") ";
        Mono<Map<String, Double>> req = query(by + "(rate(http_server_requests_seconds_count{" + sel + "}" + w + "))");
        Mono<Map<String, Double>> err = query(by + "(rate(http_server_requests_seconds_count{" + sel
                + ",status=~\"5..\"}" + w + "))");
        Mono<Map<String, Double>> sum = query(by + "(rate(http_server_requests_seconds_sum{" + sel + "}" + w + "))");
        return Mono.zip(req, err, sum).map(t -> combine(services, t.getT1(), t.getT2(), t.getT3()));
    }

    /** Per service: requests, 5xx (0 when there were requests but no 5xx series) and mean seconds. */
    static Map<String, Rates> combine(List<String> services, Map<String, Double> requests,
                                      Map<String, Double> errors, Map<String, Double> seconds) {
        Map<String, Rates> out = new LinkedHashMap<>();
        for (String app : services) {
            Double r = requests.get(app);
            if (r == null) {
                continue;
            }
            Double e = errors.getOrDefault(app, r > 0 ? 0.0 : null);
            Double s = seconds.get(app);
            out.put(app, new Rates(r, e, s == null || r <= 0 ? null : s / r));
        }
        return out;
    }

    /** One instant query: {@code label value -> number}; a series that is not a number is skipped. */
    Mono<Map<String, Double>> query(String promql) {
        return http.get().uri(u -> u.path("/api/v1/query").queryParam("query", "{q}").build(promql))
                .retrieve().bodyToMono(JSON).timeout(TIMEOUT)
                .map(body -> parse(body, appLabel));
    }

    static Map<String, Double> parse(Map<String, Object> body, String label) {
        Map<String, Double> out = new LinkedHashMap<>();
        if (!"success".equals(body.get("status")) || !(body.get("data") instanceof Map<?, ?> data)
                || !(data.get("result") instanceof List<?> result)) {
            throw new IllegalStateException("the metrics query endpoint did not answer with a result");
        }
        for (Object o : result) {
            if (!(o instanceof Map<?, ?> series) || !(series.get("metric") instanceof Map<?, ?> metric)
                    || !(series.get("value") instanceof List<?> value) || value.size() != 2) {
                continue;
            }
            Object app = metric.get(label);
            if (app == null) {
                continue;
            }
            try {
                double v = Double.parseDouble(String.valueOf(value.get(1)));
                if (!Double.isNaN(v) && !Double.isInfinite(v)) {
                    out.put(app.toString(), v);
                }
            } catch (NumberFormatException e) {
                // "NaN"-like text or junk: no figure, never a made-up zero
            }
        }
        return out;
    }
}

package net.hugmesh.adminbff.federationpolicy;

import com.fasterxml.jackson.databind.JsonNode;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Akkoma federation policy through its admin API: MRF {@code :mrf_simple} lists
 * ({@code /api/v1/pleroma/admin/config}, which needs {@code config_db}), relays
 * ({@code /api/v1/pleroma/admin/relay}) and the public peer list.
 *
 * <p>{@code :mrf_simple} is stored as ONE keyword list, and the config endpoint replaces the whole
 * value. So every write reads the current list, changes only the one sub-list, and sends all the
 * other sub-lists back.
 *
 * <p>Every entry is written as {@code {"tuple":[host,reason]}}. Akkoma 3.20 crashes in
 * {@code SimplePolicy} on a bare host string (every {@code verify_credentials} call then answers
 * HTTP 500 until the list is fixed), so a bare entry already in the list, from an older admin-bff
 * or a hand edit, is upgraded to a tuple with {@link #DEFAULT_REASON} on the next write. Reads
 * still accept both shapes.
 *
 * <p>The rules only act while {@code Pleroma.Web.ActivityPub.MRF.SimplePolicy} is among the active
 * MRF policies; {@link #enforcing()} reports that so the console never shows a dead rule as live.
 */
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "The WebClient is an injected, thread-safe collaborator this class never mutates; a defensive copy is meaningless.")
public class AkkomaFederationAdapter implements FederationAdapter {

    private static final Logger log = LoggerFactory.getLogger(AkkomaFederationAdapter.class);
    static final String SIMPLE_POLICY = "Pleroma.Web.ActivityPub.MRF.SimplePolicy";
    /** Reason written when the admin gave none (Akkoma may show it publicly, so it says nothing more). */
    static final String DEFAULT_REASON = "No reason given";
    private static final Duration TIMEOUT = Duration.ofSeconds(15);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final WebClient web;
    private final boolean configured;

    public AkkomaFederationAdapter(WebClient web, boolean configured) {
        this.web = web;
        this.configured = configured;
    }

    @Override public FedService service() { return FedService.AKKOMA; }

    @Override public boolean configured() { return configured; }

    @Override
    public Mono<List<String>> peers() {
        return web.get().uri("/api/v1/instance/peers").retrieve().bodyToMono(String.class).map(AkkomaFederationAdapter::parse)
                .timeout(TIMEOUT)
                .map(n -> {
                    List<String> out = new ArrayList<>();
                    if (n != null && n.isArray()) {
                        n.forEach(x -> out.add(x.asText()));
                    }
                    return out;
                })
                .onErrorResume(e -> Mono.just(List.of()));
    }

    /** Parse a response body ourselves: no dependence on which Jackson codec the client has. */
    static JsonNode parse(String body) {
        try {
            return JSON.readTree(body == null || body.isBlank() ? "{}" : body);
        } catch (Exception e) {
            throw new IllegalStateException("unreadable response from Akkoma", e);
        }
    }

    /** The {@code configs} entry for (group, key), or null. */
    private static JsonNode find(JsonNode root, String group, String key) {
        if (root == null || !root.path("configs").isArray()) {
            return null;
        }
        for (JsonNode c : root.get("configs")) {
            if (group.equals(c.path("group").asText()) && key.equals(c.path("key").asText())) {
                return c;
            }
        }
        return null;
    }

    private Mono<JsonNode> config() {
        return web.get().uri("/api/v1/pleroma/admin/config").retrieve().bodyToMono(String.class).map(AkkomaFederationAdapter::parse).timeout(TIMEOUT);
    }

    /** Host of a list entry, whatever shape it has. */
    static String hostOf(JsonNode entry) {
        if (entry.isTextual()) {
            return entry.asText();
        }
        JsonNode t = entry.path("tuple");
        if (t.isArray() && t.size() > 0) {
            return t.get(0).asText();
        }
        return entry.asText();
    }

    /** Sub-list name in :mrf_simple, e.g. ":reject" -> reject. */
    private static String subKey(JsonNode tuple) {
        return tuple.path("tuple").path(0).asText().replaceFirst("^:", "");
    }

    @Override
    public Mono<List<Live>> live() {
        return config().map(AkkomaFederationAdapter::liveFrom);
    }

    @Override
    public Mono<Boolean> enforcing() {
        return config().map(AkkomaFederationAdapter::enforcingFrom).onErrorReturn(false);
    }

    @Override
    public Mono<Outcome> apply(String kind, String domain, boolean add) {
        return apply(kind, domain, null, add);
    }

    @Override
    public Mono<Outcome> apply(String kind, String domain, String reason, boolean add) {
        if (!configured) {
            return Mono.just(Outcome.failed("no Akkoma admin credential is configured for admin-bff"));
        }
        return config().flatMap(root -> applyTo(root, kind, domain, reason, add)).onErrorResume(e -> {
            log.warn("[federation] akkoma {} {} {} failed: {}", add ? "add" : "remove", kind, domain, e.toString());
            return Mono.just(Outcome.failed(brief(e)));
        });
    }

    private static List<Live> liveFrom(JsonNode root) {
            List<Live> out = new ArrayList<>();
            JsonNode simple = find(root, ":pleroma", ":mrf_simple");
            if (simple != null && simple.path("value").isArray()) {
                for (JsonNode tuple : simple.get("value")) {
                    String kind = subKey(tuple);
                    JsonNode list = tuple.path("tuple").path(1);
                    if (list.isArray()) {
                        list.forEach(e -> out.add(new Live(kind, hostOf(e))));
                    }
                }
            }
            return out;
    }

    private static boolean enforcingFrom(JsonNode root) {
            JsonNode mrf = find(root, ":pleroma", ":mrf");
            if (mrf == null || !mrf.path("value").isArray()) {
                return false;
            }
            for (JsonNode tuple : mrf.get("value")) {
                if (":policies".equals(tuple.path("tuple").path(0).asText())) {
                    JsonNode v = tuple.path("tuple").path(1);
                    if (v.isTextual()) {
                        return SIMPLE_POLICY.equals(v.asText());
                    }
                    if (v.isArray()) {
                        for (JsonNode p : v) {
                            if (SIMPLE_POLICY.equals(p.asText())) {
                                return true;
                            }
                        }
                    }
                }
            }
            return false;
    }

    private Mono<Outcome> applyTo(JsonNode root, String kind, String domain, String reason, boolean add) {
            ObjectNode body = JSON.createObjectNode();
            ArrayNode configs = body.putArray("configs");
            ObjectNode c = configs.addObject();
            c.put("group", ":pleroma");
            c.put("key", ":mrf_simple");
            c.set("value", mrfSimpleWith(root, kind, domain, reason, add));
            return web.post().uri("/api/v1/pleroma/admin/config")
                    .contentType(MediaType.APPLICATION_JSON).bodyValue(body)
                    .retrieve().toBodilessEntity().timeout(TIMEOUT)
                    .thenReturn(Outcome.applied());
    }

    /**
     * The whole :mrf_simple value with (kind, domain) added or removed. Every host entry in every
     * sub-list comes back as a {@code {"tuple":[host,reason]}}; sub-lists that are not lists are
     * sent back untouched.
     */
    static ArrayNode mrfSimpleWith(JsonNode root, String kind, String domain, String reason, boolean add) {
            JsonNode simple = find(root, ":pleroma", ":mrf_simple");
            String why = reason == null || reason.isBlank() ? null : reason.trim();
            ArrayNode value = JSON.createArrayNode();
            boolean seen = false;
            if (simple != null && simple.path("value").isArray()) {
                for (JsonNode tuple : simple.get("value")) {
                    JsonNode cur = tuple.path("tuple").path(1);
                    boolean mine = subKey(tuple).equals(kind);
                    if (!mine && !cur.isArray()) {
                        value.add(tuple);
                        continue;
                    }
                    seen |= mine;
                    ArrayNode list = JSON.createArrayNode();
                    boolean present = false;
                    if (cur.isArray()) {
                        for (JsonNode e : cur) {
                            if (mine && hostOf(e).equalsIgnoreCase(domain)) {
                                present = true;
                                if (add) {
                                    list.add(why == null ? withReason(e) : hostTuple(hostOf(e), why));
                                }
                            } else {
                                list.add(withReason(e));
                            }
                        }
                    }
                    if (mine && add && !present) {
                        list.add(hostTuple(domain, why == null ? DEFAULT_REASON : why));
                    }
                    value.add(tupleOf(subKey(tuple), list));
                }
            }
            if (!seen && add) {
                value.add(tupleOf(kind, JSON.createArrayNode().add(hostTuple(domain, why == null ? DEFAULT_REASON : why))));
            }
            return value;
    }

    /** One list entry in the {@code {"tuple":[host,reason]}} shape Akkoma needs; a tuple that already has a reason is kept. */
    static JsonNode withReason(JsonNode entry) {
        JsonNode t = entry.path("tuple");
        if (t.isArray() && t.size() >= 2 && t.get(1).isTextual()) {
            return entry;
        }
        return hostTuple(hostOf(entry), DEFAULT_REASON);
    }

    private static ObjectNode hostTuple(String host, String reason) {
        ObjectNode t = JSON.createObjectNode();
        t.putArray("tuple").add(host).add(reason);
        return t;
    }

    @Override
    public Mono<Outcome> setEnforcing(boolean on) {
        if (!configured) {
            return Mono.just(Outcome.failed("no Akkoma admin credential is configured for admin-bff"));
        }
        return config().flatMap(root -> postMrf(mrfWithPolicy(root, on)).thenReturn(Outcome.applied()))
                .onErrorResume(e -> Mono.just(Outcome.failed(brief(e))));
    }

    /** The whole :mrf value with SimplePolicy added/removed in :policies; every other entry is untouched. */
    static ArrayNode mrfWithPolicy(JsonNode root, boolean on) {
        JsonNode mrf = find(root, ":pleroma", ":mrf");
        ArrayNode value = JSON.createArrayNode();
        boolean sawPolicies = false;
        if (mrf != null && mrf.path("value").isArray()) {
            for (JsonNode tuple : mrf.get("value")) {
                if (":policies".equals(tuple.path("tuple").path(0).asText())) {
                    sawPolicies = true;
                    value.add(policiesTuple(tuple.path("tuple").path(1), on));
                } else {
                    value.add(tuple);
                }
            }
        }
        if (!sawPolicies && on) {
            value.add(policiesTuple(JSON.createArrayNode(), true));
        }
        return value;
    }

    private static ObjectNode policiesTuple(JsonNode current, boolean on) {
        ArrayNode list = JSON.createArrayNode();
        boolean present = false;
        List<JsonNode> items = new ArrayList<>();
        if (current.isArray()) {
            current.forEach(items::add);
        } else if (current.isTextual()) {
            items.add(current);
        }
        for (JsonNode p : items) {
            if (SIMPLE_POLICY.equals(p.asText())) {
                present = true;
                if (on) {
                    list.add(p);
                }
            } else {
                list.add(p);
            }
        }
        if (on && !present) {
            list.add(SIMPLE_POLICY);
        }
        return tupleOf("policies", list);
    }

    private Mono<Void> postMrf(ArrayNode value) {
        ObjectNode body = JSON.createObjectNode();
        ObjectNode c = body.putArray("configs").addObject();
        c.put("group", ":pleroma");
        c.put("key", ":mrf");
        c.set("value", value);
        return web.post().uri("/api/v1/pleroma/admin/config").contentType(MediaType.APPLICATION_JSON)
                .bodyValue(body).retrieve().toBodilessEntity().timeout(TIMEOUT).then();
    }

    private static ObjectNode tupleOf(String kind, ArrayNode list) {
        ObjectNode t = JSON.createObjectNode();
        ArrayNode arr = t.putArray("tuple");
        arr.add(":" + kind);
        arr.add(list);
        return t;
    }

    @Override
    public Mono<List<String>> relays() {
        return web.get().uri("/api/v1/pleroma/admin/relay").retrieve().bodyToMono(String.class).map(AkkomaFederationAdapter::parse).timeout(TIMEOUT)
                .map(n -> {
                    List<String> out = new ArrayList<>();
                    JsonNode arr = n.path("relays");
                    if (arr.isArray()) {
                        arr.forEach(x -> out.add(x.isTextual() ? x.asText() : x.path("actor").asText(x.toString())));
                    }
                    return out;
                })
                .onErrorResume(e -> Mono.just(List.of()));
    }

    @Override
    public Mono<Outcome> relay(String url, boolean add) {
        if (!configured) {
            return Mono.just(Outcome.failed("no Akkoma admin credential is configured for admin-bff"));
        }
        ObjectNode body = JSON.createObjectNode().put("relay_url", url);
        Mono<Void> call = add
                ? web.post().uri("/api/v1/pleroma/admin/relay").contentType(MediaType.APPLICATION_JSON)
                        .bodyValue(body).retrieve().toBodilessEntity().then()
                : web.method(org.springframework.http.HttpMethod.DELETE).uri("/api/v1/pleroma/admin/relay")
                        .contentType(MediaType.APPLICATION_JSON).bodyValue(body).retrieve().toBodilessEntity().then();
        return call.timeout(TIMEOUT).thenReturn(Outcome.applied())
                .onErrorResume(e -> Mono.just(Outcome.failed(brief(e))));
    }

    private static String brief(Throwable e) {
        String m = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        return m.length() > 300 ? m.substring(0, 300) : m;
    }

    /** Never log or echo the bearer. */
    static String authHeader(String token) {
        return token == null || token.isBlank() ? null : "Bearer " + token.trim();
    }

    static void applyAuth(HttpHeaders h, String token) {
        String a = authHeader(token);
        if (a != null) {
            h.set(HttpHeaders.AUTHORIZATION, a);
        }
    }
}

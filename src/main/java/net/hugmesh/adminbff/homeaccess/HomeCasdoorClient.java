package net.hugmesh.adminbff.homeaccess;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import net.hugmesh.commons.web.ApiException;
import reactor.core.publisher.Mono;

/**
 * The few Casdoor calls behind the room screen. Checked against casbin/casdoor 3.80.0:
 * <ul>
 *   <li>who is in a group is stored on the USER ({@code user.groups}); {@code update-group} ignores
 *       its {@code users} list, so membership is written with {@code update-user} limited to
 *       {@code columns=groups}, which leaves every other field of the account alone;</li>
 *   <li>Casdoor accepts a group that does not exist, so {@link #ensureGroup} comes first;</li>
 *   <li>{@code delete-group} refuses a group that any account still carries ("group has users"),
 *       so {@link #removeIfEmpty} cannot take a group from someone added a moment before;</li>
 *   <li>a refusal is an HTTP 200 with {@code status: error}, so the body decides, not the code.</li>
 * </ul>
 *
 * <p>It signs in as admin-bff's own Casdoor application, the one other callers here already use for
 * service tokens ({@code app.casdoor.platform.*}), or as {@code casdoor.admin.*} where only that is
 * set. It does not depend on {@code casdoor.admin.enabled}: that switch opens account creation and
 * role grants, and this class can do neither. Without a credential every call answers 503.
 */
@Component
class HomeCasdoorClient {

    private static final Logger log = LoggerFactory.getLogger(HomeCasdoorClient.class);
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final int WRITE_ATTEMPTS = 3;
    private static final ParameterizedTypeReference<Map<String, Object>> JSON = new ParameterizedTypeReference<>() { };

    /** The parts of a Casdoor account this feature reads. */
    record Account(String username, String displayName, boolean disabled, List<String> groups) {
        Account {
            groups = List.copyOf(groups);
        }
    }

    private final WebClient http;
    private final String organization;

    @Autowired
    HomeCasdoorClient(
            @Value("${app.casdoor.platform.base-url:}") String platformUrl,
            @Value("${app.casdoor.platform.client-id:}") String platformId,
            @Value("${app.casdoor.platform.client-secret:}") String platformSecret,
            @Value("${casdoor.admin.base-url:}") String adminUrl,
            @Value("${casdoor.admin.client-id:}") String adminId,
            @Value("${casdoor.admin.client-secret:}") String adminSecret,
            @Value("${casdoor.admin.organization:hugmesh}") String organization) {
        this(connect(platformUrl, platformId, platformSecret, adminUrl, adminId, adminSecret), organization);
    }

    /** Test seam: a stubbed WebClient, or null for "no credential". */
    HomeCasdoorClient(WebClient http, String organization) {
        this.http = http;
        this.organization = organization;
    }

    private static WebClient connect(String platformUrl, String platformId, String platformSecret,
                                     String adminUrl, String adminId, String adminSecret) {
        boolean platform = !platformId.isBlank() && !platformSecret.isBlank();
        if (!platform && (adminId.isBlank() || adminSecret.isBlank())) {
            log.info("[home-access] no Casdoor credential: the room screen answers 503");
            return null;
        }
        String url = platform && !platformUrl.isBlank() ? platformUrl : adminUrl;
        String id = platform ? platformId : adminId;
        String secret = platform ? platformSecret : adminSecret;
        return WebClient.builder().baseUrl(url)
                .defaultHeaders(h -> h.setBasicAuth(id, secret, StandardCharsets.UTF_8))
                .build();
    }

    /** The account with this immutable id (a token's {@code sub}); empty when there is none. */
    Mono<Account> accountById(String subject) {
        return get("/api/get-user?owner={org}&userId={id}", organization, subject).mapNotNull(this::account);
    }

    /** The account with this username; empty when there is none. */
    Mono<Account> accountByName(String username) {
        return get("/api/get-user?id={id}", organization + "/" + username).mapNotNull(this::account);
    }

    /** Everyone whose account carries this group. */
    Mono<List<Account>> members(HomeGroup group) {
        // the account's own list decides, so a broader match in Casdoor adds nobody
        return get("/api/get-users?owner={org}&groupName={group}", organization, group.groupName())
                .map(body -> list(body.get("data")).stream()
                        .map(user -> account(Map.of("data", user)))
                        .filter(account -> account != null && holds(account, group))
                        .toList());
    }

    /** Usernames that are direct members of any of these roles. */
    Mono<Set<String>> roleMembers(Set<String> roles) {
        return get("/api/get-roles?owner={org}", organization).map(body -> {
            Set<String> out = new TreeSet<>();
            for (Object entry : list(body.get("data"))) {
                if (entry instanceof Map<?, ?> role && roles.contains(role.get("name"))) {
                    list(role.get("users")).forEach(u -> out.add(bareName(String.valueOf(u))));
                }
            }
            return out;
        });
    }

    /** True when the account carries this very group (not a group that covers it). */
    boolean holds(Account account, HomeGroup group) {
        return account.groups().contains(idOf(group));
    }

    /** Creates the group unless it is there. Two people adding it at once is fine. */
    Mono<Void> ensureGroup(HomeGroup group) {
        return exists(group).flatMap(there -> there ? Mono.<Void>empty()
                : post("/api/add-group", Map.of(
                        "owner", organization, "name", group.groupName(), "displayName", group.groupName(),
                        "type", "Virtual", "parentId", organization, "isTopGroup", true, "isEnabled", true))
                        .onErrorResume(ApiException.class, e -> exists(group)
                                .flatMap(now -> now ? Mono.empty() : Mono.error(e))));
    }

    /**
     * Deletes the group once no account carries it. An empty group grants nothing, but left behind
     * it would pile up in Casdoor's group list. Casdoor itself refuses to delete a group that has
     * users, so a person put in between the check and the delete keeps it.
     */
    Mono<Void> removeIfEmpty(HomeGroup group) {
        return members(group)
                .filter(List::isEmpty)
                .flatMap(nobody -> exists(group))
                .filter(Boolean::booleanValue)
                .flatMap(there -> post("/api/delete-group", Map.of("owner", organization, "name", group.groupName())));
    }

    /**
     * Puts the group on the account or takes it off, keeping every other group. Casdoor has no call
     * that adds one group, so this reads, writes and reads back; when another write got in between,
     * it starts over from what is there now.
     */
    Mono<Void> setMembership(String username, HomeGroup group, boolean member) {
        return setMembership(username, group, member, WRITE_ATTEMPTS);
    }

    private Mono<Void> setMembership(String username, HomeGroup group, boolean member, int attemptsLeft) {
        return accountByName(username)
                .filter(account -> holds(account, group) != member)
                .flatMap(account -> attemptsLeft == 0
                        ? Mono.error(ApiException.serviceUnavailable(
                                "Casdoor did not keep the change. Nothing was confirmed; try again."))
                        : writeGroups(username, withOrWithout(account.groups(), idOf(group), member))
                                .then(Mono.defer(() -> setMembership(username, group, member, attemptsLeft - 1))));
    }

    private Mono<Void> writeGroups(String username, List<String> groups) {
        return post("/api/update-user?id={id}&columns=groups",
                Map.of("owner", organization, "name", username, "groups", groups), organization + "/" + username);
    }

    private static List<String> withOrWithout(List<String> groups, String group, boolean with) {
        List<String> out = new ArrayList<>(groups);
        if (with) {
            out.add(group);
        } else {
            out.removeIf(group::equals);
        }
        return out;
    }

    private Mono<Boolean> exists(HomeGroup group) {
        return get("/api/get-group?id={id}", idOf(group)).map(body -> body.get("data") instanceof Map<?, ?>);
    }

    private Mono<Map<String, Object>> get(String uri, Object... variables) {
        return http == null ? notConnected() : answer(http.get().uri(uri, variables).retrieve().bodyToMono(JSON));
    }

    private Mono<Void> post(String uri, Object body, Object... variables) {
        return http == null ? notConnected().then()
                : answer(http.post().uri(uri, variables).bodyValue(body).retrieve().bodyToMono(JSON)).then();
    }

    private static Mono<Map<String, Object>> notConnected() {
        return Mono.error(ApiException.serviceUnavailable("Room access is not connected to Casdoor on this mesh yet."));
    }

    private static Mono<Map<String, Object>> answer(Mono<Map<String, Object>> call) {
        return call.timeout(TIMEOUT)
                .filter(body -> "ok".equals(body.get("status")))
                .switchIfEmpty(Mono.error(() -> new IllegalStateException("Casdoor refused the call")))
                .onErrorMap(e -> {
                    // the class or status only: never the credential, never Casdoor's answer
                    log.warn("[home-access] Casdoor call failed: {}", e instanceof WebClientResponseException r
                            ? "HTTP " + r.getStatusCode().value() : e.getClass().getSimpleName());
                    return ApiException.serviceUnavailable("Casdoor cannot be reached right now.");
                });
    }

    private Account account(Map<String, Object> body) {
        if (!(body.get("data") instanceof Map<?, ?> user)) {
            return null;
        }
        String name = String.valueOf(user.get("name"));
        String display = user.get("displayName") instanceof String s && !s.isBlank() ? s : name;
        boolean disabled = Boolean.TRUE.equals(user.get("isForbidden")) || Boolean.TRUE.equals(user.get("isDeleted"));
        return new Account(name, display, disabled, list(user.get("groups")).stream().map(String::valueOf).toList());
    }

    private String idOf(HomeGroup group) {
        return organization + "/" + group.groupName();
    }

    private static String bareName(String member) {
        return member.substring(member.lastIndexOf('/') + 1);
    }

    private static List<?> list(Object value) {
        return value instanceof List<?> l ? l : List.of();
    }
}

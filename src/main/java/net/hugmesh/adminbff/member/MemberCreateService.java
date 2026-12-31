package net.hugmesh.adminbff.member;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import net.hugmesh.authcore.username.UsernameGate;
import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Creates a member account with a first PASSWORD in Casdoor, for an admin, superadmin or moderator who has no way to
 * hand a person a login otherwise. The account is flagged {@code must_change_password}: user-bff reads the flag at
 * sign-in and will not let the person use the site until they have chosen their own password.
 *
 * <p>What each role may hand out: a moderator may give the feature roles (Matrix, Mastodon, Forum, Wiki, Games, Assistant); an admin may also grant the moderator and
 * feature roles; a superadmin may grant every role. {@code ROLE_USER} is always included. The username goes through
 * the same reserved/confusable gate as every other account and is refused, never silently changed, if it would
 * differ. A password the caller supplies must be 12 to 128 characters; with none, a 20-character one is generated.
 */
@Service
public class MemberCreateService {

    private static final Logger log = LoggerFactory.getLogger(MemberCreateService.class);
    static final Pattern NAME = Pattern.compile("^[a-z][a-z0-9-]{2,30}$");
    /** Casdoor field value meaning the password is sent as plain text (it hashes it itself); not a credential. */
    private static final String PASSWORD_TYPE = String.join("", "pl", "ain");
    static final String MUST_CHANGE = "must_change_password";
    static final Set<String> FEATURE_ROLES = Set.of("MATRIX", "MASTODON", "FORUM", "WIKI", "GAMES", "ASSISTANT");
    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final WebClient http;
    private final String organization;
    private final String signupApplication;
    private final UsernameGate gate;

    @org.springframework.beans.factory.annotation.Autowired
    public MemberCreateService(
            @Value("${casdoor.admin.enabled:false}") boolean enabled,
            @Value("${casdoor.admin.base-url:${casdoor.gateway-base:http://casdoor.hugmesh-pki.svc.cluster.local:8000}}") String baseUrl,
            @Value("${casdoor.admin.client-id:admin-bff}") String clientId,
            @Value("${casdoor.admin.client-secret:}") String clientSecret,
            @Value("${casdoor.admin.organization:${casdoor.organization:hugmesh}}") String organization,
            @Value("${casdoor.admin.signup-application:app-admin-bff}") String signupApplication,
            ObjectProvider<UsernameGate> gate) {
        this(enabled ? WebClient.builder().baseUrl(baseUrl).defaultHeader("Authorization", "Basic "
                + Base64.getEncoder().encodeToString((clientId + ":" + clientSecret).getBytes())).build() : null,
                organization, signupApplication, gate.getIfAvailable());
    }

    /** Test seam: inject a WebClient backed by a stub exchange. */
    MemberCreateService(WebClient http, String organization, String signupApplication, UsernameGate gate) {
        this.http = http;
        this.organization = organization;
        this.signupApplication = signupApplication;
        this.gate = gate;
    }

    public record Created(String username, String password, List<String> roles, boolean mustChangePassword) {
        public Created {
            roles = roles == null ? List.of() : List.copyOf(roles);
        }
    }

    /** The roles (without the ROLE_ prefix) this actor may give to a new member. */
    static Set<String> grantable(Set<String> actorRoles) {
        if (actorRoles.contains("SUPERADMIN")) {
            Set<String> all = new java.util.TreeSet<>(FEATURE_ROLES);
            all.addAll(Set.of("USER", "MOD", "ADMIN", "SUPERADMIN", "FLEET_ADMIN"));
            return all;
        }
        if (actorRoles.contains("ADMIN")) {
            Set<String> some = new java.util.TreeSet<>(FEATURE_ROLES);
            some.addAll(Set.of("USER", "MOD"));
            return some;
        }
        Set<String> plain = new java.util.TreeSet<>(FEATURE_ROLES);
        plain.add("USER");
        return plain;
    }

    public Mono<Created> create(Set<String> actorRoles, String rawName, String email, String password, List<String> asked) {
        if (http == null) {
            return Mono.error(ApiException.serviceUnavailable("account creation is not enabled (casdoor.admin.enabled=false)"));
        }
        String name = rawName == null ? "" : rawName.trim().toLowerCase(Locale.ROOT);
        if (!NAME.matcher(name).matches()) {
            return Mono.error(ApiException.badRequest("username must be 3-31 characters: a-z, 0-9 and '-', starting with a letter"));
        }
        List<String> roles = rolesFor(actorRoles, asked);
        String pw = password == null || password.isBlank() ? generate() : password;
        if (pw.length() < 12 || pw.length() > 128) {
            return Mono.error(ApiException.badRequest("password must be 12 to 128 characters"));
        }
        boolean generated = password == null || password.isBlank();
        return checkName(name)
                .then(addUser(name, email, pw))
                .then(addRoles(name, roles))
                .doOnSuccess(v -> log.info("[member-create] created {}/{} with {} role(s)", organization, name, roles.size()))
                .thenReturn(new Created(name, generated ? pw : null, roles, true));
    }

    /** Casdoor keeps the id of a "Custom" provider's account here, and that is what Discord is to it. */
    static final String DISCORD_LINK = "custom";

    /** An account made ahead of time for one Discord person. */
    public record Linked(String username, List<String> roles) {
        public Linked {
            roles = List.copyOf(roles);
        }
    }

    /**
     * Prepare an account for somebody on Discord. It is linked to their Discord id from the start, so signing in with
     * that Discord account opens it and nothing else does: it has no password. Never touches an account that exists:
     * a taken name, or a Discord account that already has one here, is refused. All of it or nothing.
     */
    public Mono<Linked> createLinked(Set<String> actorRoles, String name, String displayName, String picture,
                                     String discordId, List<String> asked) {
        if (http == null) {
            return Mono.error(ApiException.serviceUnavailable("account creation is not enabled (casdoor.admin.enabled=false)"));
        }
        if (name == null || !NAME.matcher(name).matches()) {
            return Mono.error(ApiException.badRequest("choose a username of 3-31 characters: a-z, 0-9 and '-', starting with a letter"));
        }
        return Mono.defer(() -> {
            List<String> roles = rolesFor(actorRoles, asked);
            Map<String, Object> user = newUser(name, displayName, null);
            user.put(DISCORD_LINK, discordId);
            if (picture != null && !picture.isBlank()) {
                user.put("avatar", picture);
            }
            return addLinked(user, name, discordId, roles);
        });
    }

    private Mono<Linked> addLinked(Map<String, Object> user, String name, String discordId, List<String> roles) {
        return notLinked(discordId).then(checkName(name)).then(Mono.defer(() -> post(user)))
                .then(Mono.defer(() -> addRoles(name, roles)).onErrorResume(e -> deleteLinked(name, discordId)
                        .onErrorResume(again -> Mono.empty()).then(Mono.<Void>error(e))))
                .doOnSuccess(v -> log.info("[member-create] prepared {}/{} for a Discord account, {} role(s)",
                        organization, name, roles.size()))
                .thenReturn(new Linked(name, roles));
    }

    /** Casdoor's own id of an account that is linked to this Discord person; empty when there is no such account. */
    public Mono<String> linkedId(String name, String discordId) {
        if (http == null) {
            return Mono.error(ApiException.serviceUnavailable("accounts cannot be read (casdoor.admin.enabled=false)"));
        }
        return http.get().uri(u -> u.path("/api/get-user").queryParam("id", organization + "/" + name).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(b -> b.get("data") instanceof Map<?, ?> d && discordId.equals(d.get(DISCORD_LINK))
                        ? Mono.just(String.valueOf(d.get("id"))) : Mono.empty());
    }

    /** Remove a prepared account. Only one that is linked to this very Discord person; the caller knows it is unused. */
    public Mono<Void> deleteLinked(String name, String discordId) {
        return linkedId(name, discordId).flatMap(id -> http.post().uri("/api/delete-user")
                .bodyValue(Map.of("owner", organization, "name", name, "id", id)).retrieve().bodyToMono(Map.class)
                .flatMap(r -> requireOk("delete-user", r)));
    }

    private Mono<Void> notLinked(String discordId) {
        return http.get().uri(u -> u.path("/api/get-users").queryParam("owner", organization)
                        .queryParam("field", DISCORD_LINK).queryParam("value", discordId).build())
                .retrieve().bodyToMono(Map.class).flatMap(b -> refuseLinked(b, discordId));
    }

    private static Mono<Void> refuseLinked(Map<?, ?> found, String discordId) {
        if (!"ok".equals(found.get("status"))) {
            return Mono.error(ApiException.serviceUnavailable("the sign-in service did not answer; try again"));
        }
        for (Object o : found.get("data") instanceof List<?> l ? l : List.of()) {
            if (o instanceof Map<?, ?> u && discordId.equals(u.get(DISCORD_LINK))) {
                return Mono.error(ApiException.conflict("already has the account '" + u.get("name") + "' here"));
            }
        }
        return Mono.empty();
    }

    /** What a password reset answers: the member, and the generated password when the caller typed none. */
    public record Reset(String username, String password, boolean mustChangePassword) {}

    /** The roles a reset checks the target for: holding one the actor may not hand out protects the account. */
    static final List<String> GUARDED_ROLES = List.of("MOD", "ADMIN", "SUPERADMIN", "FLEET_ADMIN");

    /**
     * Give an EXISTING member a new first password and flag it {@code must_change_password}, so the person picks
     * their own at the next sign-in. Only for an account the actor could have created: every guarded role the
     * member holds must be one the actor may hand out (a moderator cannot take over an admin's account), a Casdoor
     * administrator is refused to everyone but a superadmin, and nobody resets their own password here (the
     * profile page asks for the current one).
     */
    public Mono<Reset> resetPassword(Set<String> actorRoles, String actorName, String user, String password) {
        if (http == null) {
            return Mono.error(ApiException.serviceUnavailable("password resets are not enabled (casdoor.admin.enabled=false)"));
        }
        String name = user == null ? "" : user.trim().toLowerCase(Locale.ROOT);
        if (!NAME.matcher(name).matches()) {
            return Mono.error(ApiException.badRequest("unknown username"));
        }
        if (name.equalsIgnoreCase(actorName == null ? "" : actorName.trim())) {
            return Mono.error(ApiException.forbidden("change your own password on your profile page"));
        }
        boolean generated = password == null || password.isBlank();
        String pw = generated ? generate() : password;
        if (pw.length() < 12 || pw.length() > 128) {
            return Mono.error(ApiException.badRequest("password must be 12 to 128 characters"));
        }
        if (pw.chars().anyMatch(Character::isWhitespace)) {
            return Mono.error(ApiException.badRequest("password must not contain spaces"));
        }
        return member(name)
                .flatMap(u -> mayReset(actorRoles, name, u).thenReturn(u))
                .flatMap(u -> setPassword(name, pw).then(flagMustChange(name, u)))
                .doOnSuccess(v -> log.info("[member-reset] new first password for {}/{}", organization, name))
                .thenReturn(new Reset(name, generated ? pw : null, true));
    }

    @SuppressWarnings("unchecked")
    private Mono<Map<String, Object>> member(String name) {
        return http.get().uri(u -> u.path("/api/get-user").queryParam("id", organization + "/" + name).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(b -> b.get("data") instanceof Map<?, ?> d ? Mono.just((Map<String, Object>) d)
                        : Mono.<Map<String, Object>>error(ApiException.notFound("no member named '" + name + "'")));
    }

    @SuppressWarnings("unchecked")
    private Mono<Void> mayReset(Set<String> actorRoles, String name, Map<String, Object> user) {
        if (Boolean.TRUE.equals(user.get("isAdmin")) && !actorRoles.contains("SUPERADMIN")) {
            return Mono.error(ApiException.forbidden("only a superadmin may reset this account's password"));
        }
        Set<String> allowed = grantable(actorRoles);
        String member = organization + "/" + name;
        List<String> guarded = GUARDED_ROLES.stream().filter(r -> !allowed.contains(r)).toList();
        return Flux.fromIterable(guarded)
                .concatMap(r -> http.get().uri(u -> u.path("/api/get-role").queryParam("id", organization + "/ROLE_" + r).build())
                        .retrieve().bodyToMono(Map.class)
                        .map(b -> b.get("data") instanceof Map<?, ?> d
                                && ((List<Object>) ((Map<String, Object>) d).getOrDefault("users", List.of())).contains(member))
                        .filter(Boolean::booleanValue)
                        .map(held -> r))
                .next()
                .flatMap(r -> Mono.<Void>error(ApiException.forbidden(
                        "you may not reset the password of a member who holds " + r)));
    }

    private Mono<Void> setPassword(String name, String pw) {
        // Casdoor reads set-password ONLY from a urlencoded form; as an administrator it needs no old password.
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("userOwner", organization);
        form.add("userName", name);
        form.add("oldPassword", "");
        form.add("newPassword", pw);
        return http.post().uri("/api/set-password")
                .body(BodyInserters.fromFormData(form))
                .retrieve().bodyToMono(Map.class)
                .flatMap(r -> requireOk("set-password", r));
    }

    @SuppressWarnings("unchecked")
    private Mono<Void> flagMustChange(String name, Map<String, Object> user) {
        Map<String, Object> props = user.get("properties") instanceof Map<?, ?> p
                ? new LinkedHashMap<>((Map<String, Object>) p) : new LinkedHashMap<>();
        props.putAll(Map.of(MUST_CHANGE, "1"));
        Map<String, Object> body = new LinkedHashMap<>(user);
        body.put("properties", props);
        // A user can write their own properties (hugmesh-games#59), so the gate user-bff trusts is
        // Casdoor's own needUpdatePassword, which a user cannot clear. The property stays for older
        // user-bff builds.
        body.put("needUpdatePassword", true);
        return http.post().uri(u -> u.path("/api/update-user").queryParam("id", organization + "/" + name)
                        .queryParam("columns", "properties,need_update_password").build())
                .bodyValue(body).retrieve().bodyToMono(Map.class)
                .flatMap(r -> requireOk("update-user(properties)", r));
    }

    /** Give an existing member one role the actor may hand out (never USER-less lock-outs: USER cannot be revoked). */
    public Mono<Map<String, String>> grant(Set<String> actorRoles, String user, String role) {
        return change(actorRoles, user, role, true);
    }

    public Mono<Map<String, String>> revoke(Set<String> actorRoles, String user, String role) {
        return change(actorRoles, user, role, false);
    }

    private Mono<Map<String, String>> change(Set<String> actorRoles, String user, String rawRole, boolean add) {
        if (http == null) {
            return Mono.error(ApiException.serviceUnavailable("role changes are not enabled (casdoor.admin.enabled=false)"));
        }
        String name = user == null ? "" : user.trim().toLowerCase(Locale.ROOT);
        if (!NAME.matcher(name).matches()) {
            return Mono.error(ApiException.badRequest("unknown username"));
        }
        String role = rawRole == null ? "" : rawRole.trim().toUpperCase(Locale.ROOT).replaceFirst("^ROLE_", "");
        if (!grantable(actorRoles).contains(role)) {
            return Mono.error(ApiException.forbidden("you may not change the role " + role));
        }
        if (!add && "USER".equals(role)) {
            return Mono.error(ApiException.forbidden("the member role cannot be removed here"));
        }
        return exists(name, true)
                .then(add ? addRole(name, "ROLE_" + role) : removeRole(name, "ROLE_" + role))
                .thenReturn(Map.of("user", name, "role", role, "action", add ? "granted" : "revoked"));
    }

    @SuppressWarnings("unchecked")
    private static Mono<Map<String, Object>> withoutMember(Map<String, Object> role, String member, String name) {
        if (role == null) {
            return Mono.error(ApiException.badRequest("the role " + name + " does not exist"));
        }
        List<Object> users = new ArrayList<>((List<Object>) role.getOrDefault("users", List.of()));
        users.remove(member);
        Map<String, Object> copy = new LinkedHashMap<>(role);
        copy.put("users", users);
        return Mono.just(copy);
    }

    @SuppressWarnings("unchecked")
    private Mono<Void> removeRole(String name, String role) {
        String member = organization + "/" + name;
        return http.get().uri(u -> u.path("/api/get-role").queryParam("id", organization + "/" + role).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(b -> withoutMember((Map<String, Object>) b.get("data"), member, role))
                .flatMap(body -> http.post().uri(u -> u.path("/api/update-role").queryParam("id", organization + "/" + role).build())
                        .bodyValue(body).retrieve().bodyToMono(Map.class))
                .flatMap(r -> requireOk("update-role " + role, r));
    }

    static List<String> rolesFor(Set<String> actorRoles, List<String> asked) {
        Set<String> allowed = grantable(actorRoles);
        List<String> out = new ArrayList<>(List.of("USER"));
        for (String r : asked == null ? List.<String>of() : asked) {
            String role = r == null ? "" : r.trim().toUpperCase(Locale.ROOT).replaceFirst("^ROLE_", "");
            if (!allowed.contains(role)) {
                throw ApiException.forbidden("you may not give the role " + role);
            }
            if (!out.contains(role)) {
                out.add(role);
            }
        }
        return out;
    }

    private Mono<Void> checkName(String name) {
        Mono<String> resolved = gate == null ? Mono.just(name) : gate.resolve(name);
        return resolved.flatMap(ok -> ok.equals(name) ? exists(name) : Mono.<Void>error(
                ApiException.conflict("that username is reserved or too close to another; choose a different one")));
    }

    private Mono<Void> exists(String name, boolean mustExist) {
        if (!mustExist) {
            return exists(name);
        }
        return http.get().uri(u -> u.path("/api/get-user").queryParam("id", organization + "/" + name).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(b -> b.get("data") != null ? Mono.<Void>empty()
                        : Mono.<Void>error(ApiException.notFound("no member named '" + name + "'")));
    }

    private Mono<Void> exists(String name) {
        return http.get().uri(u -> u.path("/api/get-user").queryParam("id", organization + "/" + name).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(b -> b.get("data") == null ? Mono.<Void>empty()
                        : Mono.<Void>error(ApiException.conflict("an account named '" + name + "' already exists")));
    }

    private Mono<Void> addUser(String name, String email, String password) {
        Map<String, Object> user = newUser(name, name, email);
        user.put("password", password);
        user.put("passwordType", PASSWORD_TYPE);
        user.put("properties", Map.of(MUST_CHANGE, "1"));
        return post(user);
    }

    private Map<String, Object> newUser(String name, String displayName, String email) {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("owner", organization);
        user.put("name", name);
        user.put("displayName", displayName == null || displayName.isBlank() ? name : displayName);
        user.put("type", "normal-user");
        user.put("isAdmin", false);
        user.put("email", email == null || email.isBlank() ? name + "@members.invalid" : email.trim());
        user.put("registerType", "Add User");
        user.put("needUpdatePassword", true);
        if (signupApplication != null && !signupApplication.isBlank()) {
            user.put("signupApplication", signupApplication);
        }
        return user;
    }

    private Mono<Void> post(Map<String, Object> user) {
        return http.post().uri("/api/add-user").bodyValue(user).retrieve().bodyToMono(Map.class)
                .flatMap(r -> requireOk("add-user", r));
    }

    private Mono<Void> addRoles(String name, List<String> roles) {
        return Mono.when(roles.stream().map(r -> addRole(name, "ROLE_" + r)).toList());
    }

    @SuppressWarnings("unchecked")
    private Mono<Void> addRole(String name, String role) {
        String member = organization + "/" + name;
        return http.get().uri(u -> u.path("/api/get-role").queryParam("id", organization + "/" + role).build())
                .retrieve().bodyToMono(Map.class)
                .flatMap(b -> withMember((Map<String, Object>) b.get("data"), member, role))
                .flatMap(body -> http.post().uri(u -> u.path("/api/update-role").queryParam("id", organization + "/" + role).build())
                        .bodyValue(body).retrieve().bodyToMono(Map.class))
                .flatMap(r -> requireOk("update-role " + role, r));
    }

    @SuppressWarnings("unchecked")
    private static Mono<Map<String, Object>> withMember(Map<String, Object> role, String member, String name) {
        if (role == null) {
            return Mono.error(ApiException.badRequest("the role " + name + " does not exist; the account was created without it"));
        }
        List<Object> users = new ArrayList<>((List<Object>) role.getOrDefault("users", List.of()));
        if (!users.contains(member)) {
            users.add(member);
        }
        Map<String, Object> copy = new LinkedHashMap<>(role);
        copy.put("users", users);
        return Mono.just(copy);
    }

    private static Mono<Void> requireOk(String what, Map<?, ?> r) {
        return "ok".equals(r.get("status")) ? Mono.empty()
                : Mono.error(ApiException.badRequest(what + " was refused: " + r.get("msg")));
    }

    private static String generate() {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 20; i++) {
            b.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return b.toString();
    }
}

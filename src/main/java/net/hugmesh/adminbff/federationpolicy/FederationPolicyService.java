package net.hugmesh.adminbff.federationpolicy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The admin federation console's logic, one place for every service: validate, record the desired
 * rule, ask the service's adapter to make it live, store what is TRUE (applied / pending / failed),
 * and append an audit row. A rule is never shown as applied unless the adapter said so.
 */
@Service
public class FederationPolicyService {

    private static final Logger log = LoggerFactory.getLogger(FederationPolicyService.class);

    /** A DNS host name (at least two labels), optionally with a port: what a remote server is called. */
    static final Pattern SERVER_NAME = Pattern.compile(
            "^(?=.{1,253}(:\\d{1,5})?$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9-]{2,63}(:\\d{1,5})?$");

    private final Map<FedService, FederationAdapter> adapters = new LinkedHashMap<>();
    private final FederationPolicyStore store;

    public FederationPolicyService(List<FederationAdapter> adapters, FederationPolicyStore store) {
        adapters.forEach(a -> this.adapters.put(a.service(), a));
        this.store = store;
    }

    public static class InvalidException extends RuntimeException {
        public InvalidException(String m) { super(m); }
    }

    /** Normalise and validate a remote server name; throws {@link InvalidException}. */
    static String cleanDomain(String raw) {
        String d = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (!SERVER_NAME.matcher(d).matches()) {
            throw new InvalidException("'" + (raw == null ? "" : raw.trim())
                    + "' is not a server name (use a bare host such as social.example, no scheme or path)");
        }
        return d;
    }

    private FederationAdapter adapter(FedService s) {
        FederationAdapter a = adapters.get(s);
        if (a == null) {
            throw new InvalidException("no adapter for " + s.id());
        }
        return a;
    }

    /** What the console shows for one service: live state, desired rules with honest status, relays. */
    public Mono<Map<String, Object>> overview(FedService s) {
        FederationAdapter a = adapter(s);
        Mono<List<FederationAdapter.Live>> live = a.configured() ? a.live().onErrorReturn(List.of()) : Mono.just(List.of());
        Mono<Boolean> liveKnown = a.configured() ? a.live().map(x -> true).onErrorReturn(false) : Mono.just(false);
        return Mono.zip(store.rules(s.id()).collectList(), live, liveKnown, a.peers().onErrorReturn(List.of()),
                        a.relays().onErrorReturn(List.of()), a.enforcing().onErrorReturn(false))
                .map(t -> overviewOf(s, a, t));
    }

    private static Map<String, Object> overviewOf(FedService s, FederationAdapter a,
            reactor.util.function.Tuple6<List<FederationPolicyStore.Rule>, List<FederationAdapter.Live>, Boolean,
                    List<String>, List<String>, Boolean> t) {
                    List<Map<String, Object>> rules = new ArrayList<>();
                    for (FederationPolicyStore.Rule r : t.getT1()) {
                        Map<String, Object> m = new LinkedHashMap<>();
                        m.put("domain", r.domain());
                        m.put("kind", r.kind());
                        m.put("reason", r.reason());
                        // trust the live backend over the stored status when it can be read
                        String status = r.status();
                        if (t.getT3() && "applied".equals(status)
                                && t.getT2().stream().noneMatch(l -> l.kind().equals(r.kind()) && l.domain().equalsIgnoreCase(r.domain()))) {
                            status = "drifted";
                        }
                        m.put("status", status);
                        m.put("detail", r.lastError());
                        m.put("by", r.createdBy());
                        m.put("at", r.updatedAt());
                        rules.add(m);
                    }
                    List<Map<String, Object>> unmanaged = new ArrayList<>();
                    for (FederationAdapter.Live l : t.getT2()) {
                        boolean known = t.getT1().stream().anyMatch(r -> r.kind().equals(l.kind()) && r.domain().equalsIgnoreCase(l.domain()));
                        if (!known) {
                            unmanaged.add(Map.of("domain", l.domain(), "kind", l.kind()));
                        }
                    }
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("service", s.id());
                    out.put("configured", a.configured());
                    out.put("kinds", s.kinds());
                    out.put("supportsRelays", s.supportsRelays());
                    out.put("enforcing", t.getT6());
                    out.put("liveReadable", t.getT3());
                    out.put("rules", rules);
                    out.put("unmanaged", unmanaged);
                    out.put("peers", t.getT4());
                    out.put("relays", t.getT5());
                    String credential = a.credential();
                    out.put("credential", credential);
                    String missing = missingCredentialNote(s, credential);
                    if (missing != null) {
                        out.put("note", missing);
                    } else if (!a.configured()) {
                        out.put("note", "This deployment has no admin credential for " + s.id()
                                + ", so rules are stored but cannot be applied.");
                    } else if (!t.getT6()) {
                        out.put("note", "The service's policy engine is not switched on, so rules do nothing yet.");
                    }
                    return out;
    }

    /**
     * The note for a credential link that is known to be missing or refused, naming it; null when
     * the credential is set or the adapter cannot say which link is missing.
     */
    static String missingCredentialNote(FedService s, String credential) {
        return switch (credential) {
            case FederationAdapter.CREDENTIAL_NOT_MOUNTED -> "admin-bff is given no admin credential for " + s.id()
                    + ": no token is set and the Secret that carries it is not mounted, so rules are stored"
                    + " but cannot be applied.";
            case FederationAdapter.CREDENTIAL_NOT_DELIVERED -> "admin-bff has the Secret for " + s.id()
                    + "'s admin credential mounted, but it holds no token yet: it was not minted into Vault, or"
                    + " the ExternalSecret has not copied it yet (it refreshes every hour). Rules are stored and"
                    + " apply once it arrives, with no restart.";
            case FederationAdapter.CREDENTIAL_REJECTED -> s.id() + " refused admin-bff's admin credential (it may"
                    + " have been revoked or have expired), so rules are stored but cannot be applied.";
            default -> null;
        };
    }

    /** Add (or re-apply) one rule. Returns the stored rule's status. */
    public Mono<Map<String, Object>> add(FedService s, String actor, String kind, String domainRaw, String reason) {
        String domain = cleanDomain(domainRaw);
        if (!s.kinds().contains(kind)) {
            return Mono.error(new InvalidException("'" + kind + "' is not a rule for " + s.id() + " (allowed: " + s.kinds() + ")"));
        }
        String why = reason == null ? "" : reason.trim();
        if (why.length() > 500) {
            return Mono.error(new InvalidException("reason is too long (500 characters at most)"));
        }
        Instant now = Instant.now();
        return adapter(s).apply(kind, domain, why, true)
                .flatMap(o -> store.upsert(new FederationPolicyStore.Rule(s.id(), domain, kind, why, o.status(),
                                o.detail(), actor, now, now))
                        .then(record(actor, s, "add", domain, kind, o))
                        .thenReturn(result(domain, kind, o)));
    }

    public Mono<Map<String, Object>> remove(FedService s, String actor, String kind, String domainRaw) {
        String domain = cleanDomain(domainRaw);
        if (!s.removable(kind)) {
            return Mono.error(new InvalidException("'" + kind + "' is not a rule for " + s.id()));
        }
        return adapter(s).apply(kind, domain, false)
                .flatMap(o -> {
                    // A failed removal keeps the rule (still live); applied or pending removal drops the desire.
                    Mono<Void> persist = "failed".equals(o.status()) ? Mono.empty() : store.delete(s.id(), domain, kind);
                    return persist.then(record(actor, s, "remove", domain, kind, o)).thenReturn(result(domain, kind, o));
                });
    }

    /** The Matrix servers the admins block, for the homeserver's sync job. */
    public Mono<List<String>> matrixBlocked() {
        return store.rules(FedService.MATRIX.id())
                .filter(r -> MatrixPendingFederationAdapter.FORBID.equals(r.kind()) && !r.domain().contains(":"))
                .map(FederationPolicyStore.Rule::domain).collectList();
    }

    /** What the sync job found: blocks the running homeserver enforces, and names it refused (server to reason). */
    public Mono<Void> matrixReport(List<String> applied, Map<String, String> refused) {
        String s = FedService.MATRIX.id();
        String kind = MatrixPendingFederationAdapter.FORBID;
        return store.rules(s).filter(r -> kind.equals(r.kind())).collectList()
                .flatMapMany(reactor.core.publisher.Flux::fromIterable)
                .concatMap(r -> {
                    String no = refused.get(r.domain());
                    String status = no != null ? "failed" : applied.contains(r.domain()) ? "applied" : null;
                    return status == null || status.equals(r.status()) ? Mono.<Void>empty()
                            : store.setStatus(s, r.domain(), kind, status, no);
                }).then();
    }

    public Mono<Map<String, Object>> relay(FedService s, String actor, String url, boolean add) {
        if (!s.supportsRelays()) {
            return Mono.error(new InvalidException(s.id() + " has no relays"));
        }
        String u = url == null ? "" : url.trim();
        if (!u.startsWith("https://") || u.length() > 300 || u.contains(" ")) {
            return Mono.error(new InvalidException("a relay is an https:// URL"));
        }
        return adapter(s).relay(u, add)
                .flatMap(o -> record(actor, s, add ? "relay-add" : "relay-remove", u, "relay", o).thenReturn(result(u, "relay", o)));
    }

    /** Switch the service's policy engine on/off (rules only act while it is on). Audited. */
    public Mono<Map<String, Object>> enforcement(FedService s, String actor, boolean on) {
        return adapter(s).setEnforcing(on)
                .flatMap(o -> record(actor, s, on ? "enforce-on" : "enforce-off", "", "policy-engine", o)
                        .thenReturn(result("", "policy-engine", o)));
    }

    public Mono<List<FederationPolicyStore.Audit>> audit(int limit) {
        return store.recentAudit(limit).collectList();
    }

    private Mono<Void> record(String actor, FedService s, String action, String domain, String kind, FederationAdapter.Outcome o) {
        log.info("[federation-audit] actor={} service={} action={} domain={} kind={} outcome={}",
                actor, s.id(), action, domain, kind, o.status());
        return store.audit(new FederationPolicyStore.Audit(UUID.randomUUID().toString(), Instant.now(), actor,
                s.id(), action, domain, kind, o.status(), o.detail()));
    }

    private static Map<String, Object> result(String domain, String kind, FederationAdapter.Outcome o) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("domain", domain);
        m.put("kind", kind);
        m.put("status", o.status());
        m.put("detail", o.detail());
        return m;
    }
}

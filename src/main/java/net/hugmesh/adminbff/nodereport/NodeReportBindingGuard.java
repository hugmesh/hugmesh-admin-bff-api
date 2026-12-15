package net.hugmesh.adminbff.nodereport;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import net.hugmesh.commons.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Binds a per-device report client to ONE node (hugmesh-generator#748, operator decision
 * 2026-12-10, option A; "Yes, build it" 2026-12-14).
 *
 * <p>A node reports to the two node endpoints (device-enrollment self-report, Tor onion report)
 * with its own Casdoor client-credentials token, client {@code node-report-<device id>}, which
 * carries only {@code ROLE_NODE_REPORT} (SecurityConfig). The report body names the node by its
 * machine key, which is usually unknown when the key stick is made, so the binding is made on the
 * client's FIRST report:
 * <ul>
 *   <li>a client that has never reported is bound to the machine key it reports for, unless
 *       another client already holds that machine key (refused);</li>
 *   <li>a bound client may report only for its own machine key (anything else is refused).</li>
 * </ul>
 * So a stolen node credential can speak only for the node it came from, never for another one.
 *
 * <p>Only a {@code ROLE_NODE_REPORT} principal is checked. A {@code ROLE_SERVICE} caller (the
 * shared in-cluster token every node still presents until its stick carries a report client) is
 * admitted as before.
 */
@Component
public class NodeReportBindingGuard {

    private static final Logger log = LoggerFactory.getLogger(NodeReportBindingGuard.class);

    /** The client id shape gen-provision-keys.sh mints: {@code node-report-<device id>}. */
    static final Pattern CLIENT_ID = Pattern.compile("^node-report-[a-z0-9-]{1,64}$");

    static final String NODE_REPORT = "ROLE_NODE_REPORT";
    static final String SERVICE = "ROLE_SERVICE";

    private final NodeReportBindingRepository bindings;

    public NodeReportBindingGuard(NodeReportBindingRepository bindings) {
        this.bindings = bindings;
    }

    /** Admit a report for {@code machineKeyFp} by the current caller, or fail with 403. */
    public Mono<Void> admit(String machineKeyFp) {
        return ReactiveSecurityContextHolder.getContext()
                .map(SecurityContext::getAuthentication)
                .flatMap(auth -> admit(auth, machineKeyFp))
                .then();
    }

    Mono<Void> admit(Authentication auth, String machineKeyFp) {
        if (auth == null || !has(auth, NODE_REPORT) || has(auth, SERVICE)) {
            return Mono.empty();
        }
        String client = clientId(auth);
        if (client == null) {
            log.warn("[node-report] refused: a node report token named no report client");
            return Mono.error(ApiException.forbidden("this report token names no node report client"));
        }
        // Branch on the looked-up value, not on emptiness: an admitted Mono<Void> is empty too, and
        // must not fall through to the first-report path (which would refuse the client's own node).
        return bindings.machineKeyOf(client)
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .flatMap(bound -> bound.isEmpty()
                        ? bindFirst(client, machineKeyFp)
                        : bound.get().equals(machineKeyFp)
                                ? Mono.<Void>empty()
                                : refuse(client, "is bound to another node"));
    }

    private Mono<Void> bindFirst(String client, String machineKeyFp) {
        return bindings.clientOf(machineKeyFp)
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .flatMap(other -> other.isPresent()
                        ? refuse(client, "reports for a node another report client holds")
                        : bind(client, machineKeyFp));
    }

    private Mono<Void> bind(String client, String machineKeyFp) {
        return bindings.bind(client, machineKeyFp)
                .doOnSuccess(v -> log.info("[node-report] bound {} to its node on its first report", client))
                // Two first reports racing: the loser re-reads what won.
                .onErrorResume(e -> bindings.machineKeyOf(client)
                        .filter(machineKeyFp::equals)
                        .switchIfEmpty(Mono.error(ApiException.forbidden(
                                "this report client could not be bound to this node")))
                        .then());
    }

    private static Mono<Void> refuse(String client, String why) {
        log.warn("[node-report] refused a report by {}: it {}", client, why);
        return Mono.error(ApiException.forbidden("this report client belongs to another node"));
    }

    private static boolean has(Authentication auth, String authority) {
        for (GrantedAuthority a : auth.getAuthorities()) {
            if (authority.equals(a.getAuthority())) {
                return true;
            }
        }
        return false;
    }

    /** The token's client: {@code azp}, else its single audience. Null unless it has the minted shape. */
    static String clientId(Authentication auth) {
        if (!(auth instanceof JwtAuthenticationToken jwtAuth)) {
            return null;
        }
        Jwt jwt = jwtAuth.getToken();
        String client = jwt.getClaimAsString("azp");
        if (client == null || client.isBlank()) {
            List<String> aud = jwt.getAudience();
            client = aud != null && aud.size() == 1 ? aud.get(0) : null;
        }
        return client != null && CLIENT_ID.matcher(client).matches() ? client : null;
    }
}

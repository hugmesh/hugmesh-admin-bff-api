package net.hugmesh.adminbff.tor;

import io.swagger.v3.oas.annotations.Operation;
import net.hugmesh.adminbff.mfa.PrincipalSessionToken;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpHeaders;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import net.hugmesh.authcore.casdoor.MfaStepUpService;
import net.hugmesh.authcore.config.SessionCookieWebFilter;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.commons.web.ApiException;
import net.hugmesh.adminbff.tor.TorExportModels.SignedTorExport;
import net.hugmesh.adminbff.web.StepUpRequiredException;
import net.hugmesh.adminbff.web.dto.TorUpstreamRequest;

/**
 * The node Tor admin surface, {@code /bff/admin/tor} (hugmesh-admin-bff-api#108).
 *
 * <h3>Authorization</h3>
 * The coarse gate on {@code /bff/admin/**} is {@code hasAnyRole('ADMIN','SUPERADMIN')}. Then:
 * <ul>
 *   <li>{@code GET /nodes} — ADMIN or SUPERADMIN. A SUPERADMIN sees every node's onions,
 *       registry join and upstream; a domain ADMIN sees only their own domain's onion
 *       (and the primary only for {@code default}), with node identity and routing
 *       redacted ({@link TorNodeService#redactFor}).</li>
 *   <li>{@code PUT /nodes/{fp}/upstream} — SUPERADMIN only, plus step-up
 *       ({@link TorUpstreamStepUpGate}, header {@code X-TorUpstream-StepUp}): it re-points
 *       every onion on the node, so it takes the Go-live / image-build posture (#116).</li>
 *   <li>{@code GET /export?node=} — SUPERADMIN only, and served to the node agent over the
 *       in-cluster mTLS transport like every other signed per-node export
 *       (device-licenses, egress-vpn, device-storage-pools).</li>
 * </ul>
 * The per-domain list has no endpoint here: it is the {@code tor-onion} key of
 * {@code /bff/admin/domain-capabilities} (SUPERADMIN grants, the domain ADMIN opts in, the
 * {@code ' global'} row is the platform-wide switch).
 *
 * <h3>Managed for good (#116, operator decision)</h3>
 * Once Studio manages a node's {@code /etc/hugmesh/tor/upstream} (the first upstream PUT) or
 * the platform's {@code /etc/hugmesh/tor/domains} (the first {@code ' global'}
 * {@code tor-onion} row), it keeps managing it: there is deliberately no "release to
 * unmanaged" path. A {@code null} upstream means "manage it as the agent's default", not
 * "stop managing". See the README's Tor section.
 */
@RestController
@RequestMapping("/bff/admin/tor")
@Validated
public class TorAdminController {

    private final TorNodeService nodes;
    private final TorExportService export;
    private final DomainRegistry domainRegistry;
    private final TorRotationService rotations;
    private final TorUpstreamStepUpGate stepUp;
    private final MfaStepUpService mfaStepUp;

    public TorAdminController(TorNodeService nodes, TorExportService export, DomainRegistry domainRegistry,
                              TorRotationService rotations, TorUpstreamStepUpGate stepUp,
                              MfaStepUpService mfaStepUp) {
        this.nodes = nodes;
        this.export = export;
        this.domainRegistry = domainRegistry;
        this.rotations = rotations;
        this.stepUp = stepUp;
        this.mfaStepUp = mfaStepUp;
    }

    /** The typed confirmation for a new address: the domain's key name, retyped. */
    public record TorNewAddressRequest(@NotBlank @Size(max = 63) String confirm) {
    }

    /**
     * Ask for a new Tor address for one domain (hugmesh-generator#652). A domain ADMIN for
     * their own domain, a SUPERADMIN for any; the mesh's own address is never replaced
     * here. The Tor nodes apply it from the signed export and report the new address on
     * {@code GET /nodes}. Refusal order: 422, 403, 422, 409 ({@link TorRotationService}).
     */
    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Request a new onion address", operationId = "torRequestNewAddress")
    @PostMapping("/domains/{domain}/new-address")
    public Mono<TorRotationService.TorRotationResult> requestNewAddress(
            @PathVariable @NotBlank @Size(max = 63) String domain,
            @Valid @RequestBody TorNewAddressRequest body, Authentication auth) {
        return rotations.request(domain, body.confirm(), PrincipalDomain.of(auth, domainRegistry),
                actor(auth));
    }

    private static String actor(Authentication auth) {
        return auth == null ? "superadmin" : auth.getName();
    }

    /** Each node's exported onions as {@code {primary, domains: {slug: onion}}}. */
    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "List node onions", operationId = "torListNodes")
    @GetMapping("/nodes")
    public Flux<TorNodeView> listNodes(Authentication auth) {
        return nodes.list(PrincipalDomain.of(auth, domainRegistry));
    }

    /**
     * Manage one node's {@code /etc/hugmesh/tor/upstream} (null = the agent's default). It
     * re-points every onion on the node, so it needs step-up (#116): a valid
     * {@code X-TorUpstream-StepUp} token or a fresh MFA stamp on the caller's session. A
     * missing or invalid one is a 403 with the step-up signal, and nothing is written.
     */
    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Set node upstream", operationId = "torSetNodeUpstream")
    @PutMapping("/nodes/{nodeFp}/upstream")
    public Mono<TorNodeConfig> setUpstream(
            @PathVariable @NotBlank @Size(max = 128) String nodeFp,
            @Valid @RequestBody TorUpstreamRequest body,
            @RequestHeader(value = TorUpstreamStepUpGate.STEP_UP_HEADER, required = false)
            String stepUpToken,
            @CookieValue(name = SessionCookieWebFilter.SESSION_COOKIE, required = false)
            String sessionCookie,
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            Authentication auth) {
        String subject = subject(auth);
        if (subject == null || subject.isBlank()) {
            return Mono.error(ApiException.unauthorized("no subject on token"));
        }
        // The caller's opaque bff_ session, derived exactly as the go-live and backing-service
        // controllers do; never a body field.
        String sessionToken = PrincipalSessionToken.of(sessionCookie, authHeader);
        return mfaStepUp.isFresh(sessionToken).flatMap(mfaFresh -> {
            if (!stepUp.isSatisfied(subject, stepUpToken, mfaFresh)) {
                return Mono.error(StepUpRequiredException.forRetryHeader(
                        TorUpstreamStepUpGate.STEP_UP_HEADER, "re-pointing a node's onion upstream"));
            }
            Mono<Void> consume = mfaFresh ? mfaStepUp.consume(sessionToken) : Mono.empty();
            return consume.then(nodes.setUpstream(nodeFp, body.upstream(), actor(auth)));
        });
    }

    private static String subject(Authentication auth) {
        if (auth != null && auth.getPrincipal() instanceof Jwt jwt) {
            return jwt.getSubject();
        }
        return auth == null ? null : auth.getName();
    }

    /**
     * The signed per-node Tor export the node agent verifies and writes into
     * {@code /etc/hugmesh/tor/upstream} and {@code /etc/hugmesh/tor/domains}. An unknown
     * fingerprint gets an empty signed body with nothing managed.
     */
    @PreAuthorize("hasRole('SUPERADMIN')")
    @Operation(summary = "Export", operationId = "torExport")
    @GetMapping("/export")
    public Mono<SignedTorExport> export(
            @RequestParam(value = "node") @NotBlank @Size(max = 128) String node) {
        return export.exportNode(node);
    }
}

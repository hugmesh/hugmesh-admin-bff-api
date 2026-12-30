package net.hugmesh.adminbff.network;

import io.swagger.v3.oas.annotations.Operation;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;

/**
 * The admin Network page's read surface, {@code GET /bff/admin/network/*}
 * (hugmesh-generator#1575, phase 1). Read-only: nothing here changes a node, a tunnel or an
 * onion.
 *
 * <h3>Authorization</h3>
 * The coarse gate on {@code /bff/admin/**} is {@code hasAnyRole('ADMIN','SUPERADMIN')}, and
 * every endpoint here repeats it. Scope is the user-directory rule: a SUPERADMIN is unscoped, a
 * domain ADMIN sees only their own domain's registered nodes and onions
 * ({@link NetworkService}).
 */
@RestController
@RequestMapping("/bff/admin/network")
public class NetworkController {

    private final NetworkService network;
    private final DomainRegistry domainRegistry;

    public NetworkController(NetworkService network, DomainRegistry domainRegistry) {
        this.network = network;
        this.domainRegistry = domainRegistry;
    }

    private PrincipalDomain scope(Authentication auth) {
        return PrincipalDomain.of(auth, domainRegistry);
    }

    /** The health strip: Local, VPN, Tor and Service pipes, each with its state in words. */
    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Network overview", operationId = "networkOverview")
    @GetMapping("/overview")
    public Mono<NetworkViews.Overview> overview(Authentication auth) {
        return network.overview(scope(auth));
    }

    /** The mesh VPN's peers and the egress VPN tunnels. */
    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Network VPN view", operationId = "networkVpn")
    @GetMapping("/vpn")
    public Mono<NetworkViews.Vpn> vpn(Authentication auth) {
        return network.vpn(scope(auth));
    }

    /** Each onion's reachability over Tor and, for a SUPERADMIN, each node's Tor client. */
    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Network Tor view", operationId = "networkTor")
    @GetMapping("/tor")
    public Mono<NetworkViews.Tor> tor(Authentication auth) {
        return network.tor(scope(auth));
    }

    /** Local links between nodes: no source yet, so it says why. */
    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Network local view", operationId = "networkLocal")
    @GetMapping("/local")
    public Mono<NetworkViews.Pending> local() {
        return network.local();
    }

    /** The service pipes: no source yet, so it says why. */
    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Network service pipes view", operationId = "networkPipes")
    @GetMapping("/pipes")
    public Mono<NetworkViews.Pending> pipes() {
        return network.pipes();
    }
}

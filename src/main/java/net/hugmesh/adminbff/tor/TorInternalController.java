package net.hugmesh.adminbff.tor;

import io.swagger.v3.oas.annotations.Operation;

import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;
import net.hugmesh.adminbff.network.NetworkReportService;
import net.hugmesh.adminbff.nodereport.NodeReportBindingGuard;
import net.hugmesh.adminbff.web.dto.TorOnionReportRequest;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Where a tor-selected node reports the onion hostnames it exports
 * (hugmesh-admin-bff-api#108): {@code POST /bff/internal/tor/onions}.
 *
 * <h3>Transport: the one already trusted for node facts</h3>
 * {@code /bff/internal/**} is {@code hasRole("SERVICE")} in {@code SecurityConfig}, which the
 * node satisfies with the in-cluster {@code X-Internal-Token} on top of the mTLS transport,
 * exactly like {@code POST /bff/internal/device-enrollment/self-report}. No human JWT. No new
 * transport was added for this.
 *
 * <h3>Telemetry, not authority</h3>
 * Any holder of the internal credential can report for any fingerprint (the same known
 * residual as the self-report), so the report writes only {@code tor_node_report} and
 * nothing reads it to decide access. The ACK is minimal: accepted + this fingerprint's own
 * report count. A value the node agent could not have exported is a 422.
 *
 * <p>In particular the gateway's Host -&gt; tenancy-domain map (hugmesh-generator#582) IS an
 * access decision and must NOT be built from this report as it stands: a holder of the shared
 * token could map an onion to the wrong brand. That writer needs an authenticated source (the
 * node's own HiddenService state on the node, or a report first bound to the reporter's mTLS
 * identity).
 */
@RestController
@RequestMapping("/bff/internal/tor")
@Validated
public class TorInternalController {

    private static final Logger log = LoggerFactory.getLogger(TorInternalController.class);

    private final TorNodeService nodes;
    private final NodeReportBindingGuard reportClients;
    private final NetworkReportService network;

    public TorInternalController(TorNodeService nodes, NodeReportBindingGuard reportClients,
                                 NetworkReportService network) {
        this.nodes = nodes;
        this.reportClients = reportClients;
        this.network = network;
    }

    @Operation(summary = "Report node onions", operationId = "torInternalReportOnions")
    @PostMapping("/onions")
    public Mono<Map<String, Object>> reportOnions(@Valid @RequestBody TorOnionReportRequest body) {
        // A per-device report client (#748) may speak only for the node it is bound to.
        return reportClients.admit(body.machineKeyFp())
                .then(Mono.defer(() -> nodes.report(body.machineKeyFp(), body.primary(), body.domains())))
                // The optional health part (hugmesh-generator#1575) is best-effort: it is stored
                // only after the onions were, and it never fails the report.
                .flatMap(r -> network.recordTor(body.machineKeyFp(), body.health()).thenReturn(r))
                .doOnNext(r -> log.info("[tor] onion report fp={} primary={} domains={} count={}",
                        r.machineKeyFp(), r.primaryOnion() != null, r.domainOnions().keySet(),
                        r.reportCount()))
                .map(r -> {
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("accepted", Boolean.TRUE);
                    out.put("reportCount", r.reportCount());
                    return out;
                });
    }
}

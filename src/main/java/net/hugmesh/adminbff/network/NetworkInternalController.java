package net.hugmesh.adminbff.network;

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
import net.hugmesh.adminbff.nodereport.NodeReportBindingGuard;
import net.hugmesh.adminbff.web.dto.NodeLinkReportRequest;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Where a node reports its own network for the admin Network page's Local view
 * (hugmesh-generator#1575, phase 2): {@code POST /bff/internal/network/links}, sent every
 * minute by the node's {@code hugmesh-network-report} agent.
 *
 * <h3>Transport: the node report channel</h3>
 * The same as {@code POST /bff/internal/tor/onions}: the node's own {@code ROLE_NODE_REPORT}
 * token, which may speak only for the node it is bound to ({@link NodeReportBindingGuard}), or
 * the shared in-cluster SERVICE credential, on top of mTLS. No human JWT.
 *
 * <h3>Telemetry, not authority</h3>
 * The report writes only {@code node_link_report} and its history rows, nothing reads them to
 * decide access, and only a REGISTERED fingerprint is stored ({@code stored:false} otherwise:
 * a probe learns nothing more). A body that breaks the value rules is a 422.
 */
@RestController
@RequestMapping("/bff/internal/network")
@Validated
public class NetworkInternalController {

    private static final Logger log = LoggerFactory.getLogger(NetworkInternalController.class);

    private final NetworkReportService network;
    private final NodeReportBindingGuard reportClients;

    public NetworkInternalController(NetworkReportService network, NodeReportBindingGuard reportClients) {
        this.network = network;
        this.reportClients = reportClients;
    }

    @Operation(summary = "Report node links", operationId = "networkInternalReportLinks")
    @PostMapping("/links")
    public Mono<Map<String, Object>> reportLinks(@Valid @RequestBody NodeLinkReportRequest body) {
        return reportClients.admit(body.machineKeyFp())
                .then(Mono.defer(() -> network.recordLocal(body)))
                .doOnNext(stored -> log.info("[network] link report fp={} links={} probes={} stored={}",
                        body.machineKeyFp(), body.links() == null ? 0 : body.links().size(),
                        body.probes() == null ? 0 : body.probes().size(), stored))
                .map(stored -> {
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("accepted", Boolean.TRUE);
                    out.put("stored", stored);
                    return out;
                });
    }
}

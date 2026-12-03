package net.hugmesh.adminbff.extensionpool;

import io.swagger.v3.oas.annotations.Operation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The admin console's mesh-extension pools: list the joined desktops and edge devices, and
 * add them to an AI task or the agents' GPU pool, or take them out. Admins and superadmins
 * only. hugmesh-generator {@code docs/MESH-EXTENSION.md}, section 3.
 */
@RestController
@RequestMapping("/bff/admin/extension-pools")
@Validated
public class ExtensionPoolController {

    private static final Logger log = LoggerFactory.getLogger(ExtensionPoolController.class);
    private final ExtensionPoolEffector pools;

    public ExtensionPoolController(ExtensionPoolEffector pools) {
        this.pools = pools;
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Mesh-extension nodes and their pools", operationId = "extensionPoolsList")
    @GetMapping
    public Mono<Map<String, Object>> list() {
        return pools.list().map(nodes -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("enabled", pools.isReal());
            out.put("pools", ExtensionPools.allPools());
            out.put("nodes", nodes);
            return out;
        });
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Add a mesh-extension node to a pool", operationId = "extensionPoolsAdd")
    @PutMapping("/nodes/{node}/pools/{pool}")
    public Mono<ExtensionNode> add(@PathVariable String node, @PathVariable String pool, Authentication auth) {
        log.info("[extension-pools] {} asks to add {} to {}", actor(auth), node, pool);
        return pools.add(node, pool);
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Take a mesh-extension node out of a pool", operationId = "extensionPoolsRemove")
    @DeleteMapping("/nodes/{node}/pools/{pool}")
    public Mono<ExtensionNode> remove(@PathVariable String node, @PathVariable String pool, Authentication auth) {
        log.info("[extension-pools] {} asks to remove {} from {}", actor(auth), node, pool);
        return pools.remove(node, pool);
    }

    private static String actor(Authentication auth) {
        return auth == null ? "?" : auth.getName();
    }
}

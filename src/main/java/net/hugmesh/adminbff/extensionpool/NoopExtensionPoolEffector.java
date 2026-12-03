package net.hugmesh.adminbff.extensionpool;

import net.hugmesh.commons.web.ApiException;
import reactor.core.publisher.Mono;

import java.util.List;

/**
 * The dark default: no nodes, and every change refused with 503 naming the switch, so a
 * console click never looks like it worked when nothing happened.
 */
public class NoopExtensionPoolEffector implements ExtensionPoolEffector {

    static final String DISABLED = "extension pools are not enabled on this mesh "
            + "(app.extension-pools.enabled=false); nothing was changed";

    @Override
    public Mono<List<ExtensionNode>> list() {
        return Mono.just(List.of());
    }

    @Override
    public Mono<ExtensionNode> add(String node, String pool) {
        return Mono.error(ApiException.serviceUnavailable(DISABLED));
    }

    @Override
    public Mono<ExtensionNode> remove(String node, String pool) {
        return Mono.error(ApiException.serviceUnavailable(DISABLED));
    }

    @Override
    public boolean isReal() {
        return false;
    }
}

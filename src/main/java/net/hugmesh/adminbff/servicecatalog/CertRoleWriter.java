package net.hugmesh.adminbff.servicecatalog;

import reactor.core.publisher.Mono;

import java.util.Map;

/** The two Vault calls behind a service's certificate role: write it, delete it. */
public interface CertRoleWriter {

    /** Create or replace {@code <mount>/roles/<role>} with exactly these role parameters. */
    Mono<Void> writeRole(String mount, String role, Map<String, Object> parameters);

    /** Delete {@code <mount>/roles/<role>}; an absent role is not an error. */
    Mono<Void> deleteRole(String mount, String role);
}

package net.hugmesh.adminbff.domainregistry;

import reactor.core.publisher.Mono;

/**
 * Something to do once a NEW domain row exists ({@link DomainRegistryService#create}). Each hook
 * is best-effort: an error is logged and swallowed, so a hook can never lose a registered
 * domain. Declared here, implemented elsewhere (the build's tab-icon seed,
 * {@code net.hugmesh.adminbff.favicon.DomainFaviconSeed}), so this package depends on none of
 * its hooks.
 */
public interface DomainCreateHook {

    /** Run for the freshly registered {@code clusterDomain}. */
    Mono<Void> onCreated(String clusterDomain);
}

package net.hugmesh.adminbff.notification.channel;

import reactor.core.publisher.Mono;

/**
 * Turns the outbox {@code target} (a Casdoor subject such as {@code org/alice}) into the
 * address the {@link EmailChannel} mails, for a subject that is not itself an email address.
 *
 * <p>The contract the channel relies on (each point has a test): an EMPTY result means "no
 * address on file" and the row is terminally {@link ChannelOutcome#SKIPPED}; an ERROR means
 * the lookup itself failed and the row is {@link ChannelOutcome#FAILED} (retried); a value
 * that is not email-shaped is treated as no address, so nothing malformed is ever handed to
 * the mail sender.
 *
 * <p>The production implementation is {@link CasdoorRecipientEmailResolver}, which reads the
 * account's stored profile email from Casdoor. {@code ExternalChannelConfig} uses it when the
 * auth-core {@code CasdoorAdminClient} exists and no other resolver bean is defined. With no
 * resolver at all the channel mails only a subject that is already an address.
 */
@FunctionalInterface
public interface RecipientEmailResolver {

    /**
     * @param domain  the outbox row's domain
     * @param subject the outbox {@code target} subject
     * @return the address, or empty when none is on file
     */
    Mono<String> resolve(String domain, String subject);
}

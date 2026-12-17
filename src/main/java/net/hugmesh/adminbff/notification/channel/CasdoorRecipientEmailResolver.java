package net.hugmesh.adminbff.notification.channel;

import net.hugmesh.authcore.casdoor.CasdoorAdminClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.util.Locale;

/**
 * The production {@link RecipientEmailResolver}: reads the account's stored profile email
 * from Casdoor through the auth-core {@link CasdoorAdminClient#lookupEmail} getter.
 *
 * <p>Only a subject that names ONE Casdoor user exactly is looked up:
 * <ul>
 *   <li>{@code org/username} whose {@code org} is the client's own organization;</li>
 *   <li>a bare {@code username}.</li>
 * </ul>
 * Everything else resolves EMPTY (a clean {@link ChannelOutcome#SKIPPED}): a subject in
 * another organization, and a {@code provider:handle} grantee. The handle form is skipped on
 * purpose: the username derived from a handle can differ from the minted one (the username
 * gate may have disambiguated {@code alice} to {@code alice2}), so looking up the derived
 * name could mail a DIFFERENT person.
 *
 * <p>An empty lookup is "no address on file" and a failed one is an error, which the channel
 * turns into a {@link ChannelOutcome#FAILED} retry, exactly as {@link RecipientEmailResolver}
 * states.
 */
public class CasdoorRecipientEmailResolver implements RecipientEmailResolver {

    private static final Logger log = LoggerFactory.getLogger(CasdoorRecipientEmailResolver.class);

    private final CasdoorAdminClient casdoor;

    public CasdoorRecipientEmailResolver(CasdoorAdminClient casdoor) {
        this.casdoor = casdoor;
    }

    @Override
    public Mono<String> resolve(String domain, String subject) {
        String username = usernameOf(subject, casdoor.organization());
        if (username == null) {
            log.debug("[notify-email] subject '{}' does not name one user of org '{}'; no lookup",
                    subject, casdoor.organization());
            return Mono.empty();
        }
        return casdoor.lookupEmail(username);
    }

    /**
     * The exact Casdoor username a subject names in {@code organization}, or null when the
     * subject does not name exactly one user there.
     */
    static String usernameOf(String subject, String organization) {
        if (subject == null) {
            return null;
        }
        String s = subject.trim();
        if (s.isEmpty() || s.indexOf(':') >= 0) {
            return null;
        }
        int slash = s.indexOf('/');
        if (slash < 0) {
            return s;
        }
        if (slash != s.lastIndexOf('/')) {
            return null;
        }
        String org = s.substring(0, slash);
        String name = s.substring(slash + 1);
        if (name.isEmpty() || organization == null
                || !org.toLowerCase(Locale.ROOT).equals(organization.toLowerCase(Locale.ROOT))) {
            return null;
        }
        return name;
    }
}

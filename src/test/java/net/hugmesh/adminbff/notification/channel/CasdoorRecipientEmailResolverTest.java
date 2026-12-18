package net.hugmesh.adminbff.notification.channel;

import net.hugmesh.authcore.casdoor.CasdoorAdminClient;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * {@link CasdoorRecipientEmailResolver} against a mocked auth-core client: only a subject
 * that names exactly one user of the client's organization is looked up, and the lookup's
 * empty / error results reach the channel unchanged. No live Casdoor was exercised.
 */
class CasdoorRecipientEmailResolverTest {

    private final CasdoorAdminClient casdoor = mock(CasdoorAdminClient.class);
    private final CasdoorRecipientEmailResolver resolver = new CasdoorRecipientEmailResolver(casdoor);

    {
        when(casdoor.organization()).thenReturn("hugmesh");
    }

    @Test
    void orgSlashUsername_inTheClientsOrg_isLookedUpByUsername() {
        when(casdoor.lookupEmail("alice")).thenReturn(Mono.just("alice@mail.test"));

        StepVerifier.create(resolver.resolve("brandx", "hugmesh/alice"))
                .expectNext("alice@mail.test").verifyComplete();
    }

    @Test
    void theOrgPrefixMatchesWithoutRegardToCase() {
        when(casdoor.lookupEmail("alice")).thenReturn(Mono.just("alice@mail.test"));

        StepVerifier.create(resolver.resolve("brandx", "HugMesh/alice"))
                .expectNext("alice@mail.test").verifyComplete();
    }

    @Test
    void aBareUsername_isLookedUpAsIs() {
        when(casdoor.lookupEmail("bob")).thenReturn(Mono.just("bob@mail.test"));

        StepVerifier.create(resolver.resolve("brandx", "bob")).expectNext("bob@mail.test").verifyComplete();
    }

    @Test
    void noAddressOnFile_isEmpty() {
        when(casdoor.lookupEmail("ghost")).thenReturn(Mono.empty());

        StepVerifier.create(resolver.resolve("brandx", "hugmesh/ghost")).verifyComplete();
    }

    @Test
    void aFailedLookup_isAnError_soTheChannelRetries() {
        when(casdoor.lookupEmail("alice")).thenReturn(Mono.error(new IllegalStateException("casdoor down")));

        StepVerifier.create(resolver.resolve("brandx", "hugmesh/alice")).expectError().verify();
    }

    @Test
    void subjectsThatDoNotNameOneUserOfThisOrg_areEmpty_withoutALookup() {
        for (String subject : new String[] {
                "other-org/alice",      // another organization
                "google:alice@x.com",   // provider:handle — the minted username may differ
                "hugmesh/",             // no username
                "a/b/c",                // not org/username
                "   ",
        }) {
            StepVerifier.create(resolver.resolve("brandx", subject)).as(subject).verifyComplete();
        }
        StepVerifier.create(resolver.resolve("brandx", null)).verifyComplete();
        verify(casdoor, never()).lookupEmail(any());
    }

    @Test
    void usernameOf_rules() {
        assertThat(CasdoorRecipientEmailResolver.usernameOf("hugmesh/alice", "hugmesh")).isEqualTo("alice");
        assertThat(CasdoorRecipientEmailResolver.usernameOf(" bob ", "hugmesh")).isEqualTo("bob");
        assertThat(CasdoorRecipientEmailResolver.usernameOf("hugmesh/alice", null)).isNull();
        assertThat(CasdoorRecipientEmailResolver.usernameOf("discord:bob", "hugmesh")).isNull();
    }
}

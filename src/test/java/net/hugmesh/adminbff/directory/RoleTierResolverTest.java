package net.hugmesh.adminbff.directory;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import net.hugmesh.authcore.casdoor.CasdoorAdminClient;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The public staff tier: priority, only four coarse names, a short cache, and fail-soft on no client or an error. */
class RoleTierResolverTest {

    @SuppressWarnings("unchecked")
    ObjectProvider<CasdoorAdminClient> provider = mock(ObjectProvider.class);
    CasdoorAdminClient casdoor;
    long[] now = {1_000};
    Clock clock = new Clock() {
        public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        public Clock withZone(java.time.ZoneId z) { return this; }
        public Instant instant() { return Instant.ofEpochMilli(now[0]); }
        public long millis() { return now[0]; }
    };
    RoleTierResolver resolver;

    @BeforeEach
    void setUp() {
        casdoor = mock(CasdoorAdminClient.class);
        when(provider.getIfAvailable()).thenReturn(casdoor);
        when(casdoor.getRoleMembers("ROLE_SUPERADMIN")).thenReturn(Mono.just(List.of("org/root")));
        when(casdoor.getRoleMembers("ROLE_ADMIN")).thenReturn(Mono.just(List.of("org/root", "org/ann")));
        when(casdoor.getRoleMembers("ROLE_MOD")).thenReturn(Mono.just(List.of("org/ann", "org/max")));
        resolver = new RoleTierResolver(provider, clock);
    }

    @Test
    void the_highest_tier_wins_and_only_the_four_public_names_appear() {
        StepVerifier.create(resolver.tiers()).assertNext(t -> {
            assertThat(t).containsEntry("root", "superadmin").containsEntry("ann", "admin").containsEntry("max", "moderator");
            assertThat(t.values()).isSubsetOf("superadmin", "admin", "moderator");
            assertThat(RoleTierResolver.tierOf(t, "someone")).isEqualTo("member");
            assertThat(RoleTierResolver.tierOf(t, null)).isEqualTo("member");
        }).verifyComplete();
    }

    @Test
    void a_second_call_inside_the_window_does_not_read_casdoor_again_and_one_after_it_does() {
        StepVerifier.create(resolver.tiers()).expectNextCount(1).verifyComplete();
        StepVerifier.create(resolver.tiers()).expectNextCount(1).verifyComplete();
        verify(casdoor, times(1)).getRoleMembers("ROLE_ADMIN");
        now[0] += RoleTierResolver.TTL_MILLIS + 1;
        StepVerifier.create(resolver.tiers()).expectNextCount(1).verifyComplete();
        verify(casdoor, times(2)).getRoleMembers("ROLE_ADMIN");
    }

    @Test
    void no_casdoor_client_means_everyone_is_a_member() {
        when(provider.getIfAvailable()).thenReturn(null);
        StepVerifier.create(resolver.tiers()).assertNext(t -> assertThat(t).isEmpty()).verifyComplete();
    }

    @Test
    void a_casdoor_error_is_swallowed_and_not_cached() {
        when(casdoor.getRoleMembers("ROLE_MOD")).thenReturn(Mono.error(new IllegalStateException("boom")));
        StepVerifier.create(resolver.tiers()).assertNext(t -> assertThat(t).isEmpty()).verifyComplete();
        when(casdoor.getRoleMembers("ROLE_MOD")).thenReturn(Mono.just(List.of("org/max")));
        StepVerifier.create(resolver.tiers()).assertNext(t -> assertThat(t).containsEntry("max", "moderator")).verifyComplete();
    }

    @Test
    void stored_roles_name_the_tier_without_any_casdoor_client() {
        assertThat(RoleTierResolver.tierFromStored("superadmin")).isEqualTo("superadmin");
        assertThat(RoleTierResolver.tierFromStored("user, ADMIN")).isEqualTo("admin");
        assertThat(RoleTierResolver.tierFromStored("ROLE_MOD,user")).isEqualTo("moderator");
        assertThat(RoleTierResolver.tierFromStored("mod,admin")).as("the most senior wins").isEqualTo("admin");
        assertThat(RoleTierResolver.tierFromStored("user,games_admin,fleet_admin")).as("service admins are not staff tiers").isEqualTo("member");
        assertThat(RoleTierResolver.tierFromStored(null)).isEqualTo("member");
        assertThat(RoleTierResolver.tierFromStored("")).isEqualTo("member");
        assertThat(RoleTierResolver.higher("member", "moderator")).isEqualTo("moderator");
        assertThat(RoleTierResolver.higher("admin", "moderator")).isEqualTo("admin");
    }
}

package net.hugmesh.adminbff.moderation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import net.hugmesh.adminbff.domainlock.DomainLockService;
import net.hugmesh.adminbff.moderation.ActingModeratorVerifier.ActingModerator;
import net.hugmesh.adminbff.suspension.SuspensionService;
import net.hugmesh.adminbff.usage.UsageService;
import net.hugmesh.adminbff.web.dto.DomainLockRequest;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * The delegate writes (hugmesh-admin-bff-api#110, answer B): the moderator is verified and the
 * target checked BEFORE any write, and the write carries the moderator as actor and their brand
 * as scope.
 */
class ModerationDelegateControllerTest {

    private final ActingModeratorVerifier moderators = mock(ActingModeratorVerifier.class);
    private final ModerationTargetGuard targets = mock(ModerationTargetGuard.class);
    private final SuspensionService suspensions = mock(SuspensionService.class);
    private final DomainLockService domainLocks = mock(DomainLockService.class);
    private final UsageService usage = mock(UsageService.class);
    private final ModerationDelegateController controller =
            new ModerationDelegateController(moderators, targets, suspensions, domainLocks, usage);

    private final PrincipalDomain brandX = PrincipalDomain.forDomain("x");
    private final MockServerWebExchange exchange =
            MockServerWebExchange.from(MockServerHttpRequest.post("/bff/internal/moderation-delegate/x"));

    @BeforeEach
    void setUp() {
        when(usage.record(anyString(), any(), anyString())).thenReturn(Mono.empty());
    }

    private void moderator(String name) {
        when(moderators.verify(exchange)).thenReturn(Mono.just(new ActingModerator(name, brandX)));
    }

    @Test
    void aVerifiedModerator_locksAnOrdinaryMember_asThemselves_inTheirBrand() {
        moderator("mira");
        when(targets.requireOrdinaryMember("alice", "mira")).thenReturn(Mono.empty());
        when(domainLocks.lock(any(), any(), any(), any(), any())).thenReturn(Mono.empty());

        StepVerifier.create(controller.lock("ROLE_MATRIX_DOMAINLOCKED", "alice", new DomainLockRequest(null, null, " spam "), exchange))
                .expectNextCount(0).verifyComplete();
        verify(domainLocks).lock("ROLE_MATRIX_DOMAINLOCKED", "alice", "spam", "mira", brandX);
    }

    @Test
    void aProtectedTarget_isNeverWritten() {
        moderator("mira");
        when(targets.requireOrdinaryMember("ann", "mira"))
                .thenReturn(Mono.error(ApiException.forbidden("a moderator may not act on a member who holds ROLE_ADMIN")));

        StepVerifier.create(controller.suspend("ROLE_MATRIX", "ann", null, exchange))
                .expectError(ApiException.class).verify();
        StepVerifier.create(controller.lock("ROLE_MATRIX_DOMAINLOCKED", "ann", null, exchange))
                .expectError(ApiException.class).verify();
        StepVerifier.create(controller.clear("ROLE_MATRIX", "ann", exchange))
                .expectError(ApiException.class).verify();
        StepVerifier.create(controller.unlock("ROLE_MATRIX_DOMAINLOCKED", "ann", exchange))
                .expectError(ApiException.class).verify();
        verify(suspensions, never()).suspend(any(), any(), any(), any(), any(), any(), any());
        verify(suspensions, never()).clearByHandle(any(), any(), any(), any());
        verify(domainLocks, never()).lock(any(), any(), any(), any(), any());
        verify(domainLocks, never()).unlock(any(), any(), any(), any());
    }

    @Test
    void anUnverifiedModerator_isRefused_beforeTheTargetIsEvenChecked() {
        when(moderators.verify(exchange)).thenReturn(Mono.error(ApiException.unauthorized("missing")));

        StepVerifier.create(controller.suspend("ROLE_MATRIX", "alice", null, exchange))
                .expectError(ApiException.class).verify();
        verify(targets, never()).requireOrdinaryMember(anyString(), anyString());
        verify(suspensions, never()).suspend(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    void aLift_clearsByHandle_asTheModerator() {
        moderator("mira");
        when(targets.requireOrdinaryMember("google:alice@x.com", "mira")).thenReturn(Mono.empty());
        when(suspensions.clearByHandle(any(), any(), any(), any())).thenReturn(Mono.just(1L));

        StepVerifier.create(controller.clear("ROLE_MASTODON", "google:alice@x.com", exchange))
                .assertNext(r -> assertThat(r.getBody()).containsEntry("cleared", 1L))
                .verifyComplete();
        verify(suspensions).clearByHandle("ROLE_MASTODON", "google:alice@x.com", "mira", brandX);
        verify(usage).record(eq("mira"), eq(List.of("mod")), eq("mod.access-restore"));
    }
}

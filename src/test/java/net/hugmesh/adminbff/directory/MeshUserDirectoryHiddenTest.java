package net.hugmesh.adminbff.directory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import net.hugmesh.commons.web.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * A member can hide from the member directory (hugmesh-generator#1565). The guarantee that matters is that
 * EVERY search finder carries the predicate, so a hidden member can never be listed by any scope, a
 * SUPERADMIN's included; and that the switch is keyed by the Casdoor subject, never a name.
 */
class MeshUserDirectoryHiddenTest {

    MeshUserDirectoryRepository repo;
    MeshUserDirectoryService service;
    MeshUserDirectoryInternalController controller;

    @BeforeEach
    void setUp() {
        repo = mock(MeshUserDirectoryRepository.class);
        MemberDirectoryDiscoveryService discovery = mock(MemberDirectoryDiscoveryService.class);
        service = new MeshUserDirectoryService(repo, mock(net.hugmesh.commons.security.DomainRegistry.class),
                mock(RoleTierResolver.class), discovery);
        controller = new MeshUserDirectoryInternalController(service, discovery);
    }

    @Test
    void the_search_predicate_excludes_hidden_members_for_every_scope() throws Exception {
        // VISIBLE is the WHERE shared by searchInIssuers, searchInIssuersOrUnstamped and searchAll, so one
        // assertion on it covers a scoped member and a superadmin alike.
        assertThat(MeshUserDirectoryRepository.VISIBLE).contains("directory_hidden = FALSE");
        for (String finder : new String[] {"searchInIssuers", "searchInIssuersOrUnstamped", "searchAll",
                "searchAllExcept"}) {
            var q = java.util.Arrays.stream(MeshUserDirectoryRepository.class.getMethods())
                    .filter(m -> m.getName().equals(finder)).findFirst().orElseThrow()
                    .getAnnotation(org.springframework.data.r2dbc.repository.Query.class).value();
            assertThat(q).as(finder).startsWith("SELECT").contains("FROM account WHERE registration_complete");
        }
    }

    @Test
    void an_exact_name_lookup_is_not_discovery_so_it_keeps_labelling_people_the_caller_has() {
        assertThat(MeshUserDirectoryRepository.LOOKUP).doesNotContain("directory_hidden");
    }

    @Test
    void a_member_hides_by_casdoor_subject() {
        when(repo.setHidden("sub-alice", true)).thenReturn(Mono.just(1L));
        StepVerifier.create(controller.setVisibility(
                        new MeshUserDirectoryInternalController.VisibilityRequest("sub-alice", true)))
                .expectNext(new MeshUserDirectoryInternalController.Visibility(true))
                .verifyComplete();
        verify(repo).setHidden("sub-alice", true);
    }

    @Test
    void hiding_an_unknown_subject_is_a_404_not_a_silent_success() {
        when(repo.setHidden("sub-ghost", true)).thenReturn(Mono.just(0L));
        StepVerifier.create(controller.setVisibility(
                        new MeshUserDirectoryInternalController.VisibilityRequest("sub-ghost", true)))
                .expectError(ApiException.class)
                .verify();
    }

    @Test
    void a_blank_subject_changes_nothing() {
        StepVerifier.create(service.setHidden("  ", true)).expectNext(false).verifyComplete();
        StepVerifier.create(service.isHidden(null)).expectNext(false).verifyComplete();
        verify(repo, never()).setHidden(anyString(), anyBoolean());
        verify(repo, never()).isHidden(anyString());
    }

    @Test
    void reading_the_switch_defaults_to_visible_for_an_unknown_subject() {
        when(repo.isHidden("sub-ghost")).thenReturn(Mono.empty());
        when(repo.isHidden("sub-bob")).thenReturn(Mono.just(true));
        StepVerifier.create(service.isHidden("sub-ghost")).expectNext(false).verifyComplete();
        StepVerifier.create(controller.visibility("sub-bob"))
                .expectNext(new MeshUserDirectoryInternalController.Visibility(true))
                .verifyComplete();
    }
}

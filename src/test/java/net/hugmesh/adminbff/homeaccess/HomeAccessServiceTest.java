package net.hugmesh.adminbff.homeaccess;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.web.ApiException;

class HomeAccessServiceTest {

    private static final HomeGroup KITCHEN = new HomeGroup("main-house", "kitchen");
    private static final HomeGroup MAIN_HOUSE = HomeGroup.building("main-house");
    private static final HomeGroup ANNEX_HALL = new HomeGroup("annex", "hall");

    private final FakeCasdoor casdoor = new FakeCasdoor()
            .user("mia", "hugmesh/home--main-house", "hugmesh/headscale")
            .user("bob", "hugmesh/headscale");
    private final DomainRegistry domains = new DomainRegistry("https://id.example",
            "https://id.example=default,https://id.brand.example=brand");

    @Test
    void aManagerPutsSomeoneInARoomOfTheirBuildingAndTakesThemOutAgain() {
        service().add(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groupsOf("bob")).containsExactly("hugmesh/headscale", "hugmesh/home--main-house--kitchen");
        assertThat(casdoor.groups).contains("home--main-house--kitchen");

        service().remove(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groupsOf("bob")).containsExactly("hugmesh/headscale");
    }

    @Test
    void theLastPersonTakenOutOfARoomTakesItsGroupWithThem() {
        service().add(manager("mia"), KITCHEN, "bob").block();
        service().remove(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groups).doesNotContain("home--main-house--kitchen");
        assertThat(casdoor.writes).filteredOn(w -> w.startsWith("/api/delete-group")).hasSize(1);
    }

    @Test
    void aRoomSomeoneStillUsesKeepsItsGroup() {
        casdoor.user("zed");
        service().add(manager("mia"), KITCHEN, "bob").block();
        service().add(manager("mia"), KITCHEN, "zed").block();
        service().remove(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groups).contains("home--main-house--kitchen");
        assertThat(casdoor.groupsOf("zed")).contains("hugmesh/home--main-house--kitchen");
        assertThat(casdoor.writes).noneMatch(w -> w.startsWith("/api/delete-group"));
    }

    @Test
    void aWholeBuildingsGroupGoesWithItsLastHolder() {
        Authentication admin = caller("ada", "https://id.example", "ROLE_ADMIN");
        HomeGroup annex = HomeGroup.building("annex");
        service().add(admin, annex, "bob").block();
        assertThat(casdoor.groups).contains("home--annex");
        service().remove(admin, annex, "bob").block();
        assertThat(casdoor.groups).doesNotContain("home--annex");
        assertThat(casdoor.groupsOf("bob")).containsExactly("hugmesh/headscale");
    }

    @Test
    void someoneAddedJustBeforeTheDeleteKeepsTheGroup() {
        casdoor.user("zed");
        service().add(manager("mia"), KITCHEN, "bob").block();
        // another manager's add lands between the check and the delete; Casdoor refuses the delete
        casdoor.beforeGroupDelete = () -> casdoor.groupsOf("zed").add("hugmesh/home--main-house--kitchen");
        service().remove(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groups).contains("home--main-house--kitchen");
        assertThat(casdoor.groupsOf("bob")).containsExactly("hugmesh/headscale");
    }

    @Test
    void aGroupDeletedDuringAnAddIsMadeAgain() {
        // a removal that emptied the room deletes its group after this add made sure of it
        casdoor.beforeUserWrite = () -> casdoor.groups.remove("home--main-house--kitchen");
        service().add(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groupsOf("bob")).contains("hugmesh/home--main-house--kitchen");
        assertThat(casdoor.groups).contains("home--main-house--kitchen");
    }

    @Test
    void aFailedCleanUpStillReportsTheRemoval() {
        casdoor.refuseGroupDeletes = true;
        service().add(manager("mia"), KITCHEN, "bob").block();
        service().remove(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groupsOf("bob")).containsExactly("hugmesh/headscale");
        assertThat(casdoor.groups).contains("home--main-house--kitchen");

        // the next removal from the room tries again
        casdoor.refuseGroupDeletes = false;
        service().remove(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groups).doesNotContain("home--main-house--kitchen");
    }

    @Test
    void aManagerCannotTouchAnotherBuilding() {
        refused(() -> service().add(manager("mia"), ANNEX_HALL, "bob").block(), HttpStatus.FORBIDDEN);
        refused(() -> service().remove(manager("mia"), ANNEX_HALL, "bob").block(), HttpStatus.FORBIDDEN);
        refused(() -> service().people(manager("mia"), ANNEX_HALL).block(), HttpStatus.FORBIDDEN);
        assertThat(casdoor.writes).isEmpty();
    }

    @Test
    void aRoomGrantDoesNotMakeItsHolderAManagerOfTheBuilding() {
        casdoor.user("max", "hugmesh/home--main-house--kitchen", "hugmesh/home--main-house-2");
        refused(() -> service().add(manager("max"), KITCHEN, "bob").block(), HttpStatus.FORBIDDEN);
        casdoor.user("nina", "hugmesh/home--main-house--kitchen");
        refused(() -> service().requireAnyBuilding(manager("nina")).block(), HttpStatus.FORBIDDEN);
        service().requireAnyBuilding(manager("mia")).block();
    }

    @Test
    void aManagerWhoLosesTheBuildingLosesItWithTheSameToken() {
        Authentication mia = manager("mia");
        service().add(mia, KITCHEN, "bob").block();
        casdoor.groupsOf("mia").clear();
        refused(() -> service().remove(mia, KITCHEN, "bob").block(), HttpStatus.FORBIDDEN);
    }

    @Test
    void onlyAnAdministratorGivesAWholeBuilding() {
        refused(() -> service().add(manager("mia"), MAIN_HOUSE, "bob").block(), HttpStatus.FORBIDDEN);
        service().add(caller("ada", "https://id.example", "ROLE_ADMIN"), MAIN_HOUSE, "bob").block();
        assertThat(casdoor.groupsOf("bob")).contains("hugmesh/home--main-house");
    }

    @Test
    void anotherBrandsAdministratorIsRefused() {
        Authentication other = caller("ada", "https://id.brand.example", "ROLE_ADMIN");
        refused(() -> service().add(other, KITCHEN, "bob").block(), HttpStatus.FORBIDDEN);
        refused(() -> service().requireAnyBuilding(other).block(), HttpStatus.FORBIDDEN);
        Authentication brandManager = caller("mia", "https://id.brand.example", "ROLE_HOME_MANAGER");
        refused(() -> service().add(brandManager, KITCHEN, "bob").block(), HttpStatus.FORBIDDEN);
    }

    @Test
    void theMeshsOwnPeopleAreServedWhateverItsDomainIsCalled() {
        var renamed = new DomainRegistry("https://id.example", "https://id.example=acme,https://id.brand.example=brand");
        var service = new HomeAccessService(casdoor.client(), renamed, "https://id.example");
        service.add(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groupsOf("bob")).contains("hugmesh/home--main-house--kitchen");
        refused(() -> service.add(caller("ada", "https://id.brand.example", "ROLE_ADMIN"), KITCHEN, "bob").block(),
                HttpStatus.FORBIDDEN);
    }

    @Test
    void theHomeRoleAloneChangesNothing() {
        casdoor.user("hal", "hugmesh/home--main-house");
        refused(() -> service().add(caller("hal", "https://id.example", "ROLE_HOME"), KITCHEN, "bob").block(),
                HttpStatus.FORBIDDEN);
    }

    @Test
    void theListNamesRoomAndBuildingHoldersAndWhoLacksTheRole() {
        casdoor.user("zed", "hugmesh/home--main-house--kitchen").user("kim", "hugmesh/home--main-house--kitchen-2");
        casdoor.roles.put("ROLE_HOME_MANAGER", List.of("hugmesh/mia"));
        casdoor.roles.put("ROLE_WIKI", List.of("hugmesh/zed"));
        assertThat(service().people(manager("mia"), KITCHEN).block()).containsExactly(
                new HomePerson("mia", "MIA", true, true), new HomePerson("zed", "ZED", false, false));
        assertThat(service().people(manager("mia"), MAIN_HOUSE).block())
                .containsExactly(new HomePerson("mia", "MIA", true, true));
    }

    @Test
    void anUnknownOrDisabledAccountIsNotAdded() {
        refused(() -> service().add(manager("mia"), KITCHEN, "ghost").block(), HttpStatus.NOT_FOUND);
        casdoor.users.get("bob").put("isForbidden", true);
        refused(() -> service().add(manager("mia"), KITCHEN, "bob").block(), HttpStatus.CONFLICT);
        assertThat(casdoor.writes).isEmpty();
    }

    @Test
    void aDisabledManagerIsRefused() {
        casdoor.users.get("mia").put("isForbidden", true);
        refused(() -> service().add(manager("mia"), KITCHEN, "bob").block(), HttpStatus.FORBIDDEN);
    }

    @Test
    void aWriteThatAnotherWriteOverwroteIsDoneAgain() {
        int[] left = {1};
        casdoor.beforeUserWrite = () -> {
            // another writer, working from an older copy, wins the first round
            casdoor.loseUserWrites = left[0]-- > 0;
        };
        service().add(manager("mia"), KITCHEN, "bob").block();
        assertThat(casdoor.groupsOf("bob")).contains("hugmesh/home--main-house--kitchen", "hugmesh/headscale");
    }

    @Test
    void aWriteCasdoorNeverKeepsIsReportedNotClaimed() {
        casdoor.loseUserWrites = true;
        refused(() -> service().add(manager("mia"), KITCHEN, "bob").block(), HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(casdoor.writes).filteredOn(w -> w.startsWith("/api/update-user")).hasSize(3);
    }

    @Test
    void aRefusalInsideA200IsAFailure() {
        casdoor.refuseAll = true;
        Authentication admin = caller("ada", "https://id.example", "ROLE_ADMIN");
        refused(() -> service().add(admin, KITCHEN, "bob").block(), HttpStatus.SERVICE_UNAVAILABLE);
        refused(() -> service().people(admin, KITCHEN).block(), HttpStatus.SERVICE_UNAVAILABLE);
    }

    @Test
    void withNoCredentialEveryCallSaysSo() {
        var dark = new HomeAccessService(new HomeCasdoorClient(null, "hugmesh"), domains, "https://id.example");
        refused(() -> dark.people(caller("ada", "https://id.example", "ROLE_ADMIN"), KITCHEN).block(),
                HttpStatus.SERVICE_UNAVAILABLE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "Kitchen", "a--b", "-a", "a-", "a/b", "a b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
    void aNameThatCouldReachAnotherGroupIsRefused(String slug) {
        refused(() -> new HomeGroup("main-house", slug), HttpStatus.BAD_REQUEST);
        refused(() -> HomeGroup.building(slug), HttpStatus.BAD_REQUEST);
    }

    private HomeAccessService service() {
        return new HomeAccessService(casdoor.client(), domains, "https://id.example");
    }

    private static Authentication manager(String name) {
        return caller(name, "https://id.example", "ROLE_HOME_MANAGER");
    }

    private static Authentication caller(String name, String issuer, String role) {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").subject("id-" + name).claim("iss", issuer).build();
        return new JwtAuthenticationToken(jwt, AuthorityUtils.createAuthorityList(role));
    }

    private static void refused(org.assertj.core.api.ThrowableAssert.ThrowingCallable call, HttpStatus status) {
        assertThatThrownBy(call).isInstanceOfSatisfying(ApiException.class,
                e -> assertThat(e.status()).isEqualTo(status));
    }
}

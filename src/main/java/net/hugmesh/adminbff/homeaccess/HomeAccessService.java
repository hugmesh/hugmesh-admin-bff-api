package net.hugmesh.adminbff.homeaccess;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;

import net.hugmesh.adminbff.homeaccess.HomeCasdoorClient.Account;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import net.hugmesh.commons.web.ApiException;
import reactor.core.publisher.Mono;

/**
 * Who may put whom into which room.
 * <ul>
 *   <li>An ADMIN of the served domain, or a SUPERADMIN: any building and any room.</li>
 *   <li>A HOME_MANAGER: the rooms of the buildings they look after. Which ones is read from Casdoor
 *       on every call, not from their token, so a manager who loses a building loses it at once.
 *       They cannot hand out a whole building: with the manager role that group makes a manager.</li>
 * </ul>
 * The groups live in the mesh's own Casdoor, so only people who signed in there are served: someone
 * signed in through another brand's Casdoor is refused whatever their roles. SUPERADMIN crosses.
 */
@Service
class HomeAccessService {

    /** Any of these opens the home app; without one a room grant has no effect. */
    static final Set<String> APP_ROLES =
            Set.of("ROLE_HOME", "ROLE_HOME_MANAGER", "ROLE_HOME_KIOSK", "ROLE_ADMIN", "ROLE_SUPERADMIN");

    private final HomeCasdoorClient casdoor;
    private final DomainRegistry domains;
    private final String servedDomain;

    HomeAccessService(HomeCasdoorClient casdoor, DomainRegistry domains,
                      @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri:}") String mainIssuer) {
        this.casdoor = casdoor;
        this.domains = domains;
        this.servedDomain = domains.domainOf(mainIssuer);
    }

    /** Everyone who may use the room: their own grant, or the whole building. Sorted by name. */
    Mono<List<HomePerson>> people(Authentication caller, HomeGroup target) {
        return requireLooksAfter(caller, target.building()).then(Mono.defer(() -> {
            HomeGroup whole = HomeGroup.building(target.building());
            Mono<List<Account>> own = target.wholeBuilding() ? Mono.just(List.of()) : casdoor.members(target);
            return Mono.zip(own, casdoor.members(whole), casdoor.roleMembers(APP_ROLES))
                    .map(t -> merge(t.getT1(), t.getT2(), t.getT3()));
        }));
    }

    Mono<Void> add(Authentication caller, HomeGroup target, String username) {
        return requireMayChange(caller, target)
                .then(Mono.defer(() -> existing(username)))
                .flatMap(account -> account.disabled()
                        ? Mono.error(ApiException.conflict("This account is disabled."))
                        : casdoor.ensureGroup(target)
                                .then(Mono.defer(() -> casdoor.setMembership(username, target, true)))
                                // a removal that emptied the group may have deleted it in between
                                .then(Mono.defer(() -> casdoor.ensureGroup(target))));
    }

    /**
     * Takes the group off the account, then deletes the group if nobody is left in it. The removal
     * is what was asked for: when only the clean-up fails (Casdoor's warning is logged), the call
     * still succeeds, and the next removal from that group tries the clean-up again.
     */
    Mono<Void> remove(Authentication caller, HomeGroup target, String username) {
        return requireMayChange(caller, target)
                .then(Mono.defer(() -> existing(username)))
                .flatMap(account -> casdoor.setMembership(username, target, false)
                        .then(Mono.defer(() -> casdoor.removeIfEmpty(target)
                                .onErrorResume(ApiException.class, e -> Mono.empty()))));
    }

    /** For the people search: an admin, or a manager who looks after at least one building. */
    Mono<Void> requireAnyBuilding(Authentication caller) {
        return isAdmin(caller) ? requireServedDomain(caller) : callerGroups(caller).flatMap(groups ->
                groups.stream().anyMatch(g -> g.matches(".*/home--" + HomeGroup.SLUG))
                        ? Mono.empty() : Mono.error(ApiException.forbidden("You do not look after a building.")));
    }

    private Mono<Void> requireMayChange(Authentication caller, HomeGroup target) {
        if (target.wholeBuilding() && !isAdmin(caller)) {
            return Mono.error(ApiException.forbidden("Only an administrator can give someone a whole building."));
        }
        return requireLooksAfter(caller, target.building());
    }

    private Mono<Void> requireLooksAfter(Authentication caller, String building) {
        if (isAdmin(caller)) {
            return requireServedDomain(caller);
        }
        String needed = "/" + HomeGroup.building(building).groupName();
        return callerGroups(caller).flatMap(groups -> groups.stream().anyMatch(g -> g.endsWith(needed))
                ? Mono.empty() : Mono.error(ApiException.forbidden("You do not look after this building.")));
    }

    /** A manager's groups as Casdoor has them now. */
    private Mono<List<String>> callerGroups(Authentication caller) {
        if (!has(caller, "ROLE_HOME_MANAGER") || !(caller.getPrincipal() instanceof Jwt jwt)
                || jwt.getSubject() == null) {
            return Mono.error(ApiException.forbidden("Only a building manager or an administrator can do this."));
        }
        return requireServedDomain(caller)
                .then(Mono.defer(() -> casdoor.accountById(jwt.getSubject())))
                .filter(account -> !account.disabled())
                .switchIfEmpty(Mono.error(() -> ApiException.forbidden("This account is disabled.")))
                .map(Account::groups);
    }

    private Mono<Void> requireServedDomain(Authentication caller) {
        PrincipalDomain scope = PrincipalDomain.of(caller, domains);
        return scope.superadmin() || scope.domain().equals(servedDomain) ? Mono.empty()
                : Mono.error(ApiException.forbidden("Home and building management is not set up for your domain."));
    }

    private Mono<Account> existing(String username) {
        return casdoor.accountByName(username)
                .switchIfEmpty(Mono.error(() -> ApiException.notFound("There is no account with this username.")));
    }

    private static List<HomePerson> merge(List<Account> room, List<Account> whole, Set<String> appRoles) {
        Map<String, HomePerson> byName = new LinkedHashMap<>();
        room.forEach(a -> byName.put(a.username(), person(a, false, appRoles)));
        whole.forEach(a -> byName.put(a.username(), person(a, true, appRoles)));
        List<HomePerson> out = new ArrayList<>(byName.values());
        out.sort(Comparator.comparing(HomePerson::displayName, String.CASE_INSENSITIVE_ORDER)
                .thenComparing(HomePerson::username));
        return out;
    }

    private static HomePerson person(Account a, boolean whole, Set<String> appRoles) {
        return new HomePerson(a.username(), a.displayName(), whole, appRoles.contains(a.username()));
    }

    private static boolean isAdmin(Authentication caller) {
        return has(caller, "ROLE_ADMIN") || has(caller, "ROLE_SUPERADMIN");
    }

    private static boolean has(Authentication caller, String authority) {
        return caller != null && caller.getAuthorities().stream().anyMatch(a -> authority.equals(a.getAuthority()));
    }
}

package net.hugmesh.adminbff.homeaccess;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import io.swagger.v3.oas.annotations.Operation;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import net.hugmesh.adminbff.directory.MeshUserDirectoryService;
import net.hugmesh.adminbff.usage.UsageService;
import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.commons.security.PrincipalDomain;
import reactor.core.publisher.Mono;

/**
 * Room access for home and building management. The home BFF calls this with the CALLER'S OWN token
 * when a building manager or an administrator uses its room screen, so the home BFF holds no
 * Casdoor credential and gains no right its user does not have. {@link HomeAccessService} decides;
 * only {@code home--...} groups can be named here.
 *
 * <p>It is not under {@code /bff/admin/**} because a building manager is not an administrator, nor
 * under {@code /bff/internal/**} because it trusts the person's token, not the calling service.
 */
@RestController
@RequestMapping("/bff/home-access")
@Validated
@PreAuthorize("hasAnyRole('HOME_MANAGER','ADMIN','SUPERADMIN')")
class HomeAccessController {

    private static final Logger log = LoggerFactory.getLogger(HomeAccessController.class);
    private static final String USERNAME = "[^/\\s\\p{Cntrl}]{1,100}";
    private static final int SEARCH_LIMIT = 10;

    private final HomeAccessService access;
    private final MeshUserDirectoryService directory;
    private final DomainRegistry domains;
    private final UsageService usage;

    HomeAccessController(HomeAccessService access, MeshUserDirectoryService directory, DomainRegistry domains,
                         UsageService usage) {
        this.access = access;
        this.directory = directory;
        this.domains = domains;
        this.usage = usage;
    }

    /** One search hit: only the username, never an address. */
    record Match(String username) {
    }

    @Operation(summary = "Find people to add to a room", operationId = "homeAccessSearch")
    @GetMapping("/people")
    Mono<List<Match>> search(@RequestParam(name = "q", defaultValue = "") @Size(max = 100) String q,
                             Authentication caller) {
        return access.requireAnyBuilding(caller)
                .then(Mono.defer(() -> directory.search(PrincipalDomain.of(caller, domains), q, SEARCH_LIMIT)))
                .map(rows -> rows.stream().map(u -> new Match(u.username())).toList());
    }

    @Operation(summary = "Who holds a whole building", operationId = "homeAccessBuildingPeople")
    @GetMapping("/{building}/people")
    Mono<List<HomePerson>> buildingPeople(@PathVariable String building, Authentication caller) {
        return access.people(caller, HomeGroup.building(building));
    }

    @Operation(summary = "Who may use a room", operationId = "homeAccessRoomPeople")
    @GetMapping("/{building}/rooms/{room}/people")
    Mono<List<HomePerson>> roomPeople(@PathVariable String building, @PathVariable String room, Authentication caller) {
        return access.people(caller, new HomeGroup(building, room));
    }

    @Operation(summary = "Give someone a whole building", operationId = "homeAccessAddToBuilding")
    @PutMapping("/{building}/people/{username}")
    Mono<ResponseEntity<Void>> addToBuilding(@PathVariable String building,
                                             @PathVariable @Pattern(regexp = USERNAME) String username,
                                             Authentication caller) {
        return change(caller, HomeGroup.building(building), username, true);
    }

    @Operation(summary = "Take a whole building from someone", operationId = "homeAccessRemoveFromBuilding")
    @DeleteMapping("/{building}/people/{username}")
    Mono<ResponseEntity<Void>> removeFromBuilding(@PathVariable String building,
                                                  @PathVariable @Pattern(regexp = USERNAME) String username,
                                                  Authentication caller) {
        return change(caller, HomeGroup.building(building), username, false);
    }

    @Operation(summary = "Let someone use a room", operationId = "homeAccessAddToRoom")
    @PutMapping("/{building}/rooms/{room}/people/{username}")
    Mono<ResponseEntity<Void>> addToRoom(@PathVariable String building, @PathVariable String room,
                                         @PathVariable @Pattern(regexp = USERNAME) String username,
                                         Authentication caller) {
        return change(caller, new HomeGroup(building, room), username, true);
    }

    @Operation(summary = "Take a room from someone", operationId = "homeAccessRemoveFromRoom")
    @DeleteMapping("/{building}/rooms/{room}/people/{username}")
    Mono<ResponseEntity<Void>> removeFromRoom(@PathVariable String building, @PathVariable String room,
                                              @PathVariable @Pattern(regexp = USERNAME) String username,
                                              Authentication caller) {
        return change(caller, new HomeGroup(building, room), username, false);
    }

    private Mono<ResponseEntity<Void>> change(Authentication caller, HomeGroup target, String username, boolean add) {
        String action = add ? "home.room-grant" : "home.room-revoke";
        return (add ? access.add(caller, target, username) : access.remove(caller, target, username))
                .then(Mono.fromSupplier(() -> {
                    log.info("[home-access] {} group={} user={} by={}", action, target.groupName(), username,
                            caller.getName());
                    usage.record(caller.getName(), caller.getAuthorities().stream()
                            .map(a -> a.getAuthority().replaceFirst("^ROLE_", "")).toList(), action).subscribe();
                    return ResponseEntity.noContent().<Void>build();
                }));
    }
}

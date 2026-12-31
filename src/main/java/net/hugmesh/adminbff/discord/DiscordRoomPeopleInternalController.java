package net.hugmesh.adminbff.discord;

import jakarta.validation.constraints.Pattern;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * user-bff's question for the chat's member list: who on Discord can read the channel behind this Matrix room. It is
 * read-only, so user-bff needs no share in the bridge's admin token, which can also post and change roles. user-bff
 * checks that the person asking is in the room.
 */
@RestController
@RequestMapping("/bff/internal/discord-room-people")
@Validated
public class DiscordRoomPeopleInternalController {

    private final DiscordBridgeClient bridge;

    public DiscordRoomPeopleInternalController(DiscordBridgeClient bridge) {
        this.bridge = bridge;
    }

    @GetMapping
    public Mono<ResponseEntity<Map<String, Object>>> people(@RequestParam @Pattern(regexp = "![^\\s]{1,254}") String room) {
        return bridge.roomPeople(room).map(ResponseEntity::ok).defaultIfEmpty(ResponseEntity.notFound().build());
    }
}

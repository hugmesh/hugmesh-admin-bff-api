package net.hugmesh.adminbff.discord;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import net.hugmesh.adminbff.account.RegistrationDomainResolver;
import net.hugmesh.adminbff.discord.DiscordBridgeClient.Channel;
import net.hugmesh.adminbff.discord.DiscordBridgeClient.Server;
import net.hugmesh.adminbff.discord.DiscordBridgeClient.Servers;
import net.hugmesh.adminbff.discord.DiscordServerInviteRepository.OpenServer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * "Every member of this Discord server may join" (hugmesh-generator#1669). An admin opens a server for their own
 * domain; at sign-up the bridge's bot is asked whether the person is in one of the open servers. Nobody's
 * membership is stored, and leaving the server later does not close an account that already exists.
 */
@Service
public class DiscordServerInviteService {

    /** Each open server is one question to Discord per sign-up. */
    static final int MAX_OPEN = 20;

    private static final Logger log = LoggerFactory.getLogger(DiscordServerInviteService.class);

    /** {@code present}: the bot is in the server now. An open server it has left lets nobody in. */
    public record ServerView(String id, String name, List<Channel> channels, boolean open, boolean present) {
        public ServerView {
            channels = List.copyOf(channels);
        }
    }

    /** {@code state}: {@code ok}, {@code not-set-up} (this mesh has no bridge) or {@code unreachable}. */
    public record View(String state, String inviteUrl, List<ServerView> servers) {
        public View {
            servers = List.copyOf(servers);
        }
    }

    private final DiscordServerInviteRepository repo;
    private final DiscordBridgeClient bridge;

    public DiscordServerInviteService(DiscordServerInviteRepository repo, DiscordBridgeClient bridge) {
        this.repo = repo;
        this.bridge = bridge;
    }

    public Mono<View> view(String domain) {
        Mono<View> now = !bridge.configured() ? Mono.just(new View("not-set-up", null, List.of()))
                : bridge.servers().map(s -> new View("ok", s.inviteUrl(), s.servers().stream()
                                .map(x -> new ServerView(x.id(), x.name(), x.channels(), false, true)).toList()))
                        .onErrorResume(e -> {
                            log.warn("[discord-servers] the bridge did not answer: {}", e.toString());
                            return Mono.just(new View("unreachable", null, List.of()));
                        });
        return Mono.zip(now, repo.openServers(domain).collectList(), DiscordServerInviteService::merge);
    }

    /** The bot's servers, marked open or not, then the open ones the bot is not in. */
    private static View merge(View now, List<OpenServer> open) {
        Map<String, OpenServer> left = new LinkedHashMap<>();
        open.forEach(o -> left.put(o.serverId(), o));
        List<ServerView> out = new ArrayList<>();
        for (ServerView s : now.servers()) {
            out.add(new ServerView(s.id(), s.name(), s.channels(), left.remove(s.id()) != null, true));
        }
        left.values().forEach(o -> out.add(new ServerView(o.serverId(), o.name(), List.of(), true, false)));
        return new View(now.state(), now.inviteUrl(), out);
    }

    public Mono<View> open(String domain, String serverId, String actor) {
        if (RegistrationDomainResolver.admitsNoInvite(domain)) {
            return Mono.error(new ResponseStatusException(HttpStatus.CONFLICT,
                    "your account belongs to no domain of this mesh, so there is nothing to invite people to"));
        }
        return withServer(serverId, s -> repo.openServers(domain).count().flatMap(n -> n >= MAX_OPEN
                ? Mono.<Void>error(new ResponseStatusException(HttpStatus.CONFLICT,
                        "at most " + MAX_OPEN + " Discord servers can be open; close one first"))
                : repo.open(domain, s.id(), cut(s.name()), actor)))
                .then(Mono.defer(() -> view(domain)));
    }

    public Mono<View> close(String domain, String serverId) {
        return repo.close(domain, serverId).then(Mono.defer(() -> view(domain)));
    }

    /** Post the join message in a channel of a server that is open for this domain. */
    public Mono<Void> announce(String domain, String serverId, String channelId, String message) {
        return repo.openServers(domain).any(o -> o.serverId().equals(serverId)).flatMap(open -> !open
                ? Mono.<Void>error(new ResponseStatusException(HttpStatus.CONFLICT,
                        "open this server first; until then its members cannot join"))
                : withServer(serverId, s -> s.channels().stream().anyMatch(c -> c.id().equals(channelId))
                        ? bridge.post(channelId, message)
                        : Mono.error(new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT,
                                "the bot cannot see that channel"))));
    }

    /**
     * Is this Discord user a member of a server that is open for {@code domain}? Fails closed: no domain, no
     * bridge, or no answer from Discord is "no". {@code userId} must come from Discord itself, never from a form.
     */
    public Mono<Boolean> admits(String userId, String domain) {
        if (RegistrationDomainResolver.admitsNoInvite(domain) || !bridge.configured()) {
            return Mono.just(false);
        }
        return repo.openServers(domain)
                .concatMap(o -> bridge.isMember(o.serverId(), userId).onErrorResume(e -> {
                    log.warn("[discord-servers] could not check membership in server {}: {}", o.serverId(), e.toString());
                    return Mono.just(false);
                }), 1)
                .any(Boolean.TRUE::equals);
    }

    private Mono<Void> withServer(String serverId, Function<Server, Mono<Void>> then) {
        if (!bridge.configured()) {
            return Mono.error(new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,
                    "the Discord bridge is not set up on this mesh"));
        }
        return bridge.servers()
                .onErrorMap(e -> new ResponseStatusException(HttpStatus.BAD_GATEWAY, "the Discord bridge could not be reached"))
                .map(Servers::servers).flatMapMany(Flux::fromIterable)
                .filter(s -> s.id().equals(serverId)).next()
                .switchIfEmpty(Mono.error(new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT,
                        "the bot is not in that Discord server")))
                .flatMap(then);
    }

    private static String cut(String s) {
        return s.length() <= 100 ? s : s.substring(0, 100);
    }
}

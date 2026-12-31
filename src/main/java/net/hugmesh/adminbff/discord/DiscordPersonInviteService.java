package net.hugmesh.adminbff.discord;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import net.hugmesh.adminbff.discord.DiscordBridgeClient.Person;
import net.hugmesh.adminbff.discord.DiscordPersonInviteRepository.Row;
import net.hugmesh.adminbff.member.MemberCreateService;
import net.hugmesh.adminbff.account.RegistrationDomainResolver;
import net.hugmesh.commons.web.ApiException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Invite chosen people from Discord. Each gets an account that is ready, with the chosen roles and their Discord name
 * and picture, and that only their own Discord account opens. Nobody is told by that: a personal message is a step
 * of its own, for one person, and a person gets one at most, ever, from this mesh.
 */
@Service
public class DiscordPersonInviteService {

    /** Said under every message, so that it is true and nobody can leave it out. */
    static final String FOOTER = "\n\nYou do not have to join, and this bot will not write to you about it again.";

    /** {@code username} is a suggestion of the administrator; blank takes the Discord name. */
    public record Choice(String id, String username) { }

    /** {@code error} is null when the account is ready. */
    public record Result(String id, String name, String username, String error) { }

    private final DiscordPersonInviteRepository repo;
    private final DiscordBridgeClient bridge;
    private final MemberCreateService members;

    public DiscordPersonInviteService(DiscordPersonInviteRepository repo, DiscordBridgeClient bridge, MemberCreateService members) {
        this.repo = repo;
        this.bridge = bridge;
        this.members = members;
    }

    public Mono<List<Row>> invited(String domain) {
        return repo.all(domain).collectList();
    }

    public Mono<List<Person>> people(String serverId) {
        return configured().then(Mono.defer(() -> bridge.people(serverId)));
    }

    public Mono<Person> person(String id) {
        return configured().then(Mono.defer(() -> bridge.person(id)));
    }

    /** One after the other: giving a role rewrites its list of members, and two at once would lose one. */
    public Mono<List<Result>> prepare(String domain, Set<String> actorRoles, String actor, List<Choice> people, List<String> roles) {
        if (RegistrationDomainResolver.admitsNoInvite(domain)) {
            return Mono.error(new ApiException(HttpStatus.CONFLICT,
                    "your account belongs to no domain of this mesh, so there is nothing to invite people to"));
        }
        return configured().thenMany(Flux.fromIterable(people))
                .concatMap(c -> bridge.person(c.id())
                        .flatMap(p -> prepareOne(domain, actorRoles, actor, c, p, roles))
                        .onErrorResume(e -> Mono.just(new Result(c.id(), "", "", why(e)))))
                .collectList();
    }

    private Mono<Result> prepareOne(String domain, Set<String> actorRoles, String actor, Choice c, Person p, List<String> roles) {
        String username = c.username() == null || c.username().isBlank() ? usernameFrom(p.username())
                : c.username().trim().toLowerCase(Locale.ROOT);
        String name = cut(p.name());
        return repo.take(domain, p.id(), name, username, roles.isEmpty() ? List.of("USER") : roles, actor)
                .flatMap(taken -> !taken ? Mono.<Result>error(ApiException.conflict("is invited already"))
                        : members.createLinked(actorRoles, username, name, p.picture(), p.id(), roles)
                                .map(made -> new Result(p.id(), name, made.username(), null))
                                .onErrorResume(e -> repo.release(domain, p.id()).then(Mono.error(e))))
                .onErrorResume(e -> Mono.just(new Result(p.id(), name, username, why(e))));
    }

    /** Take an invitation back, with the account. Only while nobody has signed in to it. */
    public Mono<Void> withdraw(String domain, String id) {
        return invitation(domain, id).flatMap(row -> members.linkedId(row.username(), id)
                .flatMap(casdoorId -> repo.used(row.username(), casdoorId).flatMap(used -> used || row.joined()
                        ? Mono.<Void>error(ApiException.conflict("has signed in already; use Members to remove the account"))
                        : members.deleteLinked(row.username(), id)))
                .then(Mono.defer(() -> repo.release(domain, id))));
    }

    /** Send the one personal message. Without a clear "not delivered" it counts as sent. */
    public Mono<Void> write(String domain, String id, String text) {
        return configured().then(invitation(domain, id)).flatMap(row -> row.joined()
                ? Mono.<Void>error(ApiException.conflict("has joined already"))
                : repo.claimMessage(domain, id).flatMap(mine -> !mine
                        ? Mono.<Void>error(ApiException.conflict("already got the one message; nobody gets a second"))
                        : bridge.write(id, text.trim() + FOOTER).onErrorResume(e -> e instanceof ApiException a
                                && a.status().is4xxClientError() ? repo.unclaimMessage(domain, id).then(Mono.error(e)) : Mono.error(e))));
    }

    private Mono<Row> invitation(String domain, String id) {
        return repo.one(domain, id).switchIfEmpty(Mono.error(ApiException.notFound("this person is not invited")));
    }

    private Mono<Void> configured() {
        return bridge.configured() ? Mono.empty()
                : Mono.error(new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "the Discord bridge is not set up on this mesh"));
    }

    /** A Discord name as a username here; it may still be too short or taken, and is then refused with the reason. */
    static String usernameFrom(String discord) {
        String s = discord.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("^[^a-z]+|-+$", "");
        return s.length() > 31 ? s.substring(0, 31) : s;
    }

    private static String cut(String s) {
        return s.length() <= 100 ? s : s.substring(0, 100);
    }

    private static String why(Throwable e) {
        return e instanceof ApiException ? e.getMessage() : "something went wrong; try again";
    }
}

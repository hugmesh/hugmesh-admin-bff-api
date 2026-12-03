package net.hugmesh.adminbff.memberdefaults;

import net.hugmesh.adminbff.account.RegistrationDomainResolver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.List;

/**
 * Bootstrap for "default service roles for new members": lets the deployment (Studio, via
 * {@code MEMBER_DEFAULT_ROLES=forum,matrix}) switch the policy on for a fresh mesh without an
 * admin having to open the panel first.
 *
 * <p>It only ever FILLS AN EMPTY policy for the deployment's registration domain, so a choice an
 * admin makes in the panel is never overwritten by a restart. Caveat: an admin who clears the
 * list leaves it empty, and the next restart seeds it again while the variable is still set;
 * remove the variable to retire the bootstrap. Unknown names are dropped by
 * {@link MemberDefaultRolesService#set}, so this can never grant a non-service role.
 */
@Component
public class MemberDefaultRolesSeeder {

    private static final Logger log = LoggerFactory.getLogger(MemberDefaultRolesSeeder.class);

    private final MemberDefaultRolesService service;
    private final RegistrationDomainResolver domains;
    private final List<String> seed;

    public MemberDefaultRolesSeeder(MemberDefaultRolesService service,
                                    RegistrationDomainResolver domains,
                                    @Value("${app.member-defaults.seed:}") @Nullable String seed) {
        this.service = service;
        this.domains = domains;
        this.seed = parse(seed);
    }

    /** Comma/space separated service names to a clean list; blank gives an empty list. */
    static List<String> parse(@Nullable String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        return Arrays.stream(raw.split("[,\\s]+")).filter(s -> !s.isBlank()).toList();
    }

    @EventListener(ApplicationReadyEvent.class)
    public void seedOnStartup() {
        if (seed.isEmpty()) {
            return;
        }
        String domain = domains.forRegistration(null);
        List<String> valid = seed.stream().filter(MemberDefaultRolesService::isService).toList();
        if (valid.size() != seed.size()) {
            log.warn("[member-defaults] MEMBER_DEFAULT_ROLES has names that are not service roles; "
                    + "using only {} (allowed: {})", valid, MemberDefaultRolesService.SERVICES.keySet());
        }
        service.configured(domain)
                .filter(List::isEmpty)
                .flatMap(empty -> service.set(domain, valid))
                .subscribe(set -> log.info("[member-defaults] seeded {} for domain {} from MEMBER_DEFAULT_ROLES", set, domain),
                        e -> log.warn("[member-defaults] seeding failed: {}", e.toString()));
    }
}

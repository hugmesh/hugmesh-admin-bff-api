package net.hugmesh.adminbff.themepolicy;

import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import net.hugmesh.adminbff.theme.DomainTheme;
import net.hugmesh.adminbff.theme.DomainThemeService;
import net.hugmesh.adminbff.themepolicy.ThemePolicyResolver.Effective;
import net.hugmesh.commons.security.PrincipalDomain;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * The theme policy of a domain: rules at the domain, role and member level, and the resolution of
 * what a member sees (hugmesh-generator#1583). A domain ADMIN reaches their own domain only; a
 * SUPERADMIN any domain, reusing the domain-theme rule so the two can never disagree.
 */
@Service
public class ThemePolicyService {

    static final Pattern THEME_ID = Pattern.compile("^[a-z0-9][a-z0-9-]{0,63}$");
    static final Pattern ROLE = Pattern.compile("^[A-Z][A-Z_]{1,31}$");
    static final Pattern MEMBER = Pattern.compile("^[A-Za-z0-9._@:-]{1,128}$");
    static final int MAX_SET = 600;

    private final ThemePolicyRepository repository;
    private final DomainThemeService themes;

    public ThemePolicyService(ThemePolicyRepository repository, DomainThemeService themes) {
        this.repository = repository;
        this.themes = themes;
    }

    public boolean canManage(PrincipalDomain scope, String domain) {
        String d = DomainTheme.normalizeDomain(domain);
        return !d.isEmpty() && themes.canManage(scope, d);
    }

    public Flux<ThemePolicyRule> rules(PrincipalDomain scope, String domain) {
        return guard(scope, domain).thenMany(Flux.defer(() -> repository.findByDomain(DomainTheme.normalizeDomain(domain))));
    }

    public Mono<Void> put(PrincipalDomain scope, String domain, String ruleScope, String subject, Set<String> allowed,
                          String forced, String defaultTheme, String by) {
        String d = DomainTheme.normalizeDomain(domain);
        String subj = ThemePolicyRule.DOMAIN.equals(ruleScope) ? "" : subject;
        String why = problem(ruleScope, subj, allowed, forced, defaultTheme);
        if (why != null) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, why));
        }
        return guard(scope, domain).then(Mono.defer(() -> repository.upsert(
                new ThemePolicyRule(d, ruleScope, subj, allowed, blankToNull(forced), blankToNull(defaultTheme), by))));
    }

    public Mono<Void> remove(PrincipalDomain scope, String domain, String ruleScope, String subject) {
        String subj = ThemePolicyRule.DOMAIN.equals(ruleScope) ? "" : subject;
        return guard(scope, domain).then(Mono.defer(() ->
                repository.delete(DomainTheme.normalizeDomain(domain), ruleScope, subj).then()));
    }

    /** What this member would see: the answer the picker and the renderer are both given. */
    public Mono<Effective> resolve(PrincipalDomain scope, String domain, List<String> rolesMostPrivilegedFirst,
                                   String member, String ownPick, String platformDefault) {
        return rules(scope, domain).collectList().map(all -> resolveFrom(all, rolesMostPrivilegedFirst, member,
                ownPick, platformDefault));
    }

    /**
     * The same answer for a SERVICE caller (user-bff), which has already resolved the member's domain
     * from their validated JWT and reaches this through the internal-token-guarded route. There is no
     * admin scope to check; the domain is just the key. A blank domain resolves to no policy at all.
     */
    public Mono<Effective> resolveInternal(String domain, List<String> rolesMostPrivilegedFirst, String member,
                                           String ownPick, String platformDefault) {
        String d = DomainTheme.normalizeDomain(domain);
        if (d.isEmpty()) {
            return Mono.just(resolveFrom(List.of(), rolesMostPrivilegedFirst, member, ownPick, platformDefault));
        }
        return repository.findByDomain(d).collectList()
                .map(all -> resolveFrom(all, rolesMostPrivilegedFirst, member, ownPick, platformDefault));
    }

    static Effective resolveFrom(List<ThemePolicyRule> all, List<String> roles, String member, String ownPick,
                                 String platformDefault) {
        ThemePolicyRule domain = all.stream().filter(r -> ThemePolicyRule.DOMAIN.equals(r.scope())).findFirst().orElse(null);
        ThemePolicyRule mine = member == null ? null : all.stream()
                .filter(r -> ThemePolicyRule.MEMBER.equals(r.scope()) && r.subject().equals(member)).findFirst().orElse(null);
        List<ThemePolicyRule> roleRules = roles.stream().flatMap(role -> all.stream()
                .filter(r -> ThemePolicyRule.ROLE.equals(r.scope()) && r.subject().equals(role))).toList();
        return ThemePolicyResolver.resolve(domain, roleRules, mine, ownPick, platformDefault);
    }

    /** What is wrong with a rule, or null. */
    static String problem(String scope, String subject, Set<String> allowed, String forced, String defaultTheme) {
        if (!List.of(ThemePolicyRule.DOMAIN, ThemePolicyRule.ROLE, ThemePolicyRule.MEMBER).contains(scope)) {
            return "scope must be domain, role or member";
        }
        if (ThemePolicyRule.ROLE.equals(scope) && (subject == null || !ROLE.matcher(subject).matches())) {
            return "a role rule needs a role name such as USER or MOD";
        }
        if (ThemePolicyRule.MEMBER.equals(scope) && (subject == null || !MEMBER.matcher(subject).matches())) {
            return "a member rule needs the member's account name";
        }
        if (allowed != null) {
            if (allowed.size() > MAX_SET) {
                return "at most " + MAX_SET + " themes in one set";
            }
            for (String id : allowed) {
                if (id == null || !THEME_ID.matcher(id).matches()) {
                    return "'" + id + "' is not a theme id";
                }
            }
        }
        for (String id : new String[] {forced, defaultTheme}) {
            if (id != null && !id.isBlank() && !THEME_ID.matcher(id).matches()) {
                return "'" + id + "' is not a theme id";
            }
        }
        return null;
    }

    private Mono<Void> guard(PrincipalDomain scope, String domain) {
        return canManage(scope, domain) ? Mono.empty()
                : Mono.error(new ResponseStatusException(HttpStatus.FORBIDDEN,
                        "not permitted to manage the theme policy for domain '" + domain + "'"));
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}

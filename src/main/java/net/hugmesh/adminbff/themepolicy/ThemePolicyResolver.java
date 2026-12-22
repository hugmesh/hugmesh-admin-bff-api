package net.hugmesh.adminbff.themepolicy;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * What theme a member gets, and what they may pick. Pure: the rules go in, the answer comes out.
 *
 * <p>Precedence (hugmesh-generator#1583, operator decisions 2026-12-22):
 * <ol>
 *   <li><b>forced</b>: the member's rule, else the first of the member's roles that forces one
 *       (the caller lists roles most-privileged first), else the domain's;</li>
 *   <li>the member's own pick, if it is allowed;</li>
 *   <li>the member's default, the first role default, the domain default, each only if allowed;</li>
 *   <li>the platform default.</li>
 * </ol>
 *
 * <p><b>Allowed</b> starts at the domain's set (null = every theme in the catalogue). A role's set
 * NARROWS it (a role can never see more than the domain offers). A member's set ADDS to it. A forced
 * theme is always allowed, so forcing never contradicts itself.
 */
public final class ThemePolicyResolver {

    /** The answer. {@code allowed == null} means every catalogue theme. */
    public record Effective(String theme, boolean forced, Set<String> allowed, String source) {
        public Effective {
            allowed = allowed == null ? null : Set.copyOf(allowed);
        }

        @Override
        public Set<String> allowed() {
            return allowed == null ? null : Set.copyOf(allowed);
        }

        /** May this member pick that theme themselves? Never while forced. */
        public boolean mayPick(String id) {
            return !forced && (allowed == null || allowed.contains(id));
        }
    }

    private ThemePolicyResolver() {
    }

    public static Effective resolve(ThemePolicyRule domain, List<ThemePolicyRule> roles, ThemePolicyRule member,
                                    String ownPick, String platformDefault) {
        Set<String> allowed = allowedSet(domain, roles, member);

        String forced = null;
        String source = null;
        if (member != null && present(member.forced())) {
            forced = member.forced();
            source = "member-forced";
        } else {
            for (ThemePolicyRule r : roles) {
                if (present(r.forced())) {
                    forced = r.forced();
                    source = "role-forced";
                    break;
                }
            }
            if (forced == null && domain != null && present(domain.forced())) {
                forced = domain.forced();
                source = "domain-forced";
            }
        }
        if (forced != null) {
            Set<String> withForced = allowed == null ? null : new HashSet<>(allowed);
            if (withForced != null) {
                withForced.add(forced);
            }
            return new Effective(forced, true, withForced, source);
        }
        if (present(ownPick) && (allowed == null || allowed.contains(ownPick))) {
            return new Effective(ownPick, false, allowed, "own");
        }
        if (member != null && usable(member.defaultTheme(), allowed)) {
            return new Effective(member.defaultTheme(), false, allowed, "member-default");
        }
        for (ThemePolicyRule r : roles) {
            if (usable(r.defaultTheme(), allowed)) {
                return new Effective(r.defaultTheme(), false, allowed, "role-default");
            }
        }
        if (domain != null && usable(domain.defaultTheme(), allowed)) {
            return new Effective(domain.defaultTheme(), false, allowed, "domain-default");
        }
        return new Effective(platformDefault, false, allowed, "platform-default");
    }

    private static Set<String> allowedSet(ThemePolicyRule domain, List<ThemePolicyRule> roles, ThemePolicyRule member) {
        Set<String> allowed = domain == null || domain.allowed() == null ? null : new HashSet<>(domain.allowed());
        for (ThemePolicyRule r : roles) {
            if (r.allowed() == null) {
                continue;
            }
            if (allowed == null) {
                allowed = new HashSet<>(r.allowed());
            } else {
                allowed.retainAll(r.allowed());
            }
        }
        if (member != null && member.allowed() != null) {
            if (allowed == null) {
                // Everything is already allowed; a member's additions add nothing.
                return null;
            }
            allowed.addAll(member.allowed());
        }
        return allowed;
    }

    private static boolean usable(String id, Set<String> allowed) {
        return present(id) && (allowed == null || allowed.contains(id));
    }

    private static boolean present(String s) {
        return s != null && !s.isBlank();
    }
}

package net.hugmesh.adminbff.themepolicy;

import java.util.Set;

/**
 * One rule of the theme policy. {@code allowed == null} means "not restricted at this level";
 * an empty set means "nothing offered here".
 */
public record ThemePolicyRule(String domain, String scope, String subject, Set<String> allowed,
                              String forced, String defaultTheme, String updatedBy) {

    public static final String DOMAIN = "domain";
    public static final String ROLE = "role";
    public static final String MEMBER = "member";

    public ThemePolicyRule {
        allowed = allowed == null ? null : Set.copyOf(allowed);
    }

    @Override
    public Set<String> allowed() {
        return allowed == null ? null : Set.copyOf(allowed);
    }
}

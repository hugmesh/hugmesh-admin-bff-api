package net.hugmesh.adminbff.config;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import net.hugmesh.commons.security.DomainRegistry;

/**
 * Refuses to arm the cut-over re-stamp when the DATA shows this is not a first single-brand
 * cut-over: a row already sits in a domain other than {@code default} and the target.
 * That is the shape left by narrowing app.tenancy.issuers from several pairs to one, where
 * the {@code default} rows may be SUPERADMIN writes rather than legacy rows. Ported from
 * hugmesh-wiki-bff-api's {@code RestampDataGuard} (issue #22 there).
 *
 * <p>No database URL, or a database that cannot be reached, allows: the changeset then
 * runs or fails on its own terms. An error while inspecting a reachable database refuses.
 */
final class RestampDataGuard {

    static final String RESTAMP_CHANGESET_ID = "470-restamp-default-domain-to-brand";

    /** Every table the re-stamp moves; kept in step with 470-restamp-default-domain.xml. */
    static final List<String> TABLES = List.of(
            "access_suspension",
            "domain_lock",
            "device_ssh_license",
            "announcement",
            "oidc_provider_default_roles",
            "game_server_domain_offer",
            "game_instance",
            "workload_console_grant",
            "desktop_app_catalog",
            "desktop_sudo_grant",
            "desktop_install_request",
            "role_mfa_policy",
            "backup_destination",
            "backup_set",
            "admin_ssh_issued_key",
            "allowlist",
            "namespace_grant",
            "backup_history",
            "mastodon_appearance_default",
            "account_appeal");

    record Verdict(boolean refuse, String reason) {
        static Verdict allow() {
            return new Verdict(false, null);
        }

        static Verdict refuse(final String reason) {
            return new Verdict(true, reason);
        }
    }

    private RestampDataGuard() {
    }

    static Verdict check(final String url, final String user, final String password,
            final String target) {
        if (url == null || url.isBlank()) {
            return Verdict.allow();
        }
        Properties props = new Properties();
        if (user != null) {
            props.setProperty("user", user);
        }
        if (password != null) {
            props.setProperty("password", password);
        }
        props.setProperty("loginTimeout", "10");
        Connection conn;
        try {
            conn = DriverManager.getConnection(url, props);
        } catch (SQLException e) {
            return Verdict.allow();
        }
        try (Connection c = conn) {
            if (alreadyExecuted(c)) {
                return Verdict.allow();
            }
            List<String> foreign = foreignDomains(c, target);
            if (foreign.isEmpty()) {
                return Verdict.allow();
            }
            return Verdict.refuse("the database already holds rows in a domain other than '"
                    + DomainRegistry.DEFAULT_DOMAIN + "' and '" + target + "' " + foreign
                    + ", so this is not a first single-brand cut-over; its '"
                    + DomainRegistry.DEFAULT_DOMAIN + "' rows may be SUPERADMIN writes. Run the"
                    + " pre-flight in 470-restamp-default-domain.xml and supply"
                    + " admin.restamp.target.domain explicitly if the cut-over is intended");
        } catch (SQLException e) {
            return Verdict.refuse("the database could not be inspected to confirm the re-stamp"
                    + " is safe (" + e.getMessage() + "), so it fails closed");
        }
    }

    private static List<String> foreignDomains(final Connection c, final String target)
            throws SQLException {
        List<String> foreign = new ArrayList<>();
        for (String table : TABLES) {
            if (!exists(c, table)) {
                continue;
            }
            try (PreparedStatement ps = c.prepareStatement(probe(table))) {
                ps.setString(1, DomainRegistry.DEFAULT_DOMAIN);
                ps.setString(2, target);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        foreign.add(table + ":" + rs.getString(1));
                    }
                }
            }
        }
        return foreign;
    }

    /** One constant probe per table, so no SQL is ever built from a value. */
    private static String probe(final String table) {
        return switch (table) {
            case "access_suspension" ->
                "SELECT DISTINCT domain FROM access_suspension WHERE domain <> ? AND domain <> ?";
            case "domain_lock" ->
                "SELECT DISTINCT domain FROM domain_lock WHERE domain <> ? AND domain <> ?";
            case "device_ssh_license" ->
                "SELECT DISTINCT domain FROM device_ssh_license WHERE domain <> ? AND domain <> ?";
            case "announcement" ->
                "SELECT DISTINCT domain FROM announcement WHERE domain <> ? AND domain <> ?";
            case "oidc_provider_default_roles" ->
                "SELECT DISTINCT domain FROM oidc_provider_default_roles WHERE domain <> ? AND domain <> ?";
            case "game_server_domain_offer" ->
                "SELECT DISTINCT domain FROM game_server_domain_offer WHERE domain <> ? AND domain <> ?";
            case "game_instance" ->
                "SELECT DISTINCT domain FROM game_instance WHERE domain <> ? AND domain <> ?";
            case "workload_console_grant" ->
                "SELECT DISTINCT domain FROM workload_console_grant WHERE domain <> ? AND domain <> ?";
            case "desktop_app_catalog" ->
                "SELECT DISTINCT domain FROM desktop_app_catalog WHERE domain <> ? AND domain <> ?";
            case "desktop_sudo_grant" ->
                "SELECT DISTINCT domain FROM desktop_sudo_grant WHERE domain <> ? AND domain <> ?";
            case "desktop_install_request" ->
                "SELECT DISTINCT domain FROM desktop_install_request WHERE domain <> ? AND domain <> ?";
            case "role_mfa_policy" ->
                "SELECT DISTINCT domain FROM role_mfa_policy WHERE domain <> ? AND domain <> ?";
            case "backup_destination" ->
                "SELECT DISTINCT domain FROM backup_destination WHERE domain <> ? AND domain <> ?";
            case "backup_set" ->
                "SELECT DISTINCT domain FROM backup_set WHERE domain <> ? AND domain <> ?";
            case "admin_ssh_issued_key" ->
                "SELECT DISTINCT domain FROM admin_ssh_issued_key WHERE domain <> ? AND domain <> ?";
            case "allowlist" ->
                "SELECT DISTINCT domain FROM allowlist WHERE domain <> ? AND domain <> ?";
            case "namespace_grant" ->
                "SELECT DISTINCT domain FROM namespace_grant WHERE domain <> ? AND domain <> ?";
            case "backup_history" ->
                "SELECT DISTINCT domain FROM backup_history WHERE domain <> ? AND domain <> ?";
            case "mastodon_appearance_default" ->
                "SELECT DISTINCT domain FROM mastodon_appearance_default WHERE domain <> ? AND domain <> ?";
            case "account_appeal" ->
                "SELECT DISTINCT domain FROM account_appeal WHERE domain <> ? AND domain <> ?";
            default -> throw new IllegalArgumentException(table);
        };
    }

    private static boolean exists(final Connection c, final String table) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT to_regclass(?) IS NOT NULL")) {
            ps.setString(1, table);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getBoolean(1);
            }
        }
    }

    private static boolean alreadyExecuted(final Connection c) throws SQLException {
        if (!exists(c, "databasechangelog")) {
            return false;
        }
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT count(*) FROM databasechangelog WHERE id = ?")) {
            ps.setString(1, RESTAMP_CHANGESET_ID);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getInt(1) > 0;
            }
        }
    }
}

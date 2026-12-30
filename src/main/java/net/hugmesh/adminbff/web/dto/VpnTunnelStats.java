package net.hugmesh.adminbff.web.dto;

import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.PositiveOrZero;
import org.jspecify.annotations.Nullable;

/**
 * The optional {@code tunnel} part of {@code PUT /bff/admin/egress-vpn/report}
 * (hugmesh-generator#1575): the tunnel's own counters as the node reads them
 * (sysfs {@code /sys/class/net/<if>/statistics}). Telemetry only.
 *
 * <ul>
 *   <li>{@code interfaceName} — the tunnel interface, e.g. {@code wg0}.</li>
 *   <li>{@code up} — the interface exists and is up.</li>
 *   <li>{@code lastHandshake} — the latest handshake, Unix seconds; 0 or absent = never or not
 *       read (today's agent reads sysfs counters only and leaves it out).</li>
 *   <li>{@code rxBytes} / {@code txBytes} — bytes received / sent over the tunnel.</li>
 * </ul>
 */
public record VpnTunnelStats(
        @Pattern(regexp = "^[a-zA-Z0-9_.-]{1,15}$", message = "interfaceName is not an interface name")
        @Nullable
        String interfaceName,

        @Nullable Boolean up,

        @PositiveOrZero(message = "lastHandshake must not be negative")
        @Nullable
        Long lastHandshake,

        @PositiveOrZero(message = "rxBytes must not be negative")
        @Nullable
        Long rxBytes,

        @PositiveOrZero(message = "txBytes must not be negative")
        @Nullable
        Long txBytes) {
}

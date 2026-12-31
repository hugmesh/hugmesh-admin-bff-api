package net.hugmesh.adminbff.web.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * One interface in a node's link report (hugmesh-generator#1575), as the node reads it from
 * sysfs ({@code /sys/class/net/<if>}). Telemetry only.
 *
 * <ul>
 *   <li>{@code name} — the interface, e.g. {@code eth0} or {@code end0}.</li>
 *   <li>{@code operState} — the kernel's {@code operstate}: {@code up}, {@code down},
 *       {@code dormant}, {@code lowerlayerdown}, {@code notpresent}, {@code testing} or
 *       {@code unknown}.</li>
 *   <li>{@code addresses} — its addresses in CIDR form ({@code 192.168.1.20/24}); at most 8.</li>
 *   <li>{@code speedMbps} — the negotiated speed; absent when the driver does not say.</li>
 *   <li>{@code rxBytes}, {@code txBytes}, {@code rxErrors}, {@code txErrors} — the counters.</li>
 * </ul>
 */
public record LinkStats(
        @NotBlank(message = "name is required")
        @Pattern(regexp = "^[a-zA-Z0-9_.-]{1,15}$", message = "name is not an interface name")
        String name,

        @Pattern(regexp = "^(up|down|dormant|lowerlayerdown|notpresent|testing|unknown)$",
                message = "operState is not a kernel operstate")
        @Nullable
        String operState,

        @Size(max = 8, message = "too many addresses")
        @Nullable
        List<@Pattern(regexp = "^[0-9a-fA-F:.]{2,45}(/[0-9]{1,3})?$", message = "not an address") String> addresses,

        @PositiveOrZero(message = "speedMbps must not be negative")
        @Nullable
        Long speedMbps,

        @PositiveOrZero(message = "rxBytes must not be negative") @Nullable Long rxBytes,
        @PositiveOrZero(message = "txBytes must not be negative") @Nullable Long txBytes,
        @PositiveOrZero(message = "rxErrors must not be negative") @Nullable Long rxErrors,
        @PositiveOrZero(message = "txErrors must not be negative") @Nullable Long txErrors) {
}

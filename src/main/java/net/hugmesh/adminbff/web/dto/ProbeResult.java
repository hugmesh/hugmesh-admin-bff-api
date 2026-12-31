package net.hugmesh.adminbff.web.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.PositiveOrZero;
import org.jspecify.annotations.Nullable;

/**
 * One probe in a node's link report (hugmesh-generator#1575): a short ping from the node to a
 * target it was told to watch (its default gateway, the cluster server, or one an operator
 * listed). Telemetry only.
 *
 * <ul>
 *   <li>{@code target} — the address pinged (an IP address).</li>
 *   <li>{@code label} — why the node pinged it: {@code gateway}, {@code server} or
 *       {@code operator}.</li>
 *   <li>{@code sent} / {@code received} — packets sent and answered (1 to 20 sent).</li>
 *   <li>{@code rttMs} — the mean round trip of the answered packets; absent when none came back.</li>
 * </ul>
 */
public record ProbeResult(
        @NotBlank(message = "target is required")
        @Pattern(regexp = "^[0-9a-fA-F:.]{2,45}$", message = "target is not an address")
        String target,

        @Pattern(regexp = "^(gateway|server|operator)$", message = "label is not a probe kind")
        @Nullable
        String label,

        @NotNull(message = "sent is required")
        @Min(value = 1, message = "sent must be at least 1")
        @Max(value = 20, message = "sent must be at most 20")
        Integer sent,

        @NotNull(message = "received is required")
        @PositiveOrZero(message = "received must not be negative")
        Integer received,

        @PositiveOrZero(message = "rttMs must not be negative")
        @Nullable
        Double rttMs) {
}

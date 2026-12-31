package net.hugmesh.adminbff.web.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Body for {@code POST /bff/internal/network/links} (hugmesh-generator#1575, phase 2): what a
 * node's {@code hugmesh-network-report} agent read about its own network. Sent over the same
 * channel and identity as the Tor onion report (the per-device {@code ROLE_NODE_REPORT} token,
 * else the in-cluster SERVICE credential, on top of mTLS). Telemetry only: nothing in it
 * confers access, and an unregistered fingerprint stores nothing.
 *
 * <ul>
 *   <li>{@code machineKeyFp} — the reporting node's {@code machine_key_fp} (required).</li>
 *   <li>{@code checkedAt} — when the node read its counters and ran its probes, RFC 3339 UTC.</li>
 *   <li>{@code links} — one entry per physical interface ({@link LinkStats}); at most 16.</li>
 *   <li>{@code probes} — one entry per probe target ({@link ProbeResult}); at most 16.</li>
 * </ul>
 * A report REPLACES the node's previous one, so an interface that went away disappears.
 */
public record NodeLinkReportRequest(
        @NotBlank(message = "machineKeyFp is required")
        @Size(max = 128, message = "machineKeyFp is too long")
        String machineKeyFp,

        @Size(max = 32, message = "checkedAt is too long")
        @Nullable
        String checkedAt,

        @Size(max = 16, message = "too many links")
        @Nullable
        List<@Valid LinkStats> links,

        @Size(max = 16, message = "too many probes")
        @Nullable
        List<@Valid ProbeResult> probes) {
}

package net.hugmesh.adminbff.web.dto;

import jakarta.validation.constraints.Size;
import org.jspecify.annotations.Nullable;

import java.util.Map;

/**
 * The optional {@code health} part of {@code POST /bff/internal/tor/onions}
 * (hugmesh-generator#1575): what the node's own checks found. Telemetry only.
 *
 * <ul>
 *   <li>{@code socksUp} — the node's Tor client answered on its SOCKS port.</li>
 *   <li>{@code checkedAt} — when the node ran the checks, RFC 3339 UTC.</li>
 *   <li>{@code onions} — {@code key -> "up"|"down"}: whether a request to that onion over Tor
 *       got an answer. Key {@code @primary} for the mesh's own onion, else the domain slug.</li>
 * </ul>
 * A health part that breaks these rules is dropped and logged; the onion report it rides on is
 * still stored ({@code NetworkHealthService#recordTor}).
 */
public record TorHealthReport(
        @Nullable Boolean socksUp,

        @Size(max = 32, message = "checkedAt is too long")
        @Nullable
        String checkedAt,

        @Size(max = 65, message = "too many onion checks")
        @Nullable
        Map<String, String> onions) {
}

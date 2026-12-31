package net.hugmesh.adminbff.favicon;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

/**
 * The favicon a page should show, chosen by the request's host (hugmesh-generator#1587).
 *
 * <p>{@code GET /bff/public/favicon.ico} and {@code GET /bff/public/apple-touch-icon.png},
 * UNAUTHENTICATED: a browser fetches the icon for the login page before anyone signs in. The
 * gateway is meant to send {@code /favicon.ico} here (phase 2), so every UI keeps its plain
 * {@code <link rel="icon" href="/favicon.ico">} and none needs a per-domain build.
 *
 * <p>THE HOST. {@code X-Forwarded-Host} when present (the gateway rewrites {@code Host} to the
 * upstream service name), otherwise {@code Host}. Spoofing either only picks which domain's
 * public icon comes back, which anyone can already load from that domain's own pages.
 *
 * <p>ONE ANSWER SHAPE. An unknown host, a disabled domain and a domain with no icon all get the
 * platform default with the same headers, so this endpoint cannot be used to learn which
 * domains are registered. {@code nosniff} is set explicitly (as well as by the security
 * headers) because the bytes were uploaded by a domain admin; the stored type was read from
 * the file and SVG is never stored. {@code no-cache} plus the ETag: a browser revalidates and
 * gets a body-less 304 while the icon is unchanged, and sees a new icon on its next load.
 */
@RestController
public class DomainFaviconPublicController {

    private final DomainFaviconService service;

    public DomainFaviconPublicController(DomainFaviconService service) {
        this.service = service;
    }

    @Operation(summary = "The favicon for the requesting host", operationId = "domainFaviconIco")
    @ApiResponse(responseCode = "200", description = "OK", content = @Content(
            mediaType = "image/*", schema = @Schema(type = "string", format = "binary")))
    @GetMapping("/bff/public/favicon.ico")
    public Mono<ResponseEntity<byte[]>> favicon(ServerHttpRequest request) {
        return service.forHost(host(request)).map(DomainFaviconPublicController::serve);
    }

    @Operation(summary = "The Apple touch icon for the requesting host",
            operationId = "domainFaviconTouchIcon")
    @ApiResponse(responseCode = "200", description = "OK", content = @Content(
            mediaType = "image/*", schema = @Schema(type = "string", format = "binary")))
    @GetMapping("/bff/public/apple-touch-icon.png")
    public Mono<ResponseEntity<byte[]>> touchIcon(ServerHttpRequest request) {
        return service.touchIconForHost(host(request)).map(DomainFaviconPublicController::serve);
    }

    public static String host(ServerHttpRequest request) {
        String forwarded = request.getHeaders().getFirst("X-Forwarded-Host");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded;
        }
        return request.getHeaders().getFirst("Host");
    }

    private static ResponseEntity<byte[]> serve(DomainFavicon f) {
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType(f.contentType()))
                .cacheControl(CacheControl.noCache().cachePublic())
                .eTag(f.etag())
                .header("X-Content-Type-Options", "nosniff")
                .body(f.bytes());
    }
}

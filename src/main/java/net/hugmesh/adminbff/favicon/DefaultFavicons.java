package net.hugmesh.adminbff.favicon;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;

/**
 * The platform default icons, Mochi (hugmesh-generator#1586), shipped as classpath resources
 * under {@code favicon/}: a 16/32/48 {@code favicon.ico} and a 180 px
 * {@code apple-touch-icon.png}. See {@code favicon/CREDIT.md} for the artwork's licence.
 *
 * <p>Read once. A missing resource fails the start rather than serving an empty icon.
 */
final class DefaultFavicons {

    static final String ICO_RESOURCE = "/favicon/favicon.ico";
    static final String TOUCH_RESOURCE = "/favicon/apple-touch-icon.png";

    private DefaultFavicons() {
    }

    static DomainFavicon icon() {
        return Holder.ICON;
    }

    static DomainFavicon touchIcon() {
        return Holder.TOUCH;
    }

    private static final class Holder {
        static final DomainFavicon ICON = load(ICO_RESOURCE, FaviconSniffer.Kind.ICO);
        static final DomainFavicon TOUCH = load(TOUCH_RESOURCE, FaviconSniffer.Kind.PNG);
    }

    private static DomainFavicon load(String resource, FaviconSniffer.Kind kind) {
        try (InputStream in = DefaultFavicons.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("default favicon resource missing: " + resource);
            }
            byte[] bytes = in.readAllBytes();
            return new DomainFavicon(bytes, kind.contentType(),
                    "default-" + DomainFaviconService.etagOf(bytes));
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read default favicon " + resource, e);
        }
    }
}

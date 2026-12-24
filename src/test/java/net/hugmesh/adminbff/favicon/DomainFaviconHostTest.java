package net.hugmesh.adminbff.favicon;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** How a request host is reduced to the name looked up in the registry. */
class DomainFaviconHostTest {

    @Test
    void portCaseTrailingDotAndCommaListAreRemoved() {
        assertThat(DomainFaviconService.normalizeHost("Login.ACME.test:8443"))
                .isEqualTo("login.acme.test");
        assertThat(DomainFaviconService.normalizeHost("acme.test.")).isEqualTo("acme.test");
        assertThat(DomainFaviconService.normalizeHost(" a.acme.test , proxy.internal"))
                .isEqualTo("a.acme.test");
    }

    @Test
    void anythingThatIsNotAPlainDnsName_isNull() {
        assertThat(DomainFaviconService.normalizeHost(null)).isNull();
        assertThat(DomainFaviconService.normalizeHost("")).isNull();
        assertThat(DomainFaviconService.normalizeHost("[::1]:8443")).isNull();
        assertThat(DomainFaviconService.normalizeHost("a b")).isNull();
        assertThat(DomainFaviconService.normalizeHost("acme.test/x")).isNull();
        assertThat(DomainFaviconService.normalizeHost("x".repeat(254))).isNull();
    }

    @Test
    void theEtag_isAStableContentHash() {
        byte[] a = FaviconBytes.png(32, 32);
        assertThat(DomainFaviconService.etagOf(a)).hasSize(32).isEqualTo(
                DomainFaviconService.etagOf(a.clone()));
        assertThat(DomainFaviconService.etagOf(FaviconBytes.png(64, 64)))
                .isNotEqualTo(DomainFaviconService.etagOf(a));
    }
}

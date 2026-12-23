package net.hugmesh.adminbff.servicecatalog;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The certificate leg ships dark, and refuses to wire half-configured. */
class ServiceCertConfigTest {

    @Test
    void shipsDark() {
        assertThat(new ServiceCertProperties().isEnabled()).isFalse();
    }

    @Test
    void enabledWithoutAToken_failsTheBoot_withoutEchoingAnything() {
        ServiceCertProperties p = new ServiceCertProperties();
        p.setEnabled(true);
        assertThatThrownBy(() -> ServiceCertConfig.requireConfigured(p))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("no Vault token");
        p.setVaultToken("s.secret-value");
        assertThatCode(() -> ServiceCertConfig.requireConfigured(p)).doesNotThrowAnyException();
        assertThat(p.toString()).doesNotContain("s.secret-value");
        p.setPkiMount(" ");
        assertThatThrownBy(() -> ServiceCertConfig.requireConfigured(p))
                .isInstanceOf(IllegalStateException.class);
    }
}

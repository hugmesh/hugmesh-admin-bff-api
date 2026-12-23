package net.hugmesh.adminbff.servicecatalog;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code app.appstore.certs.*}: how the App-Store effector requests a provisioned service's
 * mTLS certificate from an app profile's {@code certs} section (service-catalog-ui#3, second
 * slice).
 *
 * <p>SHIPS DARK: {@link #enabled} defaults to {@code false}. While it is false no
 * {@link ServiceCertIssuer} exists, a profile's {@code certs} stay recorded only (logged as not
 * consumed, as before this slice) and nothing is written to Vault or added to an Application.
 *
 * <p>The Vault token is operator-seeded and needs one thing only: write and delete on
 * {@code <pkiMount>/roles/appstore-*} (the generator's {@code appstore-cert-roles} policy). It
 * defaults EMPTY and is never logged. Enabling without a token or an address fails the context
 * at boot.
 */
@ConfigurationProperties(prefix = "app.appstore.certs")
public class ServiceCertProperties {

    /** Master gate. Default false: no Vault call, no certificate source on any Application. */
    private boolean enabled = false;

    /** Vault's API base URL (HTTPS, chained to the cluster CA the outbound client trusts). */
    private String vaultAddr = "https://vault.vault.svc.cluster.local:8200";

    /** Vault token sent as {@code X-Vault-Token}. Never committed, never logged. */
    private String vaultToken = "";

    /** The PKI mount the per-service roles live on and certificates are issued from. */
    private String pkiMount = "pki_int";

    /** The repository holding the generator's certificate template. */
    private String templateRepoUrl = "https://github.com/hugmesh/hugmesh-generator.git";

    /** The template's directory in that repository. */
    private String templatePath = "specs/cluster/manifests/appstore-service-cert";

    /** The revision of the template to track. */
    private String templateRevision = "main";

    /** A certificate's lifetime when the profile sets no {@code certs.ttl}. */
    private String defaultTtl = "720h";

    /** The role's {@code max_ttl}: no profile can ask for a longer certificate. */
    private String maxTtl = "2160h";

    /** Leaf key family, as the generator's own roles default it ({@code PKI_KEY_TYPE}). */
    private String keyType = "rsa";

    /** Leaf key size ({@code PKI_KEY_BITS}). */
    private int keyBits = 4096;

    /** Signature digest size ({@code PKI_SIG_BITS}). */
    private int signatureBits = 384;

    /** Timeout of one Vault call, in milliseconds. */
    private long timeoutMs = 10_000;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public String getVaultAddr() { return vaultAddr; }
    public void setVaultAddr(String vaultAddr) { this.vaultAddr = vaultAddr; }
    public String getVaultToken() { return vaultToken; }
    public void setVaultToken(String vaultToken) { this.vaultToken = vaultToken; }
    public String getPkiMount() { return pkiMount; }
    public void setPkiMount(String pkiMount) { this.pkiMount = pkiMount; }
    public String getTemplateRepoUrl() { return templateRepoUrl; }
    public void setTemplateRepoUrl(String templateRepoUrl) { this.templateRepoUrl = templateRepoUrl; }
    public String getTemplatePath() { return templatePath; }
    public void setTemplatePath(String templatePath) { this.templatePath = templatePath; }
    public String getTemplateRevision() { return templateRevision; }
    public void setTemplateRevision(String templateRevision) { this.templateRevision = templateRevision; }
    public String getDefaultTtl() { return defaultTtl; }
    public void setDefaultTtl(String defaultTtl) { this.defaultTtl = defaultTtl; }
    public String getMaxTtl() { return maxTtl; }
    public void setMaxTtl(String maxTtl) { this.maxTtl = maxTtl; }
    public String getKeyType() { return keyType; }
    public void setKeyType(String keyType) { this.keyType = keyType; }
    public int getKeyBits() { return keyBits; }
    public void setKeyBits(int keyBits) { this.keyBits = keyBits; }
    public int getSignatureBits() { return signatureBits; }
    public void setSignatureBits(int signatureBits) { this.signatureBits = signatureBits; }
    public long getTimeoutMs() { return timeoutMs; }
    public void setTimeoutMs(long timeoutMs) { this.timeoutMs = timeoutMs; }

    @Override
    public String toString() {
        // Never the token.
        return "ServiceCertProperties{enabled=" + enabled + ", vaultAddr=" + vaultAddr
                + ", pkiMount=" + pkiMount + ", templateRepoUrl=" + templateRepoUrl
                + ", templatePath=" + templatePath + ", templateRevision=" + templateRevision + "}";
    }
}

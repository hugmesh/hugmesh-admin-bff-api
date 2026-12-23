package net.hugmesh.adminbff.argocd;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The REAL {@link ArgoCdClient} — talks to the ArgoCD API server. Modeled on the platform's
 * reactive WebClient clients ({@code CasdoorAdminClient}): a {@link WebClient} with a Bearer
 * token on every call. Wired ONLY when {@code app.appstore.effector.enabled=true}
 * ({@link ArgoCdConfig}); the {@link NoopArgoCdClient} is the ships-dark default.
 *
 * <p>Two operations, mapping to the documented ArgoCD REST API (v2.x):
 * <ul>
 *   <li>{@code createApplication} → {@code POST /api/v1/applications?upsert=true} with the
 *       Application body (source repo/path/targetRevision + destination namespace, an
 *       automated selfHeal+prune syncPolicy). {@code upsert=true} makes the create
 *       idempotent — a re-run updates the existing Application rather than 409ing.</li>
 *   <li>{@code deleteApplication} → {@code DELETE /api/v1/applications/{name}?cascade=true}.
 *       A 404 (already gone) is tolerated as success — teardown is idempotent.</li>
 * </ul>
 *
 * <p>The Application's <i>manifests</i> are synced from Git by ArgoCD (selfHeal is law);
 * this client only creates/deletes the one {@code Application} resource that registers the
 * repo with ArgoCD. The exact body shape is validated against the deployed ArgoCD version
 * at integration time (the same "validate against the live server" caveat the Casdoor
 * client carries); this implements the documented v2.x shape.
 */
public class RestArgoCdClient implements ArgoCdClient {

    private static final Logger log = LoggerFactory.getLogger(RestArgoCdClient.class);

    private final WebClient http;
    private final String project;

    /**
     * Build the client on {@code httpClient} — in production the outbound client-mTLS connector
     * from {@link net.hugmesh.adminbff.config.OutboundMtlsClient} (decisions 81a = A / 81b = B,
     * hugmesh-admin-bff-api#62), whose trust anchors are the cluster CA only. Once
     * hugmesh-generator issues argocd-server's certificate from the cluster CA, that truststore
     * covers it with no ArgoCD special case; ArgoCD's own self-signed certificate is (and stays)
     * refused, and there is no plain-http fallback.
     */
    public RestArgoCdClient(String baseUrl, String authToken, String project, HttpClient httpClient) {
        this(WebClient.builder()
                        .clientConnector(new ReactorClientHttpConnector(httpClient))
                        .baseUrl(baseUrl)
                        .defaultHeader("Authorization", "Bearer " + (authToken == null ? "" : authToken))
                        .build(),
                project);
    }

    /** Test seam — inject a pre-built WebClient (e.g. a stub ExchangeFunction). */
    RestArgoCdClient(WebClient http, String project) {
        this.http = http;
        this.project = project == null || project.isBlank() ? "default" : project;
    }

    @Override
    public Mono<String> createApplication(String name, String repoUrl, String path,
                                          String targetRevision, String destNamespace) {
        return createApplication(name, repoUrl, path, targetRevision, destNamespace, ApplicationOverlay.NONE);
    }

    @Override
    public Mono<String> createApplication(String name, String repoUrl, String path,
                                          String targetRevision, String destNamespace,
                                          ApplicationOverlay overlay) {
        Map<String, Object> body = applicationBody(name, repoUrl, path, targetRevision, destNamespace,
                overlay == null ? ApplicationOverlay.NONE : overlay);
        return http.post()
                .uri(uri -> uri.path("/api/v1/applications").queryParam("upsert", "true").build())
                .bodyValue(body)
                .retrieve()
                .bodyToMono(Map.class)
                .doOnSuccess(r -> log.info("[argocd] created/updated Application '{}' (repo={} ns={})",
                        name, repoUrl, destNamespace))
                .thenReturn(name);
    }

    @Override
    public Mono<Boolean> deleteApplication(String name) {
        return http.delete()
                .uri(uri -> uri.path("/api/v1/applications/{name}")
                        .queryParam("cascade", "true").build(name))
                .retrieve()
                .bodyToMono(Map.class)
                .doOnSuccess(r -> log.info("[argocd] deleted Application '{}'", name))
                .thenReturn(true)
                // 404 = already gone; teardown is idempotent. Any other error is a real
                // failure the caller should retry (returns false rather than erroring out
                // so the expiry loop's propagation_state can record + retry next tick).
                .onErrorResume(e -> {
                    log.warn("[argocd] delete Application '{}' failed (will retry): {}", name, e.toString());
                    return Mono.just(false);
                });
    }

    @Override
    public boolean isReal() {
        return true;
    }

    /** The ArgoCD {@code Application} body: source (repo/path/rev) + destination
     *  (in-cluster, the per-domain namespace) + an automated self-heal+prune syncPolicy.
     *  An overlay's resources become a kustomize patch on that source; its certificate request
     *  makes the body multi-source ({@code spec.sources}): the service's source first, then the
     *  generator's certificate template with its own patches. Package-private for the tests. */
    Map<String, Object> applicationBody(String name, String repoUrl, String path,
                                        String targetRevision, String destNamespace,
                                        ApplicationOverlay overlay) {
        Map<String, Object> source = new LinkedHashMap<>();
        source.put("repoURL", repoUrl);
        source.put("path", path == null || path.isBlank() ? "." : path);
        source.put("targetRevision", targetRevision == null || targetRevision.isBlank()
                ? "HEAD" : targetRevision);
        Map<String, Object> resourcesPatch = overlay.resourcesPatch();
        if (resourcesPatch != null) {
            source.put("kustomize", Map.of("patches", java.util.List.of(resourcesPatch)));
        }

        Map<String, Object> destination = new LinkedHashMap<>();
        destination.put("server", "https://kubernetes.default.svc");
        destination.put("namespace", destNamespace);

        Map<String, Object> automated = new LinkedHashMap<>();
        automated.put("prune", true);
        automated.put("selfHeal", true);
        Map<String, Object> syncPolicy = new LinkedHashMap<>();
        syncPolicy.put("automated", automated);
        syncPolicy.put("syncOptions", java.util.List.of("CreateNamespace=false"));

        Map<String, Object> spec = new LinkedHashMap<>();
        spec.put("project", project);
        ApplicationOverlay.CertSource cert = overlay.cert();
        if (cert == null) {
            spec.put("source", source);
        } else {
            Map<String, Object> certSource = new LinkedHashMap<>();
            certSource.put("repoURL", cert.repoUrl());
            certSource.put("path", cert.path());
            certSource.put("targetRevision", cert.targetRevision());
            certSource.put("kustomize", Map.of("patches", overlay.certPatches()));
            spec.put("sources", java.util.List.of(source, certSource));
        }
        spec.put("destination", destination);
        spec.put("syncPolicy", syncPolicy);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("name", name);

        Map<String, Object> application = new LinkedHashMap<>();
        application.put("metadata", metadata);
        application.put("spec", spec);
        return application;
    }
}

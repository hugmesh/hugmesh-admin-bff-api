package net.hugmesh.adminbff.argocd;

import io.swagger.v3.oas.annotations.Operation;
import net.hugmesh.adminbff.argocd.ArgoAdminModels.*;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.List;
import java.util.concurrent.Callable;

/**
 * The admin console's Argo CD tab: list, inspect and sync Applications, and read/edit the compute
 * (cpu/memory requests and limits) of the workloads they own. ROLE_ADMIN; 503 when not enabled.
 */
@RestController
@RequestMapping("/bff/admin/argocd")
public class ArgoAdminController {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(ArgoAdminController.class);
    private final ArgoAdminService service;

    public ArgoAdminController(ArgoAdminService service) { this.service = service; }

    private <T> Mono<T> run(Callable<T> c) {
        if (!service.available()) {
            return Mono.error(new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Argo CD access is not enabled"));
        }
        return Mono.fromCallable(c).subscribeOn(Schedulers.boundedElastic())
                .onErrorMap(IllegalArgumentException.class, e -> new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage()))
                .onErrorMap(e -> !(e instanceof ResponseStatusException) && !(e instanceof IllegalArgumentException),
                        e -> { log.warn("[argo-admin] cluster call failed: {}", e.toString()); return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Argo CD is unreachable"); });
    }

    private static <T> Mono<T> orNotFound(Mono<T> m) {
        return m.switchIfEmpty(Mono.error(new ResponseStatusException(HttpStatus.NOT_FOUND, "no such application")));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "List Argo CD applications", operationId = "argoAdminList")
    @GetMapping("/applications")
    public Mono<ArgoAppList> list() {
        if (!service.available()) return Mono.just(new ArgoAppList(List.of(), true));
        return run(() -> new ArgoAppList(service.list(), false));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "One application with its resource tree", operationId = "argoAdminGet")
    @GetMapping("/applications/{name}")
    public Mono<ArgoAppDetail> get(@PathVariable String name) {
        return orNotFound(run(() -> service.detail(name)));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Sync an application (type its name to confirm)", operationId = "argoAdminSync")
    @PostMapping("/applications/{name}/sync")
    public Mono<SyncResult> sync(@PathVariable String name, @RequestBody SyncRequest body) {
        if (body == null || !name.equals(body.confirm())) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "confirm must equal the application name"));
        }
        return orNotFound(run(() -> service.sync(name)));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Compute settings of an application's workloads", operationId = "argoAdminWorkloads")
    @GetMapping("/applications/{name}/workloads")
    public Mono<WorkloadResourceList> workloads(@PathVariable String name) {
        return orNotFound(run(() -> {
            List<WorkloadResources> w = service.workloads(name);
            return w == null ? null : new WorkloadResourceList(w, false);
        }));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Edit cpu/memory requests and limits of one workload", operationId = "argoAdminSetResources")
    @PutMapping("/applications/{name}/workloads/{kind}/{workload}/resources")
    public Mono<WorkloadResources> setResources(@PathVariable String name, @PathVariable String kind,
                                                @PathVariable String workload, @RequestBody ResourcesUpdate body) {
        if (!"Deployment".equals(kind) && !"StatefulSet".equals(kind)) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "kind must be Deployment or StatefulSet"));
        }
        if (body == null || body.containers() == null || body.containers().isEmpty()) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "containers required"));
        }
        return orNotFound(run(() -> service.updateResources(name, kind, workload, body)));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Pods of an application: state, restarts, cpu/memory", operationId = "argoAdminPods")
    @GetMapping("/applications/{name}/pods")
    public Mono<PodOverview> pods(@PathVariable String name) {
        if (!service.available()) return Mono.just(new PodOverview(0, 0, 0, 0, null, null, false, List.of(), true));
        return orNotFound(run(() -> service.pods(name)));
    }

    private static Mono<Void> needConfirm(String expected, String got) {
        return expected.equals(got) ? Mono.empty()
                : Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "confirm must equal '" + expected + "'"));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Rolling restart of a workload (type its name)", operationId = "argoAdminRestart")
    @PostMapping("/applications/{name}/workloads/{kind}/{workload}/restart")
    public Mono<ActionResult> restart(@PathVariable String name, @PathVariable String kind,
                                      @PathVariable String workload, @RequestBody ConfirmBody body) {
        return needConfirm(workload, body == null ? null : body.confirm())
                .then(Mono.defer(() -> orNotFound(run(() -> service.restartWorkload(name, kind, workload)))));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Start / stop / scale a workload (replicas 0 stops it)", operationId = "argoAdminScale")
    @PostMapping("/applications/{name}/workloads/{kind}/{workload}/scale")
    public Mono<ActionResult> scale(@PathVariable String name, @PathVariable String kind,
                                    @PathVariable String workload, @RequestBody ScaleBody body) {
        if (body == null || body.replicas() == null) {
            return Mono.error(new ResponseStatusException(HttpStatus.BAD_REQUEST, "replicas required"));
        }
        return needConfirm(workload, body.confirm())
                .then(Mono.defer(() -> orNotFound(run(() -> service.scaleWorkload(name, kind, workload, body.replicas())))));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Delete one pod (its controller recreates it)", operationId = "argoAdminDeletePod")
    @DeleteMapping("/applications/{name}/pods/{pod}")
    public Mono<ActionResult> deletePod(@PathVariable String name, @PathVariable String pod,
                                        @RequestParam(name = "confirm", required = false) String confirm) {
        return needConfirm(pod, confirm).then(Mono.defer(() -> orNotFound(run(() -> service.deletePod(name, pod)))));
    }

    @PreAuthorize("hasAnyRole('ADMIN','SUPERADMIN')")
    @Operation(summary = "Tail of a pod's log", operationId = "argoAdminPodLogs")
    @GetMapping(value = "/applications/{name}/pods/{pod}/logs", produces = "text/plain")
    public Mono<String> logs(@PathVariable String name, @PathVariable String pod,
                             @RequestParam(name = "container", required = false) String container,
                             @RequestParam(name = "tail", defaultValue = "200") int tail) {
        return orNotFound(run(() -> service.logs(name, pod, container, tail)));
    }
}

package net.hugmesh.adminbff.nodereport;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import net.hugmesh.adminbff.lease.LeaderElection;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Keeps every device's node report client in Casdoor in line with its escrowed secret
 * (hugmesh-generator#748), so no device needs the superadmin action by hand.
 *
 * <p>Each tick lists the devices in the mounted {@code node-report-clients} Secret
 * ({@link NodeReportClientProvisioner#syncedClients}) and, for each, creates the Casdoor
 * application, machine account and {@code ROLE_NODE_REPORT} membership that are missing, or
 * replaces the application's secret when the device was re-keyed. That covers the two cases the
 * build ingest never reaches: a device set up from a key stick (no cluster build ever reports
 * for it), and a re-keyed device (a new stick is a new secret, and Casdoor still held the old
 * one, so the device could not log in).
 *
 * <p>Cheap when nothing changed: it remembers, in memory only, a SHA-256 fingerprint of each
 * secret it last applied, and calls Casdoor for a device only when its secret is new or changed
 * (and once per device after a restart). A device whose step fails is retried on the next tick
 * and does not stop the others.
 *
 * <p><b>Ships dark.</b> The bean exists only when {@code node-report.provision.enabled} is true,
 * and a tick does nothing unless {@code casdoor.admin.enabled} is true too. Single writer: a
 * replica that is not the leader skips its tick.
 */
@Component
@ConditionalOnProperty(name = "node-report.provision.enabled", havingValue = "true")
@SuppressFBWarnings(value = "EI_EXPOSE_REP2",
        justification = "Spring constructor injection: the container owns these singleton collaborators.")
public class NodeReportClientReconciler {

    private static final Logger log = LoggerFactory.getLogger(NodeReportClientReconciler.class);

    private final NodeReportClientProvisioner provisioner;
    private final LeaderElection leader;
    /** client id -> fingerprint of the secret Casdoor was last brought in line with. */
    private final Map<String, String> applied = new ConcurrentHashMap<>();
    private final AtomicBoolean running = new AtomicBoolean();

    public NodeReportClientReconciler(NodeReportClientProvisioner provisioner, LeaderElection leader) {
        this.provisioner = provisioner;
        this.leader = leader;
    }

    @Scheduled(
            fixedDelayString = "${node-report.provision.reconcile-interval-ms:300000}",
            initialDelayString = "${node-report.provision.reconcile-initial-delay-ms:60000}")
    public void runTick() {
        if (!running.compareAndSet(false, true)) {
            return;   // the previous tick is still talking to Casdoor
        }
        runOnce().doFinally(s -> running.set(false)).subscribe();
    }

    /**
     * One pass over the mounted devices. Never errors; answers how many devices had Casdoor
     * brought in line with a new or changed secret.
     */
    public Mono<Long> runOnce() {
        if (!provisioner.enabled()) {
            return Mono.just(0L);
        }
        if (!leader.isLeader()) {
            log.debug("[node-report] not leader ({}) — skipping the client sweep", leader.label());
            return Mono.just(0L);
        }
        Set<String> seen = ConcurrentHashMap.newKeySet();
        return provisioner.syncedClients()
                .doOnNext(seen::add)
                .concatMap(this::reconcileOne)
                .reduce(0L, Long::sum)
                .doOnNext(n -> {
                    applied.keySet().retainAll(seen);
                    if (n > 0) {
                        log.info("[node-report] client sweep brought {} device client(s) in line", n);
                    }
                })
                .onErrorResume(e -> {
                    log.warn("[node-report] client sweep failed (retried next tick): {}", e.getMessage());
                    return Mono.just(0L);
                });
    }

    private Mono<Long> reconcileOne(String client) {
        String before = applied.get(client);
        return provisioner.reconcile(client, before)
                .map(fingerprint -> {
                    applied.put(client, fingerprint);
                    return fingerprint.equals(before) ? 0L : 1L;
                })
                .onErrorResume(e -> {
                    log.warn("[node-report] client {} not brought in line (retried next tick): {}",
                            client, e.getMessage());
                    return Mono.just(0L);
                });
    }
}

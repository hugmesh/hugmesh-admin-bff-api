package net.hugmesh.adminbff.federationpolicy;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FederationPolicyServiceTest {

    static class MemStore implements FederationPolicyStore {
        final List<Rule> rules = new ArrayList<>();
        final List<Audit> audits = new ArrayList<>();
        public Flux<Rule> rules(String s) { return Flux.fromIterable(new ArrayList<>(rules)).filter(r -> r.service().equals(s)); }
        public Mono<Void> upsert(Rule r) {
            rules.removeIf(x -> x.service().equals(r.service()) && x.domain().equals(r.domain()) && x.kind().equals(r.kind()));
            rules.add(r);
            return Mono.empty();
        }
        public Mono<Void> delete(String s, String d, String k) {
            rules.removeIf(x -> x.service().equals(s) && x.domain().equals(d) && x.kind().equals(k));
            return Mono.empty();
        }
        public Mono<Void> setStatus(String s, String d, String k, String status, String detail) {
            rules.replaceAll(r -> r.service().equals(s) && r.domain().equals(d) && r.kind().equals(k)
                    ? new Rule(s, d, k, r.reason(), status, detail, r.createdBy(), r.createdAt(), r.updatedAt()) : r);
            return Mono.empty();
        }
        public Mono<Void> audit(Audit a) { audits.add(a); return Mono.empty(); }
        public Flux<Audit> recentAudit(int n) { return Flux.fromIterable(audits); }
    }

    static class FakeAdapter implements FederationAdapter {
        final FedService svc;
        Outcome next;
        List<Live> live = new ArrayList<>();
        FakeAdapter(FedService s, Outcome o) { svc = s; next = o; }
        public FedService service() { return svc; }
        public boolean configured() { return true; }
        public Mono<List<String>> peers() { return Mono.just(List.of("p.example")); }
        public Mono<List<Live>> live() { return Mono.just(live); }
        String lastReason;
        public Mono<Outcome> apply(String k, String d, boolean add) { return Mono.just(next); }
        @Override public Mono<Outcome> apply(String k, String d, String reason, boolean add) {
            lastReason = reason;
            return apply(k, d, add);
        }
    }

    private FederationPolicyService svc(MemStore st, FakeAdapter... a) {
        return new FederationPolicyService(List.of(a), st);
    }

    @Test
    void addStoresTheOutcomeAndAudits() {
        var st = new MemStore();
        var fake = new FakeAdapter(FedService.AKKOMA, FederationAdapter.Outcome.applied());
        var s = svc(st, fake);
        var r = s.add(FedService.AKKOMA, "alice", "reject", "  Bad.Example ", " spam ").block();
        assertEquals("applied", r.get("status"));
        assertEquals("spam", fake.lastReason);
        assertEquals("bad.example", st.rules.get(0).domain());
        assertEquals(1, st.audits.size());
        assertEquals("alice", st.audits.get(0).actor());
    }

    @Test
    void matrixChangeIsPendingNeverApplied() {
        var st = new MemStore();
        var s = svc(st, new FakeAdapter(FedService.MATRIX, new MatrixPendingFederationAdapter().apply("forbid", "x.example", true).block()));
        assertEquals("pending", s.add(FedService.MATRIX, "alice", "forbid", "x.example", "").block().get("status"));
        assertEquals("pending", st.rules.get(0).status());
    }

    private static List<Map<String, Object>> shown(FederationPolicyService s) {
        @SuppressWarnings("unchecked")
        var rules = (List<Map<String, Object>>) s.overview(FedService.MATRIX).block().get("rules");
        return rules;
    }

    @Test
    void theSyncJobsReportMakesABlockLiveAndTheConsoleKeepsSayingSo() {
        var st = new MemStore();
        var s = new FederationPolicyService(List.of(new MatrixPendingFederationAdapter()), st);
        for (String d : List.of("a.example", "b.example", "c.example")) {
            s.add(FedService.MATRIX, "alice", "forbid", d, "").block();
        }
        assertEquals(List.of("a.example", "b.example", "c.example"), s.matrixBlocked().block());
        s.matrixReport(List.of("a.example", "gone.example"), Map.of("b.example", "this mesh's own server")).block();
        assertEquals(List.of("applied", "failed", "pending"), shown(s).stream().map(r -> r.get("status")).toList());
        assertEquals("this mesh's own server", shown(s).get(1).get("detail"));
        assertEquals(3, st.rules.size());
    }

    @Test
    void aMatrixBlockWithAPortIsRefusedAndNeverReachesTheJob() {
        var s = new FederationPolicyService(List.of(new MatrixPendingFederationAdapter()), new MemStore());
        assertEquals("failed", s.add(FedService.MATRIX, "alice", "forbid", "x.example:8448", "").block().get("status"));
        assertEquals(List.of(), s.matrixBlocked().block());
        s.remove(FedService.MATRIX, "alice", "forbid", "x.example:8448").block();
        assertEquals(List.of(), shown(s));
    }

    @Test
    void anAllowRuleIsNoLongerOfferedButAStoredOneCanGo() {
        var st = new MemStore();
        var s = new FederationPolicyService(List.of(new MatrixPendingFederationAdapter()), st);
        assertThrows(FederationPolicyService.InvalidException.class,
                () -> s.add(FedService.MATRIX, "a", "allow", "x.example", "").block());
        st.rules.add(new FederationPolicyStore.Rule("matrix", "x.example", "allow", "", "pending", "", "a", null, null));
        assertEquals(List.of(), s.matrixBlocked().block());
        s.remove(FedService.MATRIX, "a", "allow", "x.example").block();
        assertTrue(st.rules.isEmpty());
    }

    @Test
    void aFailedAddIsStoredAsFailedWithTheReason() {
        var st = new MemStore();
        var s = svc(st, new FakeAdapter(FedService.AKKOMA, FederationAdapter.Outcome.failed("403")));
        s.add(FedService.AKKOMA, "alice", "reject", "x.example", "").block();
        assertEquals("failed", st.rules.get(0).status());
        assertEquals("403", st.rules.get(0).lastError());
    }

    @Test
    void aFailedRemovalKeepsTheRule() {
        var st = new MemStore();
        var a = new FakeAdapter(FedService.AKKOMA, FederationAdapter.Outcome.applied());
        var s = svc(st, a);
        s.add(FedService.AKKOMA, "alice", "reject", "x.example", "").block();
        a.next = FederationAdapter.Outcome.failed("boom");
        s.remove(FedService.AKKOMA, "alice", "reject", "x.example").block();
        assertEquals(1, st.rules.size());
        assertEquals(2, st.audits.size());
    }

    @Test
    @SuppressWarnings("unchecked")
    void overviewMarksAnAppliedRuleThatIsNoLongerLiveAsDrifted() {
        var st = new MemStore();
        var a = new FakeAdapter(FedService.AKKOMA, FederationAdapter.Outcome.applied());
        var s = svc(st, a);
        s.add(FedService.AKKOMA, "alice", "reject", "x.example", "").block();
        a.live = List.of(new FederationAdapter.Live("reject", "other.example"));
        var o = s.overview(FedService.AKKOMA).block();
        assertEquals("drifted", ((List<Map<String, Object>>) o.get("rules")).get(0).get("status"));
        assertEquals(1, ((List<?>) o.get("unmanaged")).size());
    }

    @Test
    void rejectsBadServerNamesAndWrongKinds() {
        var s = svc(new MemStore(), new FakeAdapter(FedService.AKKOMA, FederationAdapter.Outcome.applied()));
        for (String bad : new String[]{"", "localhost", "https://x.example", "x.example/path", "x .example", "-x.example"}) {
            assertThrows(FederationPolicyService.InvalidException.class, () -> FederationPolicyService.cleanDomain(bad), bad);
        }
        assertEquals("matrix.example:8448", FederationPolicyService.cleanDomain("Matrix.Example:8448"));
        assertThrows(FederationPolicyService.InvalidException.class,
                () -> s.add(FedService.AKKOMA, "a", "forbid", "x.example", "").block());
    }

    @Test
    void relaysOnlyForServicesThatHaveThem() {
        var s = svc(new MemStore(), new FakeAdapter(FedService.MATRIX, FederationAdapter.Outcome.pending("x")));
        assertThrows(FederationPolicyService.InvalidException.class,
                () -> s.relay(FedService.MATRIX, "a", "https://r.example/actor", true).block());
        assertTrue(FedService.AKKOMA.supportsRelays());
    }

    static class NoCredentialAdapter extends FakeAdapter {
        final String credential;
        NoCredentialAdapter(String credential) { super(FedService.AKKOMA, FederationAdapter.Outcome.applied()); this.credential = credential; }
        @Override public boolean configured() {
            return FederationAdapter.CREDENTIAL_SET.equals(credential) || FederationAdapter.CREDENTIAL_REJECTED.equals(credential);
        }
        @Override public String credential() { return credential; }
    }

    @Test
    void theOverviewNamesWhichCredentialLinkIsMissing() {
        var notMounted = svc(new MemStore(), new NoCredentialAdapter(FederationAdapter.CREDENTIAL_NOT_MOUNTED)).overview(FedService.AKKOMA).block();
        assertEquals("not-mounted", notMounted.get("credential"));
        org.junit.jupiter.api.Assertions.assertTrue(((String) notMounted.get("note")).contains("not mounted"));

        var notDelivered = svc(new MemStore(), new NoCredentialAdapter(FederationAdapter.CREDENTIAL_NOT_DELIVERED))
                .overview(FedService.AKKOMA).block();
        assertEquals("not-delivered", notDelivered.get("credential"));
        org.junit.jupiter.api.Assertions.assertTrue(((String) notDelivered.get("note")).contains("not minted into Vault"));

        var rejected = svc(new MemStore(), new NoCredentialAdapter(FederationAdapter.CREDENTIAL_REJECTED)).overview(FedService.AKKOMA).block();
        assertEquals("rejected", rejected.get("credential"));
        org.junit.jupiter.api.Assertions.assertTrue(((String) rejected.get("note")).contains("refused"));

        var set = svc(new MemStore(), new NoCredentialAdapter(FederationAdapter.CREDENTIAL_SET)).overview(FedService.AKKOMA).block();
        assertEquals("set", set.get("credential"));
        org.junit.jupiter.api.Assertions.assertNull(set.get("note"));
    }
}

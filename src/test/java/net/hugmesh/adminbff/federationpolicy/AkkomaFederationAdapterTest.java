package net.hugmesh.adminbff.federationpolicy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AkkomaFederationAdapterTest {

    private static final ObjectMapper M = new ObjectMapper();

    /** A tiny fake Akkoma serving canned JSON (or a status). */
    static class Fake {
        String config = "{}";
        int status = 200;
        final List<String> auth = new java.util.ArrayList<>();

        WebClient client() {
            return WebClient.builder().exchangeFunction(req -> {
                auth.add(req.headers().getFirst("Authorization"));
                if (status != 200) {
                    return Mono.just(ClientResponse.create(HttpStatus.valueOf(status)).build());
                }
                String path = req.url().getPath();
                String body = path.endsWith("/admin/config") ? config
                        : path.endsWith("/instance/peers") ? "[\"a.example\",\"b.example\"]"
                        : path.endsWith("/admin/relay") ? "{\"relays\":[\"https://relay.example/actor\"]}" : "{}";
                return Mono.just(ClientResponse.create(HttpStatus.OK)
                        .header("Content-Type", MediaType.APPLICATION_JSON_VALUE).body(body).build());
            }).build();
        }
    }

    private static String cfg(String mrfSimple, String policies) {
        return "{\"configs\":[{\"group\":\":pleroma\",\"key\":\":mrf_simple\",\"value\":" + mrfSimple + "},"
                + "{\"group\":\":pleroma\",\"key\":\":mrf\",\"value\":[{\"tuple\":[\":policies\"," + policies + "]}]}]}";
    }

    @Test
    void liveReadsEverySubListAndBothEntryShapes() {
        Fake f = new Fake();
        f.config = cfg("[{\"tuple\":[\":reject\",[\"bad.example\",{\"tuple\":[\"worse.example\",\"spam\"]}]]},"
                + "{\"tuple\":[\":media_removal\",[\"big.example\"]]}]", "[\"" + AkkomaFederationAdapter.SIMPLE_POLICY + "\"]");
        List<FederationAdapter.Live> live = new AkkomaFederationAdapter(f.client(), true).live().block();
        assertEquals(3, live.size());
        assertTrue(live.contains(new FederationAdapter.Live("reject", "bad.example")));
        assertTrue(live.contains(new FederationAdapter.Live("reject", "worse.example")));
        assertTrue(live.contains(new FederationAdapter.Live("media_removal", "big.example")));
    }

    @Test
    void enforcingIsTrueOnlyWhenSimplePolicyIsActive() {
        Fake f = new Fake();
        f.config = cfg("[]", "[\"Pleroma.Web.ActivityPub.MRF.NoOpPolicy\"]");
        assertFalse(new AkkomaFederationAdapter(f.client(), true).enforcing().block());
        f.config = cfg("[]", "[\"Pleroma.Web.ActivityPub.MRF.NoOpPolicy\",\"" + AkkomaFederationAdapter.SIMPLE_POLICY + "\"]");
        assertTrue(new AkkomaFederationAdapter(f.client(), true).enforcing().block());
    }

    @Test
    void unconfiguredNeverCallsOutAndSaysWhy() {
        var o = new AkkomaFederationAdapter(new Fake().client(), false).apply("reject", "x.example", true).block();
        assertEquals("failed", o.status());
        assertTrue(o.detail().contains("credential"));
    }

    @Test
    void aBackendRefusalIsAFailedOutcomeNotAnException() {
        Fake f = new Fake();
        f.status = 403;
        assertEquals("failed", new AkkomaFederationAdapter(f.client(), true).apply("reject", "x.example", true).block().status());
    }

    @Test
    void peersAndRelaysAreParsed() {
        var a = new AkkomaFederationAdapter(new Fake().client(), true);
        assertEquals(List.of("a.example", "b.example"), a.peers().block());
        assertEquals(List.of("https://relay.example/actor"), a.relays().block());
    }

    @Test
    void hostOfHandlesBothShapes() throws Exception {
        assertEquals("a.example", AkkomaFederationAdapter.hostOf(M.readTree("\"a.example\"")));
        JsonNode t = M.readTree("{\"tuple\":[\"b.example\",\"why\"]}");
        assertEquals("b.example", AkkomaFederationAdapter.hostOf(t));
    }

    private static List<String> policiesIn(com.fasterxml.jackson.databind.node.ArrayNode mrf) {
        List<String> out = new java.util.ArrayList<>();
        for (JsonNode t : mrf) {
            if (":policies".equals(t.path("tuple").path(0).asText())) {
                t.path("tuple").path(1).forEach(p -> out.add(p.asText()));
            }
        }
        return out;
    }

    @Test
    void turningTheEngineOnAddsSimplePolicyAndKeepsTheOtherPolicies() throws Exception {
        JsonNode root = M.readTree(cfg("[]", "[\"Pleroma.Web.ActivityPub.MRF.ObjectAgePolicy\"]"));
        var out = policiesIn(AkkomaFederationAdapter.mrfWithPolicy(root, true));
        assertEquals(List.of("Pleroma.Web.ActivityPub.MRF.ObjectAgePolicy", AkkomaFederationAdapter.SIMPLE_POLICY), out);
    }

    @Test
    void turningItOnTwiceDoesNotDuplicateAndOffRemovesOnlyIt() throws Exception {
        JsonNode on = M.readTree(cfg("[]", "[\"A\",\"" + AkkomaFederationAdapter.SIMPLE_POLICY + "\"]"));
        assertEquals(List.of("A", AkkomaFederationAdapter.SIMPLE_POLICY), policiesIn(AkkomaFederationAdapter.mrfWithPolicy(on, true)));
        assertEquals(List.of("A"), policiesIn(AkkomaFederationAdapter.mrfWithPolicy(on, false)));
    }

    @Test
    void aSingleStringPoliciesValueIsHandled() throws Exception {
        JsonNode root = M.readTree(cfg("[]", "\"A\""));
        assertEquals(List.of("A", AkkomaFederationAdapter.SIMPLE_POLICY), policiesIn(AkkomaFederationAdapter.mrfWithPolicy(root, true)));
    }

    @Test
    void enforcementWithoutACredentialSaysWhy() {
        var o = new AkkomaFederationAdapter(new Fake().client(), false).setEnforcing(true).block();
        assertEquals("failed", o.status());
    }

    private static List<String> entriesOf(com.fasterxml.jackson.databind.node.ArrayNode simple, String kind) {
        List<String> out = new java.util.ArrayList<>();
        for (JsonNode t : simple) {
            if ((":" + kind).equals(t.path("tuple").path(0).asText())) {
                t.path("tuple").path(1).forEach(e -> out.add(e.toString()));
            }
        }
        return out;
    }

    @Test
    void aNewRuleIsWrittenAsHostAndReasonNeverABareHost() throws Exception {
        JsonNode root = M.readTree(cfg("[]", "[]"));
        var out = AkkomaFederationAdapter.mrfSimpleWith(root, "reject", "bad.example", "spam wave", true);
        assertEquals(List.of("{\"tuple\":[\"bad.example\",\"spam wave\"]}"), entriesOf(out, "reject"));
    }

    @Test
    void aBlankReasonGetsTheDefault() throws Exception {
        JsonNode root = M.readTree(cfg("[{\"tuple\":[\":reject\",[]]}]", "[]"));
        for (String blank : new String[] {null, "", "   "}) {
            var out = AkkomaFederationAdapter.mrfSimpleWith(root, "reject", "bad.example", blank, true);
            assertEquals(List.of("{\"tuple\":[\"bad.example\",\"" + AkkomaFederationAdapter.DEFAULT_REASON + "\"]}"),
                    entriesOf(out, "reject"));
        }
    }

    @Test
    void bareHostsAlreadyLiveAreUpgradedInEverySubListOnTheNextWrite() throws Exception {
        JsonNode root = M.readTree(cfg("[{\"tuple\":[\":reject\",[\"old.example\",{\"tuple\":[\"kept.example\",\"theirs\"]}]]},"
                + "{\"tuple\":[\":media_removal\",[\"big.example\"]]}]", "[]"));
        var out = AkkomaFederationAdapter.mrfSimpleWith(root, "reject", "new.example", "why", true);
        String d = AkkomaFederationAdapter.DEFAULT_REASON;
        assertEquals(List.of("{\"tuple\":[\"old.example\",\"" + d + "\"]}", "{\"tuple\":[\"kept.example\",\"theirs\"]}",
                "{\"tuple\":[\"new.example\",\"why\"]}"), entriesOf(out, "reject"));
        assertEquals(List.of("{\"tuple\":[\"big.example\",\"" + d + "\"]}"), entriesOf(out, "media_removal"));
    }

    @Test
    void reAddingKeepsTheOldReasonUnlessANewOneIsGiven() throws Exception {
        JsonNode root = M.readTree(cfg("[{\"tuple\":[\":reject\",[{\"tuple\":[\"bad.example\",\"first\"]}]]}]", "[]"));
        assertEquals(List.of("{\"tuple\":[\"bad.example\",\"first\"]}"),
                entriesOf(AkkomaFederationAdapter.mrfSimpleWith(root, "reject", "BAD.example", null, true), "reject"));
        assertEquals(List.of("{\"tuple\":[\"bad.example\",\"second\"]}"),
                entriesOf(AkkomaFederationAdapter.mrfSimpleWith(root, "reject", "bad.example", "second", true), "reject"));
    }

    @Test
    void removingDropsBothShapesAndUpgradesTheRest() throws Exception {
        JsonNode root = M.readTree(cfg("[{\"tuple\":[\":reject\",[\"gone.example\",{\"tuple\":[\"also.example\",\"x\"]},\"stay.example\"]]}]", "[]"));
        var out = AkkomaFederationAdapter.mrfSimpleWith(root, "reject", "gone.example", null, false);
        assertEquals(List.of("{\"tuple\":[\"also.example\",\"x\"]}",
                "{\"tuple\":[\"stay.example\",\"" + AkkomaFederationAdapter.DEFAULT_REASON + "\"]}"), entriesOf(out, "reject"));
        out = AkkomaFederationAdapter.mrfSimpleWith(root, "reject", "also.example", null, false);
        assertEquals(2, entriesOf(out, "reject").size());
    }

    @Test
    void theWriteGoesOutWithTheReason() {
        Fake f = new Fake();
        f.config = cfg("[]", "[]");
        List<String> posted = new java.util.ArrayList<>();
        WebClient capturing = f.client().mutate().filter((req, next) -> {
            if (req.method() == org.springframework.http.HttpMethod.POST) {
                posted.add(req.url().getPath());
            }
            return next.exchange(req);
        }).build();
        var o = new AkkomaFederationAdapter(capturing, true).apply("reject", "bad.example", "spam", true).block();
        assertEquals("applied", o.status());
        assertEquals(List.of("/api/v1/pleroma/admin/config"), posted);
    }

    @Test
    void theBearerIsTakenPerRequestSoALaterTokenNeedsNoRestart(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.nio.file.Path mount = java.nio.file.Files.createDirectory(dir.resolve("akkoma-admin"));
        java.nio.file.Path key = mount.resolve("token");
        Fake f = new Fake();
        var a = new AkkomaFederationAdapter(f.client(), new AkkomaAdminToken("", key.toString()));
        assertFalse(a.configured());
        assertEquals(FederationAdapter.CREDENTIAL_NOT_DELIVERED, a.credential());
        var o = a.apply("reject", "x.example", true).block();
        assertEquals("failed", o.status());
        assertTrue(o.detail().contains("holds no token"), o.detail());
        assertTrue(f.auth.isEmpty(), "no call is made without a token");

        java.nio.file.Files.writeString(key, "minted");
        assertTrue(a.configured());
        assertEquals(FederationAdapter.CREDENTIAL_SET, a.credential());
        a.live().block();
        assertEquals("Bearer minted", f.auth.get(f.auth.size() - 1));
        java.nio.file.Files.writeString(key, "re-minted");
        a.live().block();
        assertEquals("Bearer re-minted", f.auth.get(f.auth.size() - 1));
    }

    @Test
    void noMountAndNoTokenIsNotMountedAndSaysSo() {
        var a = new AkkomaFederationAdapter(new Fake().client(), new AkkomaAdminToken(null, null));
        assertEquals(FederationAdapter.CREDENTIAL_NOT_MOUNTED, a.credential());
        assertTrue(a.setEnforcing(true).block().detail().contains("not mounted"));
    }

    @Test
    void aRefusedTokenIsRejectedUntilAkkomaAcceptsOne() {
        Fake f = new Fake();
        var a = new AkkomaFederationAdapter(f.client(), true);
        assertEquals(FederationAdapter.CREDENTIAL_SET, a.credential());
        f.status = 401;
        assertFalse(a.enforcing().block());
        assertEquals(FederationAdapter.CREDENTIAL_REJECTED, a.credential());
        f.status = 200;
        a.live().block();
        assertEquals(FederationAdapter.CREDENTIAL_SET, a.credential());
    }

    @Test
    void aRefusalOfThePublicPeerListSaysNothingAboutTheToken() {
        Fake f = new Fake();
        var a = new AkkomaFederationAdapter(f.client(), true);
        f.status = 403;
        a.peers().block();
        assertEquals(FederationAdapter.CREDENTIAL_SET, a.credential());
    }
}

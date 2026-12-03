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

        WebClient client() {
            return WebClient.builder().exchangeFunction(req -> {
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
}

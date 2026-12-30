package net.hugmesh.adminbff.wikioffline;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The admin console's leg to wiki-bff's offline wiki controls (hugmesh-generator#1607),
 * driven by a recording {@link ExchangeFunction}: it forwards the admin's token and the
 * brand, relays wiki-bff's own answers, and answers for itself only when the wiki is off or
 * unreachable.
 */
class WikiOfflineClientTest {

    static final class Recorder implements ExchangeFunction {
        final List<ClientRequest> requests = new ArrayList<>();
        final HttpStatus status;
        final String body;
        final boolean fail;
        final Throwable error;

        Recorder(HttpStatus status, String body) {
            this(status, body, false);
        }

        Recorder(HttpStatus status, String body, boolean fail) {
            this(status, body, fail ? new IOException("connection refused") : null);
        }

        Recorder(HttpStatus status, String body, Throwable error) {
            this.status = status;
            this.body = body;
            this.fail = error != null;
            this.error = error;
        }

        @Override
        public Mono<ClientResponse> exchange(ClientRequest request) {
            requests.add(request);
            if (fail) {
                return Mono.error(error);
            }
            return Mono.just(ClientResponse.create(status)
                    .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)
                    .body(body).build());
        }
    }

    private static WikiOfflineClient client(Recorder r, boolean enabled) {
        WebClient http = WebClient.builder().baseUrl("https://wiki.test:8080").exchangeFunction(r).build();
        return new WikiOfflineClient(http, enabled, Duration.ofSeconds(5));
    }

    @Test
    void forwardsTheAdminsTokenAndTheBrand() {
        Recorder r = new Recorder(HttpStatus.OK, "{\"domain\":\"brandy\",\"readerPath\":\"/wiki/offline/\"}");
        ResponseEntity<Map<String, Object>> out = client(r, true).call(HttpMethod.GET, "", "brandy", null, "tok").block();
        assertThat(out.getStatusCode().value()).isEqualTo(200);
        assertThat(out.getBody().get("domain")).isEqualTo("brandy");
        ClientRequest req = r.requests.get(0);
        assertThat(req.url().toString()).isEqualTo("https://wiki.test:8080/bff/wiki/admin/offline?targetDomain=brandy");
        assertThat(req.headers().getFirst(HttpHeaders.AUTHORIZATION)).isEqualTo("Bearer tok");
    }

    @Test
    void aBrandWithASpecialCharacterIsEncodedNotSpliced() {
        Recorder r = new Recorder(HttpStatus.OK, "{}");
        client(r, true).call(HttpMethod.GET, "", "a&targetDomain=b", null, "tok").block();
        assertThat(r.requests.get(0).url().getRawQuery()).isEqualTo("targetDomain=a%26targetDomain%3Db");
    }

    @Test
    void sendsTheBodyAndRelaysARefusalWithItsMessage() {
        Recorder r = new Recorder(HttpStatus.CONFLICT, "{\"error\":\"readers are already served that snapshot\"}");
        Map<String, Object> body = Map.of("file", "brandx_wiki_20261230T030100Z.zim");
        ResponseEntity<Map<String, Object>> out = client(r, true).call(HttpMethod.POST, "/rollback", null, body, "tok").block();
        assertThat(out.getStatusCode().value()).isEqualTo(409);
        assertThat(out.getBody().get("error")).isEqualTo("readers are already served that snapshot");
        assertThat(r.requests.get(0).method()).isEqualTo(HttpMethod.POST);
        assertThat(r.requests.get(0).url().getPath()).isEqualTo("/bff/wiki/admin/offline/rollback");
    }

    @Test
    void aServerErrorOrNoAnswerIsWikiUnreachable() {
        ResponseEntity<Map<String, Object>> five = client(new Recorder(HttpStatus.INTERNAL_SERVER_ERROR, "{\"trace\":\"x\"}"), true)
                .call(HttpMethod.GET, "", null, null, "tok").block();
        assertThat(five.getStatusCode().value()).isEqualTo(503);
        assertThat(five.getBody().get("code")).isEqualTo("wiki_unreachable");
        assertThat(five.getBody().containsKey("trace")).isFalse();

        ResponseEntity<Map<String, Object>> down = client(new Recorder(HttpStatus.OK, "{}", true), true)
                .call(HttpMethod.GET, "", null, null, "tok").block();
        assertThat(down.getStatusCode().value()).isEqualTo(503);
    }

    @Test
    void aHostNameThatDoesNotResolveMeansTheWikiIsNotDeployed() {
        Recorder r = new Recorder(HttpStatus.OK, "{}",
                new RuntimeException("io", new java.net.UnknownHostException("hugmesh-wiki-bff-api")));
        ResponseEntity<Map<String, Object>> out = client(r, true).call(HttpMethod.GET, "", null, null, "tok").block();
        assertThat(out.getStatusCode().value()).isEqualTo(404);
        assertThat(out.getBody().get("code")).isEqualTo("wiki_not_installed");
    }

    @Test
    void offMeansNotInstalledAndNoCall() {
        Recorder r = new Recorder(HttpStatus.OK, "{}");
        ResponseEntity<Map<String, Object>> out = client(r, false).call(HttpMethod.POST, "/rebuild", null, null, "tok").block();
        assertThat(out.getStatusCode().value()).isEqualTo(404);
        assertThat(out.getBody().get("code")).isEqualTo("wiki_not_installed");
        assertThat(r.requests).isEmpty();
    }
}

package net.hugmesh.adminbff.servicecatalog;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The Vault role calls behind the certificate leg, against a recording exchange (no Vault). */
class VaultCertRoleWriterTest {

    static final class Recorder implements ExchangeFunction {
        final List<ClientRequest> requests = new ArrayList<>();
        HttpStatus status = HttpStatus.NO_CONTENT;

        @Override
        public Mono<ClientResponse> exchange(ClientRequest request) {
            requests.add(request);
            return Mono.just(ClientResponse.create(status).build());
        }
    }

    private static VaultCertRoleWriter writer(Recorder rec) {
        return new VaultCertRoleWriter(WebClient.builder().exchangeFunction(rec).build(), 5_000);
    }

    @Test
    void writeRole_postsTheRolePath() {
        Recorder rec = new Recorder();
        writer(rec).writeRole("pki_int", "appstore-acme-owncast", Map.of("ttl", "720h")).block();
        assertThat(rec.requests).hasSize(1);
        assertThat(rec.requests.get(0).method().name()).isEqualTo("POST");
        assertThat(rec.requests.get(0).url().getPath()).isEqualTo("/v1/pki_int/roles/appstore-acme-owncast");
    }

    @Test
    void writeRole_aVaultRefusal_isAnErrorNamingTheStatus() {
        Recorder rec = new Recorder();
        rec.status = HttpStatus.FORBIDDEN;
        assertThatThrownBy(() -> writer(rec).writeRole("pki_int", "appstore-acme-owncast", Map.of()).block())
                .hasMessageContaining("HTTP 403");
    }

    @Test
    void deleteRole_deletes_andAnAbsentRoleIsFine() {
        Recorder rec = new Recorder();
        writer(rec).deleteRole("pki_int", "appstore-acme-owncast").block();
        assertThat(rec.requests.get(0).method().name()).isEqualTo("DELETE");
        assertThat(rec.requests.get(0).url().getPath()).isEqualTo("/v1/pki_int/roles/appstore-acme-owncast");

        rec.status = HttpStatus.NOT_FOUND;
        writer(rec).deleteRole("pki_int", "appstore-acme-owncast").block();
        rec.status = HttpStatus.INTERNAL_SERVER_ERROR;
        assertThatThrownBy(() -> writer(rec).deleteRole("pki_int", "appstore-acme-owncast").block())
                .hasMessageContaining("HTTP 500");
    }

    @Test
    void onlyAppstoreRolesAndPlainMounts_areEverCalled() {
        Recorder rec = new Recorder();
        // a core role, a path trick, an empty slug, a nested mount: refused before any request.
        for (String role : List.of("hugmesh-api", "appstore-../hugmesh-api", "appstore-", "appstore-a/b")) {
            assertThatThrownBy(() -> writer(rec).writeRole("pki_int", role, Map.of()).block())
                    .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> writer(rec).deleteRole("pki_int", role).block())
                    .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> writer(rec).writeRole("pki_int/x", "appstore-acme-owncast", Map.of()).block())
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(rec.requests).isEmpty();
    }
}

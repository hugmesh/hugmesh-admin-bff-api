package net.hugmesh.adminbff.network;

import org.junit.jupiter.api.Test;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The metrics query endpoint client (hugmesh-generator#1575, phase 3): dark without an address,
 * only safe service names reach a query, and an answer is read without making numbers up.
 */
class PipeMetricsClientTest {

    static PipeMetricsClient client(String url, List<String> services, String label) {
        return new PipeMetricsClient(WebClient.builder(), url, "", "", services, label);
    }

    @Test
    void noAddress_isNotConfigured_andAsksNothing() {
        PipeMetricsClient c = client("", List.of(), "app");
        assertThat(c.configured()).isFalse();
        assertThat(c.rates(NetworkWindow.ONE_HOUR).block()).isEmpty();
    }

    @Test
    void services_defaultWhenNoneOrNoneValid_andUnsafeNamesAreDropped() {
        assertThat(client("http://m", List.of(), "app").services()).isEqualTo(List.copyOf(PipeMetricsClient.DEFAULT_SERVICES.keySet()));
        assertThat(client("http://m", List.of(""), "app").services()).isEqualTo(List.copyOf(PipeMetricsClient.DEFAULT_SERVICES.keySet()));
        assertThat(client("http://m", List.of("a\"}) or vector(1", "Bad", "svc-a", "svc-a", " svc-b "), "app").services())
                .containsExactly("svc-a", "svc-b");
    }

    @Test
    void parse_readsOneNumberPerLabel_skipsJunk() {
        Map<String, Object> body = Map.of("status", "success", "data", Map.of("resultType", "vector", "result", List.of(
                Map.of("metric", Map.of("app", "svc-a"), "value", List.of(1.7e9, "12.5")),
                Map.of("metric", Map.of("app", "svc-b"), "value", List.of(1.7e9, "NaN")),
                Map.of("metric", Map.of("job", "x"), "value", List.of(1.7e9, "3")),
                Map.of("metric", Map.of("app", "svc-c"), "value", List.of(1.7e9)))));
        assertThat(PipeMetricsClient.parse(body, "app")).containsExactly(Map.entry("svc-a", 12.5));
    }

    @Test
    void parse_anErrorAnswer_isAnError_notAnEmptyResult() {
        assertThatThrownBy(() -> PipeMetricsClient.parse(Map.of("status", "error", "error", "bad query"), "app"))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void nameOf_defaultsInWords_otherwiseTheLabel() {
        assertThat(PipeMetricsClient.nameOf("hugmesh-user-bff-api")).isEqualTo("Member service");
        assertThat(PipeMetricsClient.nameOf("svc-x")).isEqualTo("svc-x");
    }

    @Test
    void combine_noSeriesIsAbsent_noErrorSeriesIsZero_meanIsSecondsOverRequests() {
        Map<String, PipeMetricsClient.Rates> r = PipeMetricsClient.combine(List.of("a", "b", "c"),
                Map.of("a", 10.0, "c", 0.0), Map.of(), Map.of("a", 0.5));
        assertThat(r).containsOnlyKeys("a", "c");
        assertThat(r.get("a")).isEqualTo(new PipeMetricsClient.Rates(10.0, 0.0, 0.05));
        assertThat(r.get("c")).isEqualTo(new PipeMetricsClient.Rates(0.0, null, null));
    }
}

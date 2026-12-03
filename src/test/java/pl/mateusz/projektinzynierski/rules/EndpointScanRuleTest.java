package pl.mateusz.projektinzynierski.rules;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import pl.mateusz.projektinzynierski.model.EventType;
import pl.mateusz.projektinzynierski.model.SecurityEvent;

class EndpointScanRuleTest {

    private static final Instant T0 = Instant.parse("2026-01-01T12:00:00Z");

    private SecurityEvent request(String ip, String path, int status, long seconds) {
        return new SecurityEvent(T0.plusSeconds(seconds), ip, null, EventType.HTTP_REQUEST, path, status, "test");
    }

    @Test
    void alertsOnTenDistinctNotFoundPaths() {
        EndpointScanRule rule = new EndpointScanRule();
        for (int i = 0; i < 9; i++) {
            assertThat(rule.evaluate(request("2.2.2.2", "/p" + i, 404, i))).isEmpty();
        }
        var alert = rule.evaluate(request("2.2.2.2", "/p9", 404, 9));
        assertThat(alert).isPresent();
        assertThat(alert.get().getRuleName()).isEqualTo("EndpointScanRule");
    }

    @Test
    void noAlertForNineDistinctPaths() {
        EndpointScanRule rule = new EndpointScanRule();
        for (int i = 0; i < 9; i++) {
            assertThat(rule.evaluate(request("2.2.2.2", "/p" + i, 404, i))).isEmpty();
        }
    }

    @Test
    void repeatedSamePathDoesNotCountAsScan() {
        EndpointScanRule rule = new EndpointScanRule();
        for (int i = 0; i < 30; i++) {
            assertThat(rule.evaluate(request("2.2.2.2", "/missing", 404, i))).isEmpty();
        }
    }

    @Test
    void successfulRequestsAreIgnored() {
        EndpointScanRule rule = new EndpointScanRule();
        for (int i = 0; i < 20; i++) {
            assertThat(rule.evaluate(request("2.2.2.2", "/p" + i, 200, i))).isEmpty();
        }
    }

    @Test
    void slowScanOutsideWindowIsNotDetected() {
        EndpointScanRule rule = new EndpointScanRule();
        for (int i = 0; i < 10; i++) {
            assertThat(rule.evaluate(request("2.2.2.2", "/p" + i, 404, i * 5L))).isEmpty();
        }
    }
}
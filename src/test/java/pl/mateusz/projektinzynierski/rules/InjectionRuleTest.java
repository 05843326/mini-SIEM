package pl.mateusz.projektinzynierski.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import pl.mateusz.projektinzynierski.model.EventType;
import pl.mateusz.projektinzynierski.model.SecurityEvent;

class InjectionRuleTest {

    private final InjectionRule rule = new InjectionRule();

    private SecurityEvent request(String endpoint) {
        return new SecurityEvent(Instant.parse("2026-01-01T12:00:00Z"), "3.3.3.3", null,
                EventType.HTTP_REQUEST, endpoint, 200, "test");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/products?id=1' OR '1'='1",
            "/search?q=%27%20UNION%20SELECT%20username,password%20FROM%20users--",
            "/search?q=<script>alert(1)</script>",
            "/profile?name=\"><img src=x onerror=alert(1)>",
            "/files?path=../../etc/passwd",
            "/products?id=1; DROP TABLE users"
    })
    void detectsMaliciousRequests(String endpoint) {
        var alert = rule.evaluate(request(endpoint));
        assertThat(alert).isPresent();
        assertThat(alert.get().getRuleName()).isEqualTo("InjectionRule");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/",
            "/products?id=5",
            "/search?q=laptop",
            "/search?q=O'Brien",
            "/orders?status=paid&page=2"
    })
    void doesNotFlagNormalRequests(String endpoint) {
        assertThat(rule.evaluate(request(endpoint))).isEmpty();
    }

    @Test
    void ignoresNonHttpEvents() {
        var event = new SecurityEvent(Instant.now(), "3.3.3.3", "admin", EventType.LOGIN_FAILED,
                "/products?id=1' OR '1'='1", 401, "test");
        assertThat(rule.evaluate(event)).isEmpty();
    }

    @Test
    void malformedPercentEncodingDoesNotThrow() {
        assertThatCode(() -> rule.evaluate(request("/search?q=100%"))).doesNotThrowAnyException();
    }
}
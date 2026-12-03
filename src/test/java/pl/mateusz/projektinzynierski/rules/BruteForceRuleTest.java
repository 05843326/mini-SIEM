package pl.mateusz.projektinzynierski.rules;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import pl.mateusz.projektinzynierski.model.EventType;
import pl.mateusz.projektinzynierski.model.SecurityEvent;

class BruteForceRuleTest {

    private static final Instant T0 = Instant.parse("2026-01-01T12:00:00Z");

    private SecurityEvent failed(String ip, long secondsFromStart) {
        return new SecurityEvent(
                T0.plusSeconds(secondsFromStart), ip, "admin", EventType.LOGIN_FAILED, "/login", 401, "test");
    }

    @Test
    void alertsAfterFiveFailuresWithinWindow() {
        BruteForceRule rule = new BruteForceRule();
        for (int i = 0; i < 4; i++) {
            assertThat(rule.evaluate(failed("1.1.1.1", i * 10L))).isEmpty();
        }
        var alert = rule.evaluate(failed("1.1.1.1", 40));
        assertThat(alert).isPresent();
        assertThat(alert.get().getRuleName()).isEqualTo("BruteForceRule");
        assertThat(alert.get().getSourceIp()).isEqualTo("1.1.1.1");
    }

    @Test
    void noAlertWhenFailuresAreSpreadOverTime() {
        BruteForceRule rule = new BruteForceRule();
        for (int i = 0; i < 10; i++) {
            assertThat(rule.evaluate(failed("1.1.1.1", i * 30L))).isEmpty();
        }
    }

    @Test
    void noAlertForFailuresFromDifferentIps() {
        BruteForceRule rule = new BruteForceRule();
        for (int i = 0; i < 10; i++) {
            assertThat(rule.evaluate(failed("10.0.0." + i, i))).isEmpty();
        }
    }

    @Test
    void ignoresSuccessfulLogins() {
        BruteForceRule rule = new BruteForceRule();
        for (int i = 0; i < 10; i++) {
            var event =
                    new SecurityEvent(T0.plusSeconds(i), "1.1.1.1", "anna", EventType.LOGIN_SUCCESS, "/login", 200, "test");
            assertThat(rule.evaluate(event)).isEmpty();
        }
    }

    @Test
    void windowIsResetAfterAlert() {
        BruteForceRule rule = new BruteForceRule();
        int alerts = 0;
        for (int i = 0; i < 10; i++) {
            if (rule.evaluate(failed("1.1.1.1", i)).isPresent()) alerts++;
        }
        assertThat(alerts).isEqualTo(2);
    }

    @Test
    void eventExactlyAtWindowBoundaryStillCounts() {
        BruteForceRule rule = new BruteForceRule();
        long[] seconds = {0, 15, 30, 45};
        for (long s : seconds) {
            assertThat(rule.evaluate(failed("1.1.1.1", s))).isEmpty();
        }
        assertThat(rule.evaluate(failed("1.1.1.1", 60))).isPresent();
    }
}
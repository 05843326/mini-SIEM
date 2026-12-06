package pl.mateusz.projektinzynierski.alerts;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.Test;
import pl.mateusz.projektinzynierski.model.Alert;

class AlertDeduplicatorTest {

    private static final Instant T0 = Instant.parse("2026-01-01T12:00:00Z");

    private Alert alert(String ip, long seconds) {
        Alert a = new Alert("BruteForceRule", "T1110", ip, "HIGH", "test");
        a.setEventTime(T0.plusSeconds(seconds));
        return a;
    }

    @Test
    void disabledCooldownEmitsEverything() {
        AlertDeduplicator d = new AlertDeduplicator(0);
        assertThat(d.shouldEmit(alert("1.1.1.1", 0))).isTrue();
        assertThat(d.shouldEmit(alert("1.1.1.1", 1))).isTrue();
    }

    @Test
    void suppressesRepeatedAlertWithinCooldown() {
        AlertDeduplicator d = new AlertDeduplicator(60);
        assertThat(d.shouldEmit(alert("1.1.1.1", 0))).isTrue();
        assertThat(d.shouldEmit(alert("1.1.1.1", 30))).isFalse();
        assertThat(d.shouldEmit(alert("1.1.1.1", 61))).isTrue();
        assertThat(d.getSuppressed()).isEqualTo(1);
    }

    @Test
    void differentIpsAreIndependent() {
        AlertDeduplicator d = new AlertDeduplicator(60);
        assertThat(d.shouldEmit(alert("1.1.1.1", 0))).isTrue();
        assertThat(d.shouldEmit(alert("2.2.2.2", 1))).isTrue();
    }
}
package pl.mateusz.projektinzynierski.alerts;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import pl.mateusz.projektinzynierski.model.Alert;

@Component
public class AlertDeduplicator {

    private final Duration cooldown;
    private final Map<String, Instant> lastAlert = new ConcurrentHashMap<>();
    private final AtomicLong suppressed = new AtomicLong();

    public AlertDeduplicator(@Value("${siem.alerts.cooldown-seconds:0}") long cooldownSeconds) {
        this.cooldown = Duration.ofSeconds(cooldownSeconds);
    }

    public boolean shouldEmit(Alert alert) {
        if (cooldown.isZero()) {
            return true;
        }
        String key = alert.getRuleName() + "|" + alert.getSourceIp();
        Instant now = alert.getEventTime();
        Instant last = lastAlert.get(key);
        if (last != null && Duration.between(last, now).compareTo(cooldown) < 0) {
            suppressed.incrementAndGet();
            return false;
        }
        lastAlert.put(key, now);
        return true;
    }

    public long getSuppressed() {
        return suppressed.get();
    }
}
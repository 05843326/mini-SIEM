package pl.mateusz.projektinzynierski.rules;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import pl.mateusz.projektinzynierski.model.Alert;
import pl.mateusz.projektinzynierski.model.EventType;
import pl.mateusz.projektinzynierski.model.SecurityEvent;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class BruteForceRule implements DetectionRule {

    private final int threshold;
    private final Duration window;

    private final Map<String, Deque<Instant>> failures = new ConcurrentHashMap<>();

    public BruteForceRule() {
        this(5, 60);
    }

    @Autowired
    public BruteForceRule(
            @Value("${siem.rules.bruteforce.threshold:5}") int threshold,
            @Value("${siem.rules.bruteforce.window-seconds:60}") long windowSeconds) {
        this.threshold = threshold;
        this.window = Duration.ofSeconds(windowSeconds);
    }

    @Override
    public Optional<Alert> evaluate(SecurityEvent event) {
        if (event.eventType() != EventType.LOGIN_FAILED || event.sourceIp() == null) {
            return Optional.empty();
        }

        Deque<Instant> times = failures.computeIfAbsent(event.sourceIp(), k -> new ArrayDeque<>());

        synchronized (times) {
            Instant now = event.timestamp();
            times.addLast(now);

            while (!times.isEmpty() && times.peekFirst().isBefore(now.minus(window))) {
                times.pollFirst();
            }

            if (times.size() >= threshold) {
                int count = times.size();
                times.clear();
                return Optional.of(new Alert(
                        "BruteForceRule",
                        "T1110",
                        event.sourceIp(),
                        "HIGH",
                        count + " nieudanych logowan z IP " + event.sourceIp()
                                + " w ciagu " + window.getSeconds() + " s"));
            }
        }
        return Optional.empty();
    }
}
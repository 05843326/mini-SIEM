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
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class EndpointScanRule implements DetectionRule {

    private final int distinctThreshold;
    private final Duration window;

    private record Hit(Instant time, String endpoint) {}

    private final Map<String, Deque<Hit>> hits = new ConcurrentHashMap<>();

    public EndpointScanRule() {
        this(10, 30);
    }

    @Autowired
    public EndpointScanRule(
            @Value("${siem.rules.scan.distinct-paths:10}") int distinctThreshold,
            @Value("${siem.rules.scan.window-seconds:30}") long windowSeconds) {
        this.distinctThreshold = distinctThreshold;
        this.window = Duration.ofSeconds(windowSeconds);
    }

    @Override
    public Optional<Alert> evaluate(SecurityEvent event) {
        if (event.eventType() != EventType.HTTP_REQUEST
                || event.statusCode() != 404
                || event.sourceIp() == null
                || event.endpoint() == null) {
            return Optional.empty();
        }

        Deque<Hit> deque = hits.computeIfAbsent(event.sourceIp(), k -> new ArrayDeque<>());

        synchronized (deque) {
            Instant now = event.timestamp();
            deque.addLast(new Hit(now, event.endpoint()));

            while (!deque.isEmpty() && deque.peekFirst().time().isBefore(now.minus(window))) {
                deque.pollFirst();
            }

            Set<String> distinct = new HashSet<>();
            deque.forEach(h -> distinct.add(h.endpoint()));

            if (distinct.size() >= distinctThreshold) {
                int count = distinct.size();
                deque.clear();
                return Optional.of(new Alert(
                        "EndpointScanRule",
                        "T1046",
                        event.sourceIp(),
                        "MEDIUM",
                        count + " roznych sciezek z 404 z IP " + event.sourceIp()
                                + " w ciagu " + window.getSeconds() + " s"));
            }
        }
        return Optional.empty();
    }
}
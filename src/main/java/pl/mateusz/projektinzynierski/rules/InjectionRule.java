package pl.mateusz.projektinzynierski.rules;

import org.springframework.stereotype.Component;
import pl.mateusz.projektinzynierski.model.Alert;
import pl.mateusz.projektinzynierski.model.EventType;
import pl.mateusz.projektinzynierski.model.SecurityEvent;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

@Component
public class InjectionRule implements DetectionRule {

    private static final Map<String, Pattern> PATTERNS = new LinkedHashMap<>();

    static {
        PATTERNS.put("SQLi: tautologia", Pattern.compile("(?i)'\\s*(or|and)\\s+['\"\\d]"));
        PATTERNS.put("SQLi: OR 1=1", Pattern.compile("(?i)\\bor\\s+1\\s*=\\s*1"));
        PATTERNS.put("SQLi: UNION SELECT", Pattern.compile("(?i)union\\s+(all\\s+)?select"));
        PATTERNS.put("SQLi: DROP TABLE", Pattern.compile("(?i);\\s*drop\\s+table"));
        PATTERNS.put("SQLi: SLEEP", Pattern.compile("(?i)\\bsleep\\s*\\("));
        PATTERNS.put("XSS: tag script", Pattern.compile("(?i)<\\s*script"));
        PATTERNS.put("XSS: handler zdarzenia", Pattern.compile("(?i)\\bon(error|load|click)\\s*="));
        PATTERNS.put("XSS: javascript:", Pattern.compile("(?i)javascript\\s*:"));
        PATTERNS.put("Path traversal", Pattern.compile("\\.\\./"));
    }

    @Override
    public Optional<Alert> evaluate(SecurityEvent event) {
        if (event.eventType() != EventType.HTTP_REQUEST
                || event.endpoint() == null
                || event.sourceIp() == null) {
            return Optional.empty();
        }

        String decoded = decode(event.endpoint());

        for (Map.Entry<String, Pattern> entry : PATTERNS.entrySet()) {
            if (entry.getValue().matcher(decoded).find()) {
                String shortPath = decoded.length() > 120 ? decoded.substring(0, 120) + "..." : decoded;
                return Optional.of(new Alert(
                        "InjectionRule",
                        "T1190",
                        event.sourceIp(),
                        "HIGH",
                        entry.getKey() + " w zadaniu z IP " + event.sourceIp() + ": " + shortPath));
            }
        }
        return Optional.empty();
    }

    private String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }
}
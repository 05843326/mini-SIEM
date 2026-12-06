package pl.mateusz.projektinzynierski.processing;

import java.util.List;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;
import pl.mateusz.projektinzynierski.alerts.AlertDeduplicator;
import pl.mateusz.projektinzynierski.alerts.AlertRepository;
import pl.mateusz.projektinzynierski.config.KafkaTopicConfig;
import pl.mateusz.projektinzynierski.model.SecurityEvent;
import pl.mateusz.projektinzynierski.rules.DetectionRule;

@Component
public class EventConsumer {

  private final EventRepository eventRepository;
  private final AlertRepository alertRepository;
  private final List<DetectionRule> rules;
  private final AlertDeduplicator deduplicator;

  public EventConsumer(
          EventRepository eventRepository,
          AlertRepository alertRepository,
          List<DetectionRule> rules,
          AlertDeduplicator deduplicator) {
    this.eventRepository = eventRepository;
    this.alertRepository = alertRepository;
    this.rules = rules;
    this.deduplicator = deduplicator;
  }

  @KafkaListener(topics = KafkaTopicConfig.EVENTS_TOPIC, groupId = "siem-group", batch = "true")
  public void consume(List<SecurityEvent> events) {
    eventRepository.saveAll(events.stream().map(EventEntity::from).toList());
    for (SecurityEvent event : events) {
      rules.forEach(
              rule ->
                      rule.evaluate(event)
                              .ifPresent(
                                      alert -> {
                                        alert.setEventTime(event.timestamp());
                                        if (deduplicator.shouldEmit(alert)) {
                                          alertRepository.save(alert);
                                          System.out.println("ALERT: " + alert.getDescription());
                                        }
                                      }));
    }
  }
}
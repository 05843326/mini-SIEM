package pl.mateusz.projektinzynierski.generator;

import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.web.bind.annotation.*;
import pl.mateusz.projektinzynierski.processing.EventRepository;

@RestController
@RequestMapping("/api/benchmark")
public class BenchmarkController {

    private final TrafficGenerator generator;
    private final EventRepository eventRepository;

    public BenchmarkController(TrafficGenerator generator, EventRepository eventRepository) {
        this.generator = generator;
        this.eventRepository = eventRepository;
    }

    @PostMapping("/run")
    public Map<String, Object> run(
            @RequestParam(defaultValue = "50000") int events,
            @RequestParam(defaultValue = "120") int timeoutSeconds)
            throws InterruptedException {

        long before = eventRepository.count();
        long target = before + events;

        long start = System.nanoTime();
        generator.sendNormalTraffic(events);
        long sendDone = System.nanoTime();

        long deadline = start + timeoutSeconds * 1_000_000_000L;
        long current = eventRepository.count();
        while (current < target && System.nanoTime() < deadline) {
            Thread.sleep(50);
            current = eventRepository.count();
        }
        long end = System.nanoTime();

        long saved = current - before;
        double sendSeconds = (sendDone - start) / 1e9;
        double totalSeconds = (end - start) / 1e9;

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("events", events);
        result.put("saved", saved);
        result.put("completed", saved >= events);
        result.put("sendSeconds", round(sendSeconds));
        result.put("totalSeconds", round(totalSeconds));
        result.put("sendEventsPerSecond", round(events / sendSeconds));
        result.put("endToEndEventsPerSecond", round(saved / totalSeconds));

        return result;
    }

    private double round(double v) {
        return Math.round(v * 100.0) / 100.0;
    }
}
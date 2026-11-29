package pl.mateusz.projektinzynierski.generator;

import org.springframework.web.bind.annotation.*;
import pl.mateusz.projektinzynierski.alerts.AlertRepository;
import pl.mateusz.projektinzynierski.model.Alert;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/generator")
public class GeneratorController {

    private final TrafficGenerator generator;
    private final AlertRepository alertRepository;

    public GeneratorController(TrafficGenerator generator, AlertRepository alertRepository) {
        this.generator = generator;
        this.alertRepository = alertRepository;
    }

    @PostMapping("/run")
    public Map<String, Object> run(@RequestParam(defaultValue = "200") int normal,
                                   @RequestParam(defaultValue = "3") int attacks,
                                   @RequestParam(defaultValue = "8") int attempts) {
        List<String> attackIps = generator.run(normal, attacks, attempts);
        return Map.of("normalEvents", normal, "attackIps", attackIps);
    }

    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(@RequestBody List<String> attackIps) {
        List<String> alertedIps = alertRepository.findAll().stream()
                .map(Alert::getSourceIp).distinct().toList();

        long detected = attackIps.stream().filter(alertedIps::contains).count();
        List<String> falsePositives = alertedIps.stream()
                .filter(ip -> !attackIps.contains(ip)).toList();

        return Map.of(
                "attacks", attackIps.size(),
                "detected", detected,
                "missed", attackIps.size() - detected,
                "falsePositives", falsePositives.size(),
                "falsePositiveIps", falsePositives);
    }
}
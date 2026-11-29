package pl.mateusz.projektinzynierski.generator;

import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.*;
import pl.mateusz.projektinzynierski.alerts.AlertRepository;
import pl.mateusz.projektinzynierski.model.Alert;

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
  public Map<String, Object> run(
      @RequestParam(defaultValue = "200") int normal,
      @RequestParam(defaultValue = "3") int attacks,
      @RequestParam(defaultValue = "8") int attempts,
      @RequestParam(defaultValue = "2") int scans,
      @RequestParam(defaultValue = "15") int paths,
      @RequestParam(defaultValue = "2") int injection,
      @RequestParam(defaultValue = "15") int request) {
    Map<String, List<String>> ips =
        generator.run(normal, attacks, attempts, scans, paths, injection, request);
    return Map.of(
        "normalEvents",
        normal,
        "bruteForceIps",
        ips.get("bruteForceIps"),
        "scanIps",
        ips.get("scanIps"),
        "injectionIps",
        ips.get("injectionIps"));
  }

  @PostMapping("/evaluate")
  public Map<String, Object> evaluate(
      @RequestParam(required = false) String rule, @RequestBody List<String> attackIps) {
    List<String> alertedIps =
        alertRepository.findAll().stream()
            .filter(a -> rule == null || rule.equals(a.getRuleName()))
            .map(Alert::getSourceIp)
            .distinct()
            .toList();

    long detected = attackIps.stream().filter(alertedIps::contains).count();
    List<String> falsePositives =
        alertedIps.stream().filter(ip -> !attackIps.contains(ip)).toList();

    return Map.of(
        "attacks",
        attackIps.size(),
        "detected",
        detected,
        "missed",
        attackIps.size() - detected,
        "falsePositives",
        falsePositives.size(),
        "falsePositiveIps",
        falsePositives);
  }
}

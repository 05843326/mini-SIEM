package pl.mateusz.projektinzynierski.alerts;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import pl.mateusz.projektinzynierski.model.Alert;
import pl.mateusz.projektinzynierski.model.AlertStatus;

import java.util.List;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    public record StatusUpdate(@NotNull AlertStatus status) {}

    private final AlertRepository alertRepository;

    public AlertController(AlertRepository alertRepository) {
        this.alertRepository = alertRepository;
    }

    @GetMapping
    public List<Alert> getAlerts(
            @RequestParam(required = false) AlertStatus status,
            @RequestParam(required = false) String rule,
            @RequestParam(required = false) String ip) {
        return alertRepository.findAll(Sort.by(Sort.Direction.DESC, "createdAt")).stream()
                .filter(a -> status == null || a.getStatus() == status)
                .filter(a -> rule == null || rule.equals(a.getRuleName()))
                .filter(a -> ip == null || ip.equals(a.getSourceIp()))
                .toList();
    }

    @GetMapping("/{id}")
    public Alert getAlert(@PathVariable Long id) {
        return find(id);
    }

    @PatchMapping("/{id}/status")
    public Alert updateStatus(@PathVariable Long id, @Valid @RequestBody StatusUpdate body) {
        Alert alert = find(id);
        alert.setStatus(body.status());
        return alertRepository.save(alert);
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable Long id) {
        alertRepository.delete(find(id));
    }

    private Alert find(Long id) {
        return alertRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Alert not found"));
    }
}
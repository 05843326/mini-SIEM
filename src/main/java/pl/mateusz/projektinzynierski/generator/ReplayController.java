package pl.mateusz.projektinzynierski.generator;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.web.bind.annotation.*;
import pl.mateusz.projektinzynierski.collector.EventProducer;
import pl.mateusz.projektinzynierski.model.EventType;
import pl.mateusz.projektinzynierski.model.SecurityEvent;

@RestController
@RequestMapping("/api/replay")
public class ReplayController {

  private static final Pattern LINE =
      Pattern.compile(
          "^(\\w{3})\\s+(\\d{1,2})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+\\S+\\s+sshd\\[\\d+\\]:\\s+(.*)$");
  private static final Pattern FAILED =
      Pattern.compile(
          "^Failed password for (?:invalid user )?(\\S+) from (\\d{1,3}(?:\\.\\d{1,3}){3}) port \\d+");
  private static final Pattern ACCEPTED =
      Pattern.compile(
          "^Accepted (?:password|publickey) for (\\S+) from (\\d{1,3}(?:\\.\\d{1,3}){3}) port \\d+");
  private static final List<String> MONTHS =
      List.of("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec");

  private static final int THRESHOLD = 5;
  private static final Duration WINDOW = Duration.ofSeconds(60);

  private final EventProducer producer;

  public ReplayController(EventProducer producer) {
    this.producer = producer;
  }

  @PostMapping("/openssh")
  public Map<String, Object> replay(
      @RequestParam(defaultValue = "data/OpenSSH_2k.log") String path,
      @RequestParam(defaultValue = "2015") int year,
      @RequestParam(defaultValue = "0") int limit)
      throws IOException {

    long lines = 0, failed = 0, accepted = 0, ignored = 0;
    int currentYear = year;
    int prevMonth = -1;

    Map<String, Deque<Instant>> oracle = new HashMap<>();
    Map<String, Integer> expectedAlertsPerIp = new TreeMap<>();

    try (BufferedReader reader =
        Files.newBufferedReader(Path.of(path), StandardCharsets.ISO_8859_1)) {
      String line;
      while ((line = reader.readLine()) != null) {
        if (limit > 0 && lines >= limit) break;
        lines++;

        Matcher m = LINE.matcher(line);
        if (!m.matches()) {
          ignored++;
          continue;
        }

        int month = MONTHS.indexOf(m.group(1)) + 1;
        if (month == 0) {
          ignored++;
          continue;
        }
        if (prevMonth != -1 && month < prevMonth) currentYear++;
        prevMonth = month;

        Instant ts =
            LocalDateTime.of(
                    currentYear,
                    month,
                    Integer.parseInt(m.group(2)),
                    Integer.parseInt(m.group(3)),
                    Integer.parseInt(m.group(4)),
                    Integer.parseInt(m.group(5)))
                .toInstant(ZoneOffset.UTC);

        String message = m.group(6);

        Matcher f = FAILED.matcher(message);
        if (f.find()) {
          String user = f.group(1);
          String ip = f.group(2);
          producer.send(
              new SecurityEvent(
                  ts, ip, user, EventType.LOGIN_FAILED, "ssh", 401, "loghub-openssh"));
          failed++;

          Deque<Instant> times = oracle.computeIfAbsent(ip, k -> new ArrayDeque<>());
          times.addLast(ts);
          while (!times.isEmpty() && times.peekFirst().isBefore(ts.minus(WINDOW))) {
            times.pollFirst();
          }
          if (times.size() >= THRESHOLD) {
            expectedAlertsPerIp.merge(ip, 1, Integer::sum);
            times.clear();
          }
          continue;
        }

        Matcher a = ACCEPTED.matcher(message);
        if (a.find()) {
          producer.send(
              new SecurityEvent(
                  ts,
                  a.group(2),
                  a.group(1),
                  EventType.LOGIN_SUCCESS,
                  "ssh",
                  200,
                  "loghub-openssh"));
          accepted++;
          continue;
        }
        ignored++;
      }
    }

    int expectedAlerts = expectedAlertsPerIp.values().stream().mapToInt(Integer::intValue).sum();

    Map<String, Object> result = new LinkedHashMap<>();
    result.put("lines", lines);
    result.put("loginFailedSent", failed);
    result.put("loginSuccessSent", accepted);
    result.put("ignoredLines", ignored);
    result.put("expectedAlerts", expectedAlerts);
    result.put("expectedIpCount", expectedAlertsPerIp.size());
    result.put("expectedIps", new ArrayList<>(expectedAlertsPerIp.keySet()));
    return result;
  }

  @GetMapping("/openssh/sensitivity")
  public List<Map<String, Object>> sensitivity(
      @RequestParam(defaultValue = "data/OpenSSH_2k.log") String path,
      @RequestParam(defaultValue = "2015") int year)
      throws IOException {

    List<Map.Entry<String, Instant>> failures = new ArrayList<>();
    int currentYear = year;
    int prevMonth = -1;

    try (BufferedReader reader =
        Files.newBufferedReader(Path.of(path), StandardCharsets.ISO_8859_1)) {
      String line;
      while ((line = reader.readLine()) != null) {
        Matcher m = LINE.matcher(line);
        if (!m.matches()) continue;
        int month = MONTHS.indexOf(m.group(1)) + 1;
        if (month == 0) continue;
        if (prevMonth != -1 && month < prevMonth) currentYear++;
        prevMonth = month;
        Matcher f = FAILED.matcher(m.group(6));
        if (!f.find()) continue;
        Instant ts =
            LocalDateTime.of(
                    currentYear,
                    month,
                    Integer.parseInt(m.group(2)),
                    Integer.parseInt(m.group(3)),
                    Integer.parseInt(m.group(4)),
                    Integer.parseInt(m.group(5)))
                .toInstant(ZoneOffset.UTC);
        failures.add(new AbstractMap.SimpleEntry<>(f.group(2), ts));
      }
    }

    int[] thresholds = {3, 5, 10, 20};
    int[] windows = {30, 60, 120};
    List<Map<String, Object>> rows = new ArrayList<>();

    for (int threshold : thresholds) {
      for (int window : windows) {
        Map<String, Deque<Instant>> state = new HashMap<>();
        Set<String> alertedIps = new TreeSet<>();
        int alerts = 0;
        for (Map.Entry<String, Instant> e : failures) {
          Deque<Instant> times = state.computeIfAbsent(e.getKey(), k -> new ArrayDeque<>());
          Instant ts = e.getValue();
          times.addLast(ts);
          while (!times.isEmpty() && times.peekFirst().isBefore(ts.minusSeconds(window))) {
            times.pollFirst();
          }
          if (times.size() >= threshold) {
            alerts++;
            alertedIps.add(e.getKey());
            times.clear();
          }
        }
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("threshold", threshold);
        row.put("windowSeconds", window);
        row.put("alertedIps", alertedIps.size());
        row.put("alerts", alerts);
        rows.add(row);
      }
    }
    return rows;
  }

}

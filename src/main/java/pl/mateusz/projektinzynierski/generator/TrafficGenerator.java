package pl.mateusz.projektinzynierski.generator;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.springframework.stereotype.Service;
import pl.mateusz.projektinzynierski.collector.EventProducer;
import pl.mateusz.projektinzynierski.model.EventType;
import pl.mateusz.projektinzynierski.model.SecurityEvent;

@Service
public class TrafficGenerator {

  private static final String[] USERS = {"anna", "piotr", "marek", "ewa", "admin"};
  private static final String[] PATHS = {
    "/",
    "/products",
    "/cart",
    "/orders",
    "/profile",
    "/products?id=5",
    "/search?q=laptop",
    "/search?q=O'Brien",
    "/orders?status=paid&page=2"
  };
  private static final String[] INJECTION_PAYLOADS = {
    "/products?id=1' OR '1'='1",
    "/search?q=%27%20UNION%20SELECT%20username,password%20FROM%20users--",
    "/search?q=<script>alert(1)</script>",
    "/profile?name=\"><img src=x onerror=alert(1)>",
    "/files?path=../../etc/passwd",
    "/products?id=1; DROP TABLE users"
  };

  private final EventProducer producer;
  private final Random random = new Random();

  public TrafficGenerator(EventProducer producer) {
    this.producer = producer;
  }

  public void sendNormalTraffic(int count) {
    for (int i = 0; i < count; i++) {
      String ip = "10.0.0." + (1 + random.nextInt(50));
      String user = USERS[random.nextInt(USERS.length)];
      Instant ts = Instant.now();

      if (random.nextInt(100) < 5) {
        producer.send(
            new SecurityEvent(ts, ip, user, EventType.LOGIN_FAILED, "/login", 401, "generator"));
      } else if (random.nextInt(100) < 15) {
        producer.send(
            new SecurityEvent(ts, ip, user, EventType.LOGIN_SUCCESS, "/login", 200, "generator"));
      } else {
        producer.send(
            new SecurityEvent(
                ts,
                ip,
                user,
                EventType.HTTP_REQUEST,
                PATHS[random.nextInt(PATHS.length)],
                200,
                "generator"));
      }
    }
  }

  public String sendBruteForce(int attemptNumber, int attempts) {
    String ip = "203.0.113." + (1 + attemptNumber);
    Instant start = Instant.now().minusSeconds(attempts * 3L);
    for (int i = 0; i < attempts; i++) {
      producer.send(
          new SecurityEvent(
              start.plusSeconds(i * 3L),
              ip,
              "admin",
              EventType.LOGIN_FAILED,
              "/login",
              401,
              "generator"));
    }
    return ip;
  }

  public Map<String, List<String>> run(int normalEvents, int bruteForceAttacks, int attemptsPerAttack,
                                       int scans, int pathsPerScan, int injections, int requestsPerInjection) {
    List<String> bruteIps = new ArrayList<>();
    List<String> scanIps = new ArrayList<>();
    List<String> injectionIps = new ArrayList<>();
    sendNormalTraffic(normalEvents / 2);
    for (int i = 0; i < bruteForceAttacks; i++) bruteIps.add(sendBruteForce(i, attemptsPerAttack));
    for (int i = 0; i < scans; i++) scanIps.add(sendEndpointScan(i, pathsPerScan));
    for (int i = 0; i < injections; i++) injectionIps.add(sendInjection(i, requestsPerInjection));
    sendNormalTraffic(normalEvents / 2);
    return Map.of("bruteForceIps", bruteIps, "scanIps", scanIps, "injectionIps", injectionIps);
  }

  public String sendEndpointScan(int index, int paths) {
    String ip = "198.51.100." + (1 + index);
    Instant start = Instant.now().minusSeconds(paths);
    for (int i = 0; i < paths; i++) {
      producer.send(
          new SecurityEvent(
              start.plusSeconds(i),
              ip,
              null,
              EventType.HTTP_REQUEST,
              "/probe-" + i,
              404,
              "generator"));
    }
    return ip;
  }

  public Map<String, List<String>> run(
      int normalEvents, int bruteForceAttacks, int attemptsPerAttack, int scans, int pathsPerScan) {
    List<String> bruteIps = new ArrayList<>();
    List<String> scanIps = new ArrayList<>();
    sendNormalTraffic(normalEvents / 2);
    for (int i = 0; i < bruteForceAttacks; i++) bruteIps.add(sendBruteForce(i, attemptsPerAttack));
    for (int i = 0; i < scans; i++) scanIps.add(sendEndpointScan(i, pathsPerScan));
    sendNormalTraffic(normalEvents / 2);
    return Map.of("bruteForceIps", bruteIps, "scanIps", scanIps);
  }

  public String sendInjection(int index, int requests) {
    String ip = "192.0.2." + (1 + index);
    Instant start = Instant.now().minusSeconds(requests);
    for (int i = 0; i < requests; i++) {
      producer.send(
          new SecurityEvent(
              start.plusSeconds(i),
              ip,
              null,
              EventType.HTTP_REQUEST,
              INJECTION_PAYLOADS[i % INJECTION_PAYLOADS.length],
              200,
              "generator"));
    }
    return ip;
  }
}

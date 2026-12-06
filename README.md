# mini-SIEM

Prosty system SIEM (Security Information and Event Management) napisany w Javie 21 i Spring Boot 4. Zbiera zdarzenia bezpieczeństwa przez REST API, przekazuje je przez Apache Kafka, zapisuje w PostgreSQL i wykrywa ataki za pomocą reguł oznaczonych technikami MITRE ATT&CK. Projekt inżynierski.

## Architektura

```
Postman / generator / replay logów
        |  POST /api/events
        v
EventController --> Kafka --> EventConsumer (batch)
                                |-- zapis zdarzeń do PostgreSQL (tabela events)
                                |-- reguły detekcji --> AlertDeduplicator --> tabela alerts
                                                                                 |
                                                                          GET /api/alerts
```

Pakiety w `src/main/java/pl/mateusz/projektinzynierski`:

- `collector` - przyjmowanie zdarzeń i wysyłka do Kafki,
- `processing` - consumer i zapis zdarzeń,
- `rules` - reguły detekcji,
- `alerts` - alerty, deduplikacja i API,
- `generator` - ruch testowy, replay logów, benchmark,
- `model` i `config`.

## Reguły detekcji

| Reguła | MITRE ATT&CK | Warunek (domyślnie) |
|---|---|---|
| `BruteForceRule` | T1110 | 5 nieudanych logowań z jednego IP w 60 s |
| `EndpointScanRule` | T1046 | 10 różnych ścieżek z HTTP 404 z jednego IP w 30 s |
| `InjectionRule` | T1190 | dopasowanie wzorców ataku w polu `endpoint` |

Progi `BruteForceRule` i `EndpointScanRule` są konfigurowalne w `application.properties`:

```properties
siem.rules.bruteforce.threshold=5
siem.rules.bruteforce.window-seconds=60
siem.rules.scan.distinct-paths=10
siem.rules.scan.window-seconds=30
siem.alerts.cooldown-seconds=0
```

Opcja `siem.alerts.cooldown-seconds` włącza deduplikację. Kolejny alert tej samej reguły dla tego samego IP w ciągu podanej liczby sekund jest pomijany. Czas liczy się według czasu zdarzenia, a nie zegara systemowego, więc mechanizm działa też przy odtwarzaniu starych logów. Wartość `0` wyłącza deduplikację.

Alert ma dwa znaczniki czasu: `createdAt` (kiedy powstał) i `eventTime` (czas zdarzenia, które go wywołało).

## Wymagania

- JDK 21,
- Docker i Docker Compose,
- Postman lub `curl`.

## Uruchomienie

1. Uruchom Kafkę i PostgreSQL:

```
docker compose up -d
```

Kafka nasłuchuje na `localhost:9092`, PostgreSQL na `localhost:5434` (baza `siem`, użytkownik i hasło `mateusz`). To dane środowiska deweloperskiego.

2. Uruchom aplikację (tabele `events` i `alerts` tworzą się automatycznie):

```
.\mvnw.cmd spring-boot:run
```

Na Linuksie i macOS: `./mvnw spring-boot:run`.

3. Uruchom testy jednostkowe:

```
.\mvnw.cmd test
```

## API

| Metoda i ścieżka | Opis |
|---|---|
| `POST /api/events` | przyjmuje zdarzenie (JSON), zwraca 202 |
| `GET /api/alerts` | lista alertów, od najnowszego |
| `POST /api/generator/run` | generuje ruch normalny i ataki (parametry: `normal`, `attacks`, `attempts`, `scans`, `paths`, `injection`, `request`), zwraca adresy IP atakujących |
| `POST /api/generator/evaluate?rule=...` | porównuje listę IP ataków (body: tablica JSON) z alertami i zwraca `detected`, `missed`, `falsePositives` |
| `POST /api/replay/openssh` | wysyła do systemu log OpenSSH z Loghub (parametry: `path`, `year`, `limit`) |
| `GET /api/replay/openssh/sensitivity` | tabela wpływu progu i okna reguły brute force na liczbę alertów |
| `POST /api/benchmark/run` | pomiar przepustowości (parametry: `events`, `timeoutSeconds`) |

Przykładowe zdarzenie dla `POST /api/events`:

```json
{
  "timestamp": "2026-01-01T12:00:00Z",
  "sourceIp": "10.0.0.5",
  "username": "admin",
  "eventType": "LOGIN_FAILED",
  "endpoint": "ssh",
  "statusCode": 401,
  "source": "manual"
}
```

Typy zdarzeń używane przez reguły: `LOGIN_FAILED`, `LOGIN_SUCCESS`, `HTTP_REQUEST`.

## Dane z Loghub

Plik `data/OpenSSH_2k.log` (próbka 2000 linii z zestawu Loghub) nie jest w repozytorium. Pobierz go samodzielnie i umieść w katalogu `data/`, który jest wyłączony przez `.gitignore`.

## Wyniki

Testy generatorowe (`/api/generator/evaluate`), wszystkie z `missed: 0` i `falsePositives: 0`:

- BruteForce: 3/3,
- EndpointScan: 2/2,
- Injection: 2/2.

Replay `OpenSSH_2k.log` (reguła brute force, próg 5, okno 60 s): wykryto 9 adresów z 9 oczekiwanych.

Wpływ deduplikacji na tym samym zbiorze:

| `siem.alerts.cooldown-seconds` | Alerty `BruteForceRule` |
|---|---|
| 0 (wyłączona) | 95 |
| 60 | 27 |

Pierwszy alert dla każdego adresu zawsze przechodzi, więc deduplikacja zmniejsza liczbę powtórzeń, a nie liczbę wykrytych adresów.

Analiza wrażliwości reguły brute force (liczba adresów / liczba alertów, `GET /api/replay/openssh/sensitivity`):

| Próg \ okno | 30 s | 60 s | 120 s |
|---|---|---|---|
| 3 | 11 / 158 | 11 / 160 | 11 / 161 |
| 5 | 8 / 93 | 9 / 95 | 9 / 96 |
| 10 | 3 / 33 | 5 / 43 | 6 / 44 |
| 20 | 0 / 0 | 3 / 16 | 4 / 20 |

Zbiór Loghub nie ma etykiet, więc te liczby pokazują wpływ parametrów, a nie skuteczność wykrywania ani fałszywe alarmy.

Wydajność: pomiar bazowy około 250-300 zdarzeń/s end-to-end (`POST /api/benchmark/run`).

## Testy

Testy jednostkowe (27) obejmują reguły detekcji i mechanizm deduplikacji.

## Ograniczenia

- Stan reguł i deduplikacji jest trzymany w pamięci jednej instancji, więc skalowanie na wiele instancji wymagałoby zmian.
- Pełny zbiór OpenSSH z Loghub (około 655 tys. linii) nie został przetestowany.
- API nie ma uwierzytelniania.

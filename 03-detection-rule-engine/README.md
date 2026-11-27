# 03 · Detection Rule Engine (Sigma-inspired)

A small detection-as-code engine: it normalizes Linux auth logs into events, runs **JSON rules** against them, and emits alerts tagged with **MITRE ATT&CK** technique IDs. It is the natural next step after a simple failed-login analyzer, because detections become data you can version, review and test.

## Rule types
| Type | Meaning |
|---|---|
| `match` | A single event meeting conditions (`where`, `where_regex`) |
| `threshold` | N events grouped by a field (e.g. `ip`) inside a time window |
| `sequence` | N failures followed by a success from the same entity |

Bundled rules (`rules/default_rules.json`): SSH brute force (T1110.001), username enumeration (T1087), success after failures (T1110/T1078), direct root login (T1078), new local account (T1136.001), root shell via sudo (T1548.003).

Example rule:
```json
{ "id": "DET-001", "name": "SSH brute-force attempt", "severity": "high",
  "mitre": ["T1110.001"], "type": "threshold",
  "event": "ssh_failed_login", "group_by": "ip", "threshold": 5, "window": 60 }
```

## Usage
```bash
python3 detect.py samples/sample_auth.log --year 2026
python3 detect.py /var/log/auth.log --json > alerts.json
python3 detect.py mylog.log --rules my_rules.json
```
Syslog lines carry no year, so pass `--year` when analyzing older logs. Exit code is `1` when alerts fire.

## Tests
```bash
python3 -m unittest discover -s tests -v
```
The test suite includes an end-to-end run on the sample log (attack chain → 6 alerts) and a benign-activity test that must stay silent.

## Skills demonstrated
Detection engineering, log normalization, sliding-window correlation, MITRE ATT&CK mapping, test-driven detections.

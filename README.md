# SentinelLite — a lightweight SIEM for SOC labs

SentinelLite is a small Security Information & Event Management (SIEM) tool written in Python. It **ingests logs from several sources, normalizes them into a common schema, runs detection rules mapped to MITRE ATT&CK, correlates alerts into incidents, and gives analysts a web console to triage and hunt.**

It comes with a reproducible dataset containing **three multi-stage attacks** (Linux server compromise, web application attack, Active Directory intrusion). These are hidden in about 2,700 events of normal activity. On that dataset, SentinelLite raises **28 alerts in 3 incidents, with zero alerts from the benign background traffic.**

![Dashboard](docs/dashboard.png)

---

## Features

| Area | What it does |
|---|---|
| **Log ingestion** | Detects the log format line by line: Linux `auth.log` (sshd, sudo, useradd/usermod), Apache/Nginx combined access logs, Windows Security events (JSON: 4624, 4625, 4688, 4720, 4728/4732, 4740, 1102, 7045), and firewall key=value logs. Takes files in batch or a **live UDP syslog listener**. |
| **Normalization** | Maps every source onto one ECS-style schema (`timestamp, source, host, event_type, outcome, user, src_ip, dst_ip, dst_port, command_line, url_decoded, …`), so one rule can work across sources. |
| **Enrichment** | Matches events against a threat-intel feed (IPs and scanner user agents) and tags each source IP as internal or external. |
| **Detection engine** | Sigma-style YAML rules with field modifiers (`contains`, `startswith`, `endswith`, `re`, `gte/lt`, `not`, `exists`, `any_of`). Three rule types: **single-event**, **threshold** (count or *distinct count* within a sliding window, grouped by field) and **sequence** (ordered steps in a time window, e.g. brute force → success). Repeat alerts for the same entity are suppressed. |
| **26 detection rules** | 24 ATT&CK techniques across 9 tactics: brute force, password spraying, encoded PowerShell, LSASS dumping, log clearing, SQLi/LFI/XSS, web shells, port scans, C2 ports, persistence via new accounts, and more. Each rule has a **response playbook** and a list of known false positives. |
| **Correlation** | Links alerts into **incidents** when they share a source IP, host or account within 2 hours (union-find). Each incident shows its attack chain in kill-chain order and gets a risk score. |
| **Analyst console** | Flask web UI with an overview dashboard, alert queue, alert detail (raw evidence, ATT&CK links, playbook), triage workflow (status and case notes), incidents view, threat-hunting search and an **ATT&CK coverage matrix**. |
| **API / CLI** | REST endpoints (`/api/alerts`, `/api/incidents`, `/api/events`, `PATCH /api/alerts/<id>`) and CLI commands for ingest, hunt, export and rule validation. |
| **Tests** | 26 pytest tests covering the parsers, every rule modifier, threshold/sequence/window logic, an end-to-end detection run, a no-false-positive check, correlation and the web routes. |

## Quick start

```bash
pip install -r requirements.txt

python -m siem generate                          # build the sample attack dataset
python -m siem ingest sample_logs --reset --year 2026
python -m siem serve                             # http://127.0.0.1:5000
```

Ingestion prints alerts as they fire:

```
[MEDIUM  ] 2026-12-08 10:05:18  Port scan detected  {'src_ip': '203.0.113.45'}  (T1046)
[HIGH    ] 2026-12-08 10:12:28  SSH brute force  {'src_ip': '203.0.113.45'}  (T1110.001)
[CRITICAL] 2026-12-08 10:14:38  Brute force followed by successful login  {'src_ip': '203.0.113.45'}  (T1110, T1078)
...
Ingested 2701 events from 4 files (0 unparsed lines) -> 28 alerts
```

### Other commands

```bash
python -m siem rules                                   # validate & list rules
python -m siem hunt "src_ip=10.0.5.66 event_type=auth_success"
python -m siem hunt "source=firewall dst_port=4444"
python -m siem export --out alerts.json
python -m siem listen --port 5514                      # live UDP syslog → real-time detection
logger -n 127.0.0.1 -P 5514 -d "Failed password for root from 1.2.3.4 port 22 ssh2"   # send a test line
python -m pytest -q                                    # run tests
```

## The embedded attack scenarios

| Incident | Attacker | Kill chain detected |
|---|---|---|
| **Linux server compromise** | `203.0.113.45` | Port scan → SSH brute force → login as `deploy` → `sudo /bin/bash` → `curl … \| bash` → backdoor user `svc-backup` added to `sudo` → reverse shell to `192.0.2.200:4444` |
| **Web application attack** | `198.51.100.23` | Nikto enumeration → sqlmap SQL injection → `../../etc/passwd` traversal → XSS probe → web shell `shell.php?cmd=` |
| **AD intrusion** | `10.0.5.66` | Password spray against 25 accounts → lockouts → valid login as `jdoe` → discovery (`whoami`, `nltest`, `net group`) → encoded PowerShell → download cradle → LSASS dump via `comsvcs.dll` → new admin `helpdesk_tmp` → Security log cleared |

![Incidents](docs/incidents.png)

## Writing a rule

```yaml
- id: SL-AUTH-002
  title: Brute force followed by successful login
  severity: critical
  type: sequence
  group_by: [src_ip]
  window: 900
  steps:
    - match: {event_type: auth_failure}
      count: 5
    - match: {event_type: auth_success}
  mitre:
    - {tactic: Credential Access, technique: T1110, name: Brute Force}
    - {tactic: Initial Access, technique: T1078, name: Valid Accounts}
  response:
    - Disable / reset the compromised account immediately
```

Put a `.yml` file in `rules/`, then run `python -m siem rules` to validate it.

## Architecture

```
 log files / UDP syslog
          │
   ┌──────▼──────┐   ┌────────────┐   ┌──────────────┐   ┌───────────────┐
   │   parsers   │──▶│  enrich    │──▶│   SQLite     │   │ correlation   │
   │ auto-detect │   │ TI, scope  │   │ events/alerts│◀─▶│ alerts → inc. │
   └─────────────┘   └─────┬──────┘   └──────▲───────┘   └───────▲───────┘
                           │                 │                   │
                     ┌─────▼─────────────────┴──┐        ┌───────┴───────┐
                     │ detection engine (YAML)  │        │ Flask console │
                     │ single/threshold/sequence│        │  + REST API   │
                     └──────────────────────────┘        └───────────────┘
```

```
siem/
  parsers.py     format detection + normalization
  enrich.py      threat intel / IP scope
  rules.py       rule loader, condition matcher, streaming detection engine
  storage.py     SQLite store, hunt query language, stats
  correlate.py   alert → incident correlation
  pipeline.py    batch + UDP ingestion
  app.py         web console & API      templates/  static/
  generator.py   sample dataset         cli.py
rules/           26 YAML detections
intel/           sample IOC feeds
tests/           pytest suite
```

## More screenshots

| ATT&CK coverage | Alert detail & triage |
|---|---|
| ![](docs/attack_coverage.png) | ![](docs/alert_detail.png) |
| **Alert queue** | **Threat hunt** |
| ![](docs/alert_queue.png) | ![](docs/hunt.png) |

## Notes and limitations

- This is a learning and portfolio project, not a production SIEM. It uses one process and SQLite, and keeps detection state in memory.
- Syslog lines don't include a year, so pass `--year` when you ingest older logs.
- All IP addresses in the sample data come from RFC 5737 / RFC 1918 documentation and private ranges.
- The dashboard needs no internet connection. Chart.js (MIT) and the IBM Plex fonts (OFL) are bundled in `siem/static/`.

## Ideas for extension

Sigma rule import · GeoIP enrichment · Slack/email alert notifications · Elasticsearch backend · UEBA baselines (unusual login hour or country) · Sysmon / Zeek parsers · Docker compose with a log shipper.

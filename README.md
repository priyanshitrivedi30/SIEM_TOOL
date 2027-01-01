# SentinelLite — a lightweight SIEM for SOC labs

![tests](https://img.shields.io/badge/tests-44%20passing-brightgreen) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![rules](https://img.shields.io/badge/detections-34-informational) ![attck](https://img.shields.io/badge/MITRE%20ATT%26CK-29%20techniques-red)

SentinelLite is a small Security Information & Event Management (SIEM) tool written in Python. It **ingests logs from seven kinds of source, normalizes them into one schema, runs detection rules mapped to MITRE ATT&CK, correlates alerts into incidents, and gives analysts a web console to triage and hunt.** It works on log files, follows them live, or receives them over the network.

It ships with a reproducible dataset of **four multi-stage attacks** hidden in about 3,800 events of normal activity, including look-alikes designed to trigger false positives (NTP polling, long CDN names, a legacy RC4 application). On that dataset it raises **33 alerts in 4 incidents, with none from the benign traffic.**

![Dashboard](docs/dashboard.png)

---

## Features

| Area | What it does |
|---|---|
| **Log sources** | Linux `auth.log` (sshd, sudo, useradd/usermod), Apache/Nginx access logs, Windows Security events as JSON (4624, 4625, 4688, 4698, 4720, 4728/4732, 4740, 4769, 1102, 7045), firewall key=value logs, **Suricata EVE JSON** (alerts, DNS, flows) and **Zeek JSON** (`conn.log`, `dns.log`). The format is detected line by line. |
| **Ingestion modes** | Batch (`ingest`), **live file following** like `tail -F` with rotation handling (`tail`), and network listeners for **UDP and TCP** (`listen`). |
| **Normalization** | Every source maps onto one ECS-style schema (`timestamp, source, host, event_type, outcome, user, src_ip, dst_ip, dst_port, command_line, url_decoded, query, …`), so one rule works across sources. |
| **Enrichment** | Threat-intel IP and scanner-user-agent matching, and internal/external scope for both source and destination addresses. |
| **Detection engine** | Sigma-style YAML rules with field modifiers (`contains`, `startswith`, `endswith`, `re`, `gte/lt`, `not`, `exists`, `any_of`, `all_of`, `none_of`). Four rule types: **single**, **threshold** (event count or *distinct* count in a sliding window), **sequence** (ordered steps, e.g. brute force → success) and **periodic** (regular intervals with low jitter, for C2 beaconing). Alerts are suppressed per entity to prevent floods. |
| **34 detections** | 29 ATT&CK techniques across 10 tactics: brute force, spraying, Kerberoasting, encoded PowerShell, LSASS dumping, log clearing, SQLi/LFI/XSS, web shells, port scans, DNS tunneling, C2 beaconing, scheduled-task persistence and more. Each rule carries a **response playbook** and **known false positives**. |
| **Sigma import** | `siem sigma convert` turns standard Sigma rules into SentinelLite rules. Unsupported constructs are *rejected with a reason*, never silently mis-converted. |
| **Correlation** | Alerts sharing an IP, host or account within 2 hours are merged into **incidents** and shown as a kill chain. A **risk leaderboard** ranks entities by the risk of their open alerts. |
| **Response actions** | Optional Slack/Discord-style **webhook** notifications and an **IP blocklist file**. The blocklist is advisory: it never touches firewall rules, never lists private addresses, and honors an allowlist. |
| **Analyst console** | Flask UI: overview, alert queue, alert detail with raw evidence and playbook, triage workflow (status + case notes), incidents, threat hunting, ATT&CK coverage matrix, optional auto-refresh. REST API under `/api`. |
| **Quality** | 44 pytest tests, GitHub Actions CI (Python 3.10–3.13), a throughput benchmark, SQLite WAL mode so the dashboard can read while a collector writes. |

## Quick start

```bash
pip install -r requirements.txt

python -m siem generate                               # build the sample attack dataset
python -m siem ingest sample_logs --reset --year 2026
python -m siem serve                                  # http://127.0.0.1:5000
```

### Live monitoring

```bash
python -m siem listen --port 5514 --tcp-port 5515     # receive logs over UDP + TCP
python -m siem tail /var/log/auth.log /var/log/nginx/access.log   # follow files (add --from-start for existing content)
python -m siem serve                                  # in another terminal; auto-refresh toggle is in the sidebar

# try it
logger -n 127.0.0.1 -P 5514 -d "Failed password for root from 203.0.113.45 port 22 ssh2"
```

Forwarding from real hosts (rsyslog on Linux needs the classic timestamp format):
```
$template Trad,"<%PRI%>%TIMESTAMP% %HOSTNAME% %syslogtag%%msg%\n"
auth,authpriv.* @SIEM_IP:5514;Trad
```
Windows events must arrive as JSON with the standard field names (`EventID`, `TargetUserName`, …) — use NXLog or Winlogbeat. Packet-level visibility comes from running **Suricata** or **Zeek** (JSON output) on a mirror port and pointing `tail` at their log files.

### Alert actions

```bash
python -m siem listen --webhook https://hooks.slack.com/services/XXX --webhook-min high \
                      --blocklist blocklist.txt --block-min critical --allowlist intel/allowlist.txt
```
Critical alerts append the attacker's external IP to `blocklist.txt` (one per line, ready for `ipset`/firewall import). High and critical alerts post to the webhook. The webhook code is tested against a local HTTP server; it has not been tested against Slack or Discord themselves.

### Sigma rules

```bash
python -m siem sigma convert sigma_samples --out rules/sigma_imported.yml
```
Supported: field modifiers (`contains|startswith|endswith|re|all|gt|lt…`), wildcards, `and/or/not`, parentheses, `1 of x*` / `all of them`. Not supported (rule skipped with a message): `count()` aggregations, `timeframe`, `cidr`, `base64`, `windash` and fields with no mapping in `siem/sigma.py`.

### Other commands

```bash
python -m siem rules                                   # validate and list rules
python -m siem hunt "src_ip=10.0.5.77 source=zeek"     # search events
python -m siem export --out alerts.json
python -m siem bench                                   # throughput
python -m pytest -q
```

### Docker

```bash
docker compose up -d                          # dashboard :5000, collector udp/5514 + tcp/5515
docker compose --profile demo run --rm seed   # load the sample dataset
```
*The Docker files were written but not built or run in the environment this project was developed in. Please check them on your machine.*

## The four embedded attack scenarios

| Incident | Source | Kill chain detected |
|---|---|---|
| **Linux server compromise** | `203.0.113.45` | Port scan → SSH brute force → login as `deploy` → `sudo /bin/bash` → `curl … \| bash` → backdoor user `svc-backup` in `sudo` → reverse shell to `192.0.2.200:4444` |
| **Web application attack** | `198.51.100.23` | Nikto enumeration → sqlmap SQL injection → `../../etc/passwd` → XSS probe → web shell `shell.php?cmd=` |
| **Active Directory intrusion** | `10.0.5.66` | Password spray over 25 accounts → lockouts → valid login as `jdoe` → discovery → encoded PowerShell → download cradle → LSASS dump → new admin `helpdesk_tmp` → Security log cleared |
| **Beacon, Kerberoast, DNS tunnel** | `10.0.5.77` | Cobalt Strike beacon every ~60 s to `203.0.113.99` (Zeek + Suricata) → Kerberoasting of 7 service accounts → DNS tunneling (60 long encoded queries) → scheduled task running `C:\Users\Public\upd.exe` |

**Benign look-alikes that must not alert** (checked by tests): an NTP client polling every 64 s, CDN and DKIM names up to 45 characters, severity-3 IDS alerts, a legacy app requesting RC4 Kerberos tickets, and two ordinary scheduled tasks.

![Incidents](docs/incidents.png)

## Writing a rule

```yaml
- id: SL-NET-005
  title: Possible C2 beaconing
  severity: high
  type: periodic              # single | threshold | sequence | periodic
  match:
    event_type: net_flow
    dst_scope: external
    dst_port|not: [123, 53]   # tuning: exclude NTP / DNS polling
  group_by: [src_ip, dst_ip]
  count: 8                    # at least 8 connections ...
  window: 900                 # ... within 15 minutes ...
  jitter: 0.25                # ... with gaps varying by at most 25 %
  min_interval: 10
  mitre:
    - {tactic: Command and Control, technique: T1071.001, name: "Application Layer Protocol: Web Protocols"}
```
Drop a `.yml` file into `rules/` and run `python -m siem rules` to validate it.

## Architecture

```
 files (tail / batch)      UDP / TCP syslog + JSON lines
          └──────────────┬──────────────┘
                  ┌──────▼──────┐  ┌──────────┐  ┌──────────────┐  ┌───────────────┐
                  │   parsers   │─▶│ enrich   │─▶│   SQLite     │  │ correlation   │
                  │ 7 formats   │  │ TI, scope│  │ events/alerts│◀▶│ alerts → inc. │
                  └─────────────┘  └────┬─────┘  └──────▲───────┘  └───────▲───────┘
                                  ┌─────▼───────────────┴──┐       ┌───────┴───────┐
                                  │ detection engine (YAML)│──────▶│ Flask console │
                                  │ single/threshold/seq/  │       │  + REST API   │
                                  │ periodic               │       └───────────────┘
                                  └─────┬──────────────────┘
                                        └─▶ responder (webhook, blocklist)
```

```
siem/  parsers.py  enrich.py  rules.py  sigma.py  storage.py  correlate.py
       pipeline.py (batch, tail, UDP/TCP)  response.py  app.py  generator.py  bench.py  cli.py
rules/ 34 detections (YAML, incl. imported Sigma)     sigma_samples/  example Sigma rules
intel/ sample IOC feeds        tests/ 44 tests        .github/workflows/ci.yml  Dockerfile  docker-compose.yml
```

## More screenshots

| ATT&CK coverage | Alert detail & triage |
|---|---|
| ![](docs/attack_coverage.png) | ![](docs/alert_detail.png) |
| **Alert queue** | **Threat hunt (Zeek DNS from the beaconing host)** |
| ![](docs/alert_queue.png) | ![](docs/hunt.png) |

## Performance

`python -m siem bench` on the cloud container this was built in (your numbers will differ):

| Stage | Throughput |
|---|---|
| Parsing | ~86,000 lines/s |
| Enrichment + detection (34 rules) | ~12,800 events/s |
| SQLite inserts | ~41,800 events/s |
| End-to-end batch ingest | ~8,900 events/s |

Roughly 9k events/s end-to-end is plenty for a lab, a home network or a small office. It is not enough for a busy enterprise.

## Limitations

- One process and SQLite. Detection state is held in memory, so a restart forgets partial counts.
- UDP/TCP listeners are unauthenticated and unencrypted — keep them on a trusted network or VPN. TCP expects newline-delimited records, not RFC 5425 framing.
- Syslog lines have no year; pass `--year` when ingesting old logs. Live mode assumes the current year.
- Zeek is supported in JSON format only (`redef LogAscii::use_json = T;`), not the default TSV.
- No GeoIP, authentication on the dashboard, or user management.
- Detection thresholds are tuned for the sample data. Tune them against your own baseline before trusting them.
- All IPs in the sample data are RFC 5737 documentation or RFC 1918 private addresses.
- Chart.js (MIT) and the IBM Plex fonts (OFL) are bundled in `siem/static/`; the dashboard works offline.

## Ideas for extension

GeoIP and impossible-travel detection · per-user login baselines · Sysmon parser · Elasticsearch/OpenSearch backend · dashboard login and roles · case management and PDF incident reports · persistent detection state · TLS for the collector.

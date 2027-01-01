"""Tests for the v1.1 features: Suricata/Zeek parsing, periodic rules, Sigma import, responders,
live ingestion (tail / TCP / UDP) and entity risk."""
import http.server
import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from siem.correlate import entity_risk
from siem.enrich import Enricher
from siem.generator import generate
from siem.parsers import parse_line
from siem.pipeline import Pipeline
from siem.response import Responder
from siem.rules import DetectionEngine, Rule, condition_matches, load_rules
from siem.sigma import SigmaError, convert_paths, convert_rule
from siem.storage import Store

ROOT = Path(__file__).resolve().parent.parent
T0 = datetime(2026, 12, 8, 13, 0, tzinfo=timezone.utc)


def wait_for(cond, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


# ---------------------------------------------------------------- parsers --
def test_parse_suricata_alert_and_dns():
    a = parse_line(json.dumps({"timestamp": "2026-12-08T13:09:30.123456+0000", "flow_id": 1, "event_type": "alert",
                               "src_ip": "10.0.5.77", "dest_ip": "203.0.113.99", "dest_port": 443,
                               "alert": {"signature": "ET MALWARE Cobalt Strike", "severity": 1, "category": "Trojan"}}), "ids01")
    assert a["source"] == "suricata" and a["event_type"] == "ids_alert" and a["ids_severity"] == 1 and a["host"] == "ids01"
    d = parse_line(json.dumps({"timestamp": "2026-12-08T13:09:30.000001+0000", "event_type": "dns", "src_ip": "10.0.5.5",
                               "dest_ip": "10.0.1.2", "dns": {"type": "query", "rrname": "evil.example"}}))
    assert d["event_type"] == "dns_query" and d["query_length"] == len("evil.example")


def test_parse_zeek_conn_and_dns():
    c = parse_line(json.dumps({"ts": 1796734814.5, "id.orig_h": "10.0.5.77", "id.orig_p": 4000, "id.resp_h": "203.0.113.99",
                               "id.resp_p": 443, "proto": "tcp", "conn_state": "SF", "orig_bytes": 10, "resp_bytes": 20}), "zeek01")
    assert c["event_type"] == "net_flow" and c["dst_port"] == 443 and c["host"] == "zeek01"
    d = parse_line(json.dumps({"ts": 1796734814.5, "id.orig_h": "10.0.5.77", "id.resp_h": "10.0.1.2", "id.resp_p": 53,
                               "query": "abc.example", "qtype_name": "A"}))
    assert d["event_type"] == "dns_query" and d["query"] == "abc.example"


def test_parse_kerberos_and_scheduled_task():
    k = parse_line(json.dumps({"TimeCreated": "2026-12-08T13:12:05Z", "EventID": 4769, "Computer": "DC02",
                               "TargetUserName": "ASmith@CORP.LOCAL", "ServiceName": "MSSQLSvc/sql01:1433",
                               "TicketEncryptionType": "0x17", "IpAddress": "::ffff:10.0.5.77"}))
    assert k["event_type"] == "kerberos_service_ticket" and k["user"] == "asmith"
    assert k["src_ip"] == "10.0.5.77" and k["ticket_encryption"] == "0x17"
    t = parse_line(json.dumps({"TimeCreated": "2026-12-08T13:28:40Z", "EventID": 4698, "Computer": "WS-042",
                               "SubjectUserName": "asmith", "TaskName": "\\Updater", "Command": "C:\\Users\\Public\\upd.exe"}))
    assert t["event_type"] == "scheduled_task_created" and t["command_line"].endswith("upd.exe")


# ------------------------------------------------------------ enrichment ---
def test_ip_scope_treats_documentation_ranges_as_external():
    # regression: ipaddress.is_private is True for RFC 5737 ranges, which hid every lab "attacker" as internal
    assert Enricher.ip_scope("203.0.113.45") == "external"
    assert Enricher.ip_scope("198.51.100.23") == "external"
    assert Enricher.ip_scope("10.1.2.3") == "internal" and Enricher.ip_scope("192.168.1.9") == "internal"
    assert Enricher.ip_scope("172.20.0.1") == "internal" and Enricher.ip_scope("172.32.0.1") == "external"
    assert Enricher.ip_scope("127.0.0.1") == "loopback" and Enricher.ip_scope("garbage") is None


def test_root_login_from_external_ip_rule_fires():
    rule = next(r for r in load_rules(ROOT / "rules") if r.id == "SL-AUTH-006")
    ev = parse_line("Dec  8 10:30:00 web01 sshd[9]: Accepted password for root from 203.0.113.45 port 4242 ssh2", year=2026)
    alerts = DetectionEngine([rule]).process(Enricher().enrich(ev))
    assert len(alerts) == 1


# ----------------------------------------------------------------- engine --
def _flow(sec, dst="203.0.113.99"):
    return {"timestamp": T0 + timedelta(seconds=sec), "event_type": "net_flow", "src_ip": "10.0.5.77", "dst_ip": dst}


def _periodic():
    return Rule.from_dict(dict(id="P", title="p", severity="high", type="periodic", match={"event_type": "net_flow"},
                               group_by=["src_ip", "dst_ip"], count=8, window=900, jitter=0.25, min_interval=10))


def test_periodic_fires_on_regular_beacon_only():
    eng = DetectionEngine([_periodic()])
    beacon = [a for i in range(10) for a in eng.process(_flow(i * 60 + (i % 3)))]
    assert len(beacon) == 1 and beacon[0]["event_count"] == 8
    eng = DetectionEngine([_periodic()])
    gaps, t, human = [5, 190, 12, 240, 33, 80, 150, 9, 300, 20], 0, []
    for g in gaps:
        t += g
        human += eng.process(_flow(t))
    assert human == []                       # irregular browsing-like timing
    eng = DetectionEngine([_periodic()])
    assert [a for i in range(20) for a in eng.process(_flow(i * 2))] == []   # fast regular burst < min_interval


def test_all_of_none_of_conditions():
    ev = {"a": "x", "b": "y", "c": "z"}
    assert condition_matches(ev, {"all_of": [{"a": "x"}, {"b": "y"}]})
    assert not condition_matches(ev, {"all_of": [{"a": "x"}, {"b": "nope"}]})
    assert condition_matches(ev, {"none_of": [{"a": "nope"}]})
    assert not condition_matches(ev, {"none_of": [{"a": "x"}]})


# ------------------------------------------------------------------ sigma --
def test_sigma_converts_samples_and_matches_events():
    rules, skipped = convert_paths([ROOT / "sigma_samples"])
    assert len(rules) == 3 and skipped == []
    by_title = {r["title"]: r for r in rules}
    vss = by_title["Shadow Copies Deletion Using Vssadmin"]
    assert vss["severity"] == "critical" and vss["mitre"][0]["technique"] == "T1490"
    hit = {"event_type": "process_start", "process": r"C:\Windows\System32\vssadmin.exe", "command_line": "vssadmin delete shadows /all /quiet"}
    miss = dict(hit, command_line="vssadmin list shadows")
    assert condition_matches(hit, vss["match"]) and not condition_matches(miss, vss["match"])
    net = by_title["Local Account Added Via Net Command"]
    evil = {"event_type": "process_start", "process": r"C:\Windows\System32\net.exe", "command_line": "net user bob P@ss /add",
            "parent_process": r"C:\Windows\System32\cmd.exe"}
    assert condition_matches(evil, net["match"])
    assert not condition_matches(dict(evil, parent_process=r"C:\Windows\CCM\ccmexec.exe"), net["match"])   # 'and not filter'


def test_sigma_rejects_unsupported_instead_of_guessing():
    base = {"title": "t", "logsource": {"category": "process_creation"}, "level": "high"}
    with pytest.raises(SigmaError):
        convert_rule({**base, "detection": {"selection": {"CommandLine|contains": "x"}, "condition": "selection | count() > 5"}})
    with pytest.raises(SigmaError):
        convert_rule({**base, "detection": {"selection": {"WeirdField": "x"}, "condition": "selection"}})
    with pytest.raises(SigmaError):
        convert_rule({**base, "detection": {"selection": {"CommandLine|cidr": "10.0.0.0/8"}, "condition": "selection"}})


def test_sigma_wildcards_and_one_of():
    r = convert_rule({"title": "w", "logsource": {"category": "process_creation"}, "level": "low", "detection": {
        "sel_a": {"CommandLine": "*mimikatz*"}, "sel_b": {"CommandLine|startswith": "rundll32"}, "condition": "1 of sel_*"}})
    assert condition_matches({"event_type": "process_start", "command_line": "C:\\tmp\\Mimikatz.exe x"}, r["match"])
    assert condition_matches({"event_type": "process_start", "command_line": "rundll32 x,y"}, r["match"])
    assert not condition_matches({"event_type": "process_start", "command_line": "notepad"}, r["match"])


def test_imported_sigma_rules_are_loaded_by_the_engine():
    ids = {r.id for r in load_rules(ROOT / "rules")}
    assert any(i.startswith("SIGMA-") for i in ids)


# -------------------------------------------------------------- responder --
ALERT = {"id": "ALR-1", "rule_id": "R", "title": "Brute force", "severity": "critical", "risk_score": 90,
         "mitre": [{"technique": "T1110"}], "group": {"src_ip": "203.0.113.45"}, "entities": {"src_ip": ["203.0.113.45"]}}


def test_blocklist_rules(tmp_path):
    bl = tmp_path / "bl.txt"
    (tmp_path / "allow.txt").write_text("198.51.100.7  # partner\n", encoding="utf-8")
    r = Responder(blocklist=bl, allowlist=tmp_path / "allow.txt")
    assert r.handle(ALERT) and bl.read_text().split() == ["203.0.113.45"]
    assert r.handle(ALERT) == []                                                                   # deduplicated
    assert r.handle({**ALERT, "group": {"src_ip": "10.0.0.5"}, "entities": {"src_ip": ["10.0.0.5"]}}) == []   # never internal
    assert r.handle({**ALERT, "group": {"src_ip": "198.51.100.7"}}) == []                          # allowlisted
    assert r.handle({**ALERT, "severity": "high", "group": {"src_ip": "198.51.100.99"}}) == []     # below block_min
    assert Responder(blocklist=bl).blocked == {"203.0.113.45"}                                     # survives restart


def test_webhook_posts_and_fails_gracefully():
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200); self.end_headers()
        def log_message(self, *a): pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    out = Responder(webhook=f"http://127.0.0.1:{srv.server_port}/hook").handle(ALERT)
    srv.shutdown()
    assert out and "HTTP 200" in out[0] and "Brute force" in got[0]["text"] and got[0]["content"] == got[0]["text"]
    dead = Responder(webhook="http://127.0.0.1:9/none", timeout=1).handle(ALERT)
    assert dead and "FAILED" in dead[0]                                                            # no exception escapes
    with pytest.raises(ValueError):
        Responder(webhook="file:///etc/passwd")


# ----------------------------------------------------------- live ingest ---
SSH_FAIL = "Dec  8 10:12:{s:02d} web01 sshd[1]: Failed password for root from 203.0.113.45 port 4000 ssh2"


def _live_pipeline(tmp_path):
    db = tmp_path / "live.db"
    return Pipeline(Store(db), ROOT / "rules", ROOT / "intel", year=2026, verbose=False), db


def test_follow_handles_partial_lines_appends_and_rotation(tmp_path):
    pipe, db = _live_pipeline(tmp_path)
    log = tmp_path / "web01_auth.log"
    log.write_text(SSH_FAIL.format(s=0) + "\n", encoding="utf-8")        # pre-existing content must be skipped
    stop = threading.Event()
    th = threading.Thread(target=pipe.follow, args=([log],), kwargs={"interval": 0.05, "stop": stop}, daemon=True)
    th.start()
    reader = Store(db)
    count = lambda: reader.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    time.sleep(0.3)
    assert count() == 0
    with log.open("a", encoding="utf-8") as fh:
        fh.write(SSH_FAIL.format(s=1)[:40])                               # partial line: must be held back
        fh.flush(); time.sleep(0.3)
        assert count() == 0
        fh.write(SSH_FAIL.format(s=1)[40:] + "\n")
        for s in range(2, 10):
            fh.write(SSH_FAIL.format(s=s) + "\n")
    assert wait_for(lambda: count() == 9)
    assert wait_for(lambda: any(a["rule_id"] == "SL-AUTH-001" for a in reader.alerts()))
    log.write_text(SSH_FAIL.format(s=30) + "\n", encoding="utf-8")        # rotation / truncation
    assert wait_for(lambda: count() == 10)
    stop.set(); th.join(2)


def test_tcp_and_udp_listeners(tmp_path):
    pipe, db = _live_pipeline(tmp_path)
    tcp, udp = pipe.make_tcp_server("127.0.0.1", 0), pipe.make_udp_server("127.0.0.1", 0)
    for srv in (tcp, udp):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    reader = Store(db)
    count = lambda: reader.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    with socket.create_connection(("127.0.0.1", tcp.server_address[1])) as c:
        c.sendall(("\n".join(SSH_FAIL.format(s=s) for s in range(5)) + "\ngarbage line\n").encode())
    assert wait_for(lambda: count() == 5)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for s in range(5, 10):
        u.sendto(("<38>" + SSH_FAIL.format(s=s)).encode(), ("127.0.0.1", udp.server_address[1]))   # with syslog <PRI>
    assert wait_for(lambda: count() == 10)
    assert wait_for(lambda: any(a["rule_id"] == "SL-AUTH-001" for a in reader.alerts()))
    assert pipe.skipped == 1
    tcp.shutdown(); udp.shutdown(); tcp.server_close(); udp.server_close(); u.close()


# ---------------------------------------------------------- scenario / UI --
@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    d = tmp_path_factory.mktemp("lab11")
    generate(d / "logs")
    store = Store(d / "siem.db")
    Pipeline(store, ROOT / "rules", ROOT / "intel", year=2026, verbose=False).ingest_files([d / "logs"])
    return store


def test_scenario_d_detected_and_benign_lookalikes_ignored(lab):
    alerts = lab.alerts()
    by_rule = {}
    for a in alerts:
        by_rule.setdefault(a["rule_id"], []).append(a)
    assert len(by_rule["SL-NET-005"]) == 1 and by_rule["SL-NET-005"][0]["group"] == {"src_ip": "10.0.5.77", "dst_ip": "203.0.113.99"}
    assert by_rule["SL-NET-004"][0]["group"] == {"src_ip": "10.0.5.77"}
    assert by_rule["SL-WIN-008"][0]["group"] == {"src_ip": "10.0.5.77"}
    assert len(by_rule["SL-WIN-009"]) == 1                                  # only the Public\upd.exe task, not the 2 benign ones
    blob = json.dumps(alerts)
    for benign in ("129.6.15.28", "oldapp", "10.0.5.31", "10.0.1.5"):      # NTP beat, legacy RC4 app, NTP client
        assert benign not in blob


def test_entity_risk_ranking(lab):
    top = entity_risk(lab.alerts(), top=5)
    assert top[0]["score"] >= top[-1]["score"] and top[0]["worst"] == "critical"
    alerts = lab.alerts()
    for a in alerts:
        a["status"] = "resolved"
    assert entity_risk(alerts) == []                                        # resolved alerts do not count
    spray = {"status": "new", "risk_score": 70, "severity": "high", "entities": {"user": ["a", "b", "c"], "src_ip": ["9.9.9.9"]}}
    assert [e["name"] for e in entity_risk([spray])] == ["9.9.9.9"]         # long user lists are not attributed


def test_dashboard_has_risk_leaderboard_and_autorefresh(lab):
    from siem.app import create_app
    c = create_app(lab.path, str(ROOT / "rules")).test_client()
    page = c.get("/").data.decode()
    assert "Risk leaderboard" in page and "autorefresh" in page
    assert c.get("/api/risk").status_code == 200 and c.get("/rules").status_code == 200

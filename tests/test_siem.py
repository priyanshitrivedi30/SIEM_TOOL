from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from siem.correlate import correlate
from siem.generator import generate
from siem.parsers import parse_line
from siem.pipeline import Pipeline
from siem.rules import DetectionEngine, Rule, condition_matches, load_rules
from siem.storage import Store

ROOT = Path(__file__).resolve().parent.parent
T0 = datetime(2026, 12, 8, 10, 0, tzinfo=timezone.utc)


# ---------------------------------------------------------------- parsers --
def test_parse_ssh_failure():
    ev = parse_line("Dec  8 10:12:03 web01 sshd[4242]: Failed password for invalid user admin "
                    "from 203.0.113.45 port 51234 ssh2", year=2026)
    assert ev["source"] == "ssh" and ev["event_type"] == "auth_failure"
    assert ev["user"] == "admin" and ev["src_ip"] == "203.0.113.45" and ev["invalid_user"]
    assert ev["timestamp"] == datetime(2026, 12, 8, 10, 12, 3, tzinfo=timezone.utc)


def test_parse_sudo():
    ev = parse_line("Dec  8 10:17:38 web01 sudo[99]:   deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash")
    assert ev["event_type"] == "privilege_escalation" and ev["user"] == "deploy"
    assert ev["command_line"] == "/bin/bash" and ev["target_user"] == "root"


def test_parse_apache_decodes_url():
    ev = parse_line('1.2.3.4 - - [08/Dec/2026:11:09:02 +0000] "GET /p.php?id=1%20UNION%20SELECT%201 HTTP/1.1" '
                    '200 512 "-" "sqlmap/1.8"')
    assert ev["source"] == "apache" and ev["status"] == 200
    assert "UNION SELECT" in ev["url_decoded"]


def test_parse_windows_and_firewall():
    ev = parse_line('{"TimeCreated":"2026-12-08T12:31:09Z","EventID":4625,"Computer":"DC01",'
                    '"TargetUserName":"jdoe","IpAddress":"10.0.5.66","LogonType":3}')
    assert ev["event_type"] == "auth_failure" and ev["host"] == "DC01" and ev["src_ip"] == "10.0.5.66"
    fw = parse_line("2026-12-08T10:05:11Z fw01 action=DENY proto=TCP src=1.2.3.4 sport=4000 dst=10.0.1.10 dport=445")
    assert fw["event_type"] == "conn_denied" and fw["dst_port"] == 445


def test_garbage_is_ignored():
    assert parse_line("this is not a log line") is None
    assert parse_line("{not json") is None


# --------------------------------------------------------------- matching --
@pytest.mark.parametrize("cond,expected", [
    ({"event_type": "AUTH_FAILURE"}, True),                      # case-insensitive
    ({"event_type": ["x", "auth_failure"]}, True),              # list = OR
    ({"command_line|contains": "ENC"}, True),
    ({"command_line|re": r"-enc\s+\w+"}, True),
    ({"status|gte": 400}, True), ({"status|lt": 400}, False),
    ({"user|not": "root"}, True), ({"missing|exists": False}, True),
    ({"any_of": [{"user": "nope"}, {"src_ip|startswith": "10."}]}, True),
])
def test_condition_modifiers(cond, expected):
    ev = {"event_type": "auth_failure", "command_line": "powershell -enc AAAA", "status": 403,
          "user": "jdoe", "src_ip": "10.0.5.66"}
    assert condition_matches(ev, cond) is expected


# ----------------------------------------------------------------- engine --
def _ev(sec, **kw):
    return {"timestamp": T0 + timedelta(seconds=sec), **kw}


def test_threshold_fires_once_and_suppresses():
    rule = Rule.from_dict(dict(id="T", title="t", severity="high", type="threshold",
                               match={"event_type": "auth_failure"}, group_by=["src_ip"],
                               count=5, window=60, suppress=600))
    eng = DetectionEngine([rule])
    alerts = [a for i in range(20) for a in eng.process(_ev(i, event_type="auth_failure", src_ip="1.1.1.1"))]
    assert len(alerts) == 1 and alerts[0]["event_count"] == 5


def test_threshold_respects_window():
    rule = Rule.from_dict(dict(id="T", title="t", severity="high", type="threshold",
                               match={"event_type": "auth_failure"}, group_by=["src_ip"], count=5, window=60))
    eng = DetectionEngine([rule])
    alerts = [a for i in range(10) for a in eng.process(_ev(i * 30, event_type="auth_failure", src_ip="1.1.1.1"))]
    assert alerts == []   # never 5 within 60s


def test_threshold_distinct():
    rule = Rule.from_dict(dict(id="S", title="s", severity="high", type="threshold",
                               match={"event_type": "auth_failure"}, group_by=["src_ip"],
                               distinct="user", count=5, window=300))
    eng = DetectionEngine([rule])
    same_user = [a for i in range(10) for a in eng.process(_ev(i, event_type="auth_failure", src_ip="9.9.9.9", user="bob"))]
    assert same_user == []
    spray = [a for i in range(10) for a in eng.process(_ev(i, event_type="auth_failure", src_ip="8.8.8.8", user=f"u{i}"))]
    assert len(spray) == 1


def test_sequence_brute_force_then_success():
    rule = Rule.from_dict(dict(id="Q", title="q", severity="critical", type="sequence", group_by=["src_ip"],
                               window=300, steps=[{"match": {"event_type": "auth_failure"}, "count": 3},
                                                  {"match": {"event_type": "auth_success"}}]))
    eng = DetectionEngine([rule])
    assert eng.process(_ev(0, event_type="auth_success", src_ip="5.5.5.5")) == []
    out = []
    for i in range(4):
        out += eng.process(_ev(i, event_type="auth_failure", src_ip="5.5.5.5"))
    out += eng.process(_ev(10, event_type="auth_success", src_ip="5.5.5.5"))
    assert len(out) == 1 and out[0]["event_count"] == 5
    # success that arrives after the window expires does not fire
    eng2 = DetectionEngine([rule])
    for i in range(3):
        eng2.process(_ev(i, event_type="auth_failure", src_ip="6.6.6.6"))
    assert eng2.process(_ev(1000, event_type="auth_success", src_ip="6.6.6.6")) == []


def test_invalid_rule_rejected():
    with pytest.raises(ValueError):
        Rule.from_dict(dict(id="X", title="x", severity="urgent"))
    with pytest.raises(ValueError):
        Rule.from_dict(dict(id="X", title="x", severity="low", type="threshold"))


# ------------------------------------------------------------- end to end --
@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    d = tmp_path_factory.mktemp("lab")
    generate(d / "logs")
    store = Store(d / "siem.db")
    res = Pipeline(store, ROOT / "rules", ROOT / "intel", year=2026, verbose=False).ingest_files([d / "logs"])
    return store, res


def test_all_rules_load():
    assert len(load_rules(ROOT / "rules")) >= 34


def test_end_to_end_detects_every_scenario(lab):
    store, res = lab
    assert res["skipped"] == 0 and res["parsed"] > 3500
    fired = {a["rule_id"] for a in store.alerts()}
    expected = {"SL-NET-001", "SL-AUTH-001", "SL-AUTH-002", "SL-LNX-001", "SL-LNX-003", "SL-LNX-002",
                "SL-LNX-004", "SL-NET-003", "SL-WEB-001", "SL-WEB-002", "SL-WEB-004", "SL-WEB-005",
                "SL-AUTH-003", "SL-AUTH-004", "SL-WIN-001", "SL-WIN-002", "SL-WIN-004", "SL-WIN-005",
                "SL-WIN-006", "SL-WIN-007", "SL-NET-004", "SL-NET-005", "SL-NET-006", "SL-WIN-008", "SL-WIN-009"}
    assert expected <= fired, expected - fired


def test_no_false_positives_from_benign_noise(lab):
    store, _ = lab
    attackers = {"203.0.113.45", "198.51.100.23", "10.0.5.66", "10.0.1.10", "192.0.2.200", "10.0.5.77", "203.0.113.99"}
    for a in store.alerts():
        ents = set(a["entities"].get("src_ip", [])) | set(a["entities"].get("dst_ip", []))
        hosts = set(a["entities"].get("host", []))
        assert ents & attackers or hosts & {"web01", "DC01", "WS-042"}, a["title"]


def test_correlation_builds_four_incidents(lab):
    store, _ = lab
    incidents = correlate(store.alerts())
    assert len(incidents) == 4
    assert all(len(i["tactics"]) >= 3 for i in incidents)


def test_triage_workflow(lab):
    store, _ = lab
    aid = store.alerts()[0]["id"]
    assert store.update_alert(aid, "investigating", "blocked at firewall")
    a = store.alert(aid)
    assert a["status"] == "investigating" and "blocked at firewall" in a["notes"]
    with pytest.raises(ValueError):
        store.update_alert(aid, "bogus")


def test_hunt_query(lab):
    store, _ = lab
    events, total = store.search_events("event_type=auth_success src_ip=203.0.113.45")
    assert total == 1 and events[0]["user"] == "deploy"
    _, total = store.search_events("dst_port=4444")
    assert total == 1
    with pytest.raises(ValueError):
        store.search_events("nosuchfield=1")


def test_dashboard_routes(lab, tmp_path):
    from siem.app import create_app
    store, _ = lab
    app = create_app(store.path, str(ROOT / "rules"))
    c = app.test_client()
    aid = store.alerts()[0]["id"]
    for url in ["/", "/alerts", f"/alerts/{aid}", "/incidents", "/hunt?q=user=jdoe", "/rules", "/api/incidents"]:
        assert c.get(url).status_code == 200, url
    assert c.get("/alerts/NOPE").status_code == 404

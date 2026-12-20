"""Log parsers that normalize raw log lines into a common event schema.

Every parser returns a dict with (a subset of) these normalized fields,
loosely modelled on the Elastic Common Schema (ECS):

    timestamp     datetime (UTC, timezone-aware)
    source        log family: ssh | sudo | linux | apache | windows | firewall
    host          host that produced the log
    event_type    normalized action, e.g. auth_failure, auth_success,
                  process_start, user_created, http_request, conn_denied
    outcome       success | failure | unknown
    user          account involved
    src_ip / src_port / dst_ip / dst_port
    process / command_line
    http_method / url / url_decoded / status / user_agent
    message       human readable summary
    raw           original line
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote_plus

DEFAULT_YEAR = datetime.now(timezone.utc).year

# ---------------------------------------------------------------- syslog ----
SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<prog>[\w\-/\.]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)
SSH_FAILED = re.compile(
    r"Failed (?P<method>password|publickey) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F\.:]+) port (?P<port>\d+)"
)
SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F\.:]+) port (?P<port>\d+)"
)
SUDO_RE = re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$")
USERADD_RE = re.compile(r"new user: name=(?P<user>[^,\s]+)")
GROUPADD_RE = re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")


def _syslog_ts(ts: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)


def parse_syslog(line: str, year: int = DEFAULT_YEAR) -> dict | None:
    m = SYSLOG_RE.match(line)
    if not m:
        return None
    prog, msg = m["prog"], m["msg"]
    ev = {
        "timestamp": _syslog_ts(m["ts"], year),
        "host": m["host"],
        "process": prog,
        "message": msg,
        "raw": line,
        "source": "linux",
        "event_type": "syslog",
        "outcome": "unknown",
    }
    if prog == "sshd":
        ev["source"] = "ssh"
        if f := SSH_FAILED.search(msg):
            ev.update(event_type="auth_failure", outcome="failure", user=f["user"],
                      src_ip=f["ip"], src_port=int(f["port"]), auth_method=f["method"],
                      invalid_user=bool(f["invalid"]))
        elif a := SSH_ACCEPTED.search(msg):
            ev.update(event_type="auth_success", outcome="success", user=a["user"],
                      src_ip=a["ip"], src_port=int(a["port"]), auth_method=a["method"])
    elif prog == "sudo":
        ev["source"] = "sudo"
        if s := SUDO_RE.match(msg):
            ev.update(event_type="privilege_escalation", outcome="success", user=s["user"],
                      target_user=s["target"], command_line=s["cmd"])
    elif prog in ("useradd", "adduser"):
        if u := USERADD_RE.search(msg):
            ev.update(event_type="user_created", outcome="success", target_user=u["user"])
    elif prog in ("usermod", "gpasswd"):
        if g := GROUPADD_RE.search(msg):
            ev.update(event_type="group_member_added", outcome="success",
                      target_user=g["user"], group=g["group"])
    return ev


# ---------------------------------------------------------------- apache ----
APACHE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<authuser>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<url>\S+) (?P<proto>[^"]+)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_apache(line: str, host: str | None = None) -> dict | None:
    m = APACHE_RE.match(line)
    if not m:
        return None
    url = m["url"]
    return {
        "timestamp": datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc),
        "source": "apache",
        "host": host,
        "event_type": "http_request",
        "outcome": "success" if int(m["status"]) < 400 else "failure",
        "src_ip": m["ip"],
        "user": None if m["authuser"] == "-" else m["authuser"],
        "http_method": m["method"],
        "url": url,
        "url_decoded": unquote_plus(unquote_plus(url)),
        "status": int(m["status"]),
        "user_agent": m["ua"] or "",
        "message": f'{m["method"]} {url} -> {m["status"]}',
        "raw": line,
    }


# --------------------------------------------------------------- windows ----
WIN_EVENT_MAP = {
    4624: ("auth_success", "success"),
    4625: ("auth_failure", "failure"),
    4688: ("process_start", "success"),
    4720: ("user_created", "success"),
    4728: ("group_member_added", "success"),
    4732: ("group_member_added", "success"),
    4740: ("account_locked", "failure"),
    1102: ("log_cleared", "success"),
    7045: ("service_installed", "success"),
}


def parse_windows(obj: dict, raw: str) -> dict | None:
    eid = int(obj.get("EventID", 0))
    etype, outcome = WIN_EVENT_MAP.get(eid, ("windows_event", "unknown"))
    ts = datetime.fromisoformat(obj["TimeCreated"].replace("Z", "+00:00")).astimezone(timezone.utc)
    ip = obj.get("IpAddress")
    ev = {
        "timestamp": ts,
        "source": "windows",
        "host": obj.get("Computer"),
        "event_id": eid,
        "event_type": etype,
        "outcome": outcome,
        "user": obj.get("TargetUserName") or obj.get("SubjectUserName"),
        "src_ip": ip if ip not in (None, "-", "::1", "127.0.0.1") else None,
        "logon_type": obj.get("LogonType"),
        "raw": raw,
    }
    if eid == 4688:
        ev["user"] = obj.get("SubjectUserName")
        ev["process"] = obj.get("NewProcessName")
        ev["parent_process"] = obj.get("ParentProcessName")
        ev["command_line"] = obj.get("CommandLine", "")
    if eid in (4720, 4728, 4732):
        ev["user"] = obj.get("SubjectUserName")
        ev["target_user"] = obj.get("TargetUserName") if eid == 4720 else obj.get("MemberName")
        ev["group"] = obj.get("GroupName")
    if eid == 1102:
        ev["user"] = obj.get("SubjectUserName")
    ev["message"] = obj.get("Message") or f"Windows EventID {eid} ({etype})"
    return ev


# -------------------------------------------------------------- firewall ----
KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')


def parse_firewall(line: str) -> dict | None:
    parts = line.split(" ", 2)
    if len(parts) < 3 or "action=" not in line:
        return None
    try:
        ts = datetime.fromisoformat(parts[0].replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None
    kv = {k: v.strip('"') for k, v in KV_RE.findall(parts[2])}
    action = kv.get("action", "").upper()
    return {
        "timestamp": ts,
        "source": "firewall",
        "host": parts[1],
        "event_type": "conn_denied" if action in ("DENY", "DROP", "BLOCK", "REJECT") else "conn_allowed",
        "outcome": "failure" if action in ("DENY", "DROP", "BLOCK", "REJECT") else "success",
        "action": action,
        "protocol": kv.get("proto"),
        "src_ip": kv.get("src"),
        "src_port": int(kv["sport"]) if kv.get("sport", "").isdigit() else None,
        "dst_ip": kv.get("dst"),
        "dst_port": int(kv["dport"]) if kv.get("dport", "").isdigit() else None,
        "message": f'{action} {kv.get("proto")} {kv.get("src")} -> {kv.get("dst")}:{kv.get("dport")}',
        "raw": line,
    }


# ------------------------------------------------------------ dispatcher ----
def parse_line(line: str, host_hint: str | None = None, year: int = DEFAULT_YEAR) -> dict | None:
    """Auto-detect the log format of a single line and normalize it."""
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    if line.lstrip().startswith("{"):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return None
        if "EventID" in obj:
            return parse_windows(obj, line)
        return None
    for parser in (lambda l: parse_apache(l, host_hint), parse_firewall, lambda l: parse_syslog(l, year)):
        ev = parser(line)
        if ev:
            return ev
    return None

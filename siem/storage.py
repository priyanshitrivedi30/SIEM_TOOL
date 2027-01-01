"""SQLite-backed event and alert store."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    source      TEXT,
    host        TEXT,
    event_type  TEXT,
    outcome     TEXT,
    user        TEXT,
    src_ip      TEXT,
    dst_ip      TEXT,
    dst_port    INTEGER,
    message     TEXT,
    data        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_src ON events(src_ip);
CREATE INDEX IF NOT EXISTS ix_events_type ON events(event_type);

CREATE TABLE IF NOT EXISTS alerts (
    id          TEXT PRIMARY KEY,
    rule_id     TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    risk_score  INTEGER,
    status      TEXT NOT NULL DEFAULT 'new',
    first_seen  TEXT,
    last_seen   TEXT,
    event_count INTEGER,
    data        TEXT NOT NULL,
    notes       TEXT DEFAULT '',
    updated_at  TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_last ON alerts(last_seen);
"""

STATUSES = ("new", "investigating", "resolved", "false_positive")
SEARCHABLE = ("source", "host", "event_type", "outcome", "user", "src_ip", "dst_ip", "dst_port")


def _default(o):
    if isinstance(o, datetime):
        return o.isoformat()
    raise TypeError(type(o))


class Store:
    def __init__(self, path: str | Path = "siem.db"):
        self.path = str(path)
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")      # lets the dashboard read while a listener writes
        self.db.executescript(SCHEMA)

    def reset(self):
        self.db.executescript("DROP TABLE IF EXISTS events; DROP TABLE IF EXISTS alerts;")
        self.db.executescript(SCHEMA)

    # ---------------------------------------------------------------- write
    def add_event(self, ev: dict) -> int:
        cur = self.db.execute(
            "INSERT INTO events (ts, source, host, event_type, outcome, user, src_ip, dst_ip, dst_port, message, data)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (ev["timestamp"].isoformat(), ev.get("source"), ev.get("host"), ev.get("event_type"),
             ev.get("outcome"), ev.get("user"), ev.get("src_ip"), ev.get("dst_ip"), ev.get("dst_port"),
             ev.get("message"), json.dumps(ev, default=_default)),
        )
        ev["id"] = cur.lastrowid
        return cur.lastrowid

    def add_alert(self, a: dict) -> None:
        self.db.execute(
            "INSERT INTO alerts (id, rule_id, title, severity, risk_score, status, first_seen, last_seen, event_count, data, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (a["id"], a["rule_id"], a["title"], a["severity"], a["risk_score"], a["status"],
             a["first_seen"].isoformat(), a["last_seen"].isoformat(), a["event_count"],
             json.dumps(a, default=_default), datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )

    def commit(self):
        self.db.commit()

    def update_alert(self, alert_id: str, status: str | None = None, note: str | None = None) -> bool:
        row = self.db.execute("SELECT notes FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not row:
            return False
        if status:
            if status not in STATUSES:
                raise ValueError(status)
            self.db.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
        if note:
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            notes = (row["notes"] or "") + f"[{stamp}] {note.strip()}\n"
            self.db.execute("UPDATE alerts SET notes=? WHERE id=?", (notes, alert_id))
        self.db.execute("UPDATE alerts SET updated_at=? WHERE id=?",
                        (datetime.now(timezone.utc).isoformat(timespec="seconds"), alert_id))
        self.db.commit()
        return True

    # ----------------------------------------------------------------- read
    @staticmethod
    def _alert_row(r) -> dict:
        a = json.loads(r["data"])
        a.update(status=r["status"], notes=r["notes"], updated_at=r["updated_at"])
        return a

    def alerts(self, severity=None, status=None, limit=500) -> list[dict]:
        q, args = "SELECT * FROM alerts WHERE 1=1", []
        if severity:
            q += " AND severity=?"; args.append(severity)
        if status:
            q += " AND status=?"; args.append(status)
        q += " ORDER BY last_seen DESC LIMIT ?"; args.append(limit)
        return [self._alert_row(r) for r in self.db.execute(q, args)]

    def alert(self, alert_id: str) -> dict | None:
        r = self.db.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._alert_row(r) if r else None

    def events_by_ids(self, ids: list[int]) -> list[dict]:
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        rows = self.db.execute(f"SELECT id, data FROM events WHERE id IN ({marks}) ORDER BY ts", ids)
        return [dict(json.loads(r["data"]), id=r["id"]) for r in rows]

    def search_events(self, query: str = "", limit: int = 200) -> tuple[list[dict], int]:
        """Tiny query language: ``field=value`` / ``field!=value`` terms are ANDed;
        anything else is a case-insensitive substring search on the raw log."""
        where, args = ["1=1"], []
        for term in query.split():
            if "!=" in term:
                f, v = term.split("!=", 1)
                op = "!="
            elif "=" in term:
                f, v = term.split("=", 1)
                op = "="
            else:
                where.append("data LIKE ?"); args.append(f"%{term}%")
                continue
            if f not in SEARCHABLE:
                raise ValueError(f"Unknown field '{f}'. Searchable: {', '.join(SEARCHABLE)}")
            if "*" in v:
                where.append(f"{f} {'NOT ' if op == '!=' else ''}LIKE ?"); args.append(v.replace("*", "%"))
            else:
                where.append(f"{f} = ?" if op == "=" else f"({f} IS NULL OR {f} != ?)"); args.append(v)
        clause = " AND ".join(where)
        total = self.db.execute(f"SELECT COUNT(*) FROM events WHERE {clause}", args).fetchone()[0]
        rows = self.db.execute(f"SELECT id, data FROM events WHERE {clause} ORDER BY ts DESC LIMIT ?", args + [limit])
        return [dict(json.loads(r["data"]), id=r["id"]) for r in rows], total

    def stats(self) -> dict:
        one = lambda q, *a: self.db.execute(q, a).fetchone()[0]
        by = lambda q: [dict(r) for r in self.db.execute(q)]
        return {
            "events": one("SELECT COUNT(*) FROM events"),
            "alerts": one("SELECT COUNT(*) FROM alerts"),
            "open_alerts": one("SELECT COUNT(*) FROM alerts WHERE status IN ('new','investigating')"),
            "hosts": one("SELECT COUNT(DISTINCT host) FROM events WHERE host IS NOT NULL"),
            "range": dict(self.db.execute("SELECT MIN(ts) AS start, MAX(ts) AS end FROM events").fetchone()),
            "by_severity": {r["severity"]: r["n"] for r in self.db.execute(
                "SELECT severity, COUNT(*) n FROM alerts GROUP BY severity")},
            "by_source": by("SELECT source, COUNT(*) n FROM events GROUP BY source ORDER BY n DESC"),
            "top_alerting_ips": by(
                "SELECT json_extract(data,'$.group.src_ip') AS ip, COUNT(*) n FROM alerts "
                "WHERE ip IS NOT NULL GROUP BY ip ORDER BY n DESC LIMIT 8"),
            "top_failed_users": by(
                "SELECT user, COUNT(*) n FROM events WHERE event_type='auth_failure' AND user IS NOT NULL "
                "GROUP BY user ORDER BY n DESC LIMIT 8"),
        }

    def timeline(self, bucket_minutes: int = 10) -> dict:
        """Event and alert counts per time bucket."""
        sec = bucket_minutes * 60
        expr = f"datetime((CAST(strftime('%s', substr(ts,1,19)) AS INTEGER) / {sec}) * {sec}, 'unixepoch')"
        ev = {r[0]: r[1] for r in self.db.execute(f"SELECT {expr} b, COUNT(*) FROM events GROUP BY b")}
        al_expr = expr.replace("ts", "last_seen")
        al = {r[0]: r[1] for r in self.db.execute(f"SELECT {al_expr} b, COUNT(*) FROM alerts GROUP BY b")}
        keys = sorted(set(ev) | set(al))
        labels = []
        if keys:
            from datetime import timedelta
            cur, end = datetime.fromisoformat(keys[0]), datetime.fromisoformat(keys[-1])
            while cur <= end and len(labels) < 2000:
                labels.append(cur.strftime("%Y-%m-%d %H:%M:%S"))
                cur += timedelta(seconds=sec)
        return {"labels": labels, "events": [ev.get(l, 0) for l in labels], "alerts": [al.get(l, 0) for l in labels]}

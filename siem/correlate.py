"""Correlate individual alerts into incidents (attack chains).

Alerts are linked when they share a pivot entity (source IP, host, or a
specific user) and occur within ``gap`` of each other. Linked alerts are
merged with union-find; each resulting group is an incident whose ATT&CK
tactics are laid out in kill-chain order.
"""
from __future__ import annotations

from datetime import datetime, timedelta

TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
]
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _ts(v):
    return v if isinstance(v, datetime) else datetime.fromisoformat(v)


def pivots(alert: dict) -> set[tuple[str, str]]:
    ents = alert.get("entities", {})
    p = {(k, str(v)) for k, v in alert.get("group", {}).items() if v}
    for f in ("src_ip", "host"):
        p |= {(f, v) for v in ents.get(f, [])}
    for f in ("user", "target_user"):
        vals = ents.get(f, [])
        if 0 < len(vals) <= 2:            # skip spray/brute-force user lists
            p |= {("user", v.lower()) for v in vals}
    return p


def correlate(alerts: list[dict], gap: timedelta = timedelta(hours=2)) -> list[dict]:
    alerts = sorted(alerts, key=lambda a: _ts(a["first_seen"]))
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    last_by_pivot: dict[tuple, int] = {}
    for i, a in enumerate(alerts):
        for p in pivots(a):
            j = last_by_pivot.get(p)
            if j is not None and _ts(a["first_seen"]) - _ts(alerts[j]["last_seen"]) <= gap:
                parent[find(i)] = find(j)
            last_by_pivot[p] = i

    groups: dict[int, list[dict]] = {}
    for i, a in enumerate(alerts):
        groups.setdefault(find(i), []).append(a)

    incidents = []
    for members in groups.values():
        tactics = {m.get("tactic") for a in members for m in a.get("mitre", [])}
        techniques = sorted({f'{m["technique"]} {m.get("name", "")}'.strip()
                             for a in members for m in a.get("mitre", [])})
        ents: dict[str, set] = {}
        for a in members:
            for k, vals in a.get("entities", {}).items():
                ents.setdefault(k, set()).update(vals)
        top = max(members, key=lambda a: (SEV_RANK[a["severity"]], a["risk_score"]))
        ordered_tactics = [t for t in TACTIC_ORDER if t in tactics]
        risk = min(100, max(a["risk_score"] for a in members) + 4 * (len(ordered_tactics) - 1)
                   + 2 * (len(members) - 1))
        key_ents = sorted(ents.get("src_ip", set()))[:2] + sorted(ents.get("host", set()))[:2]
        incidents.append({
            "id": "INC-" + members[0]["id"][4:10],
            "title": (f"{len(ordered_tactics)}-stage attack chain" if len(ordered_tactics) > 1
                      else top["title"]) + (f" — {', '.join(key_ents)}" if key_ents else ""),
            "severity": top["severity"],
            "risk_score": risk,
            "first_seen": min(_ts(a["first_seen"]) for a in members),
            "last_seen": max(_ts(a["last_seen"]) for a in members),
            "alerts": members,
            "tactics": ordered_tactics,
            "techniques": techniques,
            "entities": {k: sorted(v)[:15] for k, v in ents.items()},
            "open": any(a.get("status") in ("new", "investigating") for a in members),
        })
    incidents.sort(key=lambda i: (-i["risk_score"], i["first_seen"]))
    return incidents


def entity_risk(alerts: list[dict], top: int = 8) -> list[dict]:
    """Risk leaderboard: sum of risk scores of still-open alerts per entity (IP, host or account).
    Alerts whose user list is long (sprays, brute force) are not attributed to every user."""
    scores: dict[tuple[str, str], dict] = {}
    for a in alerts:
        if a.get("status") in ("resolved", "false_positive"):
            continue
        for kind in ("src_ip", "host", "user"):
            vals = a.get("entities", {}).get(kind, [])
            if kind == "user" and len(vals) > 2:
                continue
            for v in vals:
                e = scores.setdefault((kind, v), {"kind": kind, "name": v, "score": 0, "alerts": 0, "worst": "low"})
                e["score"] += a["risk_score"]
                e["alerts"] += 1
                if SEV_RANK[a["severity"]] > SEV_RANK[e["worst"]]:
                    e["worst"] = a["severity"]
    return sorted(scores.values(), key=lambda e: (-e["score"], e["name"]))[:top]

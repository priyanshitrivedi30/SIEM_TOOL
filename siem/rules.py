"""YAML detection rules and the streaming detection engine.

Three rule types are supported:

* ``single``    – fire on every event that matches ``match``
* ``threshold`` – fire when ``count`` matching events (or ``count`` *distinct*
                  values of a field) occur within ``window`` seconds, grouped
                  by the ``group_by`` fields
* ``periodic``  – fire when ``count`` matching events in ``window`` seconds arrive at
                  near-regular intervals (low jitter) – a C2 beaconing heuristic
* ``sequence``  – fire when an ordered list of steps happens within ``window``
                  seconds for the same ``group_by`` key (e.g. many failed logins
                  followed by a successful one)

Match conditions use Sigma-style field modifiers::

    event_type: auth_failure                  # equality (case-insensitive)
    event_type: [auth_failure, account_locked] # any of
    command_line|contains: [" -enc ", "downloadstring"]
    url_decoded|re: "(?i)union\\s+select"
    status|gte: 400
    user|startswith: adm
    src_scope|not: internal
"""
from __future__ import annotations

import re
import statistics
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import yaml

SEVERITY_SCORE = {"low": 25, "medium": 50, "high": 75, "critical": 90}


# --------------------------------------------------------------- matching ---
def _as_list(v):
    return v if isinstance(v, list) else [v]


def _cmp_equal(actual, expected) -> bool:
    if isinstance(expected, bool) or isinstance(actual, bool):
        return actual == expected
    if isinstance(actual, str) or isinstance(expected, str):
        return str(actual).lower() == str(expected).lower()
    return actual == expected


def field_matches(event: dict, key: str, expected) -> bool:
    name, _, modifier = key.partition("|")
    actual = event.get(name)

    if modifier == "exists":
        return (actual not in (None, "")) == bool(expected)
    if modifier == "not":
        return not any(_cmp_equal(actual, e) for e in _as_list(expected))
    if actual is None:
        return False

    text = str(actual).lower()
    if modifier == "":
        return any(_cmp_equal(actual, e) for e in _as_list(expected))
    if modifier == "contains":
        return any(str(e).lower() in text for e in _as_list(expected))
    if modifier == "startswith":
        return any(text.startswith(str(e).lower()) for e in _as_list(expected))
    if modifier == "endswith":
        return any(text.endswith(str(e).lower()) for e in _as_list(expected))
    if modifier == "re":
        return any(re.search(e, str(actual)) for e in _as_list(expected))
    if modifier in ("gt", "gte", "lt", "lte"):
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[modifier]
    raise ValueError(f"Unknown modifier '{modifier}' in '{key}'")


def condition_matches(event: dict, cond: dict | None) -> bool:
    """All keys must match (AND). ``any_of`` holds a list of OR'd sub-conditions."""
    if not cond:
        return True
    for key, expected in cond.items():
        if key == "any_of":
            if not any(condition_matches(event, sub) for sub in expected):
                return False
        elif key == "all_of":
            if not all(condition_matches(event, sub) for sub in expected):
                return False
        elif key == "none_of":
            if any(condition_matches(event, sub) for sub in expected):
                return False
        elif not field_matches(event, key, expected):
            return False
    return True


# ------------------------------------------------------------------ rules ---
@dataclass
class Rule:
    id: str
    title: str
    severity: str
    description: str = ""
    type: str = "single"
    match: dict = field(default_factory=dict)
    group_by: list = field(default_factory=list)
    window: int = 0                 # seconds
    count: int = 1
    distinct: str | None = None
    steps: list = field(default_factory=list)
    jitter: float = 0.25            # periodic rules: max (std-dev / mean) of the gaps
    min_interval: float = 5.0       # periodic rules: ignore bursts faster than this (seconds)
    suppress: int = 0               # seconds to suppress repeat alerts per group
    mitre: list = field(default_factory=list)
    response: list = field(default_factory=list)
    false_positives: list = field(default_factory=list)
    enabled: bool = True

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        rule = cls(**known)
        rule.severity = rule.severity.lower()
        if rule.severity not in SEVERITY_SCORE:
            raise ValueError(f"{rule.id}: invalid severity {rule.severity}")
        if rule.type not in ("single", "threshold", "sequence", "periodic"):
            raise ValueError(f"{rule.id}: invalid type {rule.type}")
        if rule.type == "sequence" and not rule.steps:
            raise ValueError(f"{rule.id}: sequence rule needs steps")
        if rule.type != "single" and not rule.window:
            raise ValueError(f"{rule.id}: {rule.type} rule needs a window")
        if not rule.suppress:
            rule.suppress = rule.window or 0
        return rule


def load_rules(path: str | Path) -> list[Rule]:
    path = Path(path)
    files = sorted(path.glob("*.yml")) + sorted(path.glob("*.yaml")) if path.is_dir() else [path]
    rules: list[Rule] = []
    for f in files:
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            if not doc:
                continue
            for d in (doc if isinstance(doc, list) else [doc]):
                r = Rule.from_dict(d)
                if r.enabled:
                    rules.append(r)
    ids = [r.id for r in rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"Duplicate rule ids: {dupes}")
    return rules


# ----------------------------------------------------------------- engine ---
ENTITY_FIELDS = ("src_ip", "user", "target_user", "host", "dst_ip")


class DetectionEngine:
    """Stateful, streaming detection engine. Feed events in time order."""

    def __init__(self, rules: list[Rule]):
        self.rules = rules
        self._windows: dict[tuple, deque] = defaultdict(deque)
        self._seq: dict[tuple, dict] = {}
        self._suppressed_until: dict[tuple, object] = {}
        self.stats = defaultdict(int)

    @staticmethod
    def _group_key(rule: Rule, ev: dict):
        vals = tuple(ev.get(f) for f in rule.group_by)
        return None if any(v in (None, "") for v in vals) else vals

    def _suppressed(self, rule: Rule, key, ts) -> bool:
        until = self._suppressed_until.get((rule.id, key))
        return until is not None and ts < until

    def _fire(self, rule: Rule, key, events: list[dict]) -> dict:
        ts = events[-1]["timestamp"]
        if rule.suppress:
            self._suppressed_until[(rule.id, key)] = ts + timedelta(seconds=rule.suppress)
        self.stats[rule.id] += 1
        entities: dict[str, list] = {}
        for f in ENTITY_FIELDS:
            vals = sorted({str(e[f]) for e in events if e.get(f)})
            if vals:
                entities[f] = vals[:20]
        risk = SEVERITY_SCORE[rule.severity]
        if any(e.get("ti_match") for e in events):
            risk = min(100, risk + 10)
        return {
            "id": "ALR-" + uuid.uuid4().hex[:10].upper(),
            "rule_id": rule.id,
            "title": rule.title,
            "severity": rule.severity,
            "risk_score": risk,
            "description": rule.description,
            "mitre": rule.mitre,
            "group": dict(zip(rule.group_by, key or ())),
            "entities": entities,
            "first_seen": events[0]["timestamp"],
            "last_seen": ts,
            "event_count": len(events),
            "event_ids": [e["id"] for e in events if "id" in e],
            "status": "new",
        }

    def process(self, ev: dict) -> list[dict]:
        alerts = []
        for rule in self.rules:
            alert = getattr(self, f"_eval_{rule.type}")(rule, ev)
            if alert:
                alerts.append(alert)
        return alerts

    # single ------------------------------------------------------------
    def _eval_single(self, rule: Rule, ev: dict):
        if not condition_matches(ev, rule.match):
            return None
        key = self._group_key(rule, ev) if rule.group_by else ("*",)
        if key is None or self._suppressed(rule, key, ev["timestamp"]):
            return None
        return self._fire(rule, key, [ev])

    # threshold ---------------------------------------------------------
    def _eval_threshold(self, rule: Rule, ev: dict):
        if not condition_matches(ev, rule.match):
            return None
        key = self._group_key(rule, ev) if rule.group_by else ("*",)
        if key is None:
            return None
        ts = ev["timestamp"]
        win = self._windows[(rule.id, key)]
        win.append(ev)
        cutoff = ts - timedelta(seconds=rule.window)
        while win and win[0]["timestamp"] < cutoff:
            win.popleft()
        if rule.distinct:
            n = len({e.get(rule.distinct) for e in win if e.get(rule.distinct) is not None})
        else:
            n = len(win)
        if n >= rule.count and not self._suppressed(rule, key, ts):
            events = list(win)
            win.clear()
            return self._fire(rule, key, events)
        return None

    # periodic ----------------------------------------------------------
    def _eval_periodic(self, rule: Rule, ev: dict):
        if not condition_matches(ev, rule.match):
            return None
        key = self._group_key(rule, ev) if rule.group_by else ("*",)
        if key is None:
            return None
        ts = ev["timestamp"]
        win = self._windows[(rule.id, key)]
        win.append(ev)
        cutoff = ts - timedelta(seconds=rule.window)
        while win and win[0]["timestamp"] < cutoff:
            win.popleft()
        if len(win) < rule.count or self._suppressed(rule, key, ts):
            return None
        times = [e["timestamp"].timestamp() for e in win]
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = statistics.fmean(gaps)
        if mean >= rule.min_interval and statistics.pstdev(gaps) / mean <= rule.jitter:
            events = list(win)
            win.clear()
            return self._fire(rule, key, events)
        return None

    # sequence ----------------------------------------------------------
    def _eval_sequence(self, rule: Rule, ev: dict):
        if not condition_matches(ev, rule.match):
            return None
        key = self._group_key(rule, ev)
        if key is None:
            return None
        ts = ev["timestamp"]
        sk = (rule.id, key)
        st = self._seq.get(sk)
        if st and ts - st["start"] > timedelta(seconds=rule.window):
            st = None
            self._seq.pop(sk, None)

        if st is None:
            first = rule.steps[0]
            if not condition_matches(ev, first.get("match")):
                return None
            st = {"start": ts, "step": 0, "hits": 0, "events": []}
            self._seq[sk] = st

        step = rule.steps[st["step"]]
        if condition_matches(ev, step.get("match")):
            st["events"].append(ev)
            st["hits"] += 1
            if st["hits"] >= step.get("count", 1):
                st["step"] += 1
                st["hits"] = 0
                if st["step"] >= len(rule.steps):
                    self._seq.pop(sk, None)
                    if self._suppressed(rule, key, ts):
                        return None
                    return self._fire(rule, key, st["events"][-200:])
        elif st["step"] > 0 and condition_matches(ev, rule.steps[st["step"] - 1].get("match")):
            # more of the previous step (e.g. extra failed logins) – keep as evidence
            st["events"].append(ev)
        return None

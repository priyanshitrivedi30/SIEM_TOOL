"""Convert (a practical subset of) Sigma rules into SentinelLite rules.

Supported: field modifiers ``contains|startswith|endswith|re|all|gt|gte|lt|lte``, wildcards in plain
values, list-of-maps (OR), keyword lists, and conditions built from selection names with
``and / or / not``, parentheses, ``1 of x*`` / ``all of x*`` / ``of them``.
Not supported (raises ``SigmaError`` and the rule is skipped, never silently mis-converted):
aggregation conditions (``count() > N``), ``near``/``timeframe``, ``cidr``, ``base64``, ``windash`` and
fields without a mapping in ``FIELD_MAP``.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

import yaml

from .rules import Rule

FIELD_MAP = {
    "Image": "process", "OriginalFileName": "process", "ParentImage": "parent_process",
    "CommandLine": "command_line", "User": "user", "Computer": "host", "EventID": "event_id",
    "SourceIp": "src_ip", "src_ip": "src_ip", "DestinationIp": "dst_ip", "dst_ip": "dst_ip",
    "DestinationPort": "dst_port", "dst_port": "dst_port", "QueryName": "query", "query": "query",
    "c-ip": "src_ip", "c-uri": "url_decoded", "cs-uri-query": "url_decoded", "cs-method": "http_method",
    "sc-status": "status", "c-useragent": "user_agent", "cs-user-agent": "user_agent",
    "TaskName": "task_name", "ServiceName": "service_name", "TargetUserName": "user",
}
LOGSOURCE_MAP = {
    "process_creation": {"event_type": "process_start"},
    "webserver": {"source": "apache"},
    "firewall": {"source": "firewall"},
    "dns": {"event_type": "dns_query"},
    "dns_query": {"event_type": "dns_query"},
}
LEVELS = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
TACTICS = {t.lower().replace(" ", "_"): t for t in (
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact")}
SUPPORTED_MODS = {"contains", "startswith", "endswith", "re", "all", "gt", "gte", "lt", "lte"}


class SigmaError(ValueError):
    pass


def _and(conds: list[dict]) -> dict:
    conds = [c for c in conds if c]
    merged: dict = {}
    for c in conds:
        for k, v in c.items():
            if k in merged:
                return {"all_of": conds}
            merged[k] = v
    return merged


def _wildcard_to_regex(v: str) -> str:
    return "(?i)^" + re.escape(v).replace(r"\*", ".*").replace(r"\?", ".") + "$"     # Sigma matching is case-insensitive


def _field_cond(key: str, value) -> dict:
    name, *mods = key.split("|")
    if name not in FIELD_MAP:
        raise SigmaError(f"no mapping for Sigma field '{name}'")
    bad = set(mods) - SUPPORTED_MODS
    if bad:
        raise SigmaError(f"unsupported modifier(s) {sorted(bad)} on '{key}'")
    field = FIELD_MAP[name]
    if value is None:
        return {f"{field}|exists": False}
    values = value if isinstance(value, list) else [value]
    mod = next((m for m in mods if m != "all"), "")
    if not mod and any(isinstance(v, str) and re.search(r"[*?]", v) for v in values):
        # plain value with wildcards -> regex (each value converted on its own)
        values, mod = [_wildcard_to_regex(v) if isinstance(v, str) else re.escape(str(v)) for v in values], "re"
    k = f"{field}|{mod}" if mod else field
    if "all" in mods and len(values) > 1:
        return {"all_of": [{k: [v]} for v in values]}
    return {k: values if len(values) > 1 else values[0]}


def _selection(sel) -> dict:
    if isinstance(sel, dict):
        return _and([_field_cond(k, v) for k, v in sel.items()])
    if isinstance(sel, list):
        if all(isinstance(i, dict) for i in sel):
            return {"any_of": [_selection(i) for i in sel]}
        if all(isinstance(i, (str, int)) for i in sel):
            return {"raw|contains": [str(i) for i in sel]}          # keyword search
    raise SigmaError("unsupported selection structure")


_TOKEN = re.compile(r"\(|\)|[^\s()]+")


def _parse_condition(text: str, selections: dict[str, dict]) -> dict:
    if "|" in text:
        raise SigmaError("aggregation conditions (count(), near, ...) are not supported")
    toks = _TOKEN.findall(text)
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def or_expr():
        parts = [and_expr()]
        while peek() == "or":
            take()
            parts.append(and_expr())
        return parts[0] if len(parts) == 1 else {"any_of": parts}

    def and_expr():
        parts = [not_expr()]
        while peek() == "and":
            take()
            parts.append(not_expr())
        return parts[0] if len(parts) == 1 else _and(parts)

    def not_expr():
        if peek() == "not":
            take()
            return {"none_of": [not_expr()]}
        return atom()

    def atom():
        t = peek()
        if t is None:
            raise SigmaError("unexpected end of condition")
        if t == "(":
            take()
            inner = or_expr()
            if peek() != ")":
                raise SigmaError("missing ')' in condition")
            take()
            return inner
        if t in ("1", "all") and pos + 1 < len(toks) and toks[pos + 1].lower() == "of":
            quant = take().lower()
            take()
            pattern = take()
            names = list(selections) if pattern.lower() == "them" else fnmatch.filter(selections, pattern)
            if not names:
                raise SigmaError(f"'{pattern}' matches no selection")
            conds = [selections[n] for n in names]
            return {"any_of": conds} if quant == "1" else _and(conds) if len(conds) > 1 else conds[0]
        name = take()
        if name not in selections:
            raise SigmaError(f"unknown selection '{name}'")
        return selections[name]

    tree = or_expr()
    if pos != len(toks):
        raise SigmaError(f"unexpected token '{toks[pos]}'")
    return tree


def convert_rule(doc: dict) -> dict:
    det = doc.get("detection")
    if not isinstance(det, dict) or "condition" not in det:
        raise SigmaError("rule has no detection/condition")
    if "timeframe" in det:
        raise SigmaError("timeframe/aggregation rules are not supported")
    cond_text = det["condition"]
    if isinstance(cond_text, list):
        cond_text = " or ".join(f"({c})" for c in cond_text)
    selections = {k: _selection(v) for k, v in det.items() if k not in ("condition", "timeframe")}
    match = _parse_condition(cond_text, selections)
    ls = doc.get("logsource", {})
    scope = LOGSOURCE_MAP.get(ls.get("category") or ls.get("service") or "", {})
    match = _and([scope, match]) if scope else match
    tags = [str(t).lower() for t in doc.get("tags", [])]
    tactics = [TACTICS[t[7:]] for t in tags if t.startswith("attack.") and t[7:] in TACTICS]
    techniques = [t[7:].upper() for t in tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
    sid = str(doc.get("id") or re.sub(r"\W+", "-", doc.get("title", "rule")).lower())[:8]
    return {
        "id": f"SIGMA-{sid.upper()}",
        "title": doc["title"],
        "severity": LEVELS.get(str(doc.get("level", "medium")).lower(), "medium"),
        "type": "single",
        "description": " ".join(str(doc.get("description", "Imported from a Sigma rule.")).split()),
        "match": match,
        "mitre": [{"tactic": tactics[0] if tactics else "Unmapped", "technique": t, "name": "Imported from Sigma tag"}
                  for t in techniques],
        "false_positives": [str(x) for x in doc.get("falsepositives", []) if x],
    }


def convert_paths(paths) -> tuple[list[dict], list[tuple[str, str]]]:
    """Convert every ``*.yml`` / ``*.yaml`` under ``paths``. Returns (rules, [(file, reason), ...])."""
    files: list[Path] = []
    for p in map(Path, paths):
        files += sorted([*p.rglob("*.yml"), *p.rglob("*.yaml")]) if p.is_dir() else [p]
    rules, skipped = [], []
    for f in files:
        try:
            for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
                if not doc:
                    continue
                rule = convert_rule(doc)
                Rule.from_dict(rule)                       # validate against our own schema
                rules.append(rule)
        except (SigmaError, ValueError, KeyError, yaml.YAMLError) as exc:
            skipped.append((str(f), str(exc)))
    return rules, skipped

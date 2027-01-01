"""Alert responders: webhook notifications and an IP blocklist.

* **Webhook** – POSTs a JSON message (``text`` for Slack-style, ``content`` for Discord-style
  webhooks) when an alert at or above ``webhook_min`` severity fires.
* **Blocklist** – appends the *external* source IP of high-confidence alerts to a plain text
  file (one IP per line, ready for ``ipset``/``iptables``/firewall import).

The blocklist is deliberately *advisory*: SentinelLite never changes firewall rules itself.
Private/loopback addresses are never listed, and an optional allowlist file protects known-good IPs.
"""
from __future__ import annotations

import json
import logging
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from .enrich import Enricher

log = logging.getLogger("siem.response")
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class Responder:
    def __init__(self, webhook: str | None = None, webhook_min: str = "high",
                 blocklist: str | Path | None = None, block_min: str = "critical",
                 allowlist: str | Path | None = None, timeout: float = 5.0):
        if webhook and urlparse(webhook).scheme not in ("http", "https"):
            raise ValueError("webhook must be an http(s) URL")
        for sev in (webhook_min, block_min):
            if sev not in SEV_RANK:
                raise ValueError(f"unknown severity '{sev}'")
        self.webhook, self.webhook_min = webhook, webhook_min
        self.blocklist = Path(blocklist) if blocklist else None
        self.block_min = block_min
        self.timeout = timeout
        self.allow: set[str] = set()
        if allowlist and Path(allowlist).exists():
            self.allow = {l.split("#")[0].strip() for l in Path(allowlist).read_text(encoding="utf-8").splitlines()
                          if l.split("#")[0].strip()}
        self.blocked: set[str] = set()
        if self.blocklist and self.blocklist.exists():
            self.blocked = {l.strip() for l in self.blocklist.read_text(encoding="utf-8").splitlines() if l.strip()}

    @staticmethod
    def _message(alert: dict) -> str:
        ents = alert.get("entities", {})
        who = ", ".join(f"{k}={','.join(v[:2])}" for k, v in ents.items() if k in ("src_ip", "host", "user") and v)
        tech = ", ".join(m["technique"] for m in alert.get("mitre", []))
        return (f":rotating_light: [{alert['severity'].upper()}] {alert['title']} — {who or 'no entities'}"
                f"{' (' + tech + ')' if tech else ''} · risk {alert['risk_score']} · {alert['id']}")

    def _notify(self, alert: dict) -> str | None:
        msg = self._message(alert)
        body = json.dumps({"text": msg, "content": msg,
                           "alert": {k: alert.get(k) for k in ("id", "rule_id", "title", "severity", "risk_score")}}).encode()
        req = urllib.request.Request(self.webhook, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:          # noqa: S310 (scheme validated)
                return f"notified webhook (HTTP {resp.status})"
        except Exception as exc:                                                      # never break the pipeline
            log.warning("webhook failed: %s", exc)
            return f"webhook FAILED: {exc}"

    def block_candidate(self, alert: dict) -> str | None:
        ip = alert.get("group", {}).get("src_ip")
        if not ip:
            ips = alert.get("entities", {}).get("src_ip", [])
            ip = ips[0] if len(ips) == 1 else None
        if not ip or ip in self.allow or Enricher.ip_scope(ip) != "external":
            return None
        return ip

    def handle(self, alert: dict) -> list[str]:
        rank, actions = SEV_RANK[alert["severity"]], []
        if self.webhook and rank >= SEV_RANK[self.webhook_min]:
            actions.append(self._notify(alert))
        if self.blocklist and rank >= SEV_RANK[self.block_min]:
            ip = self.block_candidate(alert)
            if ip and ip not in self.blocked:
                self.blocked.add(ip)
                with self.blocklist.open("a", encoding="utf-8") as fh:
                    fh.write(ip + "\n")
                actions.append(f"added {ip} to blocklist ({self.blocklist}) — apply with your firewall")
        return [a for a in actions if a]

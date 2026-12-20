"""Event enrichment: threat-intel IOC matching and IP context."""
from __future__ import annotations

import ipaddress
from pathlib import Path


class Enricher:
    def __init__(self, intel_dir: str | Path | None = None):
        self.bad_ips: dict[str, str] = {}
        self.bad_user_agents: list[str] = []
        if intel_dir:
            self.load(Path(intel_dir))

    def load(self, intel_dir: Path) -> None:
        ip_file = intel_dir / "malicious_ips.txt"
        if ip_file.exists():
            for line in ip_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                ip, _, label = line.partition(",")
                self.bad_ips[ip.strip()] = label.strip() or "malicious"
        ua_file = intel_dir / "suspicious_user_agents.txt"
        if ua_file.exists():
            self.bad_user_agents = [
                l.strip().lower() for l in ua_file.read_text(encoding="utf-8").splitlines()
                if l.strip() and not l.startswith("#")
            ]

    @staticmethod
    def ip_scope(ip: str | None) -> str | None:
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.is_loopback:
            return "loopback"
        if addr.is_private:
            return "internal"
        return "external"

    def enrich(self, ev: dict) -> dict:
        ev["src_scope"] = self.ip_scope(ev.get("src_ip"))
        ev["ti_match"] = False
        for field in ("src_ip", "dst_ip"):
            ip = ev.get(field)
            if ip and ip in self.bad_ips:
                ev["ti_match"] = True
                ev["ti_ioc"] = ip
                ev["ti_label"] = self.bad_ips[ip]
        ua = (ev.get("user_agent") or "").lower()
        if ua and any(sig in ua for sig in self.bad_user_agents):
            ev["ua_suspicious"] = True
        return ev

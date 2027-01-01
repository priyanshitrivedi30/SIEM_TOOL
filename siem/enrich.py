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

    # Only genuinely internal space counts as "internal". Python's ``is_private`` is too broad: it also
    # covers the RFC 5737 documentation ranges, which labs (and this project's sample data) use as
    # stand-ins for public internet addresses.
    INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")]

    @classmethod
    def ip_scope(cls, ip: str | None) -> str | None:
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.is_loopback:
            return "loopback"
        if any(addr in net for net in cls.INTERNAL_NETS):
            return "internal"
        return "external"

    def enrich(self, ev: dict) -> dict:
        ev["src_scope"] = self.ip_scope(ev.get("src_ip"))
        ev["dst_scope"] = self.ip_scope(ev.get("dst_ip"))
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

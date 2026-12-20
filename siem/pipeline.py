"""Ingestion pipeline: parse -> enrich -> store -> detect -> store alerts."""
from __future__ import annotations

import logging
import socketserver
from pathlib import Path

from .enrich import Enricher
from .parsers import parse_line
from .rules import DetectionEngine, load_rules
from .storage import Store

log = logging.getLogger("siem")

SEV_COLOR = {"low": "\033[36m", "medium": "\033[33m", "high": "\033[31m", "critical": "\033[1;41m"}


class Pipeline:
    def __init__(self, store: Store, rules_dir: str | Path, intel_dir: str | Path | None = None,
                 year: int | None = None, verbose: bool = True):
        self.store = store
        self.rules = load_rules(rules_dir)
        self.engine = DetectionEngine(self.rules)
        self.enricher = Enricher(intel_dir)
        self.year = year
        self.verbose = verbose
        self.parsed = self.skipped = self.alert_count = 0

    def _parse(self, line: str, host_hint: str | None):
        kw = {"year": self.year} if self.year else {}
        try:
            return parse_line(line, host_hint=host_hint, **kw)
        except Exception as exc:          # malformed line: never crash the pipeline
            log.debug("parse error %s: %r", exc, line[:200])
            return None

    def handle(self, ev: dict) -> list[dict]:
        self.enricher.enrich(ev)
        self.store.add_event(ev)
        alerts = self.engine.process(ev)
        for a in alerts:
            self.store.add_alert(a)
            self.alert_count += 1
            if self.verbose:
                c = SEV_COLOR.get(a["severity"], "")
                tech = ", ".join(m["technique"] for m in a["mitre"])
                print(f"{c}[{a['severity'].upper():8}]\033[0m {a['last_seen']:%Y-%m-%d %H:%M:%S}  "
                      f"{a['title']}  {a['group']}  ({tech})")
        return alerts

    def ingest_files(self, paths: list[str | Path]) -> dict:
        """Batch ingest. Events from all files are merged and replayed in time
        order so that cross-source detections behave like a live stream."""
        events = []
        files = []
        for p in map(Path, paths):
            files += sorted(f for f in p.rglob("*") if f.is_file()) if p.is_dir() else [p]
        for f in files:
            host_hint = f.stem.split("_")[0] if "_" in f.stem else None
            with f.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    ev = self._parse(line, host_hint)
                    if ev:
                        events.append(ev)
                        self.parsed += 1
                    elif line.strip():
                        self.skipped += 1
        events.sort(key=lambda e: e["timestamp"])
        for ev in events:
            self.handle(ev)
        self.store.commit()
        return {"files": len(files), "parsed": self.parsed, "skipped": self.skipped,
                "alerts": self.alert_count}

    def serve_syslog(self, host: str = "0.0.0.0", port: int = 5514) -> None:
        """Receive logs over UDP (syslog style) and run detections in real time."""
        pipeline = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                data = self.request[0].decode("utf-8", errors="replace")
                for line in data.splitlines():
                    line = line.split(">", 1)[1] if line.startswith("<") and ">" in line[:5] else line
                    ev = pipeline._parse(line, None)
                    if ev:
                        pipeline.handle(ev)
                pipeline.store.commit()

        with socketserver.UDPServer((host, port), Handler) as srv:
            print(f"Listening for logs on udp://{host}:{port}  (Ctrl+C to stop)")
            srv.serve_forever()

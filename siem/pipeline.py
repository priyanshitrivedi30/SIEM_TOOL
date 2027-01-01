"""Ingestion pipeline: parse -> enrich -> store -> detect -> respond.

Three ways in: batch files (``ingest_files``), live file following (``follow``) and network
listeners (UDP + TCP, newline-delimited syslog / JSON lines).
"""
from __future__ import annotations

import logging
import socketserver
import threading
from pathlib import Path

from .enrich import Enricher
from .parsers import parse_line
from .rules import DetectionEngine, load_rules
from .storage import Store

log = logging.getLogger("siem")

SEV_COLOR = {"low": "\033[36m", "medium": "\033[33m", "high": "\033[31m", "critical": "\033[1;41m"}


def _expand(paths) -> list[Path]:
    files: list[Path] = []
    for p in map(Path, paths):
        files += sorted(f for f in p.rglob("*") if f.is_file()) if p.is_dir() else [p]
    return files


def _host_hint(f: Path) -> str | None:
    return f.stem.split("_")[0] if "_" in f.stem else None


class Pipeline:
    def __init__(self, store: Store, rules_dir: str | Path, intel_dir: str | Path | None = None,
                 year: int | None = None, verbose: bool = True, responder=None):
        self.store = store
        self.rules = load_rules(rules_dir)
        self.engine = DetectionEngine(self.rules)
        self.enricher = Enricher(intel_dir)
        self.year = year
        self.verbose = verbose
        self.responder = responder
        self.parsed = self.skipped = self.alert_count = 0
        self._lock = threading.RLock()          # listeners run in several threads

    # ------------------------------------------------------------ core
    def _parse(self, line: str, host_hint: str | None):
        kw = {"year": self.year} if self.year else {}
        try:
            return parse_line(line, host_hint=host_hint, **kw)
        except Exception as exc:                # malformed line: never crash the pipeline
            log.debug("parse error %s: %r", exc, line[:200])
            return None

    def handle(self, ev: dict) -> list[dict]:
        with self._lock:
            self.enricher.enrich(ev)
            self.store.add_event(ev)
            alerts = self.engine.process(ev)
            for a in alerts:
                self.store.add_alert(a)
                self.alert_count += 1
                actions = self.responder.handle(a) if self.responder else []
                if self.verbose:
                    c = SEV_COLOR.get(a["severity"], "")
                    tech = ", ".join(m["technique"] for m in a["mitre"])
                    print(f"{c}[{a['severity'].upper():8}]\033[0m {a['last_seen']:%Y-%m-%d %H:%M:%S}  "
                          f"{a['title']}  {a['group']}  ({tech})")
                    for act in actions:
                        print(f"           ↳ {act}")
        return alerts

    def ingest_line(self, line: str, host_hint: str | None = None) -> bool:
        """Parse + process one live line (syslog ``<PRI>`` prefixes are stripped). Thread-safe."""
        line = line.rstrip("\r\n")
        if line.startswith("<") and ">" in line[:6]:
            line = line.split(">", 1)[1]
        ev = self._parse(line, host_hint)
        with self._lock:
            if not ev:
                if line.strip():
                    self.skipped += 1
                return False
            self.parsed += 1
            self.handle(ev)
            self.store.commit()
        return True

    # ----------------------------------------------------------- batch
    def ingest_files(self, paths: list[str | Path]) -> dict:
        """Batch ingest. Events from all files are merged and replayed in time
        order so that cross-source detections behave like a live stream."""
        events, files = [], _expand(paths)
        for f in files:
            hint = _host_hint(f)
            with f.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    ev = self._parse(line, hint)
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

    # ------------------------------------------------------------ live
    def follow(self, paths: list[str | Path], from_start: bool = False, interval: float = 0.5,
               stop: threading.Event | None = None) -> None:
        """Like ``tail -F``: process lines appended to files (or files that appear in directories).
        Handles log rotation/truncation and holds back partial last lines until they are complete."""
        stop = stop or threading.Event()
        pos: dict[Path, int] = {}
        partial: dict[Path, bytes] = {}
        first_pass = True
        while not stop.is_set():
            for f in _expand(paths):
                try:
                    size = f.stat().st_size
                except OSError:
                    continue
                if f not in pos:
                    pos[f] = 0 if (from_start or not first_pass) else size
                if size < pos[f]:                       # rotated or truncated
                    pos[f], partial[f] = 0, b""
                if size > pos[f]:
                    with f.open("rb") as fh:
                        fh.seek(pos[f])
                        data = partial.get(f, b"") + fh.read(size - pos[f])
                    pos[f] = size
                    *lines, partial[f] = data.split(b"\n")
                    for raw in lines:
                        self.ingest_line(raw.decode("utf-8", errors="replace"), _host_hint(f))
            first_pass = False
            stop.wait(interval)

    def make_udp_server(self, host: str = "0.0.0.0", port: int = 5514) -> socketserver.UDPServer:
        pipeline = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                for line in self.request[0].decode("utf-8", errors="replace").splitlines():
                    pipeline.ingest_line(line)

        return socketserver.UDPServer((host, port), Handler)

    def make_tcp_server(self, host: str = "0.0.0.0", port: int = 5515) -> socketserver.ThreadingTCPServer:
        pipeline = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                for raw in self.rfile:                   # newline-delimited records
                    pipeline.ingest_line(raw.decode("utf-8", errors="replace"))

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        return Server((host, port), Handler)

    def serve_syslog(self, host: str = "0.0.0.0", port: int = 5514, tcp_port: int | None = None) -> None:
        """Receive logs over UDP (and optionally TCP) and detect in real time."""
        udp = self.make_udp_server(host, port)
        msg = f"udp://{host}:{port}"
        if tcp_port:
            tcp = self.make_tcp_server(host, tcp_port)
            threading.Thread(target=tcp.serve_forever, daemon=True).start()
            msg += f" and tcp://{host}:{tcp_port}"
        print(f"Listening for logs on {msg}  (Ctrl+C to stop)")
        with udp:
            udp.serve_forever()

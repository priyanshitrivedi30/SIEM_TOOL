"""Throughput benchmark: ``python -m siem bench``.

Measures each stage separately on the sample dataset (replicated and time-shifted so detection windows
behave realistically) plus the real end-to-end batch pipeline. Numbers depend on your machine."""
from __future__ import annotations

import tempfile
import time
from datetime import timedelta
from pathlib import Path

from .enrich import Enricher
from .generator import generate
from .parsers import parse_line
from .pipeline import Pipeline, _host_hint
from .rules import DetectionEngine, load_rules
from .storage import Store


def run(rules_dir, intel_dir, target_events: int = 50_000) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        generate(tmp)
        files = sorted(Path(tmp).iterdir())
        lines = [(_host_hint(f), l) for f in files for l in f.read_text(encoding="utf-8").splitlines()]

        t = time.perf_counter()
        parsed = [e for h, l in lines if (e := parse_line(l, h, year=2026))]
        parse_s = time.perf_counter() - t
        parsed.sort(key=lambda e: e["timestamp"])

        reps = max(1, target_events // len(parsed))
        engine, enricher = DetectionEngine(load_rules(rules_dir)), Enricher(intel_dir)
        alerts = n = 0
        t = time.perf_counter()
        for r in range(reps):
            shift = timedelta(days=r)
            for ev in parsed:
                e = dict(ev)
                e["timestamp"] = ev["timestamp"] + shift
                alerts += len(engine.process(enricher.enrich(e)))
                n += 1
        detect_s = time.perf_counter() - t

        store = Store(Path(tmp) / "bench.db")
        t = time.perf_counter()
        for ev in parsed * max(1, reps // 4):
            store.add_event(dict(ev))
        store.commit()
        store_n = len(parsed) * max(1, reps // 4)
        store_s = time.perf_counter() - t

        pipe = Pipeline(Store(Path(tmp) / "e2e.db"), rules_dir, intel_dir, year=2026, verbose=False)
        t = time.perf_counter()
        res = pipe.ingest_files([tmp])
        e2e_s = time.perf_counter() - t
    return {
        "dataset_events": len(parsed), "rules": len(engine.rules),
        "parse_lines_per_s": round(len(lines) / parse_s),
        "detect_events_per_s": round(n / detect_s), "detect_events": n, "detect_alerts": alerts,
        "store_events_per_s": round(store_n / store_s),
        "end_to_end_events_per_s": round(res["parsed"] / e2e_s), "end_to_end_alerts": res["alerts"],
    }

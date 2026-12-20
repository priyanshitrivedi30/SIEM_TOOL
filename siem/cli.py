"""Command line interface:  python -m siem <command>"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(argv=None):
    p = argparse.ArgumentParser(prog="siem", description="SentinelLite — a lightweight SIEM for SOC labs")
    p.add_argument("--db", default=str(ROOT / "siem.db"), help="SQLite database path")
    p.add_argument("--rules", default=str(ROOT / "rules"), help="rules directory")
    p.add_argument("--intel", default=str(ROOT / "intel"), help="threat-intel directory")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="generate the sample attack dataset")
    g.add_argument("--out", default=str(ROOT / "sample_logs"))
    g.add_argument("--seed", type=int, default=1337)

    i = sub.add_parser("ingest", help="ingest log files / directories and run detections")
    i.add_argument("paths", nargs="+")
    i.add_argument("--reset", action="store_true", help="wipe the database first")
    i.add_argument("--year", type=int, help="year for syslog lines (they carry no year)")
    i.add_argument("-q", "--quiet", action="store_true")

    l = sub.add_parser("listen", help="receive logs over UDP syslog and detect in real time")
    l.add_argument("--host", default="0.0.0.0")
    l.add_argument("--port", type=int, default=5514)

    s = sub.add_parser("serve", help="start the web dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=5000)

    sub.add_parser("rules", help="validate and list detection rules")

    h = sub.add_parser("hunt", help="search events, e.g. hunt 'src_ip=10.0.5.66 event_type=auth_failure'")
    h.add_argument("query", nargs="?", default="")
    h.add_argument("--limit", type=int, default=50)

    e = sub.add_parser("export", help="export alerts as JSON")
    e.add_argument("--out", default="-")

    a = p.parse_args(argv)

    if a.cmd == "generate":
        from .generator import generate
        for name, n in generate(a.out, a.seed).items():
            print(f"  {name:28} {n:>6} lines")
        print(f"Sample logs written to {a.out}")
        return

    if a.cmd == "rules":
        from .rules import load_rules
        rules = load_rules(a.rules)
        for r in rules:
            tech = ",".join(m["technique"] for m in r.mitre) or "-"
            print(f"{r.id:11} {r.severity:8} {r.type:9} {tech:22} {r.title}")
        print(f"\n{len(rules)} rules valid  |  by type: {dict(Counter(r.type for r in rules))}")
        return

    from .storage import Store
    store = Store(a.db)

    if a.cmd == "ingest":
        from .pipeline import Pipeline
        if a.reset:
            store.reset()
        pipe = Pipeline(store, a.rules, a.intel, year=a.year, verbose=not a.quiet)
        res = pipe.ingest_files(a.paths)
        print(f"\nIngested {res['parsed']} events from {res['files']} files "
              f"({res['skipped']} unparsed lines) -> {res['alerts']} alerts")
    elif a.cmd == "listen":
        from .pipeline import Pipeline
        Pipeline(store, a.rules, a.intel).serve_syslog(a.host, a.port)
    elif a.cmd == "serve":
        from .app import create_app
        app = create_app(a.db, a.rules)
        print(f"SentinelLite dashboard on http://{a.host}:{a.port}")
        app.run(host=a.host, port=a.port, debug=False)
    elif a.cmd == "hunt":
        events, total = store.search_events(a.query, a.limit)
        for ev in events:
            print(f"{ev['timestamp'][:19]}  {ev.get('source', ''):8} {ev.get('host') or '-':8} "
                  f"{ev.get('event_type', ''):18} {ev.get('message', '')[:90]}")
        print(f"\n{total} matching events (showing {len(events)})")
    elif a.cmd == "export":
        data = json.dumps(store.alerts(limit=100000), indent=2, default=str)
        if a.out == "-":
            sys.stdout.write(data + "\n")
        else:
            Path(a.out).write_text(data)
            print(f"Alerts written to {a.out}")


if __name__ == "__main__":
    main()

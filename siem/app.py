"""Flask web dashboard for triage, hunting and incident review."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime

from flask import Flask, abort, jsonify, redirect, render_template, request, url_for

from .correlate import TACTIC_ORDER, correlate, entity_risk
from .rules import load_rules
from .storage import STATUSES, Store

SEV_ORDER = ["critical", "high", "medium", "low"]


def create_app(db_path: str = "siem.db", rules_dir: str = "rules") -> Flask:
    app = Flask(__name__)
    store = Store(db_path)
    rules = load_rules(rules_dir)
    rules_by_id = {r.id: r for r in rules}

    @app.template_filter("ts")
    def fmt_ts(v, fmt="%b %d %H:%M:%S"):
        if not v:
            return "-"
        if isinstance(v, str):
            v = datetime.fromisoformat(v)
        return v.strftime(fmt)

    @app.context_processor
    def globals_():
        return {"SEV_ORDER": SEV_ORDER, "STATUSES": STATUSES,
                "open_count": store.stats()["open_alerts"]}

    @app.route("/")
    def dashboard():
        stats = store.stats()
        alerts = store.alerts(limit=10)
        all_alerts = store.alerts(limit=10000)
        tactic_hits = Counter(m["tactic"] for a in all_alerts for m in a.get("mitre", []))
        incidents = correlate(all_alerts)
        return render_template("dashboard.html", stats=stats, alerts=alerts, timeline=store.timeline(10),
                               tactic_hits=[(t, tactic_hits[t]) for t in TACTIC_ORDER if tactic_hits[t]],
                               incidents=incidents[:5], risky=entity_risk(all_alerts))

    @app.route("/alerts")
    def alerts():
        sev, status = request.args.get("severity") or None, request.args.get("status") or None
        return render_template("alerts.html", alerts=store.alerts(sev, status), severity=sev, status=status)

    @app.route("/alerts/<alert_id>", methods=["GET", "POST"])
    def alert_detail(alert_id):
        if request.method == "POST":
            ok = store.update_alert(alert_id, request.form.get("status"), request.form.get("note"))
            if not ok:
                abort(404)
            return redirect(url_for("alert_detail", alert_id=alert_id))
        a = store.alert(alert_id)
        if not a:
            abort(404)
        events = store.events_by_ids(a.get("event_ids", []))
        return render_template("alert.html", a=a, events=events, rule=rules_by_id.get(a["rule_id"]))

    @app.route("/incidents")
    def incidents():
        return render_template("incidents.html", incidents=correlate(store.alerts(limit=10000)))

    @app.route("/hunt")
    def hunt():
        q = request.args.get("q", "")
        error = None
        try:
            events, total = store.search_events(q, limit=300)
        except ValueError as exc:
            events, total, error = [], 0, str(exc)
        return render_template("hunt.html", q=q, events=events, total=total, error=error)

    @app.route("/rules")
    def rules_page():
        fired = Counter(a["rule_id"] for a in store.alerts(limit=10000))
        matrix = defaultdict(dict)
        for r in rules:
            for m in r.mitre:
                cell = matrix[m["tactic"]].setdefault(m["technique"], {"name": m.get("name", ""), "rules": [], "fired": 0})
                cell["rules"].append(r.id)
                cell["fired"] += fired[r.id]
        columns = [(t, sorted(matrix[t].items())) for t in TACTIC_ORDER if t in matrix]
        n_tech = sum(len(v) for v in matrix.values())
        return render_template("rules.html", rules=rules, fired=fired, columns=columns, n_tech=n_tech)

    # ------------------------------------------------------------- JSON API
    @app.route("/api/stats")
    def api_stats():
        return jsonify(store.stats())

    @app.route("/api/alerts")
    def api_alerts():
        return jsonify(store.alerts(request.args.get("severity"), request.args.get("status")))

    @app.route("/api/alerts/<alert_id>", methods=["PATCH"])
    def api_update_alert(alert_id):
        body = request.get_json(force=True) or {}
        try:
            ok = store.update_alert(alert_id, body.get("status"), body.get("note"))
        except ValueError:
            return jsonify(error=f"status must be one of {STATUSES}"), 400
        return (jsonify(store.alert(alert_id)), 200) if ok else (jsonify(error="not found"), 404)

    @app.route("/api/risk")
    def api_risk():
        return jsonify(entity_risk(store.alerts(limit=10000), top=int(request.args.get("top", 20))))

    @app.route("/api/incidents")
    def api_incidents():
        return jsonify(correlate(store.alerts(limit=10000)))

    @app.route("/api/events")
    def api_events():
        try:
            events, total = store.search_events(request.args.get("q", ""), int(request.args.get("limit", 100)))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(total=total, events=events)

    return app


from flask import Flask, render_template, abort
from pathlib import Path
import csv
import hashlib

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"


def read_csv(filename):
    file_path = REPORTS_DIR / filename

    if not file_path.exists():
        return []
    try:
        with open(file_path, "r", newline="", encoding="utf-8-sig") as file:
            return list(csv.DictReader(file))
    except (OSError, csv.Error):
        return []


def alert_key(alert):
    """Return a stable URL key even when multiple alerts share a PID."""
    identity = "|".join(
        alert.get(field, "")
        for field in ("timestamp", "parent_pid", "child_pid", "command_line")
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]


@app.route("/")
def dashboard():
    correlations = read_csv("event_correlations.csv")
    alerts = read_csv("multi_event_alerts.csv")
    investigations = read_csv("investigation_results.csv")
    timeline = read_csv("process_timeline.csv")

    for alert in alerts:
        alert["key"] = alert_key(alert)
    investigations_by_key = {
        alert_key(item): item for item in investigations
    }

    return render_template(
        "index.html",
        total_events=len(correlations),
        total_alerts=len(alerts),
        total_investigations=len(investigations),
        timeline=timeline[-10:][::-1],
        reports_dir=REPORTS_DIR,
        active_page="overview",
        alerts=alerts,
        investigations=investigations,
        investigations_by_key=investigations_by_key,
    )


@app.route("/workspace/<section>")
def workspace(section):
    page_config = {
        "alerts": ("Alert Monitoring", "Review and triage detected process activity."),
        "investigations": ("Investigations", "Review analyst classifications and investigation notes."),
        "activity": ("Event Activity", "Explore the correlated parent and child process timeline."),
        "reports": ("Reports", "Browse and download generated lab outputs."),
    }
    if section not in page_config:
        abort(404)

    alerts = read_csv("multi_event_alerts.csv")
    investigations = read_csv("investigation_results.csv")
    timeline = read_csv("process_timeline.csv")
    reports = [
        ("consolidated_investigation_report.md", "Investigation summary", "Markdown report"),
        ("event_correlations.csv", "Event correlations", "Process relationship data"),
        ("multi_event_alerts.csv", "Multi-event alerts", "Detection output"),
        ("investigation_results.csv", "Investigation results", "Analyst classification output"),
        ("process_timeline.csv", "Process timeline", "Chronological process activity"),
    ]
    for alert in alerts:
        alert["key"] = alert_key(alert)
    for item in investigations:
        match = next((alert for alert in alerts if
            (alert.get("timestamp"), alert.get("child_pid"), alert.get("command_line")) ==
            (item.get("timestamp"), item.get("child_pid"), item.get("command_line"))), None)
        item["key"] = match["key"] if match else ""

    reports = [item for item in reports if (REPORTS_DIR / item[0]).is_file()]

    return render_template(
        "workspace.html",
        section=section,
        page_title=page_config[section][0],
        page_description=page_config[section][1],
        active_page=section,
        alerts=alerts,
        investigations=investigations,
        timeline=timeline,
        reports=reports,
        reports_dir=REPORTS_DIR,
    )


@app.route("/alert/<alert_id>")
def alert_details(alert_id):
    alerts = read_csv("multi_event_alerts.csv")
    investigations = read_csv("investigation_results.csv")

    alert = next((item for item in alerts if alert_key(item) == alert_id), None)

    if alert is None:
        abort(404)

    investigation = next((item for item in investigations if
        (item.get("timestamp"), item.get("child_pid"), item.get("command_line")) ==
        (alert.get("timestamp"), alert.get("child_pid"), alert.get("command_line"))), None)

    return render_template(
        "alert_details.html",
        alert=alert,
        investigation=investigation,
        active_page="alerts",
    )


@app.route("/reports/<path:filename>")
def download_report(filename):
    allowed_reports = {
        "consolidated_investigation_report.md",
        "event_correlations.csv",
        "multi_event_alerts.csv",
        "investigation_results.csv",
        "process_timeline.csv",
    }
    if filename not in allowed_reports or not (REPORTS_DIR / filename).is_file():
        abort(404)
    from flask import send_from_directory

    return send_from_directory(REPORTS_DIR, filename, as_attachment=True)


if __name__ == "__main__":
    app.run(debug=False)

import csv
from pathlib import Path

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"
ALERT_FILE = REPORTS_DIR / "multi_event_alerts.csv"
INVESTIGATION_FILE = REPORTS_DIR / "investigation_results.csv"


def load_alerts():
    if not ALERT_FILE.exists():
        print(f"[!] Alert file not found: {ALERT_FILE}")
        return []

    with ALERT_FILE.open("r", newline="", encoding="utf-8-sig") as file:
        return list(csv.DictReader(file))

def classify_alert(alert):
    command_line = alert.get("command_line", "").lower()

    known_lab_markers = [
        "soc_multi_event_test"
    ]

    if any(marker in command_line for marker in known_lab_markers):
        return {
            "classification": "Benign Lab Activity",
            "confidence": "High",
            "investigation_note": (
                "Matches a controlled test command generated "
                "during SOC lab validation."
            )
        }

    return {
        "classification": "Unclassified",
        "confidence": "Low",
        "investigation_note": (
            "No known lab test marker found. "
            "Manual investigation is required."
        )
    }

def save_investigations(results):
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    if not results:
        fields = [
            "timestamp", "parent_process", "parent_pid", "child_process",
            "child_pid", "command_line", "matched_patterns", "severity",
            "status", "reason", "classification", "confidence",
            "investigation_note",
        ]
        with INVESTIGATION_FILE.open("w", newline="", encoding="utf-8") as file:
            csv.DictWriter(file, fieldnames=fields).writeheader()
        print(f"[+] Empty investigation report saved: {INVESTIGATION_FILE}")
        return

    with INVESTIGATION_FILE.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=results[0].keys()
        )
        writer.writeheader()
        writer.writerows(results)

    print(f"[+] Investigation results saved: {INVESTIGATION_FILE}")

def main():
    print("[+] Starting Investigation Analyzer")

    alerts = load_alerts()

    print(f"[+] Alerts loaded: {len(alerts)}")

    if not alerts:
        save_investigations([])
        return

    results = []

    for number, alert in enumerate(alerts, start=1):
        result = classify_alert(alert)

        investigation = {
            **alert,
            **result
        }

        results.append(investigation)

        print(f"\n[INVESTIGATION {number}]")
        print(f"Process: {alert['child_process']}")
        print(f"PID: {alert['child_pid']}")
        print(f"Classification: {result['classification']}")
        print(f"Confidence: {result['confidence']}")
        print(f"Note: {result['investigation_note']}")

    save_investigations(results)


if __name__ == "__main__":
    main()

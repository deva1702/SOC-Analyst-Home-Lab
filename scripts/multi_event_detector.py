
import csv
import os
import re
from pathlib import Path

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"
CORRELATION_FILE = REPORTS_DIR / "event_correlations.csv"
ALERT_FILE = REPORTS_DIR / "multi_event_alerts.csv"

# Command-line indicators that deserve investigation.
SUSPICIOUS_PATTERNS = [
    "-encodedcommand",
    "-enc ",
    "-executionpolicy bypass",
    "-ep bypass",
    "downloadstring",
    "invoke-expression",
    "frombase64string",
]

SCRIPTING_PROCESSES = [
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
]


def load_correlations():
    if not CORRELATION_FILE.exists():
        print(f"[!] Correlation file not found: {CORRELATION_FILE}")
        return []

    with CORRELATION_FILE.open("r", newline="", encoding="utf-8-sig") as file:
        return list(csv.DictReader(file))


def detect_multi_event_activity(events):
    alerts = []

    for event in events:
        parent = os.path.basename(event["parent_process"]).lower()
        child = os.path.basename(event["child_process"]).lower()

        # Both parent and child must be scripting processes.
        if parent not in SCRIPTING_PROCESSES:
            continue

        if child not in SCRIPTING_PROCESSES:
            continue

        # Check the child process command line.
        command_line = event.get("command_line", "").lower()

        matched_patterns = []

        # Check PowerShell startup arguments before -Command.
        startup_arguments = re.split(
            r'\s-command\s',
            command_line,
            maxsplit=1,
            flags=re.IGNORECASE
        )[0]

        for pattern in SUSPICIOUS_PATTERNS:

            if pattern in ["-executionpolicy bypass", "-ep bypass"]:
                if pattern == "-executionpolicy bypass":
                    if re.search(
                        r'(?<!\S)-executionpolicy\s+bypass\b',
                        startup_arguments,
                        re.IGNORECASE
                    ):
                        matched_patterns.append(pattern)

                elif pattern == "-ep bypass":
                    if re.search(
                        r'(?<!\S)-ep\s+bypass\b',
                        startup_arguments,
                        re.IGNORECASE
                    ):
                        matched_patterns.append(pattern)

            elif pattern in command_line:
                matched_patterns.append(pattern)

        if matched_patterns:
            alerts.append({
                "timestamp": event["timestamp"],
                "parent_process": event["parent_process"],
                "parent_pid": event["parent_pid"],
                "child_process": event["child_process"],
                "child_pid": event["child_pid"],
                "command_line": command_line,
                "matched_patterns": "; ".join(matched_patterns),
                "severity": "Medium",
                "status": "Requires Investigation",
                "reason": (
                    "A scripting process launched another scripting "
                    "process with a suspicious command-line indicator."
                ),
            })

    return alerts


def save_alerts(alerts):
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    if not alerts:
        fields = [
            "timestamp", "parent_process", "parent_pid", "child_process",
            "child_pid", "command_line", "matched_patterns", "severity",
            "status", "reason",
        ]
        with ALERT_FILE.open("w", newline="", encoding="utf-8") as file:
            csv.DictWriter(file, fieldnames=fields).writeheader()
        print(f"[+] Empty alert report saved: {ALERT_FILE}")
        return

    with ALERT_FILE.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=alerts[0].keys())
        writer.writeheader()
        writer.writerows(alerts)

    print(f"[+] Multi-event alerts saved: {ALERT_FILE}")


def main():
    print("[+] Starting Multi-Event Detection")

    events = load_correlations()

    if not events:
        save_alerts([])
        return

    alerts = detect_multi_event_activity(events)

    print(f"[+] Correlated relationships examined: {len(events)}")
    print(f"[+] Multi-event alerts: {len(alerts)}")

    for number, alert in enumerate(alerts, start=1):
        print(f"\n[ALERT {number}]")
        print(f"Timestamp: {alert['timestamp']}")
        print(f"Parent: {alert['parent_process']}")
        print(f"Child: {alert['child_process']}")
        print(f"Matched patterns: {alert['matched_patterns']}")
        print(f"Severity: {alert['severity']}")
        print(f"Status: {alert['status']}")

    save_alerts(alerts)

    print("\n[+] Multi-event detection completed")
    print("[!] An alert is an investigation lead, not proof of malware.")


if __name__ == "__main__":
    main()

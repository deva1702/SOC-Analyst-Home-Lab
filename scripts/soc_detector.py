import csv
import json
import subprocess
from pathlib import Path

MAX_EVENTS = 500

SUSPICIOUS_PATTERNS = [
    "-encodedcommand",
    "-enc ",
    "-executionpolicy bypass",
    "-ep bypass",
    "downloadstring",
    "invoke-expression",
    "frombase64string",
]


def read_sysmon_events():
    command = rf"""
    $events = Get-WinEvent -FilterHashtable @{{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        Id = 1
    }} -MaxEvents {MAX_EVENTS} -ErrorAction Stop

    $events | ForEach-Object {{
        [PSCustomObject]@{{
            Timestamp = $_.TimeCreated.ToString("o")
            EventID = $_.Id
            Message = $_.Message
        }}
    }} | ConvertTo-Json -Depth 3
    """

    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        check=True
    )

    if not result.stdout.strip():
        return []

    events = json.loads(result.stdout)

    return events if isinstance(events, list) else [events]


def extract_field(message, field_name):
    for line in message.splitlines():
        line = line.strip()

        if line.startswith(field_name + ":"):
            return line.split(":", 1)[1].strip()

    return "Unknown"


def detect_patterns(command_line):
    command = command_line.lower()

    return [
        pattern
        for pattern in SUSPICIOUS_PATTERNS
        if pattern in command
    ]


def classify_alert(matches):
    # Initial triage classification, not a malware verdict.
    severity = "Medium"

    recommendation = (
        "Review the PowerShell command, user activity, parent process, "
        "and surrounding endpoint events. Confirm whether the activity "
        "was authorized before escalating."
    )

    return severity, recommendation


def main():
    print("[+] Starting SOC Process Detection")

    try:
        events = read_sysmon_events()
    except Exception as error:
        print(f"[!] Could not retrieve Sysmon events: {error}")
        return

    alerts = []

    print(f"[+] Retrieved {len(events)} Sysmon events")

    for event in events:
        message = event.get("Message", "")

        image = extract_field(message, "Image")
        command_line = extract_field(message, "CommandLine")
        matches = detect_patterns(command_line)

        if matches:
            severity, recommendation = classify_alert(matches)

            alerts.append({
                "timestamp": event.get("Timestamp", "Unknown"),
                "event_id": event.get("EventID", "Unknown"),
                "process": image,
                "process_id": extract_field(message, "ProcessId"),
                "user": extract_field(message, "User"),
                "parent_process": extract_field(message, "ParentImage"),
                "parent_process_id": extract_field(message, "ParentProcessId"),
                "command_line": command_line,
                "matched_patterns": ", ".join(matches),
                "severity": severity,
                "status": "Requires Investigation",
                "investigation_recommendation": recommendation,
            })

    print("\n========== SCAN SUMMARY ==========")
    print(f"Events scanned: {len(events)}")
    print(f"Potential alerts: {len(alerts)}")

    output_file = (
        Path(__file__).resolve().parent.parent
        / "reports"
        / "detection_alerts.csv"
    )
    output_file.parent.mkdir(parents=True, exist_ok=True)

    fields = list(alerts[0].keys()) if alerts else [
        "timestamp", "event_id", "process", "process_id", "user",
        "parent_process", "parent_process_id", "command_line",
        "matched_patterns", "severity", "status",
        "investigation_recommendation",
    ]
    with output_file.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)

    if alerts:
        for number, alert in enumerate(alerts, start=1):
            print(f"\n[ALERT {number}]")
            print(f"Process: {alert['process']}")
            print(f"PID: {alert['process_id']}")
            print(f"Severity: {alert['severity']}")
            print(f"Matched: {alert['matched_patterns']}")
            print(f"Status: {alert['status']}")

        print(f"\n[+] Report saved: {output_file}")

    else:
        print(f"[+] No matching patterns found. Empty report saved: {output_file}")

    print(
        "\n[!] Pattern matches require investigation "
        "and do not confirm malware."
    )


if __name__ == "__main__":
    main()

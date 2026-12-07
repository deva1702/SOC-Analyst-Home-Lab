import csv
import json
import subprocess
from pathlib import Path

MAX_EVENTS = 100

SCRIPTING_PROCESSES = [
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
]


def get_recent_process_events():
    command = rf"""
    Get-WinEvent -FilterHashtable @{{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        Id = 1
    }} -MaxEvents {MAX_EVENTS} |
    ForEach-Object {{
        [PSCustomObject]@{{
            Timestamp = $_.TimeCreated.ToString("o")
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


def is_scripting_process(image):
    executable = image.lower().replace("\\", "/").split("/")[-1]
    return executable in SCRIPTING_PROCESSES


def main():
    print("[+] Starting Parent-Child Process Analysis")

    try:
        events = get_recent_process_events()
    except Exception as error:
        print(f"[!] Could not retrieve Sysmon events: {error}")
        return

    alerts = []

    print(f"[+] Retrieved {len(events)} process events")

    for event in events:
        message = event.get("Message", "")

        process = extract_field(message, "Image")
        pid = extract_field(message, "ProcessId")
        parent = extract_field(message, "ParentImage")
        parent_pid = extract_field(message, "ParentProcessId")

        if is_scripting_process(parent) and is_scripting_process(process):
            alerts.append({
                "timestamp": event.get("Timestamp", "Unknown"),
                "parent_process": parent,
                "parent_process_id": parent_pid,
                "child_process": process,
                "child_process_id": pid,
                "detection_reason": (
                    "A scripting process launched another scripting process"
                ),
                "status": "Requires Investigation",
            })

    print("\n========== ANALYSIS SUMMARY ==========")
    print(f"Events analyzed: {len(events)}")
    print(f"Potentially unusual relationships: {len(alerts)}")

    output_file = (
        Path(__file__).resolve().parent.parent
        / "reports"
        / "process_relationships"
        / "relationship_alerts.csv"
    )
    output_file.parent.mkdir(parents=True, exist_ok=True)

    fields = list(alerts[0].keys()) if alerts else [
        "timestamp", "parent_process", "parent_process_id",
        "child_process", "child_process_id", "detection_reason", "status",
    ]
    with output_file.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)

    if alerts:
        for number, alert in enumerate(alerts, start=1):
            print(f"\n[RELATIONSHIP ALERT {number}]")
            print(f"Parent: {alert['parent_process']}")
            print(f"Parent PID: {alert['parent_process_id']}")
            print(f"Child: {alert['child_process']}")
            print(f"Child PID: {alert['child_process_id']}")
            print(f"Status: {alert['status']}")

        print(f"\n[+] Report saved: {output_file}")

    else:
        print(f"[+] No unusual relationships found. Empty report saved: {output_file}")

    print("\n[!] These relationships are not proof of malicious activity.")


if __name__ == "__main__":
    main()

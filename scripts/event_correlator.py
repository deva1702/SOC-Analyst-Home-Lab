import json
import subprocess
import csv
import os
from pathlib import Path

MAX_EVENTS = 500
BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"


def get_sysmon_events():
    command = rf"""
    Get-WinEvent -FilterHashtable @{{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        Id = 1
    }} -MaxEvents {MAX_EVENTS} |
    ForEach-Object {{
        $xml = [xml]$_.ToXml()
        $data = @{{}}

        foreach ($item in $xml.Event.EventData.Data) {{
            $data[$item.Name] = $item.'#text'
        }}

        [PSCustomObject]@{{
            Timestamp = $_.TimeCreated.ToString("o")
            Image = $data["Image"]
            ProcessId = $data["ProcessId"]
            ProcessGuid = $data["ProcessGuid"]
            ParentImage = $data["ParentImage"]
            ParentProcessId = $data["ParentProcessId"]
            ParentProcessGuid = $data["ParentProcessGuid"]
            CommandLine = $data["CommandLine"]
        }}
    }} | ConvertTo-Json -Depth 4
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


def parse_events(raw_events):
    parsed = []

    for event in raw_events:
        parsed.append({
            "timestamp": event.get("Timestamp") or "Unknown",
            "process": event.get("Image") or "Unknown",
            "process_id": event.get("ProcessId") or "Unknown",
            "process_guid": event.get("ProcessGuid") or "Unknown",
            "parent_process": event.get("ParentImage") or "Unknown",
            "parent_process_id": event.get("ParentProcessId") or "Unknown",
            "parent_process_guid": event.get("ParentProcessGuid") or "Unknown",
            "command_line": event.get("CommandLine") or "",
        })

    return parsed


def correlate_events(events):
    events_by_guid = {
        event["process_guid"]: event
        for event in events
        if event.get("process_guid")
    }

    correlations = []

    for child in events:
        parent_guid = child.get("parent_process_guid")

        if not parent_guid:
            continue

        # Prefer the parent's own event when available.
        parent = events_by_guid.get(parent_guid)

        if parent:
            parent_process = parent["process"]
            parent_pid = parent["process_id"]
        else:
            # Fall back to parent information recorded in the child event.
            parent_process = child.get("parent_process")
            parent_pid = child.get("parent_process_id")

        if not parent_process or not parent_pid:
            continue

        correlations.append({
            "timestamp": child["timestamp"],
            "parent_process": parent_process,
            "parent_pid": parent_pid,
            "child_process": child["process"],
            "child_pid": child["process_id"],
            "parent_guid": parent_guid,
            "child_guid": child["process_guid"],
            "command_line": child["command_line"]
        })

    return correlations


def export_correlations(correlations):
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = REPORTS_DIR / "event_correlations.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        fields = list(correlations[0].keys()) if correlations else [
            "timestamp", "parent_process", "parent_pid", "child_process",
            "child_pid", "parent_guid", "child_guid", "command_line",
        ]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(correlations)

    print(f"[+] Correlation report saved: {csv_path} ({len(correlations)} rows)")


def main():
    print("[+] Starting Sysmon Event Correlation")

    try:
        raw_events = get_sysmon_events()
    except Exception as error:
        print(f"[!] Could not retrieve Sysmon events: {error}")
        return

    events = parse_events(raw_events)
    correlations = correlate_events(events)

    print(f"[+] Events retrieved: {len(events)}")

    print("\n========== CORRELATION SUMMARY ==========")
    print(f"Process relationships correlated: {len(correlations)}")

    for number, item in enumerate(correlations, start=1):
        print(f"\n[CORRELATION {number}]")
        print(f"Parent: {item['parent_process']}")
        print(f"Parent PID: {item['parent_pid']}")
        print(f"Child: {item['child_process']}")
        print(f"Child PID: {item['child_pid']}")
        print(f"Timestamp: {item['timestamp']}")

    export_correlations(correlations)

    print("\n[+] Event correlation completed")


if __name__ == "__main__":
    main()

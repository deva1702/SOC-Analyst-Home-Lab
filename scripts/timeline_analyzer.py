
import csv
from datetime import datetime
from pathlib import Path

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"
INPUT_FILE = REPORTS_DIR / "event_correlations.csv"
OUTPUT_FILE = REPORTS_DIR / "process_timeline.csv"


def load_correlations():
    if not INPUT_FILE.exists():
        print(f"[!] Input file not found: {INPUT_FILE}")
        return []

    with INPUT_FILE.open("r", newline="", encoding="utf-8-sig") as file:
        return list(csv.DictReader(file))


def sort_timeline(events):
    def get_timestamp(event):
        try:
            return datetime.fromisoformat(event["timestamp"])
        except (ValueError, TypeError):
            return datetime.min

    return sorted(events, key=get_timestamp)


def save_timeline(events):
    if not events:
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as file:
            file.write("timestamp,parent_process,parent_pid,child_process,child_pid,parent_guid,child_guid,command_line\n")
        print("[+] Empty timeline saved.")
        return

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=events[0].keys())
        writer.writeheader()
        writer.writerows(events)

    print(f"[+] Timeline saved: {OUTPUT_FILE}")


def main():
    print("[+] Starting Process Timeline Reconstruction")

    events = load_correlations()

    if not events:
        save_timeline([])
        return

    timeline = sort_timeline(events)

    print(f"[+] Relationships loaded: {len(events)}")

    print("\n========== PROCESS TIMELINE ==========")

    for number, event in enumerate(timeline, start=1):
        print(f"\n[{number}] {event['timestamp']}")
        print(f"Parent: {event['parent_process']} (PID: {event['parent_pid']})")
        print(f"Child:  {event['child_process']} (PID: {event['child_pid']})")

    save_timeline(timeline)

    print("\n[+] Timeline reconstruction completed")


if __name__ == "__main__":
    main()

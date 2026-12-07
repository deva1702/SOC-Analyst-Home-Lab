import csv
import os
from datetime import datetime
from pathlib import Path

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"
INPUT_FILE = REPORTS_DIR / "investigation_results.csv"
OUTPUT_FILE = REPORTS_DIR / "consolidated_investigation_report.md"


def load_investigations():
    if not INPUT_FILE.exists():
        print(f"[!] Investigation file not found: {INPUT_FILE}")
        return []

    with INPUT_FILE.open("r", newline="", encoding="utf-8-sig") as file:
        return list(csv.DictReader(file))


def generate_report(investigations):
    report = []

    report.append("# SOC Investigation Summary")
    report.append("")
    report.append(f"**Generated:** {datetime.now().astimezone().isoformat()}")
    report.append("**Total investigations:** " + str(len(investigations)))
    report.append("")
    report.append("## Investigation Results")
    report.append("")

    for number, item in enumerate(investigations, start=1):
        report.append(f"### Investigation {number}")
        report.append("")
        report.append(f"- **Timestamp:** {item['timestamp']}")
        report.append(f"- **Parent process:** {item['parent_process']}")
        report.append(f"- **Parent PID:** {item['parent_pid']}")
        report.append(f"- **Child process:** {item['child_process']}")
        report.append(f"- **Child PID:** {item['child_pid']}")
        report.append(f"- **Command line:** `{item.get('command_line', '')}`")
        report.append(f"- **Matched indicators:** {item['matched_patterns']}")
        report.append(f"- **Severity:** {item['severity']}")
        report.append(f"- **Classification:** {item['classification']}")
        report.append(f"- **Confidence:** {item['confidence']}")
        report.append(f"- **Analyst note:** {item.get('investigation_note', '')}")
        report.append("")

    report.append("## Overall Conclusion")
    report.append("")
    benign_count = sum(
        item.get("classification") == "Benign Lab Activity"
        for item in investigations
    )
    unresolved_count = len(investigations) - benign_count
    report.append(
        f"{benign_count} investigation(s) matched a known controlled lab marker; "
        f"{unresolved_count} remain unclassified or require review. Lab markers "
        "are context for this environment and do not establish that similar "
        "activity elsewhere is benign."
    )
    report.append("")
    report.append(
        "No malware or security compromise was established by these tests."
    )

    return "\n".join(report)


def main():
    print("[+] Starting SOC Report Generator")

    investigations = load_investigations()

    if not investigations:
        print("[!] No investigation records available; writing an empty summary.")

    report = generate_report(investigations)

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        file.write(report)

    print(f"[+] Investigations included: {len(investigations)}")
    print(f"[+] Report saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()

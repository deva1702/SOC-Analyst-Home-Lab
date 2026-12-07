# SENTINEL – SOC Analyst Home Lab

A Windows focused Security Operations Center (SOC) home lab built with Sysmon, Python, and Flask. SENTINEL collects process creation telemetry, correlates parent and child processes, flags selected command line indicators, records basic investigation results, and presents the outputs in a local dashboard.

> SENTINEL is a learning and triage aid. A pattern match is an investigation lead, not proof of malware or compromise. Treat endpoint logs and generated reports as sensitive data.

## Overview

This project demonstrates a small endpoint investigation workflow:

1. Collect Windows process creation events from the Sysmon Operational event log.
2. Parse event data and identify process command line indicators.
3. Link child processes to parent process events using Sysmon Process GUIDs.
4. Detect selected suspicious patterns in scripting process relationships.
5. Create a process timeline and a basic investigation record.
6. Write CSV and Markdown outputs and review them in SENTINEL's Flask dashboard.

The scripts read endpoint events from the Windows machine where they run. The dashboard reads CSV files in `reports`; it does not collect endpoint telemetry. The `sample_logs/` folder is not currently an input source for the scripts.

## Project objectives

- Learn how Sysmon records Windows process creation events.
- Practice reading and parsing endpoint event data.
- Detect selected suspicious command line patterns.
- Understand parent and child process relationships and Process GUID correlation.
- Build a chronological process timeline.
- Produce basic alert investigations and reports.
- Present endpoint findings through separate SOC dashboard workspaces.

## Architecture

```text
Windows endpoint
       │
       ▼
Sysmon Operational log (Event ID 1)
       │
       ├──► Command line detection ──► detection_alerts.csv
       ├──► Process relationship review ──► relationship_alerts.csv
       │
       ▼
Event correlation ──► event_correlations.csv
       │
       ▼
Multi-event detection ──► multi_event_alerts.csv
       │
       ├──► Investigation analysis ──► investigation_results.csv
       └──► Timeline reconstruction ──► process_timeline.csv
                         │
                         ▼
             Consolidated Markdown report
                         │
                         ▼
             SENTINEL Flask dashboard
```

## Technologies

| Technology | Use in this project |
|---|---|
| Windows 10/11 | Endpoint event source |
| Sysmon | Process creation telemetry |
| PowerShell | Read the Windows event log |
| Python 3.10+ | Collection, detection, correlation, and reporting scripts |
| Flask | Local dashboard server |
| HTML and CSS | Dashboard pages and styling |
| JavaScript | Dashboard clock and navigation interaction |
| CSV | Event, alert, and investigation output |
| Markdown | Consolidated investigation report |

## Features

### Sysmon event collection

`event_correlator.py` and `soc_detector.py` each read up to 500 recent Sysmon Process Create (Event ID 1) events from `Microsoft-Windows-Sysmon/Operational`. `process_analyzer.py` reads up to 100; `check_events.py` prints up to five. Available fields include the timestamp, image path, process ID, Process GUID, parent image, parent process ID, parent Process GUID, and command line.

`check_events.py` is a small diagnostic that prints a few recent process events. `soc_detector.py` and `process_analyzer.py` are standalone analyses that create their own reports.

### Command line detection

The basic detector looks for selected indicators including:

- `-EncodedCommand` / `-enc`
- `-ExecutionPolicy Bypass` / `-ep bypass`
- `DownloadString`
- `Invoke-Expression`
- `FromBase64String`

These strings can occur in legitimate administration and can be changed or obfuscated. Results need human review.

### Process correlation and multi-event detection

`event_correlator.py` connects process events using Process GUID and Parent Process GUID values, falling back to parent details recorded on the child when the parent event is outside the retrieved event window. `multi_event_detector.py` then looks for selected suspicious command line indicators in relationships between scripting processes.

### Investigation and reporting

`investigation_analyzer.py` assigns **Benign Lab Activity** only when the command line contains the project's known `soc_multi_event_test` marker. Other records remain **Unclassified** and require manual investigation. `report_generator.py` writes an overall summary and per-investigation details to Markdown.

### Separate dashboard workspaces

The Flask dashboard has separate sidebar destinations for:

- **Overview** – summary counts and shortcuts to each workspace.
- **Alert Monitoring** – alert queue and links to individual alert investigations.
- **Investigations** – classifications, confidence, and analyst notes.
- **Event Activity** – correlated parent and child process timeline.
- **Reports** – downloadable generated CSV and Markdown files.

Each workspace presents its own focused page. The dashboard uses local project reports and does not provide live monitoring or authentication.

## Project structure

```text
SOC-Analyst-Home-Lab/
├── dashboard/
│   ├── app.py
│   ├── templates/
│   │   ├── _sidebar.html
│   │   ├── alert_details.html
│   │   ├── index.html
│   │   └── workspace.html
│   └── static/
│       ├── css/style.css
│       └── js/dashboard.js
├── reports/
│   ├── detection_alerts.csv
│   ├── event_correlations.csv
│   ├── multi_event_alerts.csv
│   ├── investigation_results.csv
│   ├── process_timeline.csv
│   ├── consolidated_investigation_report.md
│   ├── alert_001_investigation.md
│   └── process_relationships/relationship_alerts.csv
├── sample_logs/                  # Reserved for sanitized sample data
├── scripts/
│   ├── check_events.py
│   ├── soc_detector.py
│   ├── process_analyzer.py
│   ├── event_correlator.py
│   ├── multi_event_detector.py
│   ├── investigation_analyzer.py
│   ├── timeline_analyzer.py
│   └── report_generator.py
├── requirements.txt
└── README.md
```

Files in `reports/` are generated outputs and may be overwritten by a run. The `sample_logs/` folder is currently empty and reserved for sanitized sample data.

## Requirements

- Windows 10 or Windows 11 with Windows PowerShell available.
- Python 3.10 or newer. Python 3.12 is suitable.
- Sysmon installed and configured to log Process Create (Event ID 1).
- Read access to `Microsoft-Windows-Sysmon/Operational`.
- Administrator access is required to install Sysmon. Event collection may also require elevated permissions depending on the machine's event log ACLs.

The Flask dashboard can run on other platforms with Python, but the event collection scripts call Windows PowerShell and require the Windows Sysmon log.

## Setup

### 1. Get the project

If cloning the hosted repository:

```powershell
git clone https://github.com/deva1702/SOC-Analyst-Home-Lab.git
Set-Location .\SOC-Analyst-Home-Lab
```

If you already have the project folder, open PowerShell in that folder instead.

### 2. Create and activate a Python environment

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks environment activation, either use a permitted shell policy for your machine or call the environment's Python directly. For example, from the project root run `.\.venv\Scripts\python.exe -m pip --version`. Do not change system execution policy solely to run this project without understanding your organization's policy.

### 3. Install the Python dependency

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The dashboard dependency is Flask. The Windows event collection commands use the Python standard library and PowerShell.

### 4. Install and verify Sysmon

Choose one installation method. **Built-in Sysmon and standalone Sysmon cannot run on the same device at the same time.** Before switching between them, follow Microsoft's uninstall instructions for the currently installed version.

#### Option A: Built-in Sysmon on a supported Windows 11 build

In an **elevated PowerShell**, check whether a Sysmon service is already installed:

```powershell
Get-Service sysmon*
```

If standalone Sysmon is installed, do not enable the built-in feature until it has been uninstalled. If no conflicting install exists and the optional feature is available, enable it and install its default configuration:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
sysmon -i
```

The built-in feature is not available on every Windows version/build. If the optional feature is unavailable, use the standalone Sysinternals installation below. See Microsoft's [built-in Sysmon setup guide](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon).

#### Option B: Standalone Sysmon

Use this method on Windows 10 or on Windows 11 systems without the built-in optional feature. Download Sysmon from the [official Microsoft Sysinternals page](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). Extract the archive, open an **elevated PowerShell** in the extracted directory, and install with the default configuration:

```powershell
.\Sysmon64.exe -accepteula -i
```

Sysmon's default installation configuration logs process creation. If you use a custom configuration, make sure it includes Process Create events (Event ID 1); Sysmon filters determine which events are recorded. See Microsoft's [Sysmon event documentation](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) and [configuration guidance](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files).

Verify that the event channel exists:

```powershell
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'
```

Then check for recent process events:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1 } -MaxEvents 5
```

If no events are returned, confirm Sysmon is installed, the channel is enabled, Process Create is included in its configuration, and the current account can read the log.

## Run the project

Run the commands from the project root with the virtual environment active. The scripts resolve `reports/` relative to their own location, so report output does not depend on the current directory.

### 1. Check event collection

```powershell
python .\scripts\check_events.py
```

This prints up to five recent process events. It is a diagnostic step and does not create a report.

### 2. Run the detection and relationship scripts

```powershell
python .\scripts\soc_detector.py
python .\scripts\process_analyzer.py
```

These are standalone views of the recent events. They write `reports/detection_alerts.csv` and `reports/process_relationships/relationship_alerts.csv` respectively.

### 3. Run the correlated investigation pipeline

Run these scripts in order because each stage reads the report created by an earlier stage:

```powershell
python .\scripts\event_correlator.py
python .\scripts\multi_event_detector.py
python .\scripts\investigation_analyzer.py
python .\scripts\timeline_analyzer.py
python .\scripts\report_generator.py
```

The main outputs are:

| Output | Produced by | Contents |
|---|---|---|
| `reports/event_correlations.csv` | `event_correlator.py` | Parent-child process relationships |
| `reports/multi_event_alerts.csv` | `multi_event_detector.py` | Relationships with selected command line indicators |
| `reports/investigation_results.csv` | `investigation_analyzer.py` | Classification, confidence, and investigation note |
| `reports/process_timeline.csv` | `timeline_analyzer.py` | Correlations sorted by timestamp |
| `reports/consolidated_investigation_report.md` | `report_generator.py` | Human-readable investigation summary |

The scripts replace their output report each run. A run with no matching records writes a header-only CSV or an empty summary where applicable, so old alerts are not mistaken for current results.

### 4. Start the dashboard

From the project root:

```powershell
python .\dashboard\app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). Use the sidebar to open Overview, Alert Monitoring, Investigations, Event Activity, or Reports. Select an alert's **Investigate** link to see its process context, indicators, command line, and investigation result.

The dashboard reads files in `reports/`; rerun the relevant analysis scripts and refresh the page to see updated output. Stop the local server with `Ctrl+C` in the PowerShell window.

## Controlled lab validation

The investigation analyzer recognizes the literal marker `soc_multi_event_test` as a known lab test string. This rule is intended for a controlled, authorized lab scenario. Do not classify real activity as benign just because it resembles a lab example; the marker and classification logic are not a general allowlist or a malware analysis verdict.

## Troubleshooting

| Symptom | What to check |
|---|---|
| `powershell.exe` cannot be started | Run the collection scripts on Windows with Windows PowerShell available. |
| Sysmon log not found | Install Sysmon and verify the `Microsoft-Windows-Sysmon/Operational` channel. |
| Access denied reading events | Check the account's event log permissions; try an elevated PowerShell only if permitted by your environment. |
| No events or alerts | Confirm Event ID 1 is being logged, then run `check_events.py` and `event_correlator.py`. No matches may also be a valid result. |
| Dashboard says reports are not generated | Run the correlated pipeline and confirm CSV/Markdown files exist in this project's `reports/` directory. |
| `ModuleNotFoundError: flask` | Activate `.venv` and run `python -m pip install -r requirements.txt`. |
| Dashboard page does not update | Rerun the appropriate script and refresh the page; the app reads report files on each request. |

## Limitations and safe use

- Detection uses simple string matching and can miss obfuscated activity or flag legitimate administration.
- The multi-event detector covers a short list of scripting processes and command line indicators; it is not a full endpoint detection system.
- The correlator only sees the most recent 500 process events retrieved in a run, so older parent events may be outside its event window.
- `event_correlator.py` reads structured event XML, while `soc_detector.py` and `process_analyzer.py` parse the rendered event message text. On systems where Sysmon messages are localized or formatted differently, those two standalone scripts may fail to extract fields; the correlation pipeline is less affected by message localization.
- Investigation classification is intentionally basic and only recognizes the known lab marker; other alerts require manual investigation.
- Reports can contain usernames, executable paths, and full command lines. Protect them as sensitive endpoint data.
- The Flask app is for local lab use. It has no authentication and should not be exposed to a public or untrusted network.
- The `sample_logs/` directory is currently empty; existing reports are examples and are not a substitute for fresh collection from your endpoint.

## Future improvements

- Add sanitized sample Sysmon events so the analysis workflow can be demonstrated without collecting local endpoint data.
- Add configurable detection rules and analyst-managed disposition fields.
- Add report freshness and data source metadata to the dashboard.
- Add automated checks for parsing, correlation, and dashboard views.
- Add authentication and production deployment settings before any shared deployment.

## References

- [Microsoft Sysmon download and documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)
- [Microsoft Sysmon configuration files](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files)

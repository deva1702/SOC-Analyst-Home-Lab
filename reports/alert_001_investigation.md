# SOC Investigation Report — ALERT-001

## 1. Alert Information

| Field | Details |
|---|---|
| Alert ID | ALERT-001 |
| Detection Source | Windows Sysmon |
| Event ID | 1 — Process Create |
| Detection Tool | Custom Python SOC Detector |
| Severity | Medium — Initial Classification |
| Status | Investigated — Benign Lab Test |
| Detection Rule | `-executionpolicy bypass` |
| Timestamp | 2026-12-06 18:52:01 |

## 2. Alert Summary

The custom Python detection script identified a PowerShell process whose command line contained the indicator `-ExecutionPolicy Bypass`.

The alert was generated from Windows Sysmon process-creation telemetry.

## 3. Evidence Collected

- Process: `powershell.exe`
- Process ID: `28296`
- Parent Process: `powershell.exe`
- Parent Process ID: `23412`
- Detection Indicator: `-executionpolicy bypass`
- Test Marker: `SOC_LAB_BYPASS_TEST`

## 4. Investigation

The activity was deliberately generated as part of a controlled SOC home-lab detection test.

The command executed a harmless `Write-Output` statement.

The parent process information indicates that the test was launched through the VS Code PowerShell terminal.

The command-line indicator was detected as expected by the custom Python rule.

## 5. Findings

- Sysmon successfully recorded the process-creation event.
- Python successfully retrieved and parsed the event.
- The detection rule correctly identified the configured indicator.
- The detector generated a structured CSV alert.
- The execution-policy indicator alone does not establish malicious intent.

## 6. Investigation Conclusion

**Classification:** Benign Lab Activity

**Outcome:** Detection logic successfully validated.

No malware infection or compromise was established by this test.

## 7. Learning Outcomes

- Windows process monitoring using Sysmon.
- PowerShell command-line analysis.
- Python-based detection engineering.
- Parent-child process investigation.
- Alert triage and false-positive awareness.
- Security investigation documentation.
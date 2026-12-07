import subprocess
import json

powershell_command = r"""
$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
} -MaxEvents 5

$events | ForEach-Object {
    [PSCustomObject]@{
        TimeCreated = $_.TimeCreated.ToString("o")
        EventID = $_.Id
        Message = $_.Message
    }
} | ConvertTo-Json -Depth 3
"""

try:
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", powershell_command],
        capture_output=True,
        text=True,
        check=True
    )

    events = json.loads(result.stdout)

    if isinstance(events, dict):
        events = [events]

    print(f"Sysmon process events found: {len(events)}\n")

    for event in events:
        print("Event ID:", event["EventID"])
        print("Time:", event["TimeCreated"])
        print(event["Message"])
        print("-" * 60)

except subprocess.CalledProcessError as error:
    print("PowerShell error:")
    print(error.stderr)

except json.JSONDecodeError:
    print("Could not parse PowerShell output.")
    print("Output:", result.stdout)

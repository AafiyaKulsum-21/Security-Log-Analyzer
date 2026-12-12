# Export this PC's Windows Security log to the CSV format the analyzer reads.
# Run it from an Administrator PowerShell. It needs Administrator rights,
# because Windows protects the Security log.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File export_windows_security.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File export_windows_security.ps1 -Days 3
#
# The output holds real user names, host names and IP addresses. Keep it private.

param(
    [int]$Days = 7,
    [string]$OutFile = ""
)

$ErrorActionPreference = "Stop"

if (-not $OutFile) {
    $OutFile = Join-Path $PSScriptRoot "real_logs\windows_security.csv"
}

$folder = Split-Path -Parent $OutFile
if (-not (Test-Path $folder)) {
    New-Item -ItemType Directory -Path $folder | Out-Null
}

$ids = 4624, 4625, 4720, 4732, 1102
$start = (Get-Date).AddDays(-$Days)

Write-Host "Reading the Security log for the last $Days days..."
$events = Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = $ids; StartTime = $start } -ErrorAction SilentlyContinue

if (-not $events) {
    Write-Host "No matching events were found. Is this PowerShell running as Administrator?"
    exit 0
}

# One short single line message per event, so every CSV row stays tidy.
$messages = @{
    4624 = "An account was successfully logged on."
    4625 = "An account failed to log on."
    4720 = "A user account was created."
    4732 = "A member was added to a security-enabled local group."
    1102 = "The audit log was cleared."
}

$rows = foreach ($event in $events) {
    $data = @{}
    $xml = [xml]$event.ToXml()
    foreach ($node in $xml.Event.EventData.Data) {
        if ($node.Name) {
            $data[$node.Name] = [string]$node.'#text'
        }
    }

    $account = $data['TargetUserName']
    if (-not $account) {
        $account = $data['SubjectUserName']
    }

    [pscustomobject]@{
        TimeCreated = $event.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
        EventID     = $event.Id
        Computer    = $event.MachineName
        Account     = $account
        SourceIP    = $data['IpAddress']
        LogonType   = $data['LogonType']
        Message     = $messages[$event.Id]
    }
}

$rows | Sort-Object TimeCreated | Export-Csv -Path $OutFile -NoTypeInformation -Encoding UTF8

Write-Host ""
Write-Host "Wrote $($rows.Count) events to $OutFile"
Write-Host "Events per ID:"
$rows | Group-Object EventID | Sort-Object Name | ForEach-Object {
    Write-Host ("  {0}: {1}" -f $_.Name, $_.Count)
}
Write-Host ""
Write-Host "This file contains real user names, host names and IP addresses. Keep it private."

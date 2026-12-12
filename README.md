# Security Log Analyzer & Suspicious Activity Detector

A defensive security tool written in plain Python. It reads Linux SSH
authentication logs, web server access logs, and Windows security events
exported as CSV, then finds suspicious behaviour with clear rules. It writes
alerts and a daily or weekly security report with recommended defensive actions.

The project uses only the Python standard library. It works fully offline, it
needs no installation step, and it never touches the network.

## 1. What this project is

This tool turns raw log files into a short, readable security report.
It uses twelve detection rules, and every rule can be tuned in `config.json`.
Every alert carries evidence lines and the defensive actions that a SOC analyst
would take, so a non-expert can act on it.

## 2. Features

- Fake log generator with a fixed seed, so every demo run gives the same files.
- Three parsers: Linux `auth.log`, Apache/Nginx `access.log`, Windows security CSV.
- One common `Event` shape, so every rule works on all three sources.
- Twelve rules with thresholds in `config.json`, a sliding time window, and no
  duplicate alerts for the same burst.
- Severity from Low to Critical, with a one-line reason for every rating.
- Alerts saved as CSV and JSON, a text report, and a single self-contained HTML page.
- Daily mode with an hourly summary, and weekly mode with a per-day summary.
- Recommended defensive actions, grouped as Immediate, Short term and Long term.

## 3. Requirements

- Python 3.10 or newer. This project was tested on Python 3.14.4.
- No third party packages. See `requirements.txt`; there is nothing to install.

## 4. Quick start

```
cd log-analyzer
python main.py --demo
```

The demo writes the sample logs with seed 42 into `sample_logs/`, analyzes all
three files, and writes four files into `output/`. Real output:

```
Demo mode: writing the sample logs with seed 42 into sample_logs/...
  ssh      sample_logs\auth.log                          273 events, 0 unparsed lines
  web      sample_logs\access.log                       2185 events, 0 unparsed lines
  windows  sample_logs\windows_security.csv               68 events, 0 unparsed lines

Period: 2026-12-05 to 2026-12-11 (weekly mode), 2526 events in the period

Alerts (17 raised, 17 shown)
  2026-12-05 14:02 Critical  203.0.113.45    brute_force_ssh             46 failed SSH logins ...
  2026-12-05 14:20 Critical  203.0.113.45    web_scanning                160 error responses ...
  ...
  Critical 8   High 6   Medium 2   Low 1

Output files
  output\alerts.csv
  output\alerts.json
  output\report.txt
  output\report.html
```

### Start and stop buttons (Windows)

Double-click `start.bat`. It builds the report if it is missing, starts a small
local server on `http://127.0.0.1:8765`, and opens `report.html` in your browser.
Double-click `stop.bat` to stop that server and free the port.

The server is Python's own `http.server`, so nothing extra is installed. It
listens on `127.0.0.1` only, which means other computers cannot reach it. If you
run `python main.py --demo` again, press F5 in the browser to see the new report.

To make only the sample logs, with the answer key of planted incidents:

```
python generate_logs.py --seed 42
```

## 5. How to run on your own logs

Give one, two or three files. At least one is required.

```
python main.py --ssh /var/log/auth.log
python main.py --web /var/log/nginx/access.log --mode daily
python main.py --ssh /var/log/auth.log --web /var/log/nginx/access.log \
               --windows C:/logs/windows_security.csv --mode weekly --date 2026-12-11
```

Where the logs usually live on a Linux machine:

| Log | Usual path |
| --- | --- |
| SSH authentication | `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) |
| Web access | `/var/log/nginx/access.log` or `/var/log/apache2/access.log` |
| Windows security | export with Event Viewer or `wevtutil`, as the CSV shown below |

The Windows CSV must start with this header:

```
TimeCreated,EventID,Computer,Account,SourceIP,LogonType,Message
```

Supported event IDs: 4624 logon, 4625 failed logon, 4720 account created,
4732 member added to a local group, 1102 audit log cleared.

To export this PC's own Security log in that shape, run this in an
**Administrator** PowerShell. Windows protects the Security log, so it needs
Administrator rights. Then analyze `real_logs/windows_security.csv`.

```
powershell -NoProfile -ExecutionPolicy Bypass -File export_windows_security.ps1 -Days 7
python main.py --windows real_logs/windows_security.csv --out real_output
```

The exported file holds real user names, host names and IP addresses, so keep
it private.

Options:

| Option | Meaning |
| --- | --- |
| `--mode daily\|weekly` | Report period. Default weekly. |
| `--date YYYY-MM-DD` | The day, or the last day of the week. Default: newest date in the logs. |
| `--config PATH` | Config file. Default `config.json`. |
| `--out PATH` | Output folder. Default `output`. |
| `--min-severity low\|medium\|high\|critical` | Hide smaller alerts in the terminal only. |
| `--demo` | Make sample logs with seed 42 and analyze them. |
| `--no-html` | Skip the HTML report. |
| `--verbose` | Print extra progress information. |

Exit codes: 0 finished, 1 no usable input (no file given, bad date, or no
events), 2 every file given could not be read.

## 6. How detection works

Every rule uses a sliding window. Take the events of one source IP, sort them
by time, and walk a window of N minutes along them. If enough matching events
fall inside one window, that is a burst, and it becomes one alert. After a hit
the window jumps past the whole burst, so 46 failed logins give one alert and
not thirty.

```
failed logins from 203.0.113.45, sorted by time (threshold: 10 in 5 minutes)

14:02:00  F
14:02:05  F
14:02:10  F   ... 46 failures up to 14:06:04 ...

window 1  |--14:02:00 ................ 14:07:00--|   count 46 >= 10  -> ALERT
window 2                                              jumps past the burst
                                                      -> no second alert
```

Rules that count values instead of events use the same window. R2 counts
different user names, and R7 counts different request paths.

## 7. The rules

| Rule | What it finds | Event type | Default threshold |
| --- | --- | --- | --- |
| R1 | SSH brute force | `brute_force_ssh` | 10 failures in 5 minutes |
| R2 | Password spraying | `password_spraying` | 8 different users in 15 minutes |
| R3 | Invalid user probing | `invalid_user_probing` | 6 invalid names in 10 minutes |
| R4 | Success after many failures | `possible_account_compromise` | 5 failures, success within 10 minutes |
| R5 | Off-hours login from a new IP | `off_hours_login` | outside 07:00-21:00 |
| R6 | Privilege change | `privilege_change` | user added, admin group, sudoers edit |
| R7 | Web scanning | `web_scanning` | 40 errors or 60 paths in 3 minutes |
| R8 | Scanner user agent | `suspicious_user_agent` | sqlmap, nikto, nmap, masscan, and more |
| R9 | Web login brute force | `web_login_bruteforce` | 15 failed POST logins in 5 minutes |
| R10 | Traversal and injection | `web_attack_pattern` | `../`, `etc/passwd`, `union select`, `<script`, ... |
| R11 | Server error spike | `server_error_spike` | 20 answers with status 500 in 5 minutes |
| R12 | Windows failed logons, cleared audit log | `brute_force_windows`, `audit_log_cleared` | 10 failures in 5 minutes, or any 1102 |

A burst of invalid user failures also reaches R1. To avoid three alerts for one
event, R3 checks the alerts that R1 and R2 already made for the same IP and time,
and stays quiet when they overlap.

## 8. How severity is calculated

Every alert starts at a base level:

| Level | Event types |
| --- | --- |
| Low | invalid user probing, server error spike |
| Medium | web scanning, suspicious user agent, off-hours login, password spraying |
| High | SSH and Windows brute force, web login brute force, attack patterns, privilege change |
| Critical | possible account compromise, audit log cleared |

Five modifiers each add one level, and each one counts only once:

1. The volume is at least three times the threshold.
2. The targeted account is a privileged one such as root or Administrator.
3. The same IP has alerts from two or more different rules.
4. A success followed the failures.
5. The activity happened outside working hours.

The level never goes above Critical, and every alert carries a line like:
`base High, raised to Critical because a success followed the failures.`

## 9. Sample output

Real part of `output/report.txt` from `python main.py --demo`:

```
SECURITY REPORT - WEEKLY
========================================================================
Period    : 2026-12-05 to 2026-12-11
Generated : 2026-12-12 23:39:15

2. EXECUTIVE SUMMARY
------------------------------------------------------------------------
  In this weekly period, 2,526 security events were analyzed. 17 alerts were raised,
  including 8 Critical and 6 High. The most active suspicious source was 203.0.113.45
  with 3 alerts. All detections are rule based, so an analyst must check each alert.

3. KEY NUMBERS
------------------------------------------------------------------------
  Total events               2526 events
  Unparsed lines                0 lines
  Total alerts                 17
    Critical                    8
    High                        6
    Medium                      2
    Low                         1
```

## 10. Testing

```
python -m unittest discover tests
```

Expected tail of the output:

```
Ran 88 tests in 1.108s

OK
14 of 14 planted incidents detected
clean log run: 2109 events, 0 alerts
```

The clean run count depends on which days the generated week covers, because
weekends carry less traffic. Your number can be a little different. The alert
count must stay at zero.

The suite covers the parsers, the twelve rules (below the threshold, at the
threshold, and spread over a longer window), the severity modifiers, the alert
IDs and merging, the command line exit codes, and two full runs: one with the
planted attacks (all 14 found) and one clean run (0 alerts).

To run only the false positive check:

```
python generate_logs.py --seed 42 --no-attacks --out clean_logs
python main.py --ssh clean_logs/auth.log --web clean_logs/access.log \
               --windows clean_logs/windows_security.csv --out clean_output
```

## 11. Limitations and ideas for improvement

- The tool is not real time. It reads a finished file when you run it.
- Detections are rule based. A new attack pattern needs a new rule or a new
  entry in `config.json`, and rules can produce false positives.
- IPv6 works through the `ipaddress` module, but the rules do not group
  addresses by subnet.
- The Windows input must be a CSV export, not a live event log.
- The tool does not look at file integrity, processes, or network flows.

Ideas to add later: a subnet level view, a simple map of source countries using
a free offline database, a watch mode that rereads a growing file, and a
machine learning model trained on the generated data to compare with the rules.

## 12. Safety and ethics

- Only analyze logs that you own or that you are allowed to analyze.
- This tool only reads files. It never scans a network, never sends traffic,
  never blocks an address, and never changes a system setting.
- All sample data is fake. The generator uses private ranges and documentation
  ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24), so no line points at a
  real machine or a real person.
- Do not use real personal data or copied production logs in a public repo.

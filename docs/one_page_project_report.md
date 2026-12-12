# One-Page Project Report

## Project Title
Security Log Analyzer & Suspicious Activity Detector (Defensive Security track)

## Why did you choose this project?
A SOC analyst spends most of the day reading logs, so I wanted a tool that reads
them and points at the suspicious lines. The project matches my five assessed
skills: Python, regex, log analysis, SOC fundamentals and incident detection.
It is small enough to finish well and big enough to show real defensive thinking.

## Technologies / Tools Used
- Python 3.14.4 (works on 3.10 and newer), standard library only: re, argparse,
  csv, json, datetime, collections, pathlib, logging, ipaddress, html, random,
  unittest and urllib.parse.
- No third-party package, no cloud service and no API key, so setup is just Python.
- A text editor, the Windows terminal, unittest for the tests, start.bat and
  stop.bat for the report page, and one PowerShell script for an optional
  Windows log export.

## How did you complete the project?
I worked in seven checked phases.
1. A seeded fake log generator wrote three real formats (SSH auth, web access,
   Windows CSV) with 14 planted attacks and an answer key.
2. Three regex parsers turned 2,526 lines into one Event shape with 0 unparsed
   lines, including the missing syslog year and web time zones.
3. Twelve rules use a sliding time window, and every threshold comes from config.json.
4. Severity starts at a base level, five modifiers can raise it, never above
   Critical, and every alert carries the reason.
5. Alerts get IDs and duplicates merge; the tool writes CSV, JSON, a nine-section
   text report and one self-contained HTML page, in daily or weekly mode.
6. main.py runs it all with python main.py --demo, with friendly errors and exit codes.
7. 88 unit tests, a clean-log false positive check, README and docs.

## What did you learn?
- How syslog, the Apache combined format and Windows event IDs differ, and how to
  fit them into one event model.
- Named-group regex, and how to read a file line by line without crashing on a
  strange line.
- Why a sliding window beats a fixed bucket: one burst gives one alert, even when
  it crosses a minute boundary.
- How to make severity explainable, and why untrusted log text must be escaped
  before it goes into HTML.
- How to test for false positives, not only for missed attacks.

## Challenges Faced
- Syslog has no year, so I watch the month number and add one year when a January
  line follows a December line.
- The useradd[pid]: prefix broke my new-user pattern and left lines unparsed; an
  optional prefix fixed it.
- One web scan fired both halves of R7, and merging then double counted the
  requests; the merge keeps the larger count.
- Spraying named the alphabetically first user ("admin") and inflated the
  severity; R2 now leaves the user field empty.
- A PowerShell CSV starts with a byte order mark, so the parser reads utf-8-sig.

## Final Outcome
- One command analyzes 2,526 events and writes four report files.
- 17 alerts (8 Critical, 6 High, 2 Medium, 1 Low), each with time, source IP,
  event type, severity, evidence and actions.
- 14 of 14 planted incidents found, and 0 alerts on clean logs.
- 88 tests pass; no third-party package; the tool only reads files and never uses
  the network.

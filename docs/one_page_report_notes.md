# One-page report notes

Draft bullet points for the internship report. Every number here comes from a
real run on this machine. Do not invent extra results.

## Project Title
Security Log Analyzer & Suspicious Activity Detector (Defensive Security track).

## Why did you choose this project
- I wanted to work on the defensive side of security, not on attacking systems.
- A SOC analyst spends most of the day reading logs, so a tool that reads them
  for you is close to real work.
- It fits the skills I am being assessed on: Python, regex, log analysis, SOC
  fundamentals and incident detection.

## Technologies and Tools Used
- Python 3.14.4 (works on 3.10 and newer). Standard library only: `re`, `argparse`,
  `csv`, `json`, `datetime`, `collections`, `pathlib`, `logging`, `ipaddress`,
  `html`, `random`, `unittest`, plus `urllib.parse` for URL decoding.
- No third party packages, no cloud service, no API key.
- Editor: Visual Studio Code / any text editor. Terminal: Git Bash on Windows.
- Fake data only: private ranges and documentation ranges (203.0.113.0/24,
  198.51.100.0/24, 192.0.2.0/24).

## How you completed the project
- Phase 0: folder structure, `config.json` with all thresholds, `--help` working.
- Phase 1: `generate_logs.py`, seeded, writes 273 SSH lines, 2185 web lines and
  68 Windows rows, with 14 planted incidents and an answer key. Same seed gives
  byte-identical files (checked with `diff`).
- Phase 2: `Event` and `Alert` dataclasses, three parsers, `load_all`. 2526
  events parsed from the sample logs with 0 unparsed lines.
- Phase 3: twelve rules with a sliding window and thresholds from `config.json`.
  R3 suppression stops three alerts for one burst.
- Phase 4: severity modifiers, alert IDs like `ALR-20261205-001`, merging and
  sorting. The sample run gives 17 alerts: 8 Critical, 6 High, 2 Medium, 1 Low.
- Phase 5: `alerts.csv`, `alerts.json`, `report.txt` with 9 sections, and one
  self-contained `report.html` that escapes all log text.
- Phase 6: `main.py` with `--demo`, so the whole tool runs with one command.
  Exit codes 0, 1 and 2, and friendly messages for missing files.
- Phase 7: unit tests, a clean-log false positive check, README and docs.

## What you learned
- How syslog, the Apache combined format and Windows event exports differ, and
  how to bring them into one shape.
- How to write named-group regexes and how to test them against odd lines.
- Why a sliding window is better than a fixed time bucket: a burst that starts
  near the end of a minute is still caught.
- How severity can be explained instead of guessed: a base level plus counted
  modifiers.
- Why log text must be escaped before it goes into HTML.
- How to read `unittest` output and how to keep tests small and readable.

## Challenges Faced
- The syslog format has no year, so a log that crosses December into January
  needs the year to increase by one. I handled it by watching the month number
  and wrote a test for it.
- The SSH `useradd` line starts with `useradd[pid]: new user: ...`, so the first
  regex missed it and the parser counted it as unparsed. I made the prefix
  optional after seeing the count was not zero.
- One web scan fired both halves of R7 and made two alerts. I added duplicate
  merging, then saw that adding the event counts double counted the requests, so
  the merge now keeps the larger count.
- One privilege incident made three alerts (useradd, new user record, visudo).
  I grouped changes from the same IP inside the 30 minute window into one alert.
- The alphabetically first sprayed user name was "admin", which wrongly raised
  the severity, so R2 no longer names a single user.

## Final Outcome
- `python main.py --demo` runs the whole tool in one command and writes four
  output files.
- All 14 planted incidents are detected: 14 of 14 in the recall test.
- The clean log run gives 0 alerts on 2174 normal events.
- 88 unit tests pass with `python -m unittest discover tests`.
- No third party packages are needed, so setup is zero steps.

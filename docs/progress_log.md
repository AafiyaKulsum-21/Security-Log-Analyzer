# Progress log

One line per finished phase. This helps with the internship report.

- 2026-12-12 - Phase 0: folder structure, config.json defaults, requirements.txt, placeholder README, main.py --help working.
- 2026-12-12 - Phase 1: generate_logs.py with seed 42 writes 273 SSH lines, 2185 web lines and 68 Windows rows, 14 planted incidents spread over 7 days, answer key saved, byte-identical on repeat runs, --no-attacks option for the false positive check.
- 2026-12-12 - Phase 2: models.py (Event, Alert), utils.py (IP and time helpers), parsers.py (SSH, web, Windows, load_all). 2526 events parsed from the sample logs with 0 unparsed lines. 14 parser tests pass.
- 2026-12-12 - Phase 3: rules.py with R1 to R12, sliding window helper, R3 suppression, ALL_RULES and run_all_rules. 57 tests pass and all 14 planted incidents are detected. The clean log run gives 0 alerts.
- 2026-12-12 - Phase 4: severity.py with base levels, five modifiers, explain_severity; alert handling in rules.py (merge duplicates, ALR-YYYYMMDD-001 IDs, evidence capped at 5, severity then time sort). 75 tests pass. The sample run gives 17 alerts: 8 Critical, 6 High, 2 Medium, 1 Low.
- 2026-12-12 - Phase 5: recommendations.py (actions for 13 event types, tagged Immediate, Short term, Long term) and reporter.py (alerts.csv, alerts.json, report.txt with 9 sections, self-contained report.html with escaped log text, daily hourly table and weekly per-day table). Weekly run on the sample logs writes 4 files. HTML escaping checked with a fake script tag in a log line.
- 2026-12-12 - Fix after review: the combined action list in report.txt and report.html now follows severity (Critical alerts first, then High, then Medium, then Low) instead of event type order.
- 2026-12-12 - Phase 6: main.py with all options, alert table, severity filter, friendly file errors and exit codes 0/1/2. --demo runs the whole tool in one command. Checked: demo run (17 alerts), no files (exit 1), all files missing (exit 2), bad date (exit 1), daily mode on 2026-12-09 (3 alerts), --min-severity critical (3 of 7 shown), --no-html (3 output files).
- 2026-12-12 - Phase 7: edge case and command line tests, clean-log false positive test, real README (12 sections), screenshots checklist (10 items plus a daily mode extra), one-page report notes. 87 tests pass, 14 of 14 planted incidents detected, clean run gives 0 alerts on 2174 events.
- 2026-12-12 - Review pass: removed two unused helpers (`is_private_ip`, `prioritized_actions`), dropped an unused `config` argument from three reporter functions and from `merge_duplicates`, reused `severity_counts` in main.py, used `explain_severity` in both reports, and split `generate()` and the HTML body into smaller functions. README now says the clean-run event count can change with the dates. 87 tests still pass and the demo gives the same 17 alerts.
- 2026-12-12 - Real data support: added export_windows_security.ps1 (needs Administrator) and made the Windows parser accept the UTF-8 BOM that PowerShell writes. 88 tests pass. The export itself was not run, because the Administrator prompt was denied.
- 2026-12-12 - Final one-page project report written to docs/one_page_project_report.md, using the real numbers from the test runs.
- 2026-12-13 - Added docs/make_report_pdf.py (pure Python, no packages) and the one-page PDF at docs/one_page_project_report.pdf. The report text was shortened so it fits one A4 page at 8.5 point.
- 2026-12-13 - Published the project to GitHub at alficodes/Security-Log-Analyzer and removed the tool attribution from the commit message.

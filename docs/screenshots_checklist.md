# Screenshots checklist

Run every command from inside the `log-analyzer` folder. Tick a box when the
screenshot is saved, and rename the file to match the item number.

- [ ] **1. Project folder structure**
  Command: `find . -type f -not -path "*/__pycache__/*" | sort`
  Say: "This is the layout from my plan: a `main.py` entry point, an `analyzer`
  package with parsers, rules, severity and reporting, plus `tests` and `docs`."

- [ ] **2. Log generator running with its summary and answer key**
  Command: `python generate_logs.py --seed 42`
  Say: "The generator makes the same files every time because of the seed, and
  it prints an answer key of everything it planted."

- [ ] **3. First lines of each sample log**
  Command: `head -10 sample_logs/auth.log` then the same for
  `sample_logs/access.log` and `sample_logs/windows_security.csv`
  Say: "The three files use the real formats: syslog, the Apache combined
  format, and a Windows event CSV."

- [ ] **4. Unit tests passing**
  Command: `python -m unittest discover tests`
  Say: "All tests pass and the end-to-end test reports 14 of 14 planted
  incidents detected."

- [ ] **5. Demo run with the alert table**
  Command: `python main.py --demo`
  Say: "One command generates the logs, analyzes them, prints the alerts sorted
  by severity, and writes the four report files."

- [ ] **6. A Critical alert with evidence and severity reason**
  Command: `sed -n '/7. DETAILED ALERTS/,/8. RECOMMENDED/p' output/report.txt | head -40`
  Say: "Every serious alert shows the evidence lines, the reason for the
  severity level, and the actions to take."

- [ ] **7. The HTML report in a browser**
  Command: `start output/report.html`
  Say: "The HTML page is one self-contained file with a summary box, a coloured
  severity label that still carries the word, and escaped log text."

- [ ] **8. The CSV file in a spreadsheet**
  Command: `start output/alerts.csv`
  Say: "The CSV opens cleanly in Excel, one row per alert, with the recommended
  actions in the last column."

- [ ] **9. False positive check on clean logs**
  Command: `python -m unittest discover -s tests -p "test_false_positives.py" -v`
  Say: "With all planted attacks removed, the rules raise zero alerts on more
  than two thousand normal events, so normal traffic does not trip the
  thresholds."

- [ ] **10. End-to-end recall summary**
  Command: `python -m unittest discover -s tests -p "test_end_to_end.py" -v`
  Say: "This test generates the logs in a temporary folder, runs the analysis,
  and checks every answer key entry: 14 of 14 detected."

One more useful shot if you have room:

- [ ] **11. Daily mode**
  Command: `python main.py --ssh sample_logs/auth.log --web sample_logs/access.log --windows sample_logs/windows_security.csv --mode daily --date 2026-12-09 --out output_daily`
  Say: "Daily mode narrows the report to one day and adds an hourly activity
  table, which is how a SOC watches a single shift."

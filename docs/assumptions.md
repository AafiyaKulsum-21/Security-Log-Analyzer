# Assumptions

Small decisions I made where the prompt left a choice. Each one says why.

1. **`__init__.py`, not `_init_.py`.** The folder list in the prompt shows
   `analyzer/_init_.py` with one underscore on each side. Python needs
   `__init__.py` (two underscores), so I used that. Without it the package
   cannot be imported.

2. **Python version checked.** The machine has Python 3.14.4, which is newer
   than the required 3.10, so no version problem.

3. **No `_init_.py` inside `tests/`.** The tests folder uses
   `unittest discover tests`, which finds test files without a package
   marker. Adding one is not needed.

4. **Generator start date.** Without `--start`, the first log day is today minus
   7 days, and the generator writes `--days` days from there. With seed 42 and
   today 2026-12-12 the logs cover 2026-12-05 to 2026-12-11.

5. **Quiet weekends.** Normal traffic is lower on Saturday and Sunday, and the
   Windows office logons are skipped on those days, which looks realistic.

6. **Shared attack IP.** `203.0.113.45` is used for both the SSH brute force and
   the web directory scan. That is on purpose: it lets the "repeat offender"
   severity modifier show up in the demo.

7. **Extra option.** `--no-attacks` was added in Phase 1 (section 16 asks for it)
   so the false positive check has clean logs to work with.

8. **One time zone for all events.** The web log carries an offset such as
   `+0530`, the SSH log carries none, and the Windows export carries none. I
   convert the web time to UTC and then drop the time zone, and I treat the
   other two as UTC as well. All events are therefore naive UTC datetimes, so
   comparing them by time is simple and always correct.

9. **Windows event 4732** has no action label in the prompt's list, so I called
   it `group_member_added`. Event 4720 is `user_added` and 1102 is
   `audit_log_cleared`.

10. **Unknown lines are unparsed, not guessed.** A syslog line whose message is
    not one of the known patterns (a kernel line, for example) is counted as
    unparsed. The count is shown in the report so nothing is hidden.

11. **One extra Alert field.** `followed_by_success` is added to Alert. Rules R4,
    R9 and R12 set it when a login succeeded after the failures. Phase 4 uses it
    to raise the severity, and it is a fairer way than reading the description
    text for keywords.

12. **`urllib.parse` for decoding.** Rule R10 decodes the request path with
    `urllib.parse.unquote`, which is in the standard library. The prompt asks
    for decoding, and this is the normal tool for it.

13. **Base severity lives in severity.py already.** Phase 3 needs a level on
    every alert, so the base map is in place. Phase 4 adds the modifiers and
    the `explain_severity` line.

14. **R4 counts failures in the minutes before the success.** It looks only at
    failures inside `success_within_minutes` before the successful login, so a
    failure from the day before cannot make an ordinary login look like a
    compromise.

15. **R6 groups changes into one incident.** A login, a `sudo useradd`, the new
    user record and a `visudo` edit are one story, not four alerts. R6 keeps
    them in one alert when the same IP repeats inside
    `privilege_change.raise_severity_within_minutes`. A sudo line has no IP of
    its own, so the IP comes from the login just before it.

16. **R2 leaves the user field empty.** Spraying means many names, so putting
    one name there would be wrong. Worse, the alphabetically first name could
    be "admin" and wrongly count as a privileged target. The names are in the
    description and in the evidence lines instead.

17. **Alert handling lives in rules.py.** The structure in the prompt has no
    separate module for it, and adding a new file was not needed. The section
    near the end called "alert handling (section 11)" has the merge, the IDs,
    the sort and `prepare_alerts`.

18. **Web scanning volume modifier uses the error threshold.** R7 has two
    thresholds. For the three-times check I use `error_responses`, because a
    scan with 120 + error answers is clearly a heavy one.

19. **Merged alerts keep the larger event count.** Two alerts of the same type
    often see the same events from two criteria (R7 looks at error answers and
    at distinct paths). Adding the counts would double count them, so the merge
    keeps the larger number and extends the time range.

20. **`alerts.csv` is saved as UTF-8 with BOM.** Excel needs the BOM to show
    accented characters correctly. Plain UTF-8 still works for Python and for
    any text editor.

21. **Exit codes.** 0 means the run finished. 1 means no log file was given, or
    the files opened but held no events. 2 means every file that was given could
    not be read. A bad `--date` value also returns 1. The prompt fixes 0, 1 and
    2 only, so these extra cases follow the same idea: 1 is a user mistake,
    2 is a file problem.

22. **The demo uses the generator function.** `--demo` calls
    `generate_logs.generate(seed=42)`, the same code the generator script runs,
    so the demo files and the manual files are always identical.

23. **Config file shape.** Section 12 lists keys in a flat way. I grouped them
   under one section per rule, and put the user agent list and the attack
   pattern list inside small `agents` and `patterns` lists so they are easy
   to edit.

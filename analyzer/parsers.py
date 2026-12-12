"""
Turn log files into Event objects.

Each parser reads its file line by line, skips blank lines, counts lines it
cannot understand, and never crashes on a strange line.
"""

import csv
import re
from datetime import datetime
from pathlib import Path

from .models import Event
from .utils import (build_datetime, month_number, parse_simple_time,
                    parse_web_time, safe_ip)

# Dec  5 09:45:21 srv-app01 sshd[20090]: Accepted password for arjun from ...
SYSLOG_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>[\w-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)

# Failed password for arjun from 192.168.1.23 port 51234 ssh2
SSH_FAILED_PATTERN = re.compile(
    r"^Failed password for (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2$")

# Failed password for invalid user admin from 203.0.113.45 port 40001 ssh2
SSH_INVALID_USER_PATTERN = re.compile(
    r"^Failed password for invalid user (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2$")

# Accepted password for arjun from 192.168.1.23 port 57870 ssh2
SSH_ACCEPTED_PASSWORD_PATTERN = re.compile(
    r"^Accepted password for (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2$")

# Accepted publickey for meera from 10.0.0.15 port 51999 ssh2: RSA SHA256:ab12...
SSH_ACCEPTED_KEY_PATTERN = re.compile(
    r"^Accepted publickey for (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2")

# sudo[20097]:    arjun : TTY=pts/0 ; PWD=/home/arjun ; USER=root ; COMMAND=/usr/bin/apt update
SSH_SUDO_PATTERN = re.compile(
    r"^\s*(?P<user>\S+) : TTY=\S+ ; PWD=\S* ; USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$")

# useradd[5521]: new user: name=backup_svc, UID=1004, GID=1004, ...
# The "useradd[pid]: " prefix is optional, because some systems leave it out.
SSH_NEW_USER_PATTERN = re.compile(r"^(?:useradd\[\d+\]: )?new user: name=(?P<user>[^,]+),")

# pam_unix(sshd:session): session opened for user arjun by (uid=0)
SSH_SESSION_OPENED_PATTERN = re.compile(
    r"^pam_unix\(sshd:session\): session opened for user (?P<user>\S+)")

# pam_unix(sshd:session): session closed for user arjun
SSH_SESSION_CLOSED_PATTERN = re.compile(
    r"^pam_unix\(sshd:session\): session closed for user (?P<user>\S+)")

# Disconnected from 192.168.1.31 port 42582
SSH_DISCONNECTED_PATTERN = re.compile(
    r"^Disconnected from (?P<ip>\S+) port \d+")

# Connection closed by authenticating user root 203.0.113.45 port 43941 [preauth]
SSH_CONNECTION_CLOSED_PATTERN = re.compile(
    r"^Connection closed by(?: authenticating user \S+)? (?P<ip>\S+) port \d+")

# 192.168.1.23 - - [05/Dec/2026:08:11:16 +0000] "GET /about HTTP/1.1" 200 34597 "-" "curl/8.4.0"
WEB_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<agent>[^"]*)")?'
)

# EventID -> (action label, status text) for the Windows export.
WINDOWS_ACTIONS = {
    "4624": ("login_success", "success"),
    "4625": ("login_failed", "failure"),
    "4720": ("user_added", "success"),
    "4732": ("group_member_added", "success"),
    "1102": ("audit_log_cleared", "success"),
}

WINDOWS_COLUMNS = ["TimeCreated", "EventID", "Computer", "Account",
                   "SourceIP", "LogonType", "Message"]


def classify_ssh_message(message):
    """Read one sshd message. Return (action, user, ip, status, detail) or None."""
    match = SSH_INVALID_USER_PATTERN.match(message)
    if match:
        return ("invalid_user", match.group("user"), match.group("ip"), "failure",
                "invalid user " + match.group("user"))

    match = SSH_FAILED_PATTERN.match(message)
    if match:
        return ("login_failed", match.group("user"), match.group("ip"), "failure",
                "failed password for " + match.group("user"))

    # A publickey line is checked before the password line, but the password
    # pattern is exact so the order does not really matter.
    match = SSH_ACCEPTED_KEY_PATTERN.match(message)
    if match:
        return ("login_success", match.group("user"), match.group("ip"), "success",
                "public key login for " + match.group("user"))

    match = SSH_ACCEPTED_PASSWORD_PATTERN.match(message)
    if match:
        return ("login_success", match.group("user"), match.group("ip"), "success",
                "password login for " + match.group("user"))

    match = SSH_SUDO_PATTERN.match(message)
    if match:
        command = match.group("command").strip()
        return ("sudo_command", match.group("user"), "", "success", command)

    match = SSH_NEW_USER_PATTERN.match(message)
    if match:
        return ("user_added", match.group("user").strip(), "", "success",
                "new user " + match.group("user").strip())

    match = SSH_SESSION_OPENED_PATTERN.match(message)
    if match:
        return ("session_opened", match.group("user"), "", "success",
                "session opened for " + match.group("user"))

    match = SSH_SESSION_CLOSED_PATTERN.match(message)
    if match:
        return ("session_closed", match.group("user"), "", "success",
                "session closed for " + match.group("user"))

    match = SSH_DISCONNECTED_PATTERN.match(message)
    if match:
        return ("disconnected", "", match.group("ip"), "success", "connection closed")

    match = SSH_CONNECTION_CLOSED_PATTERN.match(message)
    if match:
        return ("disconnected", "", match.group("ip"), "failure", "connection closed before login")

    return None


def parse_ssh(path, default_year=None):
    """Read a Linux authentication log. Return (events, unparsed_line_count)."""
    events = []
    unparsed = 0
    year = default_year if default_year is not None else datetime.now().year
    previous_month = 0

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for number, raw in enumerate(handle, start=1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue  # a blank line is not an error

            match = SYSLOG_PATTERN.match(line)
            if not match:
                unparsed += 1
                continue

            month = month_number(match.group("month"))
            if month == 0:
                unparsed += 1
                continue
            # A December line followed by a January line means the year changed.
            if previous_month != 0 and month < previous_month:
                year += 1
            previous_month = month

            when = build_datetime(year, month, int(match.group("day")), match.group("time"))
            if when is None:
                unparsed += 1
                continue

            parsed = classify_ssh_message(match.group("message"))
            if parsed is None:
                unparsed += 1
                continue

            action, user, ip, status, detail = parsed
            events.append(Event(timestamp=when, source="ssh", source_ip=safe_ip(ip),
                                user=user, action=action, status=status,
                                detail=detail, raw_line=line, line_number=number))

    return events, unparsed


def parse_web(path):
    """Read an Apache/Nginx combined access log. Return (events, unparsed_count)."""
    events = []
    unparsed = 0

    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for number, raw in enumerate(handle, start=1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue

            match = WEB_PATTERN.match(line)
            if not match:
                unparsed += 1
                continue

            when = parse_web_time(match.group("time"))
            if when is None:
                unparsed += 1
                continue

            method = match.group("method")
            path_text = match.group("path")
            agent = (match.group("agent") or "").strip() or "unknown"
            # Keep the method and the user agent in the detail text so one line
            # of the report tells the whole story, for example:
            # GET /admin | UA: sqlmap/1.7
            detail = "%s %s | UA: %s" % (method, path_text, agent)
            events.append(Event(timestamp=when, source="web",
                                source_ip=safe_ip(match.group("ip")), user="",
                                action="http_request", status=match.group("status"),
                                detail=detail, raw_line=line, line_number=number))

    return events, unparsed


def parse_windows(path):
    """Read the Windows security CSV export. Return (events, unparsed_count)."""
    events = []
    unparsed = 0

    # utf-8-sig also accepts the byte order mark that PowerShell and Excel add.
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            return events, unparsed
        missing = [name for name in WINDOWS_COLUMNS if name not in reader.fieldnames]
        if missing:
            raise ValueError("Windows CSV is missing these columns: " + ", ".join(missing))

        # The header is line 1, so the first data row is line 2.
        for number, row in enumerate(reader, start=2):
            if not row or not (row.get("EventID") or "").strip():
                continue  # blank row, not an error

            when = parse_simple_time(row.get("TimeCreated", ""))
            event_id = (row.get("EventID") or "").strip()
            if when is None or event_id not in WINDOWS_ACTIONS:
                unparsed += 1
                continue

            action, status = WINDOWS_ACTIONS[event_id]
            message = (row.get("Message") or "").strip()
            events.append(Event(timestamp=when, source="windows",
                                source_ip=safe_ip(row.get("SourceIP", "")),
                                user=(row.get("Account") or "").strip(),
                                action=action, status=status,
                                detail="event %s: %s" % (event_id, message),
                                raw_line=",".join([row.get("TimeCreated", ""), event_id,
                                                   row.get("Computer", ""),
                                                   row.get("Account", ""),
                                                   row.get("SourceIP", ""),
                                                   row.get("LogonType", ""), message]),
                                line_number=number))

    return events, unparsed


def guess_source(path):
    """Guess the log type from the file name. Return "" when unsure."""
    name = Path(path).name.lower()
    if name.endswith(".csv") or "windows" in name:
        return "windows"
    if "access" in name or "nginx" in name or "apache" in name:
        return "web"
    if "auth" in name or "ssh" in name or "secure" in name:
        return "ssh"
    return ""


def load_all(paths, default_year=None):
    """Parse every given file, merge the events and sort them by time.

    'paths' is a dict such as {"ssh": "sample_logs/auth.log", "web": None}.
    The dict key names the type, so it wins over the guess from the file name.
    Returns (events, stats) where stats has one small dict per file that was read.
    """
    events = []
    stats = []

    for source, path in paths.items():
        if not path:
            continue

        kind = source if source in ("ssh", "web", "windows") else guess_source(path)
        if kind == "ssh":
            file_events, unparsed = parse_ssh(path, default_year)
        elif kind == "web":
            file_events, unparsed = parse_web(path)
        elif kind == "windows":
            file_events, unparsed = parse_windows(path)
        else:
            continue

        events.extend(file_events)
        stats.append({"path": str(path), "source": kind,
                      "events": len(file_events), "unparsed": unparsed})

    events.sort(key=lambda event: event.timestamp)
    return events, stats

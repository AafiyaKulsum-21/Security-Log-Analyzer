"""
Create fake security logs so the analyzer can be tested without real data.

Every address is private (192.168.1.x, 10.0.0.x) or from a documentation
range (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24), so no line points at
a real machine or a real person.
"""

import argparse
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

SSH_HOST = "srv-app01"
WIN_HOST = "WIN-DC01"

INTERNAL_IPS = ["192.168.1.23", "192.168.1.24", "192.168.1.31", "10.0.0.15", "10.0.0.22"]
USERS = ["arjun", "meera", "rahul", "kavya", "santosh", "nisha", "vikram"]

WEB_CLIENTS = [
    "192.168.1.23", "192.168.1.24", "192.168.1.31", "192.168.1.44",
    "192.168.1.57", "10.0.0.15", "10.0.0.22", "10.0.0.31",
    "203.0.113.12", "203.0.113.31", "198.51.100.7", "198.51.100.19",
    "192.0.2.41", "192.0.2.63",
]

WEB_PAGES = [
    "/", "/index.html", "/about", "/products", "/products/12",
    "/products/45", "/login", "/contact", "/search?q=laptop",
    "/static/css/site.css", "/static/js/app.js", "/static/js/vendor.js",
    "/images/logo.png", "/images/banner.jpg", "/favicon.ico",
]

BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.2 Safari/605.1.15",
    "curl/8.4.0",
]

# Common paths that scanners ask for. Most of them should not exist.
SCAN_TARGETS = [
    "/admin", "/admin/login", "/administrator", "/backup", "/backup.zip",
    "/config", "/config.php", "/config.json", "/wp-login.php", "/wp-admin",
    "/phpmyadmin", "/pma", "/.env", "/.git/config", "/db.sql", "/dump.sql",
    "/server-status", "/manager/html", "/cgi-bin/test", "/web.config",
    "/.htaccess", "/api/v1/users", "/old", "/old-site", "/test", "/shell.php",
    "/uploads/", "/uploads/shell.php", "/console", "/actuator/env",
    "/vendor/phpunit", "/xmlrpc.php", "/setup", "/install", "/login.php",
    "/user/login", "/admin.php", "/robots.txt.bak", "/sitemap.xml.bak",
    "/logs/access.log",
]


def ssh_line(when, message, pid):
    """Build one syslog style authentication line, like Ubuntu writes it."""
    stamp = "%s %2d %s" % (MONTHS[when.month - 1], when.day, when.strftime("%H:%M:%S"))
    return "%s %s sshd[%d]: %s" % (stamp, SSH_HOST, pid, message)


def sudo_line(when, user, command, pid):
    """Build one sudo line. The 'why' is that sudo is the usual escalation path."""
    stamp = "%s %2d %s" % (MONTHS[when.month - 1], when.day, when.strftime("%H:%M:%S"))
    return "%s %s sudo[%d]:    %s : TTY=pts/0 ; PWD=/home/%s ; USER=root ; COMMAND=%s" % (
        stamp, SSH_HOST, pid, user, user, command)


def web_line(when, client_ip, method, path, status, size, user_agent):
    """Build one line in the Apache/Nginx combined log format."""
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return '%s - - [%s] "%s %s HTTP/1.1" %d %d "-" "%s"' % (
        client_ip, stamp, method, path, status, size, user_agent)


def fake_hash(rng):
    """Make a fake SSH key fingerprint so publickey lines look real."""
    letters = "abcdef0123456789"
    return "".join(rng.choice(letters) for _ in range(24))


def add_ssh_session(lines, when, user, source_ip, rng, pid):
    """Add the accepted line plus the session open and close lines."""
    port = rng.randint(40000, 60999)
    if rng.random() < 0.6:
        message = "Accepted password for %s from %s port %d ssh2" % (user, source_ip, port)
    else:
        message = "Accepted publickey for %s from %s port %d ssh2: RSA SHA256:%s" % (
            user, source_ip, port, fake_hash(rng))
    lines.append((when, ssh_line(when, message, pid)))

    opened = when + timedelta(seconds=1)
    lines.append((opened, ssh_line(
        opened, "pam_unix(sshd:session): session opened for user %s by (uid=0)" % user, pid)))

    closed = when + timedelta(minutes=rng.randint(5, 90))
    lines.append((closed, ssh_line(
        closed, "pam_unix(sshd:session): session closed for user %s" % user, pid)))

    if rng.random() < 0.4:
        gone = closed + timedelta(seconds=rng.randint(1, 30))
        lines.append((gone, ssh_line(
            gone, "Disconnected from %s port %d" % (source_ip, port), pid)))


def make_ssh_normal(rng, days_list):
    """Background activity: working hour logins, a few typos, some sudo use."""
    lines = []
    pid = 20000
    for day in days_list:
        weekend = day.weekday() >= 5
        logins = rng.randint(2, 4) if weekend else rng.randint(6, 9)
        for _ in range(logins):
            user = rng.choice(USERS)
            source_ip = rng.choice(INTERNAL_IPS)
            when = day.replace(hour=rng.randint(9, 18),
                               minute=rng.randint(0, 59),
                               second=rng.randint(0, 59))
            pid += rng.randint(1, 40)

            # Now and then the user mistypes the password once, then gets in.
            if rng.random() < 0.25:
                typo = when - timedelta(seconds=rng.randint(20, 90))
                lines.append((typo, ssh_line(typo, "Failed password for %s from %s port %d ssh2" % (
                    user, source_ip, rng.randint(40000, 60999)), pid)))
            add_ssh_session(lines, when, user, source_ip, rng, pid)

        # One ordinary admin command per day, for example a service restart.
        command = rng.choice(["/bin/systemctl restart nginx", "/usr/bin/apt update",
                              "/bin/systemctl status sshd"])
        when = day.replace(hour=rng.randint(10, 17), minute=rng.randint(0, 59), second=5)
        lines.append((when, sudo_line(when, rng.choice(USERS), command, pid + 7)))
    return lines


def ssh_attack_bruteforce(rng, day):
    """Incident SSH-1: many failed root logins from one IP in about 4 minutes."""
    source_ip = "203.0.113.45"
    start = day.replace(hour=14, minute=2, second=0)
    count = rng.randint(45, 55)
    lines = []
    for i in range(count):
        when = start + timedelta(seconds=int(i * 250 / count))
        lines.append((when, ssh_line(when, "Failed password for root from %s port %d ssh2" % (
            source_ip, rng.randint(40000, 60999)), 31100)))
    end = start + timedelta(seconds=250)
    lines.append((end, ssh_line(end, "Connection closed by authenticating user root %s port %d [preauth]" % (
        source_ip, rng.randint(40000, 60999)), 31100)))
    incident = {"id": "SSH-1", "event_type": "brute_force_ssh", "source_ip": source_ip,
                "start": start, "end": end,
                "note": "%d failed root logins in 4 minutes" % count}
    return lines, incident


def ssh_attack_spraying(rng, day):
    """Incident SSH-2: one IP tries 12 user names once each in about 9 minutes."""
    source_ip = "203.0.113.77"
    names = ["arjun", "meera", "rahul", "kavya", "santosh", "nisha", "vikram",
             "admin", "test", "ubuntu", "oracle", "postgres"]
    valid = set(USERS)
    start = day.replace(hour=10, minute=15, second=0)
    lines = []
    for i, name in enumerate(names):
        when = start + timedelta(seconds=i * 50)
        if name in valid:
            message = "Failed password for %s from %s port %d ssh2" % (
                name, source_ip, rng.randint(40000, 60999))
        else:
            message = "Failed password for invalid user %s from %s port %d ssh2" % (
                name, source_ip, rng.randint(40000, 60999))
        lines.append((when, ssh_line(when, message, 31200)))
    end = start + timedelta(minutes=9)
    incident = {"id": "SSH-2", "event_type": "password_spraying", "source_ip": source_ip,
                "start": start, "end": end,
                "note": "12 different user names tried from one IP"}
    return lines, incident


def ssh_attack_invalid_users(rng, day):
    """Incident SSH-3: probing for default accounts that do not exist."""
    source_ip = "198.51.100.23"
    names = ["admin", "test", "oracle", "ubuntu", "postgres", "guest", "deploy"]
    start = day.replace(hour=22, minute=40, second=12)
    lines = []
    plan = names + [names[0], names[3]]  # two names tried twice
    for i, name in enumerate(plan):
        when = start + timedelta(seconds=i * 55)
        message = "Failed password for invalid user %s from %s port %d ssh2" % (
            name, source_ip, rng.randint(40000, 60999))
        lines.append((when, ssh_line(when, message, 31300)))
    end = start + timedelta(minutes=8)
    incident = {"id": "SSH-3", "event_type": "invalid_user_probing", "source_ip": source_ip,
                "start": start, "end": end,
                "note": "%d attempts with 7 names that do not exist" % len(plan)}
    return lines, incident


def ssh_attack_compromise(rng, day):
    """Incident SSH-4: failures, then a success for the same user (bad sign)."""
    source_ip = "198.51.100.90"
    user = "rahul"
    start = day.replace(hour=9, minute=30, second=0)
    lines = []
    for i in range(20):
        when = start + timedelta(seconds=i * 9)
        lines.append((when, ssh_line(when, "Failed password for %s from %s port %d ssh2" % (
            user, source_ip, rng.randint(40000, 60999)), 31400)))
    when = start + timedelta(seconds=240)
    lines.append((when, ssh_line(when, "Accepted password for %s from %s port %d ssh2" % (
        user, source_ip, rng.randint(40000, 60999)), 31400)))
    add_ssh_session(lines, when + timedelta(seconds=2), user, source_ip, rng, 31400)
    end = when + timedelta(minutes=6)
    incident = {"id": "SSH-4", "event_type": "possible_account_compromise", "source_ip": source_ip,
                "start": start, "end": end,
                "note": "20 failures, then a successful login for user rahul"}
    return lines, incident


def ssh_attack_off_hours(rng, day):
    """Incident SSH-5: a normal user logs in at 03:00 from a brand new IP."""
    source_ip = "192.0.2.55"
    user = "kavya"
    when = day.replace(hour=3, minute=4, second=12)
    lines = []
    add_ssh_session(lines, when, user, source_ip, rng, 31500)
    incident = {"id": "SSH-5", "event_type": "off_hours_login", "source_ip": source_ip,
                "start": when, "end": when + timedelta(minutes=40),
                "note": "login at 03:04 from an IP the user never used"}
    return lines, incident


def ssh_attack_privilege(rng, day):
    """Incident SSH-6: a login, then a new account and a sudoers edit via sudo."""
    source_ip = "192.168.1.23"
    user = "santosh"
    start = day.replace(hour=11, minute=18, second=40)
    lines = []
    add_ssh_session(lines, start, user, source_ip, rng, 31600)

    when = start + timedelta(minutes=2)
    lines.append((when, sudo_line(when, user, "/usr/sbin/useradd backup_svc", 31601)))
    when = when + timedelta(seconds=20)
    lines.append((when, ssh_line(
        when, "useradd[5521]: new user: name=backup_svc, UID=1004, GID=1004, "
              "home=/home/backup_svc, shell=/bin/bash", 31601)))

    when = start + timedelta(minutes=5)
    lines.append((when, sudo_line(when, user, "/usr/sbin/visudo", 31602)))
    incident = {"id": "SSH-6", "event_type": "privilege_change", "source_ip": source_ip,
                "start": when, "end": when,
                "note": "new account backup_svc added and sudoers edited after a login"}
    return lines, incident


def make_web_normal(rng, days_list):
    """Background web traffic: a few hundred hits per day from real looking clients."""
    lines = []
    for day in days_list:
        hits = rng.randint(240, 320)
        for _ in range(hits):
            when = day.replace(hour=rng.randint(8, 20),
                               minute=rng.randint(0, 59),
                               second=rng.randint(0, 59))
            client_ip = rng.choice(WEB_CLIENTS)
            path = rng.choice(WEB_PAGES)
            method = "GET"
            if path == "/login" and rng.random() < 0.2:
                method = "POST"
            status = 200
            roll = rng.random()
            if path.startswith(("/static", "/images")):
                status = 304 if roll < 0.3 else 200
            elif roll > 0.97:
                status = 404
            elif roll > 0.93:
                status = 301
            lines.append((when, web_line(when, client_ip, method, path, status,
                                         rng.randint(120, 45000), rng.choice(BROWSERS))))
    return lines


def web_attack_directory_scan(rng, day):
    """Incident WEB-1: 160 different paths in under 2 minutes, mostly 404."""
    source_ip = "203.0.113.45"
    start = day.replace(hour=14, minute=20, second=5)
    paths = SCAN_TARGETS + ["/backup/db_%03d.sql" % n for n in range(1, 121)]
    lines = []
    for i, path in enumerate(paths):
        when = start + timedelta(seconds=int(i * 110 / len(paths)))
        status = 403 if i % 17 == 0 else 404
        lines.append((when, web_line(when, source_ip, "GET", path, status,
                                     rng.randint(150, 900), "Mozilla/5.0 (compatible; Nmap Scripting Engine)")))
    end = start + timedelta(seconds=115)
    incident = {"id": "WEB-1", "event_type": "web_scanning", "source_ip": source_ip,
                "start": start, "end": end,
                "note": "%d different paths in 2 minutes" % len(paths)}
    return lines, incident


def web_attack_scanner(rng, day):
    """Incident WEB-2: sqlmap user agent used for a short burst."""
    source_ip = "198.51.100.66"
    start = day.replace(hour=16, minute=10, second=0)
    lines = []
    for i in range(9):
        when = start + timedelta(seconds=i * 25)
        path = "/product?id=%d" % (i + 1)
        lines.append((when, web_line(when, source_ip, "GET", path, 200,
                                     rng.randint(800, 4000), "sqlmap/1.7.2#stable (https://sqlmap.org)")))
    end = start + timedelta(minutes=4)
    incident = {"id": "WEB-2", "event_type": "suspicious_user_agent", "source_ip": source_ip,
                "start": start, "end": end, "note": "9 requests with the sqlmap user agent"}
    return lines, incident


def web_attack_login_bruteforce(rng, day):
    """Incident WEB-3: 32 failed POST logins, then one success."""
    source_ip = "192.0.2.14"
    start = day.replace(hour=13, minute=40, second=0)
    lines = []
    for i in range(32):
        when = start + timedelta(seconds=i * 5)
        status = 401 if i % 4 else 403
        lines.append((when, web_line(when, source_ip, "POST", "/login", status,
                                     rng.randint(400, 900), "python-requests/2.31.0")))
    when = start + timedelta(seconds=175)
    lines.append((when, web_line(when, source_ip, "POST", "/login", 200,
                                 1450, "python-requests/2.31.0")))
    end = when
    incident = {"id": "WEB-3", "event_type": "web_login_bruteforce", "source_ip": source_ip,
                "start": start, "end": end, "note": "32 failed logins, then one 200"}
    return lines, incident


def web_attack_injection(rng, day):
    """Incident WEB-4: traversal and injection strings in the request paths."""
    source_ip = "198.51.100.88"
    start = day.replace(hour=15, minute=55, second=0)
    paths = [
        "/../../../../etc/passwd",
        "/download?file=../../windows/win.ini",
        "/product?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
        "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "/search?q=cmd.exe",
        "/admin/exec?cmd=cmd.exe%20/c%20dir",
    ]
    lines = []
    for i, path in enumerate(paths):
        when = start + timedelta(seconds=i * 20)
        status = 200 if i % 2 else 400
        lines.append((when, web_line(when, source_ip, "GET", path, status,
                                     rng.randint(300, 2600), "Mozilla/5.0 (compatible; Nikto/2.5.0)")))
    end = start + timedelta(minutes=2)
    incident = {"id": "WEB-4", "event_type": "web_attack_pattern", "source_ip": source_ip,
                "start": start, "end": end, "note": "6 traversal and injection paths"}
    return lines, incident


def web_attack_error_spike(rng, day):
    """Incident WEB-5: many 500 errors from one IP in a few minutes."""
    source_ip = "203.0.113.99"
    start = day.replace(hour=17, minute=30, second=0)
    lines = []
    for i in range(25):
        when = start + timedelta(seconds=i * 9)
        lines.append((when, web_line(when, source_ip, "POST", "/checkout", 500,
                                     rng.randint(200, 500), "python-requests/2.31.0")))
    end = start + timedelta(seconds=220)
    incident = {"id": "WEB-5", "event_type": "server_error_spike", "source_ip": source_ip,
                "start": start, "end": end, "note": "25 server errors in 4 minutes"}
    return lines, incident


def windows_row(when, event_id, account, source_ip, logon_type, message):
    """Build one CSV row for the Windows security event export."""
    return [when.strftime("%Y-%m-%d %H:%M:%S"), event_id, WIN_HOST, account,
            source_ip, logon_type, message]


def make_windows_normal(rng, days_list):
    """Background Windows logons by office accounts, types 2 and 3."""
    rows = []
    for day in days_list:
        if day.weekday() >= 5:
            continue
        for _ in range(rng.randint(6, 9)):
            account = rng.choice(USERS + ["svc_backup"])
            source_ip = rng.choice(INTERNAL_IPS)
            logon_type = rng.choice(["2", "2", "3", "3", "3"])
            when = day.replace(hour=rng.randint(9, 18),
                               minute=rng.randint(0, 59),
                               second=rng.randint(0, 59))
            rows.append(windows_row(when, 4624, account, source_ip, logon_type,
                                    "An account was successfully logged on."))
            if rng.random() < 0.3:
                bad = when + timedelta(seconds=rng.randint(5, 40))
                rows.append(windows_row(bad, 4625, account, source_ip, logon_type,
                                        "An account failed to log on. Bad password."))
    return rows


def windows_attack_failed_burst(rng, day):
    """Incident WIN-1: 14 failed logons from one IP, then a success."""
    source_ip = "192.0.2.201"
    account = "Administrator"
    start = day.replace(hour=11, minute=5, second=0)
    rows = []
    for i in range(14):
        when = start + timedelta(seconds=i * 14)
        rows.append(windows_row(when, 4625, account, source_ip, "3",
                                "An account failed to log on. Unknown user name or bad password."))
    when = start + timedelta(seconds=230)
    rows.append(windows_row(when, 4624, account, source_ip, "3",
                            "An account was successfully logged on."))
    incident = {"id": "WIN-1", "event_type": "brute_force_windows", "source_ip": source_ip,
                "start": start, "end": when, "note": "14 failed logons for Administrator, then a success"}
    return rows, incident


def windows_attack_new_admin(rng, day):
    """Incident WIN-2: a new account, then it is put into a local admin group."""
    source_ip = "10.0.0.22"
    start = day.replace(hour=10, minute=5, second=0)
    rows = [
        windows_row(start, 4720, "backup_svc", source_ip, "2", "A user account was created."),
        windows_row(start + timedelta(minutes=2), 4732, "backup_svc", source_ip, "2",
                    "A member was added to a security-enabled local group. Group: Administrators."),
    ]
    incident = {"id": "WIN-2", "event_type": "privilege_change", "source_ip": source_ip,
                "start": start, "end": start + timedelta(minutes=2),
                "note": "4720 account created, then 4732 added to Administrators"}
    return rows, incident


def windows_attack_audit_cleared(rng, day):
    """Incident WIN-3: the security log was cleared, a classic hiding move."""
    when = day.replace(hour=2, minute=15, second=30)
    rows = [windows_row(when, 1102, "Administrator", "10.0.0.5", "2",
                        "The audit log was cleared.")]
    incident = {"id": "WIN-3", "event_type": "audit_log_cleared", "source_ip": "10.0.0.5",
                "start": when, "end": when, "note": "security audit log cleared at 02:15"}
    return rows, incident


def write_text_lines(path, lines):
    """Write '(time, line)' pairs in time order with plain newlines."""
    lines.sort(key=lambda item: item[0])
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for _, text in lines:
            handle.write(text + "\n")
    return len(lines)


def write_windows_csv(path, rows):
    """Write the Windows rows in time order with the expected header."""
    rows.sort(key=lambda row: row[0])
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["TimeCreated", "EventID", "Computer", "Account",
                         "SourceIP", "LogonType", "Message"])
        writer.writerows(rows)
    return len(rows)


def write_answer_key(path, incidents, seed, start, days):
    """Save the answer key so the student can check what the rules should find."""
    header = [
        "# Answer key for the planted incidents",
        "# seed: %d   start: %s   days: %d" % (seed, start.strftime("%Y-%m-%d"), days),
        "# format: id | expected event type | source ip | start | end | note",
    ]
    rows = ["%s | %s | %s | %s | %s | %s" % (
        item["id"], item["event_type"], item["source_ip"],
        item["start"].strftime("%Y-%m-%d %H:%M"), item["end"].strftime("%Y-%m-%d %H:%M"),
        item["note"]) for item in incidents]
    if not rows:
        rows = ["(no attacks generated, clean logs)"]
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(header + rows) + "\n")


def print_summary(counts, incidents, files, out_folder):
    """Print the line counts and the list of planted incidents."""
    print("\nLines written")
    print("-" * 58)
    for name, count in counts:
        print("  %-30s %6d lines" % (name, count))
    print("-" * 58)
    print("\nFiles: %s" % out_folder)
    for path in files:
        print("  " + str(path))

    print("\nPlanted incidents (%d)" % len(incidents))
    print("-" * 78)
    for item in incidents:
        print("  %-7s %-26s %-15s %s" % (
            item["id"], item["event_type"], item["source_ip"],
            item["start"].strftime("%Y-%m-%d %H:%M")))
        print("          " + item["note"])
    print("-" * 78)
    print("Answer key saved to %s" % (Path(out_folder) / "answer_key.txt"))


def build_parser():
    """Command line options for the generator."""
    parser = argparse.ArgumentParser(
        prog="generate_logs.py",
        description="Create fake SSH, web, and Windows security logs for testing.")
    parser.add_argument("--seed", type=int, default=42,
                        help="Random seed. Same seed gives the same files. Default: 42.")
    parser.add_argument("--days", type=int, default=7, help="How many days to generate. Default: 7.")
    parser.add_argument("--out", default="sample_logs", help="Output folder. Default: sample_logs.")
    parser.add_argument("--start", metavar="YYYY-MM-DD",
                        help="First day of the logs. Default: seven days before today.")
    parser.add_argument("--no-attacks", action="store_true",
                        help="Write only normal traffic, to check for false positives.")
    return parser


# Each builder returns the log lines and one answer key entry.
# The third value says which file the lines belong to.
ATTACK_BUILDERS = [
    (0, ssh_attack_bruteforce, "ssh"), (1, ssh_attack_spraying, "ssh"),
    (2, ssh_attack_invalid_users, "ssh"), (3, ssh_attack_compromise, "ssh"),
    (4, ssh_attack_off_hours, "ssh"), (5, ssh_attack_privilege, "ssh"),
    (0, web_attack_directory_scan, "web"), (1, web_attack_scanner, "web"),
    (3, web_attack_login_bruteforce, "web"), (4, web_attack_injection, "web"),
    (5, web_attack_error_spike, "web"),
    (1, windows_attack_failed_burst, "windows"),
    (2, windows_attack_new_admin, "windows"),
    (5, windows_attack_audit_cleared, "windows"),
]


def build_attacks(rng, days_list):
    """Make the planted incidents.

    Returns the SSH lines, the web lines, the Windows rows and the answer key.
    A short --days range simply skips the incidents that would not fit.
    """
    ssh_items, web_items, win_items, incidents = [], [], [], []
    for offset, builder, tag in ATTACK_BUILDERS:
        if offset >= len(days_list):
            continue
        new_items, incident = builder(rng, days_list[offset])
        if tag == "ssh":
            ssh_items.extend(new_items)
        elif tag == "web":
            web_items.extend(new_items)
        else:
            win_items.extend(new_items)
        incidents.append(incident)
    return ssh_items, web_items, win_items, incidents


def generate(seed=42, days=7, out="sample_logs", start_text=None, no_attacks=False):
    """Write the three log files and the answer key, and return a small result.

    main.py --demo calls this function, so the demo and the command line
    generator always make the same files.
    """
    rng = random.Random(seed)
    if start_text:
        start = datetime.strptime(start_text, "%Y-%m-%d")
    else:
        today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        start = today - timedelta(days=7)
    days_list = [start + timedelta(days=i) for i in range(days)]

    ssh_lines = make_ssh_normal(rng, days_list)
    web_lines = make_web_normal(rng, days_list)
    win_rows = make_windows_normal(rng, days_list)

    incidents = []
    if not no_attacks:
        ssh_items, web_items, win_items, incidents = build_attacks(rng, days_list)
        ssh_lines.extend(ssh_items)
        web_lines.extend(web_items)
        win_rows.extend(win_items)

    out_folder = Path(out)
    out_folder.mkdir(parents=True, exist_ok=True)
    ssh_path = out_folder / "auth.log"
    web_path = out_folder / "access.log"
    win_path = out_folder / "windows_security.csv"

    ssh_count = write_text_lines(ssh_path, ssh_lines)
    web_count = write_text_lines(web_path, web_lines)
    win_count = write_windows_csv(win_path, win_rows)
    write_answer_key(out_folder / "answer_key.txt", incidents, seed, start, days)

    counts = [("auth.log (ssh)", ssh_count), ("access.log (web)", web_count),
              ("windows_security.csv", win_count)]
    return {"incidents": incidents, "counts": counts,
            "files": [ssh_path, web_path, win_path], "out": out_folder}


def main():
    args = build_parser().parse_args()
    result = generate(args.seed, args.days, args.out, args.start, args.no_attacks)
    print_summary(result["counts"], result["incidents"], result["files"], result["out"])
    print("\nRun the analyzer with:")
    print("  python main.py --ssh %s --web %s --windows %s"
          % (result["files"][0], result["files"][1], result["files"][2]))


if __name__ == "__main__":
    main()

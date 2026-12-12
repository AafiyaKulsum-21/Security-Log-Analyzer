"""
All detection rules.

Every rule is a plain function. It takes the list of events and the config
dict, and returns a list of Alert objects. No classes and no inheritance, so
each rule can be read on its own.

The sliding window idea: take one source IP, sort its events by time, and walk
a window of N minutes across them. If enough matching events fall inside one
window, that is a burst and it becomes one alert. After a hit the window jumps
past the burst, so one attack does not create dozens of alerts.
"""

import collections
import copy
import json
import logging
import urllib.parse
from pathlib import Path

from .models import Alert
from .severity import apply_severity, base_severity, rank
from .utils import minutes_between

# Built-in copy of the thresholds. config.json wins, this is the safety net.
DEFAULT_CONFIG = {
    "ssh_bruteforce": {"description": "R1", "failed_attempts": 10, "window_minutes": 5},
    "password_spraying": {"description": "R2", "distinct_users": 8, "window_minutes": 15},
    "invalid_user_probing": {"description": "R3", "attempts": 6, "window_minutes": 10},
    "compromise": {"description": "R4", "failures_before_success": 5, "success_within_minutes": 10},
    "off_hours": {"description": "R5", "work_start_hour": 7, "work_end_hour": 21},
    "privilege_change": {"description": "R6", "raise_severity_within_minutes": 30},
    "web_scanning": {"description": "R7", "error_responses": 40,
                     "distinct_paths": 60, "window_minutes": 3},
    "suspicious_user_agents": {"description": "R8",
                               "agents": ["sqlmap", "nikto", "nmap", "masscan", "dirbuster",
                                          "gobuster", "hydra", "acunetix", "wpscan"]},
    "web_login_bruteforce": {"description": "R9", "attempts": 15, "window_minutes": 5,
                             "login_paths": ["/login", "/wp-login.php", "/admin/login"]},
    "attack_patterns": {"description": "R10",
                        "patterns": ["../", "..\\", "etc/passwd", "union select", "<script",
                                     "cmd.exe", "/etc/shadow", "select * from", "or 1=1",
                                     "php://input"]},
    "server_error_spike": {"description": "R11", "errors": 20, "window_minutes": 5},
    "windows_bruteforce": {"description": "R12", "failed_logons": 10, "window_minutes": 5},
    "report": {"description": "report settings", "top_n_ips": 10, "max_evidence_lines": 5},
    "trusted_ips": {"description": "ignored by the rules", "ips": []},
}

# Commands and events that change who can do what on a machine.
PRIVILEGE_KEYWORDS = ["useradd", "adduser", "usermod", "visudo", "sudoers",
                      "groupadd", "chpasswd", "passwd", "/etc/shadow"]


def load_config(path):
    """Read config.json and fill missing parts from the built-in defaults.

    A missing file or a missing key must never stop the tool, so we warn and
    carry on with the default value.
    """
    config = copy.deepcopy(DEFAULT_CONFIG)
    config_path = Path(path)

    if not config_path.exists():
        logging.warning("Config file %s was not found. Using built-in defaults.", path)
        return config

    try:
        with open(config_path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except (OSError, ValueError) as error:
        logging.warning("Config file %s could not be read (%s). Using defaults.", path, error)
        return config

    for section, values in loaded.items():
        if section in config and isinstance(values, dict) and isinstance(config[section], dict):
            for key, value in values.items():
                config[section][key] = value
        else:
            config[section] = values
            logging.warning("Config section '%s' is not known. It was added anyway.", section)

    for section, values in DEFAULT_CONFIG.items():
        if section not in loaded:
            logging.warning("Config section '%s' is missing. Using defaults.", section)
        elif isinstance(values, dict):
            for key in values:
                if key not in loaded[section]:
                    logging.warning("Config key '%s.%s' is missing. Using the default value.",
                                    section, key)
    return config


# ---------------------------------------------------------------- helpers


def usable_events(events, config):
    """Drop events from the trusted IPs, which the rules must ignore."""
    trusted = config.get("trusted_ips", {}).get("ips", [])
    if not trusted:
        return list(events)
    return [event for event in events if event.source_ip not in trusted]


def group_by_ip(events):
    """Group events by source IP, each group sorted by time."""
    groups = collections.defaultdict(list)
    for event in events:
        if event.source_ip:
            groups[event.source_ip].append(event)
    for items in groups.values():
        items.sort(key=lambda item: item.timestamp)
    return groups


def find_windows(events, window_minutes, minimum, key_function=None):
    """Return the bursts that reach the minimum inside one window.

    key_function is for rules that count distinct values (user names, paths).
    With key_function=None the rule counts the events themselves.
    """
    bursts = []
    index = 0
    total = len(events)
    while index < total:
        start = events[index].timestamp
        end = index
        while end < total and minutes_between(start, events[end].timestamp) <= window_minutes:
            end += 1
        group = events[index:end]
        measured = len(group) if key_function is None else len({key_function(item) for item in group})
        if measured >= minimum:
            bursts.append(group)
            index = end  # skip the whole burst, so it is reported once
        else:
            index += 1
    return bursts


def pick_evidence(lines, limit):
    """Keep at most a few lines: the first two, the last two, and one in the middle."""
    if len(lines) <= limit:
        return list(lines)
    chosen = lines[:2] + [lines[len(lines) // 2]] + lines[-2:]
    return chosen[:limit]


def make_alert(config, event_type, rule_name, source_ip, user, burst,
               description, followed_by_success=False):
    """Build one Alert from a burst of events."""
    return Alert(
        alert_id="",
        timestamp=burst[0].timestamp,
        source_ip=source_ip,
        user=user,
        event_type=event_type,
        severity=base_severity(event_type),
        rule_name=rule_name,
        description=description,
        evidence=pick_evidence([event.raw_line for event in burst],
                               config["report"]["max_evidence_lines"]),
        event_count=len(burst),
        first_seen=burst[0].timestamp,
        last_seen=burst[-1].timestamp,
        followed_by_success=followed_by_success,
    )


def request_method(event):
    """The HTTP method stored in the detail text, such as GET."""
    parts = event.detail.split(" ")
    return parts[0] if parts else ""


def request_path(event):
    """The path stored in the detail text, for example /admin."""
    head = event.detail.split("| UA:")[0].strip()
    parts = head.split(" ")
    return parts[1] if len(parts) > 1 else ""


def request_user_agent(event):
    """The user agent stored in the detail text."""
    if "| UA: " in event.detail:
        return event.detail.split("| UA: ", 1)[1]
    return ""


def most_common_user(events):
    """The user name that appears most often in a burst, or ""."""
    names = [event.user for event in events if event.user]
    if not names:
        return ""
    return collections.Counter(names).most_common(1)[0][0]


def ip_from_recent_login(events, user, before):
    """Find the IP the user logged in from just before a sudo command.

    A sudo line has no IP of its own, so we borrow the address from the login
    that came before it. That keeps the report useful.
    """
    logins = [event for event in events
              if event.source == "ssh" and event.action == "login_success"
              and event.user == user and event.timestamp <= before and event.source_ip]
    if not logins:
        return ""
    logins.sort(key=lambda item: item.timestamp)
    return logins[-1].source_ip


def overlaps(alert, ip, burst):
    """True when an earlier alert already covers this IP at this time."""
    if alert.source_ip != ip:
        return False
    return alert.first_seen <= burst[-1].timestamp and burst[0].timestamp <= alert.last_seen


# ---------------------------------------------------------------- R1 to R6


def rule_ssh_bruteforce(events, config):
    """R1: one IP fails SSH login many times inside a short window."""
    settings = config["ssh_bruteforce"]
    failures = [event for event in usable_events(events, config)
                if event.source == "ssh" and event.action in ("login_failed", "invalid_user")]
    alerts = []
    for ip, ip_events in group_by_ip(failures).items():
        for burst in find_windows(ip_events, settings["window_minutes"],
                                  settings["failed_attempts"]):
            alerts.append(make_alert(
                config, "brute_force_ssh", "R1 ssh brute force", ip,
                most_common_user(burst), burst,
                "%d failed SSH logins from %s in under %d minutes (threshold %d)."
                % (len(burst), ip, settings["window_minutes"], settings["failed_attempts"])))
    return alerts


def rule_password_spraying(events, config):
    """R2: one IP tries many different user names, few attempts each."""
    settings = config["password_spraying"]
    failures = [event for event in usable_events(events, config)
                if event.source == "ssh" and event.action in ("login_failed", "invalid_user")]
    alerts = []
    for ip, ip_events in group_by_ip(failures).items():
        for burst in find_windows(ip_events, settings["window_minutes"],
                                  settings["distinct_users"], key_function=lambda e: e.user):
            names = sorted({event.user for event in burst if event.user})
            # No single user here: the point of spraying is many names. The
            # names go into the description instead.
            alerts.append(make_alert(
                config, "password_spraying", "R2 password spraying", ip, "",
                burst,
                "%d different user names tried from %s in under %d minutes (threshold %d): %s"
                % (len(names), ip, settings["window_minutes"], settings["distinct_users"],
                   ", ".join(names))))
    return alerts


def rule_invalid_user_probing(events, config):
    """R3: one IP asks for user names that do not exist.

    Suppression: R1 and R2 already describe a burst from the same IP, so an R3
    alert for the same minutes would be a third alert for one event. We compare
    with the alerts R1 and R2 already produced and skip an overlapping burst.
    """
    settings = config["invalid_user_probing"]
    earlier_alerts = rule_ssh_bruteforce(events, config) + rule_password_spraying(events, config)
    invalid = [event for event in usable_events(events, config)
               if event.source == "ssh" and event.action == "invalid_user"]
    alerts = []
    for ip, ip_events in group_by_ip(invalid).items():
        for burst in find_windows(ip_events, settings["window_minutes"], settings["attempts"]):
            if any(overlaps(alert, ip, burst) for alert in earlier_alerts):
                continue  # already covered by R1 or R2
            alerts.append(make_alert(
                config, "invalid_user_probing", "R3 invalid user probing", ip,
                most_common_user(burst), burst,
                "%d SSH logins for user names that do not exist from %s "
                "(threshold %d in %d minutes)."
                % (len(burst), ip, settings["attempts"], settings["window_minutes"])))
    return alerts


def rule_possible_compromise(events, config):
    """R4: many failures from one IP, then a successful login."""
    settings = config["compromise"]
    ssh_events = [event for event in usable_events(events, config) if event.source == "ssh"]
    alerts = []
    handled = set()

    for ip, ip_events in group_by_ip(ssh_events).items():
        failures = [event for event in ip_events
                    if event.action in ("login_failed", "invalid_user")]
        successes = [event for event in ip_events if event.action == "login_success"]
        for success in successes:
            # Only look at failures from the recent past, so a failure from two
            # days ago cannot make an ordinary login look like a compromise.
            recent = [event for event in failures
                      if 0 <= minutes_between(event.timestamp, success.timestamp)
                      <= settings["success_within_minutes"]]
            if len(recent) < settings["failures_before_success"]:
                continue
            last_failure = recent[-1]
            if minutes_between(last_failure.timestamp, success.timestamp) > \
                    settings["success_within_minutes"]:
                continue
            if (ip, success.user) in handled:
                continue
            handled.add((ip, success.user))
            burst = recent + [success]
            alerts.append(make_alert(
                config, "possible_account_compromise", "R4 login after failures", ip,
                success.user, burst,
                "%d failed logins from %s, then a successful login for %s at %s."
                % (len(recent), ip, success.user, success.timestamp.strftime("%H:%M")),
                followed_by_success=True))
    return alerts


def rule_off_hours_login(events, config):
    """R5: a successful login outside working hours from a new IP."""
    settings = config["off_hours"]
    start_hour = settings["work_start_hour"]
    end_hour = settings["work_end_hour"]
    logins = [event for event in usable_events(events, config)
              if event.source == "ssh" and event.action == "login_success"]
    alerts = []

    for login in logins:
        hour = login.timestamp.hour
        if start_hour <= hour < end_hour:
            continue  # inside working hours, nothing to report
        # Skip when the user already used this IP earlier, to avoid false alarms.
        used_before = any(
            other.user == login.user and other.source_ip == login.source_ip
            and other.timestamp < login.timestamp for other in logins)
        if used_before:
            continue
        alerts.append(make_alert(
            config, "off_hours_login", "R5 off hours login", login.source_ip, login.user,
            [login],
            "Successful login for %s at %s from %s, outside working hours %02d:00-%02d:00, "
            "from an IP never used before."
            % (login.user, login.timestamp.strftime("%Y-%m-%d %H:%M"), login.source_ip,
               start_hour, end_hour)))
    return alerts


def looks_privileged(command_text):
    """True when a sudo command touches accounts, groups, or the sudoers file."""
    lowered = command_text.lower()
    return any(word in lowered for word in PRIVILEGE_KEYWORDS)


def rule_privilege_change(events, config):
    """R6: account created, admin group change, sudoers edit, or log cleared."""
    window = config["privilege_change"]["raise_severity_within_minutes"]
    candidates = []
    for event in usable_events(events, config):
        if event.source == "ssh" and event.action == "sudo_command":
            if looks_privileged(event.detail):
                candidates.append(event)
        elif event.source == "ssh" and event.action == "user_added":
            candidates.append(event)
        elif event.source == "windows" and event.action in ("user_added", "group_member_added"):
            candidates.append(event)

    # Group the changes per IP: a login, a new account and a sudoers edit are
    # one incident, not three. The window comes from the config file.
    groups = []
    last_ip = ""
    last_time = None
    for event in sorted(candidates, key=lambda item: item.timestamp):
        ip = event.source_ip or ip_from_recent_login(events, event.user, event.timestamp)
        if not ip and last_time and minutes_between(last_time, event.timestamp) <= window:
            # A new account is created from the admin session just before it.
            ip = last_ip
        if ip:
            last_ip, last_time = ip, event.timestamp
        close_in_time = (groups and groups[-1]["ip"] == ip
                         and minutes_between(groups[-1]["events"][-1].timestamp,
                                             event.timestamp) <= window)
        if close_in_time:
            groups[-1]["events"].append(event)
        else:
            groups.append({"ip": ip, "events": [event]})

    alerts = []
    for group in groups:
        burst = group["events"]
        details = "; ".join(event.detail for event in burst[:3])
        alerts.append(make_alert(
            config, "privilege_change", "R6 privilege change", group["ip"],
            most_common_user(burst), burst,
            "Privilege change involving %s: %s"
            % (most_common_user(burst) or "an account", details)))
    return alerts


# ---------------------------------------------------------------- R7 to R12


def rule_web_scanning(events, config):
    """R7: many 404/403 answers, or many different paths, from one IP."""
    settings = config["web_scanning"]
    requests = [event for event in usable_events(events, config) if event.source == "web"]
    alerts = []

    for ip, ip_events in group_by_ip(requests).items():
        errors = [event for event in ip_events if event.status in ("404", "403")]
        for burst in find_windows(errors, settings["window_minutes"],
                                  settings["error_responses"]):
            alerts.append(make_alert(
                config, "web_scanning", "R7 web scanning", ip, "", burst,
                "%d error responses (404 or 403) from %s in under %d minutes (threshold %d)."
                % (len(burst), ip, settings["window_minutes"], settings["error_responses"])))
        for burst in find_windows(ip_events, settings["window_minutes"],
                                  settings["distinct_paths"], key_function=request_path):
            alerts.append(make_alert(
                config, "web_scanning", "R7 web scanning", ip, "", burst,
                "%d different paths requested by %s in under %d minutes (threshold %d)."
                % (len({request_path(event) for event in burst}), ip,
                   settings["window_minutes"], settings["distinct_paths"])))
    return alerts


def rule_suspicious_user_agents(events, config):
    """R8: a request whose user agent is a known scanning or attack tool."""
    names = [name.lower() for name in config["suspicious_user_agents"]["agents"]]
    hits = []
    for event in usable_events(events, config):
        if event.source != "web":
            continue
        agent = request_user_agent(event).lower()
        for name in names:
            if name in agent:
                hits.append((event, name))
                break

    grouped = collections.defaultdict(list)
    for event, name in hits:
        grouped[event.source_ip].append(event)

    alerts = []
    for ip, ip_events in grouped.items():
        agents = sorted({request_user_agent(event) for event in ip_events})
        alerts.append(make_alert(
            config, "suspicious_user_agent", "R8 suspicious user agent", ip, "",
            sorted(ip_events, key=lambda item: item.timestamp),
            "%d requests from %s used a scanning or attack tool in the user agent: %s"
            % (len(ip_events), ip, "; ".join(agents[:3]))))
    return alerts


def rule_web_login_bruteforce(events, config):
    """R9: many failed POST logins from one IP, then maybe a success."""
    settings = config["web_login_bruteforce"]
    login_paths = settings["login_paths"]
    attempts = [event for event in usable_events(events, config)
                if event.source == "web" and request_method(event) == "POST"
                and request_path(event) in login_paths and event.status in ("401", "403")]
    successes = [event for event in usable_events(events, config)
                 if event.source == "web" and request_method(event) == "POST"
                 and request_path(event) in login_paths and event.status == "200"]

    alerts = []
    for ip, ip_events in group_by_ip(attempts).items():
        for burst in find_windows(ip_events, settings["window_minutes"], settings["attempts"]):
            won = any(event.timestamp >= burst[0].timestamp
                      and minutes_between(burst[-1].timestamp, event.timestamp)
                      <= settings["window_minutes"] for event in successes
                      if event.source_ip == ip)
            text = ("%d failed POST logins to %s from %s in under %d minutes (threshold %d)."
                    % (len(burst), " or ".join(login_paths), ip,
                       settings["window_minutes"], settings["attempts"]))
            if won:
                text += " A successful login followed, so treat the account as compromised."
            alerts.append(make_alert(
                config, "web_login_bruteforce", "R9 web login brute force", ip, "", burst,
                text, followed_by_success=won))
    return alerts


def rule_web_attack_patterns(events, config):
    """R10: traversal or injection text in the request path."""
    patterns = [item.lower() for item in config["attack_patterns"]["patterns"]]
    hits = collections.defaultdict(list)
    matched = collections.defaultdict(set)

    for event in usable_events(events, config):
        if event.source != "web":
            continue
        # Attackers often URL encode the characters, so we decode first.
        decoded = urllib.parse.unquote(request_path(event)).lower()
        for pattern in patterns:
            if pattern in decoded:
                hits[event.source_ip].append(event)
                matched[event.source_ip].add(pattern)
                break

    alerts = []
    for ip, ip_events in hits.items():
        ip_events.sort(key=lambda item: item.timestamp)
        alerts.append(make_alert(
            config, "web_attack_pattern", "R10 attack patterns", ip, "", ip_events,
            "%d requests from %s contained attack patterns: %s"
            % (len(ip_events), ip, ", ".join(sorted(matched[ip])))))
    return alerts


def rule_server_error_spike(events, config):
    """R11: one IP causes many HTTP 500 answers in a short window."""
    settings = config["server_error_spike"]
    errors = [event for event in usable_events(events, config)
              if event.source == "web" and event.status == "500"]
    alerts = []
    for ip, ip_events in group_by_ip(errors).items():
        for burst in find_windows(ip_events, settings["window_minutes"], settings["errors"]):
            alerts.append(make_alert(
                config, "server_error_spike", "R11 server error spike", ip, "", burst,
                "%d server errors (HTTP 500) from %s in under %d minutes. "
                "This can mean someone is breaking the application."
                % (len(burst), ip, settings["window_minutes"])))
    return alerts


def rule_windows_events(events, config):
    """R12: a burst of Windows failed logons, and any cleared audit log."""
    settings = config["windows_bruteforce"]
    windows_events = [event for event in usable_events(events, config)
                      if event.source == "windows"]
    alerts = []

    failures = [event for event in windows_events if event.action == "login_failed"]
    successes = [event for event in windows_events if event.action == "login_success"]
    for ip, ip_events in group_by_ip(failures).items():
        for burst in find_windows(ip_events, settings["window_minutes"],
                                  settings["failed_logons"]):
            won = any(event.source_ip == ip and event.timestamp >= burst[-1].timestamp
                      and minutes_between(burst[-1].timestamp, event.timestamp)
                      <= settings["window_minutes"] for event in successes)
            alerts.append(make_alert(
                config, "brute_force_windows", "R12 windows failed logons", ip,
                most_common_user(burst), burst,
                "%d failed Windows logons from %s in under %d minutes (threshold %d)."
                % (len(burst), ip, settings["window_minutes"], settings["failed_logons"]),
                followed_by_success=won))

    # Clearing the audit log hides tracks, so it is reported at once.
    for event in windows_events:
        if event.action == "audit_log_cleared":
            alerts.append(make_alert(
                config, "audit_log_cleared", "R12 audit log cleared", event.source_ip,
                event.user, [event],
                "The Windows security audit log was cleared on %s at %s. "
                "This is a common way to hide an attack."
                % (event.timestamp.strftime("%Y-%m-%d"), event.timestamp.strftime("%H:%M"))))
    return alerts


# Every rule, in the order they run. main.py loops over this list.
ALL_RULES = [
    rule_ssh_bruteforce,
    rule_password_spraying,
    rule_invalid_user_probing,
    rule_possible_compromise,
    rule_off_hours_login,
    rule_privilege_change,
    rule_web_scanning,
    rule_suspicious_user_agents,
    rule_web_login_bruteforce,
    rule_web_attack_patterns,
    rule_server_error_spike,
    rule_windows_events,
]


def run_all_rules(events, config):
    """Run every rule and return one combined list of alerts."""
    alerts = []
    for rule in ALL_RULES:
        alerts.extend(rule(events, config))
    return alerts


# ------------------------------------------------- alert handling (section 11)


def merge_duplicates(alerts):
    """Merge alerts for the same IP and type when their time windows overlap.

    One web scan can trip two halves of R7, and a burst can be seen by R1 and
    R4 together. The second alert is folded into the first one, which keeps the
    full time range and adds the event counts. Returns (alerts, merged_count).
    """
    groups = collections.defaultdict(list)
    for alert in alerts:
        groups[(alert.source_ip, alert.event_type)].append(alert)

    result = []
    merged_count = 0
    for items in groups.values():
        items.sort(key=lambda item: item.first_seen)
        current = items[0]
        for alert in items[1:]:
            if alert.first_seen <= current.last_seen:
                current.last_seen = max(current.last_seen, alert.last_seen)
                # Keep the larger count, not the sum: two alerts of the same type
                # often describe the same events with two different criteria.
                current.event_count = max(current.event_count, alert.event_count)
                current.followed_by_success = (current.followed_by_success
                                               or alert.followed_by_success)
                if alert.description not in current.description and len(current.description) < 300:
                    current.description = current.description + " " + alert.description
                merged_count += 1
            else:
                result.append(current)
                current = alert
        result.append(current)

    return result, merged_count


def assign_alert_ids(alerts):
    """Give each alert an ID like ALR-20261205-001, counting per day."""
    alerts.sort(key=lambda item: item.first_seen)
    counters = collections.defaultdict(int)
    for alert in alerts:
        day = alert.first_seen.strftime("%Y%m%d")
        counters[day] += 1
        alert.alert_id = "ALR-%s-%03d" % (day, counters[day])
    return alerts


def sort_alerts(alerts):
    """Sort by severity, highest first, and by time inside the same level."""
    alerts.sort(key=lambda item: (-rank(item.severity), item.first_seen))
    return alerts


def prepare_alerts(alerts, config):
    """Merge duplicates, rate the severity, give IDs and sort.

    Returns (alerts, merged_count) so the report can say how many alerts were
    folded together instead of losing that fact.
    """
    merged, merged_count = merge_duplicates(alerts)
    apply_severity(merged, config)
    assign_alert_ids(merged)
    sort_alerts(merged)
    return merged, merged_count

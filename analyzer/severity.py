"""
Severity levels, the base level per event type, and the modifiers.

Every alert starts at a base level. Five simple modifiers can each add one
level, and the level never passes Critical. Each alert also gets a short line
that says why, so the rating can be explained and defended.
"""

import collections

LEVELS = ["Low", "Medium", "High", "Critical"]

BASE_SEVERITY = {
    "invalid_user_probing": "Low",
    "server_error_spike": "Low",
    "web_scanning": "Medium",
    "suspicious_user_agent": "Medium",
    "off_hours_login": "Medium",
    "password_spraying": "Medium",
    "brute_force_ssh": "High",
    "brute_force_windows": "High",
    "web_login_bruteforce": "High",
    "web_attack_pattern": "High",
    "privilege_change": "High",
    "possible_account_compromise": "Critical",
    "audit_log_cleared": "Critical",
}

# Accounts that can do real damage if they are taken over.
PRIVILEGED_ACCOUNTS = ["root", "admin", "administrator", "sudo", "system", "service"]

# Where to read the threshold from, per event type. The volume modifier compares
# the alert's event count with three times this number.
VOLUME_THRESHOLDS = {
    "brute_force_ssh": ("ssh_bruteforce", "failed_attempts"),
    "password_spraying": ("password_spraying", "distinct_users"),
    "invalid_user_probing": ("invalid_user_probing", "attempts"),
    "possible_account_compromise": ("compromise", "failures_before_success"),
    "web_scanning": ("web_scanning", "error_responses"),
    "web_login_bruteforce": ("web_login_bruteforce", "attempts"),
    "server_error_spike": ("server_error_spike", "errors"),
    "brute_force_windows": ("windows_bruteforce", "failed_logons"),
}


def base_severity(event_type):
    """Return the starting level for an event type."""
    return BASE_SEVERITY.get(event_type, "Low")


def rank(severity):
    """Turn "High" into 3, so levels can be compared. Unknown levels count as Low."""
    if severity in LEVELS:
        return LEVELS.index(severity) + 1
    return 1


def higher_level(severity):
    """Return the next level up, but never above Critical."""
    index = min(rank(severity), len(LEVELS) - 1)
    return LEVELS[index]


def threshold_for(event_type, config):
    """The threshold value that belongs to an event type, or 0 if it has none."""
    keys = VOLUME_THRESHOLDS.get(event_type)
    if not keys:
        return 0
    section, key = keys
    return config.get(section, {}).get(key, 0)


def is_privileged_account(user):
    """True for root, Administrator and other powerful accounts."""
    if not user:
        return False
    return user.strip().lower() in PRIVILEGED_ACCOUNTS


def outside_working_hours(when, config):
    """True when the time is before work start or after work end."""
    settings = config.get("off_hours", {})
    start = settings.get("work_start_hour", 7)
    end = settings.get("work_end_hour", 21)
    return when.hour < start or when.hour >= end


def find_repeat_offenders(alerts):
    """IPs that caused alerts from two or more different rules."""
    rules_by_ip = collections.defaultdict(set)
    for alert in alerts:
        if alert.source_ip:
            rules_by_ip[alert.source_ip].add(alert.rule_name)
    return {ip for ip, names in rules_by_ip.items() if len(names) >= 2}


def modifier_reasons(alert, config, repeat_ips):
    """List the modifiers that apply to one alert, in plain words."""
    reasons = []

    threshold = threshold_for(alert.event_type, config)
    if threshold and alert.event_count >= 3 * threshold:
        reasons.append("the volume was at least three times the threshold")

    if is_privileged_account(alert.user):
        reasons.append("the targeted account was a privileged one (%s)" % alert.user)

    if alert.source_ip in repeat_ips:
        reasons.append("the same IP caused alerts from two or more different rules")

    if alert.followed_by_success:
        reasons.append("a success followed the failures")

    if outside_working_hours(alert.first_seen, config):
        reasons.append("the activity happened outside working hours")

    return reasons


def reason_text(base, final, reasons):
    """Build the one line explanation that goes into every alert and report."""
    if not reasons:
        return "base %s, no modifier applied." % base
    if rank(final) == rank(base):
        return "base %s, already at the top level. Modifiers seen: %s." % (
            base, "; ".join(reasons))
    return "base %s, raised to %s because %s." % (base, final, "; ".join(reasons))


def apply_severity(alerts, config):
    """Set the final level and the explanation on every alert, then return them."""
    repeat_ips = find_repeat_offenders(alerts)
    for alert in alerts:
        base = base_severity(alert.event_type)
        reasons = modifier_reasons(alert, config, repeat_ips)
        level = base
        for _ in reasons:
            level = higher_level(level)
        alert.severity = level
        alert.severity_reason = reason_text(base, level, reasons)
    return alerts


def explain_severity(alert):
    """Return the short explanation line for one alert."""
    if alert.severity_reason:
        return alert.severity_reason
    return "base %s, no modifier applied." % alert.severity

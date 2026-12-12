"""Small time and IP helpers, shared by the parsers and the rules."""

import ipaddress
from datetime import datetime, timezone

MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

# One example of the access log time: 05/Dec/2026:10:30:05 +0000
WEB_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

# The Windows export uses the first format; the others are accepted as a bonus.
WINDOWS_TIME_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
]


def safe_ip(text):
    """Return the address as text, or "" when the text is not a valid IP.

    The ipaddress module does the checking, so "999.1.1.1" is rejected.
    """
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return ""


def month_number(name):
    """Turn "Dec" into 12. Return 0 when the name is unknown."""
    if name in MONTH_NAMES:
        return MONTH_NAMES.index(name) + 1
    return 0


def build_datetime(year, month, day, time_text):
    """Combine a syslog date and a "HH:MM:SS" string. Return None if it is bad."""
    try:
        hour, minute, second = [int(part) for part in time_text.split(":")]
        return datetime(year, month, day, hour, minute, second)
    except (ValueError, TypeError):
        return None


def parse_web_time(text):
    """Parse an access log time and give a naive UTC datetime.

    The log carries an offset such as +0530. We convert to UTC and then drop
    the time zone, so every event in the project uses naive time. The SSH log
    has no offset, so we treat it as UTC too. This is written in
    docs/assumptions.md.
    """
    try:
        aware = datetime.strptime(text.strip(), WEB_TIME_FORMAT)
    except (ValueError, AttributeError):
        return None
    return aware.astimezone(timezone.utc).replace(tzinfo=None)


def parse_simple_time(text):
    """Parse a Windows style timestamp. Try a few formats, else return None."""
    if not text:
        return None
    for pattern in WINDOWS_TIME_FORMATS:
        try:
            return datetime.strptime(text.strip(), pattern)
        except ValueError:
            continue
    return None


def minutes_between(earlier, later):
    """Minutes between two datetimes, as a float. Used by the sliding window."""
    return (later - earlier).total_seconds() / 60.0

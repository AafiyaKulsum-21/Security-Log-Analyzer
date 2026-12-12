"""The two small data classes that the whole project passes around."""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Event:
    """One log line, turned into the same shape for all three sources."""

    timestamp: datetime
    source: str            # "ssh", "web" or "windows"
    source_ip: str = ""
    user: str = ""
    action: str = ""       # a short label such as login_failed
    status: str = ""       # an HTTP status code, or "success" / "failure"
    detail: str = ""       # short human readable text, for example the path
    raw_line: str = ""     # the original line, kept as evidence
    line_number: int = 0   # position in the file, so an alert can point at it


@dataclass
class Alert:
    """One finding produced by a detection rule."""

    alert_id: str
    timestamp: datetime
    source_ip: str
    user: str
    event_type: str
    severity: str
    rule_name: str
    description: str
    evidence: list = field(default_factory=list)
    event_count: int = 0
    first_seen: datetime = None
    last_seen: datetime = None
    recommended_action: list = field(default_factory=list)
    severity_reason: str = ""
    # True when a successful login came after the failures. The severity
    # modifiers in Phase 4 use this to raise the level by one.
    followed_by_success: bool = False

    def as_dict(self):
        """Return the alert as a plain dict, which the JSON report needs."""
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": self.source_ip,
            "user": self.user,
            "event_type": self.event_type,
            "severity": self.severity,
            "rule_name": self.rule_name,
            "description": self.description,
            "evidence": list(self.evidence),
            "event_count": self.event_count,
            "first_seen": self.first_seen.strftime("%Y-%m-%d %H:%M:%S") if self.first_seen else "",
            "last_seen": self.last_seen.strftime("%Y-%m-%d %H:%M:%S") if self.last_seen else "",
            "recommended_action": list(self.recommended_action),
            "severity_reason": self.severity_reason,
        }

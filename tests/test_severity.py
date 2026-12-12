"""Tests for severity scoring and the alert handling from section 11."""

import unittest
from datetime import datetime, timedelta

from analyzer.models import Alert
from analyzer.rules import (DEFAULT_CONFIG, assign_alert_ids, merge_duplicates,
                            pick_evidence, prepare_alerts, sort_alerts)
from analyzer.severity import (apply_severity, base_severity, explain_severity,
                               higher_level)


def make_alert(event_type="brute_force_ssh", rule_name="R1", ip="203.0.113.45",
               user="arjun", event_count=1, hour=14, followed_by_success=False):
    """Build a small alert for a test. Defaults are quiet, safe values."""
    when = datetime(2026, 12, 5, hour, 0, 0)
    return Alert(alert_id="", timestamp=when, source_ip=ip, user=user,
                 event_type=event_type, severity="", rule_name=rule_name,
                 description="test alert", event_count=event_count,
                 first_seen=when, last_seen=when + timedelta(minutes=2),
                 followed_by_success=followed_by_success)


class BaseLevelTests(unittest.TestCase):
    """One test per base level."""

    def test_low_base(self):
        alert = make_alert(event_type="invalid_user_probing")
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "Low")

    def test_medium_base(self):
        alert = make_alert(event_type="web_scanning")
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "Medium")

    def test_high_base(self):
        alert = make_alert(event_type="brute_force_ssh")
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "High")

    def test_critical_base(self):
        alert = make_alert(event_type="possible_account_compromise")
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "Critical")
        self.assertEqual(base_severity("audit_log_cleared"), "Critical")
        self.assertEqual(base_severity("not_a_type"), "Low")


class ModifierTests(unittest.TestCase):

    def test_volume_modifier(self):
        # The SSH threshold is 10, so 30 events is three times the threshold.
        alert = make_alert(event_type="brute_force_ssh", event_count=30)
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "Critical")
        self.assertIn("three times", alert.severity_reason)

    def test_privileged_account_modifier(self):
        alert = make_alert(event_type="password_spraying", user="root")
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "High")
        self.assertIn("privileged", alert.severity_reason)

    def test_repeat_offender_modifier(self):
        first = make_alert(event_type="brute_force_ssh", rule_name="R1")
        second = make_alert(event_type="password_spraying", rule_name="R2")
        apply_severity([first, second], DEFAULT_CONFIG)
        self.assertEqual(first.severity, "Critical")
        self.assertIn("two or more different rules", first.severity_reason)

    def test_success_modifier(self):
        alert = make_alert(event_type="web_login_bruteforce", followed_by_success=True)
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "Critical")
        self.assertIn("a success followed the failures", alert.severity_reason)

    def test_off_hours_modifier(self):
        alert = make_alert(event_type="web_scanning", hour=3)
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "High")
        self.assertIn("outside working hours", alert.severity_reason)

    def test_level_never_exceeds_critical(self):
        alert = make_alert(event_type="possible_account_compromise", user="root",
                           event_count=100, followed_by_success=True, hour=3)
        other = make_alert(event_type="password_spraying", rule_name="R2")
        apply_severity([alert, other], DEFAULT_CONFIG)
        self.assertEqual(alert.severity, "Critical")
        self.assertEqual(higher_level("Critical"), "Critical")


class ExplanationTests(unittest.TestCase):

    def test_explain_with_modifier(self):
        alert = make_alert(event_type="web_login_bruteforce", followed_by_success=True)
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertTrue(explain_severity(alert).startswith(
            "base High, raised to Critical because a success followed the failures"))

    def test_explain_without_modifier(self):
        alert = make_alert(event_type="invalid_user_probing")
        apply_severity([alert], DEFAULT_CONFIG)
        self.assertEqual(explain_severity(alert), "base Low, no modifier applied.")


class AlertHandlingTests(unittest.TestCase):

    def test_duplicates_are_merged(self):
        first = make_alert(event_type="web_scanning", ip="203.0.113.45", event_count=45)
        second = make_alert(event_type="web_scanning", ip="203.0.113.45", event_count=5)
        second.first_seen = first.last_seen  # the windows touch
        second.last_seen = second.first_seen + timedelta(minutes=3)
        merged, merged_count = merge_duplicates([first, second])
        self.assertEqual(merged_count, 1)
        self.assertEqual(len(merged), 1)
        # The larger count wins, because both alerts may see the same events.
        self.assertEqual(merged[0].event_count, 45)
        self.assertEqual(merged[0].last_seen, second.last_seen)

    def test_different_ips_are_not_merged(self):
        first = make_alert(event_type="web_scanning", ip="203.0.113.45")
        second = make_alert(event_type="web_scanning", ip="198.51.100.66")
        merged, merged_count = merge_duplicates([first, second])
        self.assertEqual(merged_count, 0)
        self.assertEqual(len(merged), 2)

    def test_alert_ids_count_per_day(self):
        alerts = [make_alert(), make_alert(), make_alert()]
        assign_alert_ids(alerts)
        self.assertEqual(alerts[0].alert_id, "ALR-20261205-001")
        self.assertEqual(alerts[2].alert_id, "ALR-20261205-003")

    def test_sort_puts_severity_first(self):
        low = make_alert(event_type="invalid_user_probing", hour=1)
        critical = make_alert(event_type="audit_log_cleared", hour=20)
        high = make_alert(event_type="brute_force_ssh", hour=9)
        alerts = [low, high, critical]
        for alert in alerts:
            alert.severity = base_severity(alert.event_type)
        sort_alerts(alerts)
        self.assertEqual([alert.event_type for alert in alerts],
                         ["audit_log_cleared", "brute_force_ssh", "invalid_user_probing"])

    def test_prepare_alerts_returns_merged_count(self):
        alerts = [make_alert(event_type="web_scanning"), make_alert(event_type="web_scanning")]
        prepared, merged_count = prepare_alerts(alerts, DEFAULT_CONFIG)
        self.assertEqual(len(prepared), 1)
        self.assertEqual(merged_count, 1)
        self.assertTrue(prepared[0].alert_id.startswith("ALR-"))

    def test_evidence_keeps_at_most_five_lines(self):
        lines = ["line %d" % number for number in range(20)]
        evidence = pick_evidence(lines, 5)
        self.assertEqual(len(evidence), 5)
        self.assertEqual(evidence[0], "line 0")
        self.assertEqual(evidence[-1], "line 19")


if __name__ == "__main__":
    unittest.main()

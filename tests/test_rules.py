"""Tests for the twelve rules, using small hand built event lists."""

import unittest
from datetime import datetime, timedelta

from analyzer.models import Event
from analyzer.rules import (DEFAULT_CONFIG, load_config, rule_invalid_user_probing,
                            rule_off_hours_login, rule_password_spraying,
                            rule_possible_compromise, rule_privilege_change,
                            rule_server_error_spike, rule_ssh_bruteforce,
                            rule_suspicious_user_agents, rule_web_attack_patterns,
                            rule_web_login_bruteforce, rule_web_scanning,
                            rule_windows_events, run_all_rules)

START = datetime(2026, 12, 5, 14, 0, 0)
CONFIG = DEFAULT_CONFIG


def ssh_event(minute, action="login_failed", user="root", ip="203.0.113.45"):
    """One SSH event 'minute' minutes after START."""
    return Event(timestamp=START + timedelta(minutes=minute), source="ssh",
                 source_ip=ip, user=user, action=action,
                 status="success" if action == "login_success" else "failure",
                 detail=action, raw_line="ssh line %s %s" % (action, minute))


def web_event(minute, method="GET", path="/about", status="200",
              agent="curl/8.4.0", ip="203.0.113.45"):
    """One web request event."""
    return Event(timestamp=START + timedelta(minutes=minute), source="web",
                 source_ip=ip, action="http_request", status=status,
                 detail="%s %s | UA: %s" % (method, path, agent),
                 raw_line="web line %s %s" % (method, path))


def win_event(minute, action="login_failed", status="failure",
              user="Administrator", ip="192.0.2.201"):
    """One Windows event."""
    return Event(timestamp=START + timedelta(minutes=minute), source="windows",
                 source_ip=ip, user=user, action=action, status=status,
                 detail="event", raw_line="windows line %s" % action)


class BruteForceSshTests(unittest.TestCase):

    def test_below_threshold(self):
        events = [ssh_event(i) for i in range(9)]
        self.assertEqual(rule_ssh_bruteforce(events, CONFIG), [])

    def test_at_threshold(self):
        events = [ssh_event(i * 0.3) for i in range(10)]
        alerts = rule_ssh_bruteforce(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "brute_force_ssh")
        self.assertEqual(alerts[0].source_ip, "203.0.113.45")
        self.assertEqual(alerts[0].event_count, 10)

    def test_spread_over_a_longer_window(self):
        events = [ssh_event(i) for i in range(10)]  # one per minute, 10 minutes
        self.assertEqual(rule_ssh_bruteforce(events, CONFIG), [])


class PasswordSprayingTests(unittest.TestCase):

    def test_below_threshold(self):
        events = [ssh_event(i, user="user%d" % i) for i in range(7)]
        self.assertEqual(rule_password_spraying(events, CONFIG), [])

    def test_at_threshold(self):
        events = [ssh_event(i, user="user%d" % i) for i in range(8)]
        alerts = rule_password_spraying(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "password_spraying")
        self.assertIn("user0", alerts[0].description)

    def test_spread_over_a_longer_window(self):
        events = [ssh_event(i * 4, user="user%d" % i) for i in range(8)]
        self.assertEqual(rule_password_spraying(events, CONFIG), [])


class InvalidUserTests(unittest.TestCase):

    def test_below_threshold(self):
        events = [ssh_event(i, action="invalid_user") for i in range(5)]
        self.assertEqual(rule_invalid_user_probing(events, CONFIG), [])

    def test_at_threshold(self):
        events = [ssh_event(i, action="invalid_user") for i in range(6)]
        alerts = rule_invalid_user_probing(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "invalid_user_probing")

    def test_spread_over_a_longer_window(self):
        events = [ssh_event(i * 4, action="invalid_user") for i in range(6)]
        self.assertEqual(rule_invalid_user_probing(events, CONFIG), [])

    def test_suppressed_when_brute_force_already_covers_it(self):
        # Ten invalid user failures in five minutes also fire R1.
        events = [ssh_event(i * 0.3, action="invalid_user") for i in range(10)]
        self.assertEqual(len(rule_ssh_bruteforce(events, CONFIG)), 1)
        self.assertEqual(rule_invalid_user_probing(events, CONFIG), [])


class CompromiseTests(unittest.TestCase):

    def test_below_threshold(self):
        events = [ssh_event(i, user="rahul") for i in range(4)]
        events.append(ssh_event(5, action="login_success", user="rahul"))
        self.assertEqual(rule_possible_compromise(events, CONFIG), [])

    def test_at_threshold(self):
        events = [ssh_event(i, user="rahul") for i in range(5)]
        events.append(ssh_event(6, action="login_success", user="rahul"))
        alerts = rule_possible_compromise(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "possible_account_compromise")
        self.assertEqual(alerts[0].user, "rahul")
        self.assertTrue(alerts[0].followed_by_success)

    def test_success_too_late(self):
        events = [ssh_event(i, user="rahul") for i in range(5)]
        events.append(ssh_event(60, action="login_success", user="rahul"))
        self.assertEqual(rule_possible_compromise(events, CONFIG), [])


class OffHoursTests(unittest.TestCase):

    def test_at_threshold_outside_working_hours(self):
        night = START.replace(hour=3, minute=4)
        events = [Event(timestamp=night, source="ssh", source_ip="192.0.2.55",
                        user="kavya", action="login_success", status="success",
                        detail="login", raw_line="night login")]
        alerts = rule_off_hours_login(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "off_hours_login")

    def test_working_hours_is_quiet(self):
        events = [ssh_event(0, action="login_success", user="kavya", ip="10.0.0.15")]
        self.assertEqual(rule_off_hours_login(events, CONFIG), [])

    def test_known_ip_is_quiet(self):
        night = START.replace(hour=3, minute=4)
        events = [
            ssh_event(0, action="login_success", user="kavya", ip="10.0.0.15"),
            Event(timestamp=night + timedelta(days=1), source="ssh",
                  source_ip="10.0.0.15", user="kavya", action="login_success",
                  status="success", detail="login", raw_line="night login"),
        ]
        self.assertEqual(rule_off_hours_login(events, CONFIG), [])


class PrivilegeChangeTests(unittest.TestCase):

    def test_new_user_is_reported(self):
        events = [ssh_event(0, action="user_added", user="backup_svc")]
        events[0].detail = "new user backup_svc"
        alerts = rule_privilege_change(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "privilege_change")

    def test_sudoers_edit_is_reported(self):
        events = [ssh_event(0, action="sudo_command", user="santosh", ip="192.168.1.23")]
        events[0].detail = "/usr/sbin/visudo"
        self.assertEqual(len(rule_privilege_change(events, CONFIG)), 1)

    def test_ordinary_sudo_is_quiet(self):
        events = [ssh_event(0, action="sudo_command", user="arjun", ip="192.168.1.23")]
        events[0].detail = "/bin/systemctl restart nginx"
        self.assertEqual(rule_privilege_change(events, CONFIG), [])


class WebScanningTests(unittest.TestCase):

    def test_below_threshold(self):
        events = [web_event(i * 0.05, path="/p%d" % i, status="404") for i in range(39)]
        self.assertEqual(rule_web_scanning(events, CONFIG), [])

    def test_at_threshold(self):
        events = [web_event(i * 0.05, path="/p%d" % i, status="404") for i in range(40)]
        alerts = rule_web_scanning(events, CONFIG)
        self.assertGreaterEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "web_scanning")

    def test_spread_over_a_longer_window(self):
        events = [web_event(i * 0.4, path="/p%d" % i, status="404") for i in range(40)]
        self.assertEqual(rule_web_scanning(events, CONFIG), [])


class SuspiciousAgentTests(unittest.TestCase):

    def test_scanner_agent(self):
        events = [web_event(0, agent="sqlmap/1.7.2"), web_event(1, agent="sqlmap/1.7.2")]
        alerts = rule_suspicious_user_agents(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "suspicious_user_agent")
        self.assertEqual(alerts[0].event_count, 2)

    def test_normal_browser_is_quiet(self):
        events = [web_event(0, agent="Mozilla/5.0 Chrome/120.0")]
        self.assertEqual(rule_suspicious_user_agents(events, CONFIG), [])


class WebLoginBruteForceTests(unittest.TestCase):

    def test_below_threshold(self):
        events = [web_event(i * 0.2, method="POST", path="/login", status="401")
                  for i in range(14)]
        self.assertEqual(rule_web_login_bruteforce(events, CONFIG), [])

    def test_at_threshold(self):
        events = [web_event(i * 0.2, method="POST", path="/login", status="401")
                  for i in range(15)]
        alerts = rule_web_login_bruteforce(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "web_login_bruteforce")
        self.assertFalse(alerts[0].followed_by_success)

    def test_success_after_failures_is_flagged(self):
        events = [web_event(i * 0.2, method="POST", path="/login", status="401")
                  for i in range(15)]
        events.append(web_event(4, method="POST", path="/login", status="200"))
        alerts = rule_web_login_bruteforce(events, CONFIG)
        self.assertTrue(alerts[0].followed_by_success)

    def test_spread_over_a_longer_window(self):
        events = [web_event(i * 1.5, method="POST", path="/login", status="401")
                  for i in range(15)]
        self.assertEqual(rule_web_login_bruteforce(events, CONFIG), [])


class AttackPatternTests(unittest.TestCase):

    def test_traversal_is_reported(self):
        events = [web_event(0, path="/download?file=../../etc/passwd")]
        alerts = rule_web_attack_patterns(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "web_attack_pattern")

    def test_url_encoded_injection_is_reported(self):
        events = [web_event(0, path="/p?id=1%20UNION%20SELECT%20name%20FROM%20users")]
        self.assertEqual(len(rule_web_attack_patterns(events, CONFIG)), 1)

    def test_normal_path_is_quiet(self):
        events = [web_event(0, path="/products/45")]
        self.assertEqual(rule_web_attack_patterns(events, CONFIG), [])


class ServerErrorTests(unittest.TestCase):

    def test_below_threshold(self):
        events = [web_event(i * 0.2, status="500") for i in range(19)]
        self.assertEqual(rule_server_error_spike(events, CONFIG), [])

    def test_at_threshold(self):
        events = [web_event(i * 0.2, status="500") for i in range(20)]
        alerts = rule_server_error_spike(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "server_error_spike")

    def test_spread_over_a_longer_window(self):
        events = [web_event(i, status="500") for i in range(20)]
        self.assertEqual(rule_server_error_spike(events, CONFIG), [])


class WindowsRuleTests(unittest.TestCase):

    def test_below_threshold(self):
        events = [win_event(i * 0.2) for i in range(9)]
        self.assertEqual(rule_windows_events(events, CONFIG), [])

    def test_at_threshold(self):
        events = [win_event(i * 0.2) for i in range(10)]
        alerts = rule_windows_events(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "brute_force_windows")

    def test_spread_over_a_longer_window(self):
        events = [win_event(i, ) for i in range(10)]
        self.assertEqual(rule_windows_events(events, CONFIG), [])

    def test_audit_log_cleared(self):
        events = [win_event(0, action="audit_log_cleared", status="success", ip="10.0.0.5")]
        alerts = rule_windows_events(events, CONFIG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event_type, "audit_log_cleared")


class OtherTests(unittest.TestCase):

    def test_run_all_rules_returns_a_flat_list(self):
        events = [ssh_event(i * 0.3) for i in range(10)]
        alerts = run_all_rules(events, CONFIG)
        self.assertTrue(any(alert.event_type == "brute_force_ssh" for alert in alerts))

    def test_trusted_ips_are_ignored(self):
        config = load_config("does_not_exist.json")
        config["trusted_ips"]["ips"] = ["203.0.113.45"]
        events = [ssh_event(i * 0.3) for i in range(10)]
        self.assertEqual(rule_ssh_bruteforce(events, config), [])

    def test_missing_config_file_falls_back_to_defaults(self):
        config = load_config("does_not_exist.json")
        self.assertEqual(config["ssh_bruteforce"]["failed_attempts"], 10)


if __name__ == "__main__":
    unittest.main()

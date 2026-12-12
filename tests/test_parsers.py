"""Tests for the three log parsers, using small hand written lines."""

import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from analyzer.parsers import (guess_source, load_all, parse_ssh, parse_web,
                              parse_windows)
from analyzer.utils import safe_ip


class TempFileTest(unittest.TestCase):
    """Base class that gives each test its own temporary folder."""

    def setUp(self):
        self._folder = tempfile.TemporaryDirectory()
        self.folder = Path(self._folder.name)

    def tearDown(self):
        self._folder.cleanup()

    def write(self, name, lines):
        """Write the lines to a file in the temporary folder and return the path."""
        path = self.folder / name
        text = "\n".join(lines)
        if text:
            text += "\n"
        path.write_text(text, encoding="utf-8")
        return path


class SshParserTests(TempFileTest):

    def test_accepted_password(self):
        path = self.write("auth.log", [
            "Dec  5 09:45:21 srv-app01 sshd[20090]: Accepted password for arjun "
            "from 192.168.1.23 port 57870 ssh2",
        ])
        events, unparsed = parse_ssh(path, 2026)
        self.assertEqual(unparsed, 0)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].action, "login_success")
        self.assertEqual(events[0].user, "arjun")
        self.assertEqual(events[0].source_ip, "192.168.1.23")
        self.assertEqual(events[0].timestamp, datetime(2026, 12, 5, 9, 45, 21))
        self.assertEqual(events[0].line_number, 1)

    def test_failed_and_invalid_user(self):
        path = self.write("auth.log", [
            "Dec  5 14:02:00 srv-app01 sshd[31100]: Failed password for root "
            "from 203.0.113.45 port 43941 ssh2",
            "Dec  5 22:40:12 srv-app01 sshd[31300]: Failed password for invalid user admin "
            "from 198.51.100.23 port 40001 ssh2",
        ])
        events, unparsed = parse_ssh(path, 2026)
        self.assertEqual(unparsed, 0)
        self.assertEqual(events[0].action, "login_failed")
        self.assertEqual(events[0].status, "failure")
        self.assertEqual(events[1].action, "invalid_user")
        self.assertEqual(events[1].user, "admin")

    def test_sudo_and_new_user(self):
        path = self.write("auth.log", [
            "Dec 10 11:20:40 srv-app01 sudo[31601]:    santosh : TTY=pts/0 ; "
            "PWD=/home/santosh ; USER=root ; COMMAND=/usr/sbin/useradd backup_svc",
            "Dec 10 11:21:00 srv-app01 sshd[31601]: useradd[5521]: new user: "
            "name=backup_svc, UID=1004, GID=1004",
        ])
        events, unparsed = parse_ssh(path, 2026)
        self.assertEqual(unparsed, 0)
        self.assertEqual(events[0].action, "sudo_command")
        self.assertEqual(events[0].user, "santosh")
        self.assertIn("useradd", events[0].detail)
        self.assertEqual(events[1].action, "user_added")
        self.assertEqual(events[1].user, "backup_svc")

    def test_malformed_line_is_counted_not_crashing(self):
        path = self.write("auth.log", [
            "this line is not a syslog line at all",
            "Dec  5 09:45:21 srv-app01 sshd[20090]: something new we never saw",
            "Dec  5 09:46:29 srv-app01 sshd[20100]: Accepted password for kavya "
            "from 10.0.0.15 port 50000 ssh2",
        ])
        events, unparsed = parse_ssh(path, 2026)
        self.assertEqual(unparsed, 2)
        self.assertEqual(len(events), 1)

    def test_year_rollover(self):
        path = self.write("auth.log", [
            "Dec 31 23:50:00 srv-app01 sshd[1]: Accepted password for arjun "
            "from 192.168.1.23 port 50000 ssh2",
            "Jan  1 00:10:00 srv-app01 sshd[2]: Accepted password for arjun "
            "from 192.168.1.23 port 50001 ssh2",
        ])
        events, unparsed = parse_ssh(path, 2025)
        self.assertEqual(unparsed, 0)
        self.assertEqual(events[0].timestamp.year, 2025)
        self.assertEqual(events[1].timestamp.year, 2026)

    def test_bad_ip_becomes_empty_string(self):
        path = self.write("auth.log", [
            "Dec  5 14:02:00 srv-app01 sshd[31100]: Failed password for root "
            "from 999.1.1.1 port 43941 ssh2",
        ])
        events, _ = parse_ssh(path, 2026)
        self.assertEqual(events[0].source_ip, "")


class WebParserTests(TempFileTest):

    def test_combined_line(self):
        path = self.write("access.log", [
            '192.168.1.23 - - [05/Dec/2026:08:11:16 +0000] "GET /about HTTP/1.1" '
            '200 34597 "-" "curl/8.4.0"',
        ])
        events, unparsed = parse_web(path)
        self.assertEqual(unparsed, 0)
        self.assertEqual(events[0].source, "web")
        self.assertEqual(events[0].action, "http_request")
        self.assertEqual(events[0].status, "200")
        self.assertEqual(events[0].source_ip, "192.168.1.23")
        self.assertEqual(events[0].detail, "GET /about | UA: curl/8.4.0")
        self.assertEqual(events[0].timestamp, datetime(2026, 12, 5, 8, 11, 16))

    def test_timezone_offset_is_converted_to_utc(self):
        path = self.write("access.log", [
            '203.0.113.9 - - [05/Dec/2026:18:00:00 +0530] "GET / HTTP/1.1" '
            '200 100 "-" "curl/8.4.0"',
        ])
        events, _ = parse_web(path)
        # 18:00 in +0530 is 12:30 UTC.
        self.assertEqual(events[0].timestamp, datetime(2026, 12, 5, 12, 30, 0))
        self.assertIsNone(events[0].timestamp.tzinfo)

    def test_malformed_web_line(self):
        path = self.write("access.log", [
            "this is not an access log line",
        ])
        events, unparsed = parse_web(path)
        self.assertEqual(unparsed, 1)
        self.assertEqual(events, [])


class WindowsParserTests(TempFileTest):

    def test_event_id_mapping(self):
        path = self.write("windows_security.csv", [
            "TimeCreated,EventID,Computer,Account,SourceIP,LogonType,Message",
            "2026-12-06 09:12:33,4624,WIN-DC01,arjun,192.168.1.23,2,An account was successfully logged on.",
            "2026-12-06 09:13:02,4625,WIN-DC01,arjun,192.168.1.23,2,An account failed to log on.",
            "2026-12-06 10:05:00,4720,WIN-DC01,backup_svc,10.0.0.22,2,A user account was created.",
        ])
        events, unparsed = parse_windows(path)
        self.assertEqual(unparsed, 0)
        self.assertEqual([event.action for event in events],
                         ["login_success", "login_failed", "user_added"])
        self.assertEqual(events[0].line_number, 2)
        self.assertEqual(events[1].status, "failure")

    def test_unknown_event_id_is_unparsed(self):
        path = self.write("windows_security.csv", [
            "TimeCreated,EventID,Computer,Account,SourceIP,LogonType,Message",
            "2026-12-06 09:12:33,9999,WIN-DC01,arjun,192.168.1.23,2,Not mapped.",
        ])
        events, unparsed = parse_windows(path)
        self.assertEqual(unparsed, 1)
        self.assertEqual(events, [])


class LoadAllTests(TempFileTest):

    def test_events_are_merged_and_sorted(self):
        ssh_path = self.write("auth.log", [
            "Dec  5 12:00:00 srv-app01 sshd[1]: Accepted password for arjun "
            "from 192.168.1.23 port 50000 ssh2",
        ])
        web_path = self.write("access.log", [
            '192.168.1.24 - - [05/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" '
            '200 100 "-" "curl/8.4.0"',
        ])
        events, stats = load_all({"ssh": str(ssh_path), "web": str(web_path)}, 2026)
        self.assertEqual(len(events), 2)
        self.assertEqual([event.source for event in events], ["web", "ssh"])
        self.assertEqual(len(stats), 2)
        self.assertEqual(stats[0]["unparsed"], 0)

    def test_guess_source_from_file_name(self):
        self.assertEqual(guess_source("sample_logs/auth.log"), "ssh")
        self.assertEqual(guess_source("sample_logs/access.log"), "web")
        self.assertEqual(guess_source("C:/logs/windows_security.csv"), "windows")
        self.assertEqual(guess_source("notes.txt"), "")

    def test_safe_ip(self):
        self.assertEqual(safe_ip("192.168.1.1"), "192.168.1.1")
        self.assertEqual(safe_ip("not-an-ip"), "")
        self.assertEqual(safe_ip(""), "")


if __name__ == "__main__":
    unittest.main()

"""Edge cases: empty files, odd time zones, bad CSV, and the exit codes."""

import contextlib
import io
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

import main as cli
from analyzer.parsers import parse_ssh, parse_web, parse_windows


class TempFileTest(unittest.TestCase):
    """Base class that gives each test its own temporary folder."""

    def setUp(self):
        self._folder = tempfile.TemporaryDirectory()
        self.folder = Path(self._folder.name)

    def tearDown(self):
        self._folder.cleanup()

    def write(self, name, lines):
        path = self.folder / name
        text = "\n".join(lines)
        if text:
            text += "\n"
        path.write_text(text, encoding="utf-8")
        return path


class ParserEdgeCaseTests(TempFileTest):

    def test_empty_file_gives_no_events(self):
        path = self.write("auth.log", [])
        events, unparsed = parse_ssh(path, 2026)
        self.assertEqual(events, [])
        self.assertEqual(unparsed, 0)

    def test_blank_lines_are_skipped(self):
        path = self.write("auth.log", [
            "",
            "   ",
            "Dec  5 09:45:21 srv-app01 sshd[1]: Accepted password for arjun "
            "from 192.168.1.23 port 50000 ssh2",
        ])
        events, unparsed = parse_ssh(path, 2026)
        self.assertEqual(len(events), 1)
        self.assertEqual(unparsed, 0)

    def test_unknown_sshd_message_is_unparsed(self):
        path = self.write("auth.log", [
            "Dec  5 09:45:21 srv-app01 sshd[1]: Received disconnect from somewhere",
        ])
        events, unparsed = parse_ssh(path, 2026)
        self.assertEqual(events, [])
        self.assertEqual(unparsed, 1)

    def test_negative_time_zone(self):
        path = self.write("access.log", [
            '203.0.113.9 - - [05/Dec/2026:23:30:00 -0500] "GET / HTTP/1.1" '
            '200 100 "-" "curl/8.4.0"',
        ])
        events, _ = parse_web(path)
        # 23:30 at -0500 is 04:30 UTC on the next day.
        self.assertEqual(events[0].timestamp, datetime(2026, 12, 6, 4, 30, 0))

    def test_web_line_without_user_agent(self):
        path = self.write("access.log", [
            '203.0.113.9 - - [05/Dec/2026:10:00:00 +0000] "GET / HTTP/1.0" 200 100',
        ])
        events, unparsed = parse_web(path)
        self.assertEqual(unparsed, 0)
        self.assertIn("UA: unknown", events[0].detail)

    def test_windows_csv_with_a_bom_is_read(self):
        # PowerShell writes a byte order mark at the start of UTF-8 files.
        path = self.folder / "windows_security.csv"
        text = ("TimeCreated,EventID,Computer,Account,SourceIP,LogonType,Message\n"
                "2026-12-06 09:12:33,4624,WIN-DC01,arjun,192.168.1.23,2,logon\n")
        path.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
        events, unparsed = parse_windows(path)
        self.assertEqual(unparsed, 0)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].user, "arjun")

    def test_windows_csv_with_wrong_header_raises_value_error(self):
        path = self.write("windows_security.csv", [
            "Time,Event,Who",
            "2026-12-06 09:12:33,4624,arjun",
        ])
        with self.assertRaises(ValueError):
            parse_windows(path)


class CommandLineTests(TempFileTest):

    def run_cli(self, argv):
        """Run main() without printing to the test output."""
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli.main(argv)
        return code, buffer.getvalue()

    def test_no_files_returns_1(self):
        code, output = self.run_cli([])
        self.assertEqual(code, 1)
        self.assertIn("No log files given", output)

    def test_missing_files_return_2(self):
        code, output = self.run_cli(["--ssh", str(self.folder / "nope.log")])
        self.assertEqual(code, 2)
        self.assertIn("file not found", output)

    def test_bad_date_returns_1(self):
        log = self.write("access.log", [
            '203.0.113.9 - - [05/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" '
            '200 100 "-" "curl/8.4.0"',
        ])
        code, output = self.run_cli(["--web", str(log), "--date", "05-12-2026"])
        self.assertEqual(code, 1)
        self.assertIn("must look like", output)

    def test_one_good_file_writes_reports(self):
        log = self.write("access.log", [
            '203.0.113.9 - - [05/Dec/2026:10:00:00 +0000] "GET /../../etc/passwd HTTP/1.1" '
            '400 100 "-" "curl/8.4.0"',
        ])
        out = self.folder / "reports"
        code, _ = self.run_cli(["--web", str(log), "--out", str(out), "--no-html"])
        self.assertEqual(code, 0)
        self.assertTrue((out / "alerts.csv").exists())
        self.assertTrue((out / "report.txt").exists())
        self.assertFalse((out / "report.html").exists())


if __name__ == "__main__":
    unittest.main()

"""The clean log run must not raise alerts. This is the false positive check."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from analyzer.parsers import load_all
from analyzer.rules import load_config, prepare_alerts, run_all_rules

PROJECT = Path(__file__).resolve().parent.parent


class CleanLogTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._folder = tempfile.TemporaryDirectory()
        cls.out = Path(cls._folder.name)
        subprocess.run(
            [sys.executable, "generate_logs.py", "--seed", "42", "--no-attacks",
             "--out", str(cls.out)],
            cwd=str(PROJECT), check=True, capture_output=True, text=True)
        cls.config = load_config(str(PROJECT / "config.json"))
        cls.events, cls.stats = load_all({
            "ssh": str(cls.out / "auth.log"),
            "web": str(cls.out / "access.log"),
            "windows": str(cls.out / "windows_security.csv"),
        }, 2026)
        cls.alerts, cls.merged = prepare_alerts(run_all_rules(cls.events, cls.config),
                                                cls.config)

    @classmethod
    def tearDownClass(cls):
        cls._folder.cleanup()

    def test_no_false_positives_on_clean_logs(self):
        print("clean log run: %d events, %d alerts" % (len(self.events), len(self.alerts)))
        for alert in self.alerts:
            print("  false positive:", alert.event_type, alert.source_ip, alert.severity)
        self.assertEqual(len(self.alerts), 0)

    def test_clean_logs_are_fully_parsed(self):
        for item in self.stats:
            self.assertEqual(item["unparsed"], 0, item["path"])


if __name__ == "__main__":
    unittest.main()

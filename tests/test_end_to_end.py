"""End to end test: generate logs with seed 42, run the rules, check the answer key."""

import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from analyzer.parsers import load_all
from analyzer.rules import load_config, run_all_rules

PROJECT = Path(__file__).resolve().parent.parent


def read_answer_key(path):
    """Read the 'id | type | ip | start | end | note' lines from the answer key."""
    incidents = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) < 6:
            continue
        incidents.append({
            "id": parts[0], "event_type": parts[1], "source_ip": parts[2],
            "start": datetime.strptime(parts[3], "%Y-%m-%d %H:%M"),
            "end": datetime.strptime(parts[4], "%Y-%m-%d %H:%M"),
        })
    return incidents


def is_match(alert, incident, margin_minutes=15):
    """True when the alert has the same type and IP, and the time windows touch."""
    if alert.event_type != incident["event_type"]:
        return False
    if alert.source_ip != incident["source_ip"]:
        return False
    margin = timedelta(minutes=margin_minutes)
    return (alert.first_seen <= incident["end"] + margin
            and alert.last_seen >= incident["start"] - margin)


class EndToEndTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._folder = tempfile.TemporaryDirectory()
        cls.out = Path(cls._folder.name)
        subprocess.run(
            [sys.executable, "generate_logs.py", "--seed", "42", "--out", str(cls.out)],
            cwd=str(PROJECT), check=True, capture_output=True, text=True)
        cls.config = load_config(str(PROJECT / "config.json"))
        cls.events, cls.stats = load_all({
            "ssh": str(cls.out / "auth.log"),
            "web": str(cls.out / "access.log"),
            "windows": str(cls.out / "windows_security.csv"),
        }, 2026)
        cls.alerts = run_all_rules(cls.events, cls.config)

    @classmethod
    def tearDownClass(cls):
        cls._folder.cleanup()

    def test_every_planted_incident_is_detected(self):
        incidents = read_answer_key(self.out / "answer_key.txt")
        self.assertEqual(len(incidents), 14)
        found = 0
        for incident in incidents:
            if any(is_match(alert, incident) for alert in self.alerts):
                found += 1
            else:
                print("NOT DETECTED:", incident["id"], incident["event_type"],
                      incident["source_ip"])
        print("%d of %d planted incidents detected" % (found, len(incidents)))
        self.assertEqual(found, len(incidents), "some planted incidents were missed")

    def test_parsers_read_every_generated_line(self):
        for item in self.stats:
            self.assertEqual(item["unparsed"], 0, item["path"])


if __name__ == "__main__":
    unittest.main()

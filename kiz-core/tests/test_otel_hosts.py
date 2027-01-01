"""./kiz core otel-hosts: what ./kiz scan <target> asks kiz server about a target's Collector, from the gateway's
seen.json (when each server last sent, until when its certificate holds, which machines sent under its name)."""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[1]


class OtelHostsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.seen = Path(self.tmp.name) / "seen.json"
        self.now = time.time()

    def ask(self):
        return subprocess.run([sys.executable, "-m", "kiz_core", "otel-hosts", "--seen", str(self.seen)],
                              capture_output=True, text=True, cwd=CORE, timeout=30,
                              env={**os.environ, "PYTHONPATH": str(CORE)})

    def write(self, data):
        self.seen.write_text(json.dumps(data))

    def test_each_server_s_state_then_the_end_line(self):
        day = 86400
        self.write({
            "app01": {"lastSeen": self.now - 60, "notAfter": self.now + 5 * day, "serial": "1"},
            "app02": {"lastSeen": self.now - 3 * 3600, "notAfter": self.now + 5 * day, "serial": "2"},
            "app03": {"lastSeen": self.now - 2 * day, "notAfter": self.now - 60, "serial": "3"},
        })
        r = self.ask()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["otel\tapp01\tok", "otel\tapp02\tsilent:180", "otel\tapp03\texpired",
                                                 "otel-hosts: complete"])

    def test_a_value_within_30_minutes_is_ok_and_one_older_is_silent(self):
        self.write({"app01": {"lastSeen": self.now - 29 * 60, "notAfter": self.now + 3600},
                    "app02": {"lastSeen": self.now - 31 * 60, "notAfter": self.now + 3600}})
        lines = self.ask().stdout.splitlines()
        self.assertIn("otel\tapp01\tok", lines)
        self.assertIn("otel\tapp02\tsilent:31", lines)

    def test_two_machines_under_one_name_within_a_day_are_said(self):
        self.write({"app01": {"lastSeen": self.now, "notAfter": self.now + 3600,
                              "machines": {"0123456789abcdef": self.now - 60, "fedcba9876543210": self.now - 3600}},
                    "app02": {"lastSeen": self.now, "notAfter": self.now + 3600, "machines": {"0123456789abcdef": self.now}},
                    # the old machine stopped (reinstalled, or the copy turned off) more than a day ago: not said
                    "app03": {"lastSeen": self.now, "notAfter": self.now + 3600,
                              "machines": {"0123456789abcdef": self.now, "fedcba9876543210": self.now - 2 * 86400}}})
        lines = self.ask().stdout.splitlines()
        self.assertIn("otel-machines\tapp01\t2", lines)
        self.assertFalse([l for l in lines if l.startswith(("otel-machines\tapp02", "otel-machines\tapp03"))])

    def test_an_ended_certificate_is_said_even_when_it_sent_a_minute_ago(self):
        # the gateway refuses it now: what it sent before its end does not make it ok
        self.write({"app01": {"lastSeen": self.now - 60, "notAfter": self.now - 30}})
        self.assertIn("otel\tapp01\texpired", self.ask().stdout.splitlines())

    def test_the_ports_kiz_server_publishes_are_said_when_they_moved(self):
        r = subprocess.run([sys.executable, "-m", "kiz_core", "otel-hosts", "--seen", str(self.seen)],
                           capture_output=True, text=True, cwd=CORE, timeout=30,
                           env={**os.environ, "PYTHONPATH": str(CORE), "KIZ_CA_PORT": "19000", "KIZ_OTLP_PORT": "14318"})
        self.assertEqual(r.stdout.splitlines(), ["otel-ports\t19000\t14318", "otel-hosts: complete"])
        r = self.ask()   # the defaults: no line, the scan uses 9000 and 4318
        self.assertNotIn("otel-ports", r.stdout)

    def test_a_file_kiz_core_may_not_read_is_not_taken_for_no_servers(self):
        if os.geteuid() == 0:
            self.fail("run as a user that file permissions apply to")
        self.write({"app01": {"lastSeen": self.now, "notAfter": self.now + 60}})
        self.seen.chmod(0)
        r = self.ask()
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("otel-hosts: complete", r.stdout)

    def test_no_file_yet_means_no_server_has_sent(self):
        r = self.ask()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "otel-hosts: complete\n")

    def test_a_file_that_cannot_be_read_is_not_taken_for_no_servers(self):
        for bad in ("{", "[1, 2]", '{"app01": {"lastSeen": 1'):
            with self.subTest(bad=bad):
                self.seen.write_text(bad)
                r = self.ask()
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("otel-hosts: complete", r.stdout)
                self.assertIn(str(self.seen), r.stderr)

    def test_a_record_of_another_shape_is_skipped_not_fatal(self):
        self.write({"app01": "x", "app02": {"lastSeen": "y"}, "app03": {"lastSeen": self.now, "notAfter": self.now + 60}})
        r = self.ask()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["otel\tapp03\tok", "otel-hosts: complete"])


if __name__ == "__main__":
    unittest.main()

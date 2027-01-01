"""The alert rules vmalert runs on kiz server (compose/vmalert/rules.yml), checked by the real vmalert-tool
(VMALERT_TOOL_IMAGE) against tests/metrics_rules_test.yml: the thresholds are those of Zabbix's Linux template that
kiz alerts on today. Needs Docker: without it the test fails, never skips."""

import re
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.test_real_tools import pinned

REPO = Path(__file__).resolve().parents[2]
RULES = REPO / "compose" / "vmalert" / "rules.yml"
TESTS = Path(__file__).with_name("metrics_rules_test.yml")


class AlertRulesTest(unittest.TestCase):
    def test_the_rules_alert_as_zabbix_does_today(self):
        if not shutil.which("docker"):
            self.fail("docker is not installed: this test checked nothing")
        image = pinned("VMALERT_TOOL_IMAGE")
        r = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp",
             "-v", f"{RULES.parent}:/rules:ro", "-v", f"{TESTS}:/tests/rules_test.yml:ro",
             "-w", "/tmp", image, "unittest", "--files=/tests/rules_test.yml"],
            capture_output=True, text=True, timeout=600, check=False)
        self.assertEqual(r.returncode, 0, r.stdout[-4000:] + r.stderr[-4000:])

    def test_every_rule_is_tested(self):
        """A rule added without a case in the test file would be checked by nothing."""
        rules = set(re.findall(r"^\s*- alert: (\S+)", RULES.read_text(), re.M))
        tested = set(re.findall(r"^\s*alertname: (\S+)", TESTS.read_text(), re.M))
        self.assertTrue(rules)
        self.assertEqual(rules - tested, set())

    def test_the_tool_is_the_version_of_vmalert(self):
        """The rules are tested by the vmalert that runs them."""
        self.assertEqual(pinned("VMALERT_TOOL_IMAGE").split("@")[0].split(":")[1],
                         pinned("VMALERT_IMAGE").split("@")[0].split(":")[1])


if __name__ == "__main__":
    unittest.main()

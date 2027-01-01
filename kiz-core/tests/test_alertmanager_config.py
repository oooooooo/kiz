"""compose/alertmanager/alertmanager.yml in the real Alertmanager (ALERTMANAGER_IMAGE): what it holds back. Needs
Docker: without it the test fails, never skips."""

import json
import shutil
import subprocess
import time
import unittest
import urllib.request
import uuid
from pathlib import Path

from tests.containers import labelled
from tests.test_real_tools import pinned

REPO = Path(__file__).resolve().parents[2]
CONFIG = REPO / "compose" / "alertmanager"


def alert(name, host, severity="high", ended=False, **labels):
    a = {"labels": {"alertname": name, "host_name": host, "severity": severity, **labels},
         "annotations": {}, "startsAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60))}
    if ended:
        a["endsAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
    return a


class InhibitTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("docker"):
            raise AssertionError("docker is not installed: this test checked nothing")
        cls.name = f"kiz-am-test-{uuid.uuid4().hex[:8]}"
        cls.addClassCleanup(subprocess.run, ["docker", "rm", "-f", cls.name], capture_output=True, timeout=60)
        subprocess.run(["docker", *labelled(["run", "-d", "--name", cls.name, "-p", "127.0.0.1::9093", "-v",
                        f"{CONFIG}:/etc/alertmanager:ro", pinned("ALERTMANAGER_IMAGE"),
                        "--config.file=/etc/alertmanager/alertmanager.yml", "--storage.path=/tmp"])],
                       check=True, capture_output=True, timeout=180)
        port = subprocess.run(["docker", "port", cls.name, "9093/tcp"], check=True, capture_output=True, text=True,
                              timeout=30).stdout.strip().rsplit(":", 1)[1]
        cls.url = f"http://127.0.0.1:{port}"
        for _ in range(60):
            try:
                with urllib.request.urlopen(f"{cls.url}/-/ready", timeout=5):
                    return
            except OSError:
                time.sleep(1)
        raise AssertionError("Alertmanager did not start")

    def held_back(self, alerts):
        req = urllib.request.Request(f"{self.url}/api/v2/alerts", data=json.dumps(alerts).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=10).close()
        for _ in range(30):
            with urllib.request.urlopen(f"{self.url}/api/v2/alerts", timeout=10) as r:
                got = json.loads(r.read())
            if len(got) >= len(alerts):
                break
            time.sleep(0.5)
        time.sleep(1)   # inhibition is worked out when the alerts are read
        with urllib.request.urlopen(f"{self.url}/api/v2/alerts", timeout=10) as r:
            got = json.loads(r.read())
        return {(a["labels"]["alertname"], a["labels"]["host_name"], a["labels"].get("mountpoint", "")):
                bool(a["status"]["inhibitedBy"]) for a in got if a["status"]["state"] != "unprocessed"
                and (a.get("endsAt", "") > time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))}

    def test_while_the_gateway_is_down_the_targets_silence_is_held_back_but_not_kiz_server_s(self):
        """One part of kiz server stopped would say every target is silent: one card, the part's, says it."""
        got = self.held_back([alert("KizGatewayDown", "kiz-server"), alert("KizHostSilent", "web-09"),
                              alert("KizHostSilent", "web-10"), alert("KizHostSilent", "kiz-server"),
                              alert("KizDiskSpaceLow", "web-09", mountpoint="/")])
        self.assertTrue(got[("KizHostSilent", "web-09", "")])
        self.assertTrue(got[("KizHostSilent", "web-10", "")])
        # kiz server's own values do not come through the gateway (kiz-collector writes them directly)
        self.assertFalse(got[("KizHostSilent", "kiz-server", "")])
        self.assertFalse(got[("KizGatewayDown", "kiz-server", "")])
        self.assertFalse(got[("KizDiskSpaceLow", "web-09", "/")])   # values that came are still said

    def test_when_the_gateway_comes_back_the_targets_silence_is_said_again(self):
        """Values that still do not come after the gateway runs again are the targets' own: said, not held back.
        (Each test its own server names: Alertmanager keeps the alerts of the tests before.)"""
        self.held_back([alert("KizGatewayDown", "kiz-server"), alert("KizHostSilent", "web-30")])
        got = self.held_back([alert("KizGatewayDown", "kiz-server", ended=True), alert("KizHostSilent", "web-30")])
        self.assertFalse(got[("KizHostSilent", "web-30", "")])

    def test_the_ca_alone_stopped_holds_nothing_back(self):
        """The CA stopped: the targets still send with the certificates they hold, so their silence is theirs."""
        got = self.held_back([alert("KizCaDown", "kiz-server"), alert("KizHostSilent", "web-40")])
        self.assertFalse(got[("KizHostSilent", "web-40", "")])

    def test_the_high_disk_still_holds_back_the_warning_of_the_same_disk(self):
        got = self.held_back([alert("KizDiskSpaceLow", "web-20", "high", mountpoint="/"),
                              alert("KizDiskSpaceLow", "web-20", "warning", mountpoint="/"),
                              alert("KizDiskSpaceLow", "web-20", "warning", mountpoint="/data")])
        with urllib.request.urlopen(f"{self.url}/api/v2/alerts", timeout=10) as r:
            got = {(a["labels"]["severity"], a["labels"]["mountpoint"]): bool(a["status"]["inhibitedBy"])
                   for a in json.loads(r.read()) if a["labels"]["host_name"] == "web-20"}
        self.assertEqual(got, {("high", "/"): False, ("warning", "/"): True, ("warning", "/data"): False})


if __name__ == "__main__":
    unittest.main()

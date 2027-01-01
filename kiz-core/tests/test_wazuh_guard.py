"""The Wazuh screen behind a guard (Caddy) that only lets in requests addressed to this machine.

The screen is plain http (the SSH tunnel encrypts it). Without TLS, a web page could make the browser
reach it under the page's own name (DNS rebinding); the guard refuses any Host but localhost,
127.0.0.1 and ::1, the same rule as the kiz dashboard's.
"""
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def block(text, service):
    start = text.index(f"\n  {service}:\n")
    end = text.find("\n\n", start + 1)
    return text[start:end if end > 0 else None]


class GuardTest(unittest.TestCase):
    def test_only_the_guard_publishes_the_wazuh_port(self):
        override = (REPO / "compose" / "wazuh.override.yml").read_text()
        self.assertRegex(block(override, "wazuh.dashboard"), r"ports: !reset \[\]")
        guard = block((REPO / "compose.yaml").read_text(), "wazuh-web-guard")
        self.assertIn('- "127.0.0.1:${KIZ_WAZUH_WEB_PORT:-5492}:8080"', guard)
        for hardening in ("read_only: true", "cap_drop: [ALL]", 'user: "65534:65534"', "no-new-privileges:true",
                          "/data", "/config", "image: ${CADDY_IMAGE:-}"):
            self.assertIn(hardening, guard)
        self.assertIn("kiz-wazuh-guard", guard)                          # its own config, told apart from share

    def test_the_guard_lets_in_only_this_machines_names(self):
        caddyfile = (REPO / "compose" / "wazuh-guard" / "Caddyfile").read_text()
        [names] = re.findall(r"@local host (.+)", caddyfile)
        self.assertEqual(names.split(), ["localhost", "127.0.0.1", "::1"])   # Caddy ignores the port and case
        self.assertIn("reverse_proxy wazuh.dashboard:5601", caddyfile)
        self.assertRegex(caddyfile, r"respond .* 421")
        for off in ("admin off", "auto_https off", "persist_config off"):
            self.assertIn(off, caddyfile)

    def test_kiz_watches_the_guard(self):
        from kiz_core.zabbix import selfmon
        keys = dict(selfmon.STACK_CHECKS)
        self.assertEqual(keys["Wazuh screen guard"], 'proc.num[caddy,,,"kiz-wazuh-guard"]')
        self.assertEqual(selfmon.SERVICE_OF["Wazuh screen guard"], "wazuh-web-guard")


if __name__ == "__main__":
    unittest.main()

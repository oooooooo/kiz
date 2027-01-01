"""The screens' ports: 5490 (K-I-Z on a phone keypad) for the dashboard, 5491 Zabbix, 5492 Wazuh.

Every message that names a screen uses the port set in .env (KIZ_*_PORT), passed to the containers by
compose.yaml, so a changed port is never sent out as the default one.
"""
import os
import re
import unittest
from pathlib import Path
from unittest import mock

from kiz_core import ports
from kiz_core.dashboard import runbook
from kiz_core.findings import alert_event

REPO = Path(__file__).resolve().parents[2]
ENV = {"KIZ_DASHBOARD_PORT": "15490", "KIZ_ZABBIX_WEB_PORT": "15491", "KIZ_WAZUH_WEB_PORT": "15492"}


class PortsTest(unittest.TestCase):
    def test_the_defaults_spell_kiz(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(ports.links(), {"dashboard": "http://localhost:5490", "zabbix": "http://localhost:5491",
                                             "wazuh": "http://localhost:5492"})

    def test_env_wins_and_a_bad_value_falls_back_to_the_default(self):
        with mock.patch.dict(os.environ, ENV, clear=True):
            self.assertEqual(ports.links()["wazuh"], "http://localhost:15492")
        with mock.patch.dict(os.environ, {"KIZ_DASHBOARD_PORT": "x; rm"}, clear=True):
            self.assertEqual(ports.links()["dashboard"], "http://localhost:5490")

    def test_a_port_counts_from_1_to_65535(self):
        # the edges (./dev mutate kiz_core/ports.py, 2026-12-18: 0 < and < 65536 changed to 1 < and <= 65536 went
        # unnoticed)
        for value, want in (("0", 5490), ("1", 1), ("2", 2), ("65535", 65535), ("65536", 5490)):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"KIZ_DASHBOARD_PORT": value}):
                self.assertEqual(ports.port("dashboard"), want)

    def test_the_notification_points_at_the_dashboards_real_port(self):
        with mock.patch.dict(os.environ, ENV, clear=True):
            e = alert_event("app01", [{"level": "high", "title": "t", "asset": "app01"}])
        self.assertIn("http://localhost:15490", e.message)

    def test_the_intrusion_card_points_at_wazuhs_real_port(self):
        with mock.patch.dict(os.environ, ENV, clear=True):
            g = runbook.guidance("security", "Wazuh: high alert (level 10-11)", "KIZ Wazuh alerts", False)
        self.assertTrue(any(s["cmd"].startswith("http://localhost:15492/") for s in g["steps"]), g["steps"])   # the link

    def test_the_dashboard_footer_takes_zabbix_from_the_state(self):
        html = (REPO / "kiz-core" / "kiz_core" / "dashboard" / "static" / "index.html").read_text()
        self.assertNotRegex(html, r"localhost:\d{4}")
        self.assertIn("ui.state.links", html)

    def test_compose_passes_the_ports_to_the_containers_that_name_them(self):
        text = (REPO / "compose.yaml").read_text()
        for service in ("kiz-core", "kiz-dashboard"):
            start = text.index(f"\n  {service}:\n")
            block = text[start:text.find("\n\n", start + 1)]
            for var, default in (("KIZ_DASHBOARD_PORT", 5490), ("KIZ_ZABBIX_WEB_PORT", 5491), ("KIZ_WAZUH_WEB_PORT", 5492)):
                self.assertIn(f"{var}: ${{{var}:-{default}}}", block, service)

    def test_no_old_default_is_left_in_the_scripts(self):
        for path in [REPO / "kiz", REPO / "dev", REPO / "compose.yaml", REPO / "compose" / "wazuh.override.yml",
                     *(REPO / "scripts").glob("*.sh")]:
            text = path.read_text()
            # 127.0.0.1:8090 inside the containers stays; the screens' ports on the host do not
            for m in re.finditer(r"(localhost:|_PORT:-|_PORT )(8090|8080|8443|18090|18080|18443)\b", text):
                self.fail(f"{path.name}: {m.group(0)}")


if __name__ == "__main__":
    unittest.main()

"""The new monitoring's parts in compose.yaml, as docker compose reads them (docs/decisions.md 82. and 87.): who can
reach whom, what is published, and what each part may touch. Needs Docker Compose: without it the test fails."""

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_images_pinned import sample_versions

REPO = Path(__file__).resolve().parents[2]


def rendered(env: str = "") -> dict:
    """compose.yaml as docker compose reads it (without Wazuh's file, which ./kiz install fetches); `env`: more of
    .env."""
    if not shutil.which("docker"):
        raise AssertionError("docker is not installed: this test checked nothing")
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        text = (REPO / "compose.yaml").read_text()
        text = re.sub(r"^include:\n(?:[ #].*\n|\n)*?(?=^services:)", "", text, flags=re.M)
        (root / "compose.yaml").write_text(text)
        # Wazuh's parts stand in for the file ./kiz install fetches: kiz's own parts depend on them
        (root / "wazuh.yml").write_text("services:\n" + "".join(
            f"  {n}:\n    image: x\n" for n in ("wazuh.manager", "wazuh.indexer", "wazuh.dashboard")) +
            "volumes:\n  wazuh_logs:\n")
        (root / "versions.env").write_text(sample_versions())
        # sample values of the secrets compose.yaml requires (./kiz install makes the real ones)
        (root / ".env").write_text("ZBX_DB_PASSWORD=x\nKIZ_ZABBIX_ADMIN_PASSWORD=x\nKIZ_ZABBIX_AGENT_PSK=" + "b" * 64 +
                                   "\nKIZ_ZABBIX_SELF_PSK=" + "a" * 64 + "\nPYTHON_IMAGE=x\nDISTROLESS_IMAGE=x\n")
        with (root / ".env").open("a") as f:
            f.write("KIZ_CA_PASSWORD=sample\n" + env)
        r = subprocess.run(["docker", "compose", "-f", "compose.yaml", "-f", "wazuh.yml", "--env-file", "versions.env",
                            "--env-file", ".env", "config",
                            "--format", "json"], cwd=root, capture_output=True, text=True, timeout=120, check=False)
        if r.returncode != 0:
            raise AssertionError(r.stderr)
        return json.loads(r.stdout)


class MetricsComposeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = rendered()
        cls.s = cls.c["services"]

    def nets(self, name):
        return set(self.s[name].get("networks") or {})

    def test_the_parts_run_the_pinned_images(self):
        env = dict(l.split("=", 1) for l in sample_versions().splitlines())
        for service, key in (("victoriametrics", "VICTORIAMETRICS_IMAGE"), ("vmalert", "VMALERT_IMAGE"),
                             ("alertmanager", "ALERTMANAGER_IMAGE"), ("kiz-collector", "OTELCOL_IMAGE")):
            self.assertEqual(self.s[service]["image"], env[key], service)

    def test_only_alertmanager_and_kiz_core_share_the_alerts_network_and_the_collector_reaches_only_storage(self):
        self.assertEqual(self.nets("kiz-collector"), {"kiz-metrics-in"})
        self.assertEqual(self.nets("victoriametrics"), {"kiz-metrics-in", "kiz-metrics", "kiz-metrics-otlp"})
        self.assertEqual(self.nets("vmalert"), {"kiz-metrics"})
        self.assertEqual(self.nets("alertmanager"), {"kiz-metrics"})
        self.assertIn("kiz-metrics", self.nets("kiz-core"))
        self.assertIn("default", self.nets("kiz-core"))       # Zabbix, and everything it reached before
        for other in ("kiz-dashboard", "zabbix-server", "zabbix-web", "kiz-agent-scan"):
            self.assertNotIn("kiz-metrics", self.nets(other), other)
            self.assertNotIn("kiz-metrics-in", self.nets(other), other)

    def test_nothing_new_listens_outside_kiz_server_and_the_screen_only_on_127_0_0_1(self):
        for name in ("kiz-collector", "vmalert", "alertmanager"):
            self.assertFalse(self.s[name].get("ports"), name)
        self.assertFalse(self.s["kiz-core"].get("ports"))
        # its screen answers its whole API (writing and deleting too) with no Host check: not published until a
        # guard like the Wazuh screen's stands in front of it
        self.assertFalse(self.s["victoriametrics"].get("ports"))

    def test_the_new_networks_reach_nothing_outside(self):
        for net in ("kiz-metrics-in", "kiz-metrics", "kiz-metrics-otlp"):
            self.assertTrue(self.c["networks"][net].get("internal"), net)

    def test_the_collector_reads_the_host_read_only_and_names_it_kiz_server(self):
        c = self.s["kiz-collector"]
        host = [v for v in c["volumes"] if v["target"] == "/hostfs"]
        self.assertEqual(len(host), 1)
        self.assertEqual(host[0]["source"], "/")
        self.assertTrue(host[0].get("read_only"))
        self.assertTrue(c.get("read_only"))
        self.assertEqual(c.get("cap_drop"), ["ALL"])
        conf = (REPO / "compose" / "kiz-collector" / "collector.yaml").read_text()
        self.assertIn('"kiz-server"', conf)
        self.assertIn("http://victoriametrics:8428/opentelemetry/v1/metrics", conf)
        self.assertNotIn("resource:", conf)          # removed from the Core distribution in 0.167.0 (use transform)
        self.assertNotIn("hostmetrics:", conf)       # the deprecated alias (host_metrics)

    def test_the_collector_shares_its_user_with_no_other_part(self):
        # it sees every process of the host under /hostfs/proc: one of the same user would show it its environment
        # (secrets) and its volumes. kiz-core's image runs as 10001, as the Collector's own user does
        mine = str(self.s["kiz-collector"].get("user") or "10001").split(":")[0]
        others = {str(s.get("user") or "10001").split(":")[0] for n, s in self.s.items() if n != "kiz-collector"}
        self.assertNotIn(mine, others | {"0", "root"})

    def test_each_part_is_locked_down(self):
        for name in ("victoriametrics", "vmalert", "alertmanager", "kiz-collector"):
            p = self.s[name]
            self.assertTrue(p.get("read_only"), name)
            self.assertEqual(p.get("cap_drop"), ["ALL"], name)
            self.assertIn("no-new-privileges:true", p.get("security_opt") or [], name)
            self.assertEqual(p.get("restart"), "always", name)

    def test_alertmanager_posts_to_kiz_core_and_vmalert_keeps_its_state_in_victoriametrics(self):
        am = (REPO / "compose" / "alertmanager" / "alertmanager.yml").read_text()
        self.assertIn("url: http://kiz-core:8091/alertmanager", am)
        self.assertIn("send_resolved: true", am)
        self.assertRegex(am, r"group_by: \[alertname, host_name, mountpoint\]")
        cmd = " ".join(self.s["vmalert"]["command"])
        for flag in ("-rule=/etc/vmalert/rules.yml", "-datasource.url=http://victoriametrics:8428",
                     "-remoteWrite.url=http://victoriametrics:8428", "-remoteRead.url=http://victoriametrics:8428",
                     "-notifier.url=http://alertmanager:9093"):
            self.assertIn(flag, cmd)
        vm = " ".join(self.s["victoriametrics"]["command"])
        self.assertIn("-opentelemetry.usePrometheusNaming", vm)
        self.assertIn("-retentionPeriod=90d", vm)
        self.assertEqual(self.s["kiz-core"]["environment"].get("KIZ_ALERTMANAGER_URL"), "http://alertmanager:9093")

    def test_the_data_stays_in_named_volumes(self):
        for name, target in (("victoriametrics", "/storage"), ("alertmanager", "/alertmanager")):
            vols = [v for v in self.s[name]["volumes"] if v["target"] == target]
            self.assertEqual([v["type"] for v in vols], ["volume"], name)


class TargetsComposeTest(unittest.TestCase):
    """The target servers' way in (docs/decisions.md 86.): kiz's CA (step-ca) and the gateway that takes their
    Collectors' values. Both listen on KIZ_OTLP_LISTEN (127.0.0.1 unless set): not opened before a target uses them."""

    @classmethod
    def setUpClass(cls):
        cls.c = rendered()
        cls.s = cls.c["services"]

    def ports(self, name):
        return [(p.get("host_ip"), p["published"], p["target"]) for p in self.s[name].get("ports") or []]

    def test_the_ca_runs_the_pinned_image_with_kiz_s_script(self):
        env = dict(l.split("=", 1) for l in sample_versions().splitlines())
        ca = self.s["step-ca"]
        self.assertEqual(ca["image"], env["STEP_CA_IMAGE"])
        self.assertEqual(ca["entrypoint"], ["/bin/bash", "/kiz/start.sh"])
        mounts = {v["target"]: v for v in ca["volumes"]}
        self.assertTrue(mounts["/kiz"]["source"].endswith("compose/step-ca"))
        self.assertTrue(mounts["/kiz"].get("read_only"))
        self.assertEqual(mounts["/home/step"]["type"], "volume")
        # the only secret it gets: the password its keys are locked with (in its environment, as kiz's other parts
        # get theirs: compose gives no secret file to a read-only container)
        self.assertEqual(sorted(ca.get("environment") or {}), ["KIZ_CA_PASSWORD"])
        self.assertFalse(ca.get("secrets"))
        self.assertEqual(ca.get("cap_add"), ["NET_BIND_SERVICE"])   # step-ca's binary carries it: it runs only with it

    def test_the_gateway_is_kiz_core_s_image_and_gets_no_secret(self):
        g = self.s["otlp-gateway"]
        self.assertEqual(g["image"], "kiz/kiz-core:local")
        self.assertEqual(g["command"], ["otlp-gateway"])
        # none of kiz's passwords (the CA's, Zabbix's, its database's)
        self.assertFalse([k for k in (g.get("environment") or {}) if "PASSWORD" in k or k.endswith("_PSK")])
        mounts = {v["target"]: v for v in g["volumes"]}
        self.assertEqual((mounts["/kiz-ca"]["source"], mounts["/kiz-ca"].get("read_only")), ("kiz-ca", True))
        self.assertEqual(mounts["/var/lib/kiz-otlp"]["type"], "volume")
        self.assertFalse(mounts["/var/lib/kiz-otlp"].get("read_only"))

    def test_both_listen_on_127_0_0_1_until_kiz_otlp_listen_opens_them(self):
        self.assertEqual(self.ports("step-ca"), [("127.0.0.1", "9000", 9000)])
        self.assertEqual(self.ports("otlp-gateway"), [("127.0.0.1", "4318", 4318)])
        # a Linux kiz server opens the agents' ports (./kiz install sets KIZ_AGENT_LISTEN=0.0.0.0): not these two,
        # which no target uses yet
        s = rendered("KIZ_AGENT_LISTEN=0.0.0.0\n")["services"]
        self.assertEqual([(p.get("host_ip"), p["target"]) for p in s["zabbix-server"]["ports"]], [("0.0.0.0", 10051)])
        for name in ("step-ca", "otlp-gateway"):
            self.assertEqual([p.get("host_ip") for p in s[name]["ports"]], ["127.0.0.1"], name)
        s = rendered("KIZ_OTLP_LISTEN=0.0.0.0\n")["services"]
        for name, port in (("step-ca", 9000), ("otlp-gateway", 4318)):
            self.assertEqual([(p.get("host_ip"), p["target"]) for p in s[name]["ports"]], [("0.0.0.0", port)], name)

    def test_kiz_core_reads_what_the_gateway_saw_and_knows_the_ports_the_targets_use(self):
        """./kiz scan <target> asks kiz-core (./kiz core otel-hosts) whether its Collector sends: from the gateway's
        seen.json, read-only, the same user (the image's) writing and reading it."""
        core = self.s["kiz-core"]
        mounts = {v["target"]: v for v in core["volumes"]}
        self.assertEqual((mounts["/var/lib/kiz-otlp"]["source"], mounts["/var/lib/kiz-otlp"].get("read_only")),
                         ("kiz-otlp", True))
        self.assertNotIn("user", core)
        self.assertNotIn("user", self.s["otlp-gateway"])
        env = rendered("KIZ_CA_PORT=19000\nKIZ_OTLP_PORT=14318\n")["services"]["kiz-core"]["environment"]
        self.assertEqual((env["KIZ_CA_PORT"], env["KIZ_OTLP_PORT"]), ("19000", "14318"))
        env = self.s["kiz-core"]["environment"]
        self.assertEqual((env["KIZ_CA_PORT"], env["KIZ_OTLP_PORT"]), ("9000", "4318"))

    def test_their_ports_move_in_env(self):
        """9000 and 4318 are often taken (php-fpm, Portainer, MinIO; another Collector): moved, not a stop."""
        s = rendered("KIZ_CA_PORT=19000\nKIZ_OTLP_PORT=14318\n")["services"]
        self.assertEqual([(p["published"], p["target"]) for p in s["step-ca"]["ports"]], [("19000", 9000)])
        self.assertEqual([(p["published"], p["target"]) for p in s["otlp-gateway"]["ports"]], [("14318", 4318)])

    def test_the_ca_answers_by_its_name_kiz_ca_inside_compose(self):
        """The image's own health check asks https://kiz-ca:9000 (the name step ca init wrote): without the name,
        the CA shows unhealthy for ever."""
        self.assertIn("kiz-ca", (self.s["step-ca"]["networks"]["kiz-ca"] or {}).get("aliases") or [])

    def test_the_gateway_reaches_only_victoriametrics_and_the_ca_and_the_collector_not_the_gateway(self):
        nets = lambda n: set(self.s[n].get("networks") or {})   # noqa: E731
        # kiz-metrics-otlp: the gateway and VictoriaMetrics alone (internal); kiz-ca: it asks the CA if it answers
        self.assertEqual(nets("otlp-gateway"), {"kiz-otlp", "kiz-ca", "kiz-metrics-otlp"})
        self.assertEqual(nets("step-ca"), {"kiz-ca"})
        self.assertTrue(self.c["networks"]["kiz-metrics-otlp"].get("internal"))
        for other in self.s:
            if other not in ("otlp-gateway", "step-ca"):
                self.assertFalse(nets(other) & {"kiz-otlp", "kiz-ca"}, other)
            if other not in ("otlp-gateway", "victoriametrics"):
                self.assertNotIn("kiz-metrics-otlp", nets(other), other)
        # kiz server's own Collector reaches VictoriaMetrics only, not the gateway
        self.assertNotIn("kiz-metrics-in", nets("otlp-gateway"))

    def test_each_is_locked_down(self):
        for name in ("step-ca", "otlp-gateway"):
            p = self.s[name]
            self.assertTrue(p.get("read_only"), name)
            self.assertEqual(p.get("cap_drop"), ["ALL"], name)
            self.assertIn("no-new-privileges:true", p.get("security_opt") or [], name)
            self.assertEqual(p.get("restart"), "always", name)


if __name__ == "__main__":
    unittest.main()

"""kiz server's parts run from images pinned by digest (docs/decisions.md, 71.): a tag can be moved to another
image (Trivy 0.69.4-0.69.6 were, CVE-2026-33634), and the parts read kiz's secrets (the database password, Wazuh's
keys, the tunnel's token). One versions.env key per image: <repo>:<tag>@sha256:<index digest>."""

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_kiz_cli import KizCliBase

REPO = Path(__file__).resolve().parents[2]

# the key, the image's repository, and the version key its tag follows
IMAGES = {
    "POSTGRES_IMAGE": ("postgres", None),
    "ZABBIX_SERVER_IMAGE": ("zabbix/zabbix-server-pgsql", "ZABBIX_VERSION"),
    "ZABBIX_WEB_IMAGE": ("zabbix/zabbix-web-nginx-pgsql", "ZABBIX_VERSION"),
    "ZABBIX_AGENT_IMAGE": ("zabbix/zabbix-agent2", "ZABBIX_VERSION"),
    "CADDY_IMAGE": ("caddy", None),
    "CLOUDFLARED_IMAGE": ("cloudflare/cloudflared", None),
    "WAZUH_MANAGER_IMAGE": ("wazuh/wazuh-manager", "WAZUH_VERSION"),
    "WAZUH_INDEXER_IMAGE": ("wazuh/wazuh-indexer", "WAZUH_VERSION"),
    "WAZUH_DASHBOARD_IMAGE": ("wazuh/wazuh-dashboard", "WAZUH_VERSION"),
    "VICTORIAMETRICS_IMAGE": ("victoriametrics/victoria-metrics", "VICTORIAMETRICS_VERSION"),
    "VMALERT_IMAGE": ("victoriametrics/vmalert", "VICTORIAMETRICS_VERSION"),
    "ALERTMANAGER_IMAGE": ("prom/alertmanager", None),
    "OTELCOL_IMAGE": ("otel/opentelemetry-collector", None),
    "STEP_CA_IMAGE": ("smallstep/step-ca", None),
}


# the image the secret scans run (kiz server's own apps, ./dev leaks): a sample digest
BETTERLEAKS_SAMPLE = "ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64

# BETTERLEAKS_IMAGE values every user of the image refuses (versions.env lines after BETTERLEAKS_VERSION=1.9.0)
_BL_DIGEST = "@sha256:" + "b" * 64
BETTERLEAKS_REFUSED = {
    "missing": "",
    "a tag": "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0\n",
    "another image": "BETTERLEAKS_IMAGE=evil/betterleaks:v1.9.0" + _BL_DIGEST + "\n",
    "another host": "BETTERLEAKS_IMAGE=ghcrXio/betterleaks/betterleaks:v1.9.0" + _BL_DIGEST + "\n",
    "another repository": "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks-x:v1.9.0" + _BL_DIGEST + "\n",
    "another version than the agents'": "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.8.0" + _BL_DIGEST + "\n",
    "a short digest": "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 63 + "\n",
    "a digest with more after it": "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0" + _BL_DIGEST + "x\n",
    "an uppercase digest": "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "B" * 64 + "\n",
    "twice": "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0" + _BL_DIGEST + "\n"
             "BETTERLEAKS_IMAGE=evil/betterleaks:v1.9.0" + _BL_DIGEST + "\n",
    "twice, the second empty": "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0" + _BL_DIGEST + "\n"
                               "BETTERLEAKS_IMAGE=\n",
}


def env_of(text):
    return dict(l.split("=", 1) for l in text.splitlines() if "=" in l and not l.lstrip().startswith("#"))


def sample_versions(**change):
    """A versions.env of this kiz with test digests (sample values)."""
    v = {"WAZUH_VERSION": "4.14.9", "ZABBIX_VERSION": "8.0.0", "VICTORIAMETRICS_VERSION": "v1.157.0",
         "POSTGRES_IMAGE": "postgres:18.6@sha256:" + "1" * 64,
         "ZABBIX_SERVER_IMAGE": "zabbix/zabbix-server-pgsql:ubuntu-8.0.0@sha256:" + "2" * 64,
         "ZABBIX_WEB_IMAGE": "zabbix/zabbix-web-nginx-pgsql:ubuntu-8.0.0@sha256:" + "3" * 64,
         "ZABBIX_AGENT_IMAGE": "zabbix/zabbix-agent2:ubuntu-8.0.0@sha256:" + "4" * 64,
         "CADDY_IMAGE": "caddy:2.11.9-alpine@sha256:" + "5" * 64,
         "CLOUDFLARED_IMAGE": "cloudflare/cloudflared:2026.10.7@sha256:" + "6" * 64,
         "WAZUH_MANAGER_IMAGE": "wazuh/wazuh-manager:4.14.9@sha256:" + "7" * 64,
         "WAZUH_INDEXER_IMAGE": "wazuh/wazuh-indexer:4.14.9@sha256:" + "8" * 64,
         "WAZUH_DASHBOARD_IMAGE": "wazuh/wazuh-dashboard:4.14.9@sha256:" + "9" * 64,
         "TRIVY_IMAGE": "aquasec/trivy:0.76.1@sha256:" + "a" * 64, "BETTERLEAKS_VERSION": "1.9.0",
         "BETTERLEAKS_IMAGE": BETTERLEAKS_SAMPLE,
         "VICTORIAMETRICS_IMAGE": "victoriametrics/victoria-metrics:v1.157.0@sha256:" + "b" * 64,
         "VMALERT_IMAGE": "victoriametrics/vmalert:v1.157.0@sha256:" + "c" * 64,
         "ALERTMANAGER_IMAGE": "prom/alertmanager:v0.35.1@sha256:" + "d" * 64,
         "OTELCOL_IMAGE": "otel/opentelemetry-collector:0.166.0@sha256:" + "e" * 64,
         "STEP_CA_IMAGE": "smallstep/step-ca:0.30.2@sha256:" + "f" * 64}
    v.update(change)
    return "".join(f"{k}={val}\n" for k, val in v.items() if val is not None)


def resolve(image, env):
    # ${X}, ${X:?message} and ${X:-default}: a missing key resolves to nothing, which is not pinned either
    return re.sub(r"\$\{(\w+)(?::?[?-][^}]*)?\}", lambda m: env.get(m[1], ""), image)


PINNED = re.compile(r"^([^:@\s]+):([^@\s]+)@sha256:[0-9a-f]{64}$")   # a tag, and the index digest


class VersionsPinTheImagesTest(unittest.TestCase):
    def setUp(self):
        self.env = env_of((REPO / "versions.env").read_text())

    def test_each_image_has_its_key_with_a_tag_and_a_digest(self):
        for key, (repo, follows) in IMAGES.items():
            with self.subTest(key):
                m = PINNED.match(self.env.get(key, ""))
                self.assertTrue(m, self.env.get(key))
                self.assertEqual(m[1], repo)
                if follows == "ZABBIX_VERSION":
                    self.assertEqual(m[2], "ubuntu-" + self.env["ZABBIX_VERSION"])
                elif follows:
                    self.assertEqual(m[2], self.env[follows])
        for gone in ("POSTGRES_VERSION", "CADDY_VERSION", "CLOUDFLARED_VERSION"):   # the tag lives in the image key
            self.assertNotIn(gone, self.env)

    def test_the_betterleaks_image_is_pinned_by_digest_at_the_version_the_agents_download(self):
        # the scan reads kiz server's apps and this repository's history; the agents' copy and this one stay one version
        m = PINNED.match(self.env.get("BETTERLEAKS_IMAGE", ""))
        self.assertTrue(m, self.env.get("BETTERLEAKS_IMAGE"))
        self.assertEqual(m[1], "ghcr.io/betterleaks/betterleaks")
        self.assertEqual(m[2], "v" + self.env["BETTERLEAKS_VERSION"])

    def test_a_missing_key_does_not_stop_the_commands_that_only_look(self):
        # ${X:?} fails every compose command, ./kiz stop and ./kiz status too: ./kiz itself refuses to start
        for f in ("compose.yaml", "compose/wazuh.override.yml"):
            for image in re.findall(r"^\s+image: (.+?)\s*$", (REPO / f).read_text(), re.M):
                if image.startswith("${"):
                    self.assertRegex(image, r"^\$\{[A-Z_]+_IMAGE:-\}$", f)

    def test_every_registry_image_in_compose_names_its_digest(self):
        images = re.findall(r"^\s+image: (.+?)\s*$", (REPO / "compose.yaml").read_text(), re.M)
        resolved = [resolve(i, self.env) for i in images]
        unpinned = sorted({i or "(empty)" for i in resolved if not i.startswith("kiz/") and not PINNED.match(i)})
        self.assertEqual(unpinned, [])

    def test_wazuh_s_parts_run_kiz_s_pinned_images_whatever_its_own_file_names(self):
        override = (REPO / "compose" / "wazuh.override.yml").read_text()
        services = {}
        current = None
        for line in override.splitlines():
            m = re.match(r"^  ([a-z0-9.-]+):\s*$", line)
            if m:
                current = m[1]
            m = re.match(r"^    image: (.+?)\s*$", line)
            if m and current:
                services[current] = resolve(m[1], self.env)
        for service, key in (("wazuh.manager", "WAZUH_MANAGER_IMAGE"), ("wazuh.indexer", "WAZUH_INDEXER_IMAGE"),
                             ("wazuh.dashboard", "WAZUH_DASHBOARD_IMAGE")):
            self.assertEqual(services.get(service), self.env[key], service)


# Wazuh's own compose file as wazuh-docker v4.14.9 names its images (single-node/docker-compose.yml)
WAZUH_COMPOSE = """services:
  wazuh.manager:
    image: wazuh/wazuh-manager:{v}
  wazuh.indexer:
    image: wazuh/wazuh-indexer:{v}
  wazuh.dashboard:
    image: wazuh/wazuh-dashboard:{v}
"""


class KizStartsOnlyPinnedImagesTest(KizCliBase):
    def setUp(self):
        super().setUp()
        self._installed()
        from tests.test_kiz_cli import KizCliTest
        wd = self.root / "vendor" / "wazuh-docker" / "single-node"
        (wd / "config" / "wazuh_dashboard").mkdir(parents=True)
        (wd / "config" / "wazuh_cluster").mkdir(parents=True)
        (wd / "config" / "wazuh_dashboard" / "opensearch_dashboards.yml").write_text("server.ssl.enabled: true\n")
        (wd / "config" / "wazuh_cluster" / "wazuh_manager.conf").write_text(KizCliTest.OFFICIAL_MANAGER)
        self.wazuh_compose = wd / "docker-compose.yml"
        self.wazuh_compose.write_text(WAZUH_COMPOSE.format(v="4.14.9"))

    def start(self, versions, *args):
        (self.root / "versions.env").write_text(versions)
        return self.kiz(*(args or ("start",)))

    def started(self, r):
        return "up -d" in r.stdout

    def test_pinned_images_start(self):
        r = self.start(sample_versions())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.started(r), r.stdout)

    def test_an_image_without_a_digest_or_of_another_repository_starts_nothing(self):
        for key, value in (("POSTGRES_IMAGE", "postgres:18.6"), ("POSTGRES_IMAGE", None),
                           ("CADDY_IMAGE", "evil/caddy:2.11.9-alpine@sha256:" + "5" * 64),
                           ("CLOUDFLARED_IMAGE", "cloudflare/cloudflared:latest"),
                           ("WAZUH_INDEXER_IMAGE", "wazuh/wazuh-indexer:4.14.9@sha256:short"),
                           # the new monitoring's parts
                           ("VICTORIAMETRICS_IMAGE", None), ("VMALERT_IMAGE", "victoriametrics/vmalert:v1.157.0"),
                           ("ALERTMANAGER_IMAGE", "evil/alertmanager:v0.35.1@sha256:" + "d" * 64),
                           ("OTELCOL_IMAGE", "otel/opentelemetry-collector:latest"),
                           # kiz's CA: it holds the keys the targets' certificates are signed with
                           ("STEP_CA_IMAGE", "evil/step-ca:0.30.2@sha256:" + "f" * 64), ("STEP_CA_IMAGE", None)):
            with self.subTest(key=key, value=value):
                r = self.start(sample_versions(**{key: value}))
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.started(r), r.stdout)
                self.assertIn(key, r.stderr)
                self.assertIn("./kiz update", r.stderr)            # what brings this kiz's versions.env

    def test_the_scan_container_s_trivy_unpinned_or_of_a_tampered_version_starts_nothing(self):
        # kiz-agent-scan runs the official Trivy image (compose.yaml): pinned like the other parts, and never one of
        # the versions that were tampered with (CVE-2026-33634)
        for value in ("aquasec/trivy:0.76.1", "evil/trivy:0.76.1@sha256:" + "a" * 64,
                      "aquasec/trivy:0.69.4@sha256:" + "a" * 64, "aquasec/trivy:0.69.6@sha256:" + "a" * 64):
            with self.subTest(value=value):
                r = self.start(sample_versions(TRIVY_IMAGE=value))
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.started(r), r.stdout)
                self.assertIn("TRIVY_IMAGE", r.stderr)

    def test_an_image_of_another_version_than_its_agents_starts_nothing(self):
        # the agents on the targets follow ZABBIX_VERSION and WAZUH_VERSION: the server's parts must too
        for key, value in (("ZABBIX_WEB_IMAGE", "zabbix/zabbix-web-nginx-pgsql:ubuntu-8.0.2@sha256:" + "3" * 64),
                           ("WAZUH_MANAGER_IMAGE", "wazuh/wazuh-manager:4.15.0@sha256:" + "7" * 64),
                           # VictoriaMetrics and vmalert are released together: the rules are tested by that version
                           ("VMALERT_IMAGE", "victoriametrics/vmalert:v1.158.0@sha256:" + "c" * 64)):
            with self.subTest(key=key):
                r = self.start(sample_versions(**{key: value}))
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.started(r), r.stdout)
                self.assertIn(key, r.stderr)
                self.assertIn({"ZABBIX": "ZABBIX_VERSION", "WAZUH_": "WAZUH_VERSION", "VMALERT": "VICTORIAMETRICS_VERSION"}[
                    next(k for k in ("ZABBIX", "WAZUH_", "VMALERT") if k in key)], r.stderr)

    def test_wazuh_s_own_file_naming_another_version_starts_nothing(self):
        self.wazuh_compose.write_text(WAZUH_COMPOSE.format(v="4.13.0"))   # older: ./kiz update takes the pinned
        r = self.start(sample_versions())
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.started(r), r.stdout)
        self.assertIn("wazuh/wazuh-manager:4.13.0", r.stderr)
        self.assertIn("4.14.9", r.stderr)
        self.assertNotIn("report it", r.stderr)      # not a kiz bug: Wazuh's files are of another version
        self.assertIn("./kiz update", r.stderr)      # what takes Wazuh's files of the pinned version

    def test_every_command_that_makes_or_starts_a_container_checks_the_images(self):
        # ./kiz install and ./kiz update go through up -d and run; pull would fetch an image kiz did not pin
        for args in (("up", "-d"), ("start", "wazuh.dashboard"), ("run", "--rm", "--no-deps", "kiz-core"),
                     ("create",), ("restart",), ("pull",), ("core", "bootstrap")):
            with self.subTest(args=args):
                r = self.start(sample_versions(POSTGRES_IMAGE="postgres:18.6"), *args)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("docker", r.stdout)
                self.assertIn("POSTGRES_IMAGE", r.stderr)

    def test_a_second_line_for_a_key_cannot_take_the_pinned_one_s_place(self):
        # docker compose takes the last line, and also reads "export KEY=" and "KEY: value"
        for extra in ("export POSTGRES_IMAGE=evil:1", "POSTGRES_IMAGE: evil:2", "POSTGRES_IMAGE=evil:3",
                      "  export POSTGRES_IMAGE = evil:4"):
            with self.subTest(extra=extra):
                r = self.start(sample_versions() + extra + "\n")
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.started(r), r.stdout)
                self.assertIn("POSTGRES_IMAGE", r.stderr)
                self.assertIn("more than once", r.stderr)
        (self.root / ".env").write_text("POSTGRES_IMAGE: evil:5\n")
        r = self.start(sample_versions())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(".env", r.stderr)

    def test_a_versions_env_changed_on_this_machine_is_named_with_the_command_that_puts_it_back(self):
        # ./kiz update does not pull over local changes: "run ./kiz update" alone would stop on the same check
        r = self.start(sample_versions(POSTGRES_IMAGE="postgres:18.6"))
        self.assertIn("git checkout -- versions.env", r.stderr)

    def test_an_image_key_in_env_or_in_the_shell_cannot_take_the_pinned_one_s_place(self):
        # docker compose reads .env after versions.env, and the shell's variables before both
        (self.root / ".env").write_text("POSTGRES_IMAGE=postgres:18.6\n")
        r = self.start(sample_versions())
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.started(r), r.stdout)
        self.assertIn("POSTGRES_IMAGE", r.stderr)
        self.assertIn(".env", r.stderr)
        (self.root / ".env").write_text("")
        (self.root / "bin" / "docker").write_text('#!/usr/bin/env bash\necho "docker $* POSTGRES_IMAGE=${POSTGRES_IMAGE-unset}"\n')
        self.env["POSTGRES_IMAGE"] = "postgres:18.6"
        r = self.start(sample_versions())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("POSTGRES_IMAGE=unset", r.stdout)   # versions.env's value is the one compose reads

    def test_stop_and_status_still_work_with_an_image_kiz_does_not_take(self):
        # kiz must stay stoppable and visible while versions.env is wrong
        for args, want in ((("stop",), "down"), (("status",), "ps --all")):
            with self.subTest(args=args):
                r = self.start(sample_versions(POSTGRES_IMAGE="postgres:18.6"), *args)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(want, r.stdout)


if __name__ == "__main__":
    unittest.main()

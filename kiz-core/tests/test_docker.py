import json
import tempfile
import unittest
from pathlib import Path

from kiz_core.findings import build, docker
from kiz_core.findings.eol import EolDB

DOCKERFILE = """# syntax=docker/dockerfile:1
ARG BASE=ruby:3.2
FROM ruby:3.2-slim AS build
RUN bundle install
FROM build AS test
FROM --platform=linux/amd64 nginx:1.27-alpine
FROM ${BASE}
FROM scratch
"""

CONFIG_REPORT = {"Results": [{"Target": "Dockerfile", "Type": "dockerfile", "Misconfigurations": [
    {"ID": "DS002", "Title": "Image user should not be 'root'", "Severity": "HIGH", "Status": "FAIL",
     "Resolution": "Add 'USER <non root user name>' line to the Dockerfile", "CauseMetadata": {"StartLine": 7}},
    {"ID": "DS026", "Title": "No HEALTHCHECK defined", "Severity": "LOW", "Status": "FAIL"},
    {"ID": "DS001", "Title": "':latest' tag used", "Severity": "MEDIUM", "Status": "PASS"}]}]}


def image_report(*sevs):
    return {"ArtifactName": "nginx:1.27-alpine", "Results": [{"Target": "nginx:1.27-alpine (alpine 3.20)", "Type": "alpine",
            "Vulnerabilities": [{"PkgName": f"lib{i}", "InstalledVersion": "1", "FixedVersion": "2", "Severity": s,
                                 "VulnerabilityID": f"CVE-2026-{i}", "Title": "t"} for i, s in enumerate(sevs)]}]}


class BaseImagesTest(unittest.TestCase):
    def test_from_lines_skip_stages_variables_and_scratch(self):
        self.assertEqual(docker.from_images(DOCKERFILE), ["ruby:3.2-slim", "nginx:1.27-alpine"])

    def test_images_of_a_bundle_list_every_place(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "apps/myapp/docker").mkdir(parents=True)
            (b / "apps/myapp/Dockerfile").write_text("FROM nginx:1.27-alpine\n")
            (b / "apps/myapp/docker/Dockerfile.worker").write_text("FROM ruby:3.2-slim\nFROM evil\"name\n")
            (b / "meta.json").write_text(json.dumps({"apps": {"myapp": "/srv/myapp"}, "info": {
                "containers": [{"name": "web", "image": "nginx:1.27-alpine"}, {"name": "local", "image": "sha256:abc"}]}}))
            refs = docker.images_in_bundle(b)
        self.assertEqual(refs, {
            "nginx:1.27-alpine": ["/srv/myapp/Dockerfile", "コンテナ web"],
            "ruby:3.2-slim": ["/srv/myapp/docker/Dockerfile.worker"]})


class ImageReferenceTest(unittest.TestCase):
    """Which image names kiz server lets Trivy pull: a target's Dockerfile and containers name them."""

    def test_the_well_known_public_registries_are_allowed_by_default(self):
        for ref in ("nginx", "nginx:1.27-alpine", "library/nginx:1", "bitnami/redis:7.4", "docker.io/library/nginx:1",
                    "index.docker.io/library/nginx:1", "registry-1.docker.io/library/nginx", "ghcr.io/org/app:2",
                    "ghcr.io/org/app@sha256:" + "a" * 64, "postgres:18.6@sha256:" + "e" * 64, "gcr.io/distroless/cc-debian13",
                    "quay.io/prometheus/node-exporter:v1.8.2", "public.ecr.aws/docker/library/redis:7",
                    "mcr.microsoft.com/dotnet/aspnet:8.0", "registry.k8s.io/pause:3.10", "GHCR.IO/org/app:2",
                    "my_org/my__app-x:1_A.b", "nginx@sha512:" + "b" * 128, "nginx:1@sha256:" + "c" * 64,
                    "ghcr.io/" + "b" * 247 + ":" + "t" * 128):   # 255 for the repository, the tag aside
            with self.subTest(ref):
                self.assertIsNone(docker.refusal(ref))

    def test_any_other_registry_is_refused_by_its_name(self):
        for ref, registry in {"10.0.0.5:5000/x": "10.0.0.5:5000", "registry.example.invalid:5000/demo/base:1":
                              "registry.example.invalid:5000", "localhost/x": "localhost", "localhost:5000/x:1": "localhost:5000",
                              "127.0.0.1/x": "127.0.0.1", "169.254.169.254/latest:1": "169.254.169.254",
                              "ghcr.io:5000/org/app": "ghcr.io:5000", "evil.ghcr.io/org/app": "evil.ghcr.io",
                              "ghcr.io.evil.example/org/app": "ghcr.io.evil.example", "docker.io:443/library/nginx": "docker.io:443",
                              "metadata.google.internal/x": "metadata.google.internal", "[::1]:5000/x": "[::1]:5000",
                              "registry.example:65535/x": "registry.example:65535"}.items():
            with self.subTest(ref):
                self.assertEqual(docker.refusal(ref), ("registry", registry))

    def test_a_registry_the_user_allows_is_taken(self):
        self.assertIsNone(docker.refusal("registry.example.invalid:5000/demo/base:1", ["registry.example.invalid:5000"]))
        self.assertEqual(docker.refusal("registry.example.invalid/demo/base:1", ["registry.example.invalid:5000"]),
                         ("registry", "registry.example.invalid"))   # another port is another registry

    def test_what_is_no_image_reference_is_refused_and_never_passed_to_trivy(self):
        # an option (--config=..., -oProxy...), another argument, a URL, or a name Docker itself would refuse
        for ref in ("-oProxy", "--config=/etc/passwd", "--", "-", "nginx --insecure", "nginx\n--x", "nginx\t-x",
                    "https://evil.example/x", 'evil"name', "Nginx:1", "nginx:", "nginx:-x", "nginx@", "nginx@sha256:zz",
                    "/nginx", "nginx/", "a//b", "registry.example:65536/x", "registry.example:0/x", "[:::1]:5000/x", "[x]/a", "nginx:1;id",
                    "nginx@sha256:" + "a" * 63, "nginx@sha256:" + "A" * 64, "nginx@sha256:" + "a" * 128,
                    "a.example/" + "b" * 246, "$(id)", "x" * 600, "", "nginx:1.0é",
                    "ｎｇｉｎｘ", "nginx:１", "-x.example/a", "x.example-/a"):
            with self.subTest(ref):
                self.assertEqual(docker.refusal(ref), ("form", ""))


class SamePlaceOnceTest(unittest.TestCase):
    def test_a_dockerfile_of_a_sub_project_is_one_place(self):
        # sample and sample/database both held database/Dockerfile: the card said 2 places and
        # listed one (seen 2026-11-14)
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "apps/sample/database").mkdir(parents=True)
            (b / "apps/sample-db").mkdir(parents=True)
            (b / "apps/sample/database/Dockerfile").write_text("FROM postgres:14.3\n")
            (b / "apps/sample-db/Dockerfile").write_text("FROM postgres:14.3\n")
            (b / "meta.json").write_text(json.dumps({"apps": {"sample": "/srv/sample", "sample-db": "/srv/sample/database"}}))
            refs = docker.images_in_bundle(b)
            self.assertEqual(refs, {"postgres:14.3": ["/srv/sample/database/Dockerfile"]})
            # the place is the sub-project's: a later scan of /srv/sample/database alone replaces it
            _, owners = docker._image_places(b)
        self.assertEqual(owners, {"/srv/sample/database/Dockerfile": "/srv/sample/database"})


class AppProfileTest(unittest.TestCase):
    def test_docker_files_are_not_lock_files(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d)
            (a / "Gemfile.lock").write_text("GEM\n")
            (a / "Dockerfile").write_text("FROM ruby:3.2\n")
            (a / "compose.yaml").write_text("services: {}\n")
            self.assertEqual(build.app_profile(a)["lockfiles"], ["Gemfile.lock"])
            self.assertEqual(docker.app_docker(a), {"files": ["Dockerfile", "compose.yaml"], "images": ["ruby:3.2"]})


class DockerFindingsTest(unittest.TestCase):
    def test_only_failed_high_or_critical_misconfigurations(self):
        f = docker.config_findings(CONFIG_REPORT, "app01", "サーバ", "/srv/myapp", "myapp")
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["kind"], f[0]["key"], f[0]["level"]), ("config", "config|DS002", "high"))
        self.assertEqual(f[0]["where"], "/srv/myapp/Dockerfile:7")
        self.assertIn("USER", f[0]["steps"][0]["text"])

    def test_one_image_finding_per_place_with_counts(self):
        f = docker.image_findings(image_report("CRITICAL", "HIGH", "HIGH"), "nginx:1.27-alpine",
                                  ["/srv/myapp/Dockerfile", "コンテナ web"], "app01", "サーバ")
        self.assertEqual([x["where"] for x in f], ["/srv/myapp/Dockerfile（nginx:1.27-alpine）", "コンテナ web（nginx:1.27-alpine）"])
        self.assertEqual((f[0]["kind"], f[0]["key"], f[0]["level"]), ("vuln", "vuln|image|nginx", "critical"))
        self.assertIn("Critical 1・High 2", f[0]["cause"])
        self.assertEqual(f[0]["scope"], "/srv/myapp")
        self.assertEqual(f[1]["scope"], "")

    def test_image_finding_has_the_highest_cvss(self):
        rep = image_report("CRITICAL", "HIGH")
        rep["Results"][0]["Vulnerabilities"][0]["CVSS"] = {"nvd": {"V3Score": 9.1}}
        rep["Results"][0]["Vulnerabilities"][1]["CVSS"] = {"redhat": {"V3Score": 7.4}}
        f = docker.image_findings(rep, "nginx:1.27-alpine", ["コンテナ web"], "app01", "サーバ")
        self.assertEqual(f[0]["cvss"], 9.1)

    def test_each_vulnerability_line_shows_its_cvss_highest_first(self):
        rep = image_report("CRITICAL", "HIGH")
        rep["Results"][0]["Vulnerabilities"][1]["CVSS"] = {"nvd": {"V3Score": 9.8}}
        f = docker.image_findings(rep, "nginx:1.27-alpine", ["コンテナ web"], "app01", "サーバ")
        lines = [l for l in f[0]["evidence"] if "CVSS" in l]
        self.assertIn("CVSS 9.8", lines[0])
        self.assertIn("CVSS   -", lines[1])

    def test_kiz_s_own_container_is_fixed_by_a_new_kiz_not_by_a_pull(self):
        # kiz-zabbix-db-1 (postgres:18.6) on kiz server: the version is kiz's (versions.env), and pulling
        # the same tag again changes nothing (seen 2026-11-14)
        f = docker.image_findings(image_report("CRITICAL"), "postgres:18.6", ["コンテナ kiz-zabbix-db-1", "コンテナ web"],
                                  "kiz server", "kiz")
        cmds = [s["cmd"] for s in f[0]["steps"]]
        self.assertEqual(cmds, ["./kiz update --dry-run", "./kiz update"])
        self.assertNotIn("docker pull", " ".join(cmds))
        self.assertIn("kiz", f[0]["next"])
        self.assertNotEqual(f[0]["key"], f[1]["key"])                          # its own card: other steps
        # every kiz part is fixed the same way: one card for all of them, each part a place
        g = docker.image_findings(image_report("HIGH"), "caddy:2.11.9-alpine", ["コンテナ kiz-wazuh-web-guard-1"],
                                  "kiz server", "kiz")
        self.assertEqual(g[0]["key"], f[0]["key"])
        # one card holds every part: each place says its own image's counts, no image's CVE list stands for all
        self.assertIn("postgres:18.6", f[0]["where"])
        self.assertIn("Critical 1", f[0]["where"])
        self.assertFalse(any("CVE" in l for l in f[0]["evidence"]))
        self.assertIn("docker pull", f[1]["steps"][1]["cmd"])                  # a user's container is unchanged

    def test_a_kiz_part_pinned_by_digest_is_the_card_it_was_by_its_tag(self):
        # kiz server's parts run tag@digest since 2026-11-21: the same version must not come back as a new card
        # (it would be notified again), and the card shows the version, not 64 hex digits
        pinned = docker.image_findings(image_report("CRITICAL"), "postgres:18.6@sha256:" + "1" * 64,
                                       ["コンテナ kiz-zabbix-db-1"], "kiz server", "kiz")
        tagged = docker.image_findings(image_report("CRITICAL"), "postgres:18.6", ["コンテナ kiz-zabbix-db-1"],
                                       "kiz server", "kiz")
        self.assertEqual(pinned[0]["id"], tagged[0]["id"])
        self.assertNotIn("sha256", pinned[0]["where"] + pinned[0]["cause"])
        self.assertIn("postgres:18.6", pinned[0]["where"])

    def test_kiz_s_own_container_card_is_kept_when_its_image_could_not_be_scanned_next_time(self):
        from kiz_core import findings
        [f] = docker.image_findings(image_report("CRITICAL"), "postgres:18.6", ["コンテナ kiz-zabbix-db-1"],
                                    "kiz server", "kiz")
        self.assertEqual(f["image"], "postgres:18.6")
        prev = {"source": "kiz server", "collected": "2026-11-14T09:00:00+09:00", "findings": [f], "inventory": [],
                "assets": [{"name": "kiz server", "info": {}}]}
        new = {"source": "kiz server", "collected": "2026-11-15T09:00:00+09:00", "findings": [], "inventory": [],
               "assets": [{"name": "kiz server", "info": {}}],
               "scan": {"roots": [], "unscanned_images": ["postgres:18.6"]}}
        self.assertEqual([x["id"] for x in findings.merge_host(prev, new)["findings"]], [f["id"]])

    def test_a_kiz_named_container_on_another_server_is_the_user_s(self):
        # only kiz server runs kiz's parts: a user's "kiz-web" elsewhere is fixed the usual way
        f = docker.image_findings(image_report("CRITICAL"), "postgres:18.6", ["コンテナ kiz-web-1"], "app01", "サーバ")
        self.assertNotEqual(f[0]["key"], "vuln|kiz-image")
        self.assertIn("docker pull", " ".join(s["cmd"] for s in f[0]["steps"]))
        [pull] = [s["text"] for s in f[0]["steps"] if "docker pull" in s["cmd"]]
        self.assertIn("タグを変えないとき", pull)   # the command names the old tag: no use once a new one is written

    def test_an_id_that_is_not_text_does_not_stop_the_scan_and_is_listed_as_text(self):
        report = image_report("HIGH", "CRITICAL")
        report["Results"][0]["Vulnerabilities"][0]["VulnerabilityID"] = 2026
        [f] = docker.image_findings(report, "nginx:1.27-alpine", ["コンテナ web"], "app01", "サーバ")
        self.assertEqual(f["cves"], ["2026", "CVE-2026-1"])

    def test_clean_image_gives_nothing(self):
        self.assertEqual(docker.image_findings(image_report(), "nginx:1.27", ["コンテナ web"], "app01", "サーバ"), [])


class HostBundleDockerTest(unittest.TestCase):
    def test_host_findings_include_docker_and_containers(self):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)
            (b / "trivy").mkdir()
            (b / "apps/myapp").mkdir(parents=True)
            (b / "apps/myapp/Dockerfile").write_text("FROM nginx:1.27-alpine\n")
            (b / "trivy/config-myapp.json").write_text(json.dumps(CONFIG_REPORT))
            (b / "trivy/images.json").write_text(json.dumps([{"ref": "nginx:1.27-alpine", "file": "image-0.json", "ok": True}]))
            (b / "trivy/image-0.json").write_text(json.dumps(image_report("HIGH")))
            (b / "meta.json").write_text(json.dumps({"source": "app01", "group": "サーバ", "kernel": "", "apps": {"myapp": "/srv/myapp"},
                                                     "info": {"containers": [{"name": "web", "image": "nginx:1.27-alpine"}]}}))
            r = build.host_findings(b, EolDB(fetch=lambda p: [], cache_dir=None), None)
        kinds = sorted(f["key"] for f in r["findings"])
        self.assertEqual(kinds, ["config|DS002", "vuln|image|nginx", "vuln|image|nginx"])
        info = r["assets"][0]["info"]
        self.assertEqual(info["コンテナ"], ["web（nginx:1.27-alpine）"])
        app = info["アプリ"][0]
        self.assertEqual(app["docker"], {"files": ["Dockerfile"], "images": ["nginx:1.27-alpine"]})


class ImageAddedCvesTest(unittest.TestCase):
    """./kiz scan of a server with containers: kiz server's kiz-core takes the bundle (ingest-host) and tells the
    channel the CVEs an image's card gained since, by name, once (docs/decisions.md 78.; kiz's own parts too: the
    user chose so on 2026-12-13)"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.found = Path(tmp.name) / "findings"
        self.day = 0

    def scan(self, source, containers, unreadable=()):
        """containers: {name: (image, [CVE ids, High unless "CVE-…=CRITICAL"])}; unreadable: images Trivy could not
        read this time. What kiz-core posted to the channel"""
        import io
        import tarfile
        from types import SimpleNamespace
        from unittest import mock

        from kiz_core import __main__ as cli
        from kiz_core import findings as store
        from tests.test_channels import posted_by_kiz_core
        self.day += 1
        refs = list(dict.fromkeys(image for image, _ in containers.values()))
        cves = {image: ids for image, ids in containers.values()}
        files = {"meta.json": {"source": source, "group": "サーバ", "kernel": "",
                               "collected": f"2026-12-{self.day:02d}T10:00:00+09:00",
                               "info": {"containers": [{"name": n, "image": image}
                                                       for n, (image, _) in containers.items()]}},
                 "trivy/images.json": [{"ref": r, "file": f"image-{i}.json", "ok": r not in unreadable}
                                       for i, r in enumerate(refs)]}
        for i, r in enumerate(refs):
            if r in unreadable:
                continue
            files[f"trivy/image-{i}.json"] = {"ArtifactName": r, "Results": [{"Target": r, "Type": "alpine", "Vulnerabilities": [
                {"PkgName": "libssl3", "InstalledVersion": "1", "FixedVersion": "2", "Severity": c.partition("=")[2] or "HIGH",
                 "VulnerabilityID": c.partition("=")[0], "Title": f"sample {c}"} for c in cves[r]]}]}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for name, body in files.items():
                data = json.dumps(body).encode()
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

        def ingest(conf):
            with mock.patch.object(store, "FINDINGS_DIR", self.found), \
                    mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(buf.getvalue()))):
                self.assertEqual(cli.main(["--config", str(conf), "ingest-host"]), 0)
        return posted_by_kiz_core(ingest)

    def told(self, source, containers, unreadable=()):
        """the one message kiz-core posted for this scan"""
        posted = self.scan(source, containers, unreadable)
        self.assertEqual(len(posted), 1, [p["title"] for p in posted])
        return posted[0]

    def cards(self, source):
        """the image cards of the server the dashboard shows, read back from the disk"""
        from kiz_core import findings as store
        return [f for f in store.previous(source, self.found)["findings"] if f["key"].startswith(("vuln|image", "vuln|kiz-image"))]

    def test_a_cve_added_to_a_user_s_image_is_told_by_name_once(self):
        web = {"web": ("nginx:1.27-alpine", ["CVE-2099-0001"])}
        posted = self.told("web01", web)
        self.assertEqual(posted["title"], "[HIGH] web01: 新しい対応 1 種類")
        posted = self.told("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001", "CVE-2099-0002"])})
        self.assertEqual(posted["title"], "[HIGH] web01: CVE が増えた対応 1 種類")
        self.assertIn("・コンテナイメージ nginx に脆弱性（web01）: CVE-2099-0002", posted["text"])
        self.assertNotIn("CVE-2099-0001", posted["text"])
        self.assertEqual([c["cves"] for c in self.cards("web01")], [["CVE-2099-0001", "CVE-2099-0002"]])
        self.assertEqual(self.scan("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001", "CVE-2099-0002"])}), [])

    def test_a_cve_added_to_a_kiz_part_is_told_by_name_once(self):
        # pinned by tag first, then by tag@digest (versions.env since 2026-11-21): the same card
        zabbix = "zabbix/zabbix-server-pgsql:ubuntu-7.0.20"
        wazuh = "wazuh/wazuh-manager:4.14.10@sha256:" + "b" * 64
        parts = {"kiz-zabbix-server-1": (zabbix, ["CVE-2099-0101"]), "kiz-wazuh.manager-1": (wazuh, ["CVE-2099-0201"])}
        posted = self.told("kiz server", parts)
        self.assertEqual(posted["title"], "[HIGH] kiz server: 新しい対応 1 種類")
        grown = {**parts, "kiz-zabbix-server-1": (zabbix + "@sha256:" + "a" * 64, ["CVE-2099-0101", "CVE-2099-0102"])}
        posted = self.told("kiz server", grown)
        self.assertEqual(posted["title"], "[HIGH] kiz server: CVE が増えた対応 1 種類")
        self.assertIn("・kiz の部品に脆弱性（kiz server）: CVE-2099-0102\n", posted["text"])
        self.assertNotIn("CVE-2099-0201", posted["text"])
        self.assertEqual({c["where"].split("（")[0]: (c["key"], c["cves"]) for c in self.cards("kiz server")},
                         {"コンテナ kiz-zabbix-server-1": ("vuln|kiz-image", ["CVE-2099-0101", "CVE-2099-0102"]),
                          "コンテナ kiz-wazuh.manager-1": ("vuln|kiz-image", ["CVE-2099-0201"])})
        self.assertEqual(self.scan("kiz server", grown), [])

    def test_one_image_at_two_places_that_gains_a_cve_is_one_line(self):
        self.told("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001"]), "worker": ("nginx:1.27-alpine", ["CVE-2099-0001"])})
        posted = self.told("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001", "CVE-2099-0002"]),
                                     "worker": ("nginx:1.27-alpine", ["CVE-2099-0001", "CVE-2099-0002"])})
        self.assertEqual(posted["title"], "[HIGH] web01: CVE が増えた対応 1 種類")
        self.assertEqual(posted["text"].count("CVE-2099-0002"), 1)
        self.assertEqual(sorted(c["where"] for c in self.cards("web01")),
                         ["コンテナ web（nginx:1.27-alpine）", "コンテナ worker（nginx:1.27-alpine）"])

    def test_a_cve_past_the_eight_lines_of_evidence_is_told_and_each_cve_is_listed_once(self):
        nine = [f"CVE-2099-00{i:02d}" for i in range(1, 10)]
        self.told("web01", {"web": ("nginx:1.27-alpine", nine + ["CVE-2099-0001"])})   # Trivy lists one twice
        posted = self.told("web01", {"web": ("nginx:1.27-alpine", nine + ["CVE-2099-0099=CRITICAL"])})
        self.assertEqual(posted["title"], "[CRITICAL] web01: 新しい対応 1 種類")   # risen to Critical: told whole
        posted = self.told("web01", {"web": ("nginx:1.27-alpine", nine + ["CVE-2099-0099=CRITICAL", "CVE-2099-0098"])})
        self.assertEqual(posted["title"], "[CRITICAL] web01: CVE が増えた対応 1 種類")
        self.assertIn("・コンテナイメージ nginx に脆弱性（web01）: CVE-2099-0098\n", posted["text"])
        [card] = self.cards("web01")
        self.assertNotIn("CVE-2099-0098", " ".join(card["evidence"]))   # past the eight lines the card shows
        self.assertEqual(card["cves"], nine + ["CVE-2099-0098", "CVE-2099-0099"])

    def test_an_image_that_could_not_be_scanned_keeps_its_cves_and_is_told_only_what_came_after(self):
        self.told("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001"])})
        self.assertEqual(self.scan("web01", {"web": ("nginx:1.27-alpine", [])}, unreadable=("nginx:1.27-alpine",)), [])
        self.assertEqual([c.get("cves") for c in self.cards("web01")], [["CVE-2099-0001"]])
        posted = self.told("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001", "CVE-2099-0002"])})
        self.assertIn("・コンテナイメージ nginx に脆弱性（web01）: CVE-2099-0002\n", posted["text"])
        self.assertNotIn("CVE-2099-0001", posted["text"])

    def test_an_image_card_stored_by_the_kiz_before_this_one_is_not_told_as_grown(self):
        from kiz_core import findings as store
        self.scan("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001"])})
        path = store._path("web01", self.found)
        before = json.loads(path.read_text())
        for f in before["findings"]:
            f.pop("cves", None)   # as the kiz before this one stored it
        path.write_text(json.dumps(before))
        self.assertEqual(self.scan("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001", "CVE-2099-0002"])}), [])
        posted = self.told("web01", {"web": ("nginx:1.27-alpine", ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"])})
        self.assertIn("・コンテナイメージ nginx に脆弱性（web01）: CVE-2099-0003", posted["text"])
        self.assertNotIn("CVE-2099-0002", posted["text"])


if __name__ == "__main__":
    unittest.main()

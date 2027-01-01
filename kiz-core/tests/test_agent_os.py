"""The OS packages of a server, from its kiz agent (docs/decisions.md 78.): the kiz agent sends the fields of the package
database Trivy judges by, kiz-core writes them where the scan container reads them, the container runs Trivy's rootfs
scan on them, and kiz-core turns the report into the cards of the source "kiz-agent-os" (the same judgement as a PC's
SSH scan, findings/build.py). Of the two, the dashboard shows the newer look at the server's OS.

The chain runs the real kiz agent, the real wazuh.Spool and the real scan script; only Trivy is a stand-in
(FAKE_TRIVY): it reads the dpkg database it is given and finds openssl 3.0.2-0ubuntu1.10 vulnerable, as Trivy's report
says it."""

import datetime as dt
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from kiz_core import agent_apps, agent_files, agent_os, findings as store
from kiz_core.dashboard import collect
from kiz_core.findings import build
from kiz_core.findings.eol import EolDB

from tests.test_agent_apps import SCAN, Chain, TZ

OS_RELEASE = ('PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.5 LTS (Jammy Jellyfish)"\n'
              'VERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\n')
LSB_RELEASE = "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION=\"Ubuntu 22.04.5 LTS\"\n"
EOL = {"ubuntu": [{"cycle": "22.04", "eol": "2032-04-01"}]}   # far: no card, a row of the 期限 tab


def stanza(name, version, status="install ok installed", source=None, description=True):
    """one package of /var/lib/dpkg/status, as dpkg writes it"""
    lines = [f"Package: {name}", f"Status: {status}", "Priority: optional", "Section: libs", "Installed-Size: 1234",
             "Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", "Architecture: amd64",
             "Multi-Arch: same"]
    if source:
        lines.append(f"Source: {source}")
    lines += [f"Version: {version}", "Depends: libc6 (>= 2.34)",
              "Conffiles:\n /etc/ssl/openssl.cnf 0123456789abcdef0123456789abcdef"]
    if description:
        lines.append(f"Description: the {name} package\n A long description of {name}.\n .\n It says much more.")
    return "\n".join(lines) + "\n"


def dpkg_status(openssl="3.0.2-0ubuntu1.10", extra=""):
    return "\n".join([
        stanza("openssl", openssl),
        stanza("libssl3", openssl, source="openssl"),
        # its binary and source versions differ: Trivy judges lvm2 by the source's
        stanza("dmsetup", "2:1.02.175-2.1ubuntu4", source="lvm2 (2.03.11-2.1ubuntu4)"),
        stanza("oldpkg", "1.0", status="deinstall ok config-files"),
    ]) + extra


# Trivy, as the scan script runs it: `trivy fs|rootfs <options> -o <report> <folder>`. rootfs reads the dpkg database
# and the os-release under the folder it is given; fs reads Gemfile.lock files (tests.test_agent_apps).
FAKE_TRIVY = r'''#!/usr/bin/env python3
import json, os, re, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["FAKE_TRIVY_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
if os.environ.get("FAKE_TRIVY_FAIL") and args[0] in os.environ["FAKE_TRIVY_FAIL"].split(","):
    print("FATAL: sample failure", file=sys.stderr)
    sys.exit(1)
out, root = Path(args[args.index("-o") + 1]), Path(args[-1])
KERNEL_ADVISORIES = {"linux-aws": [("CVE-2099-3001", "6.8.0-1009.9", "HIGH"), ("CVE-2099-3002", "6.8.0-1070.76", "CRITICAL")]}
# advisories published since (FAKE_TRIVY_MORE="openssl:CVE-2099-1002,linux-aws:CVE-2099-3003"): each fixed where
# its package's first advisory is, as Trivy's database has them after its next update. "openssl" names the binary
# package only; "src:openssl" names the source package, so every binary package of it (openssl, libssl3) gets it.
# "openssl:CVE-2099-1003=CRITICAL": an advisory of that severity (HIGH when not named)
for more in filter(None, os.environ.get("FAKE_TRIVY_MORE", "").split(",")):
    pkg, _, cve = more.partition(":")
    if pkg == "linux-aws":
        KERNEL_ADVISORIES["linux-aws"].append((cve, "6.8.0-1009.9", "HIGH"))
MORE = [(pkg, *cve.partition("=")[::2]) for pkg, cve in (m.rsplit(":", 1) for m in
        os.environ.get("FAKE_TRIVY_MORE", "").split(",") if m and not m.startswith("linux-"))]


def key(v):
    return [int(x) for x in re.findall(r"[0-9]+", v)]


def split(v, pre):
    epoch, _, rest = v.rpartition(":")
    up, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return {pre + "Version": up, **({pre + "Release": rev} if rev else {}), **({pre + "Epoch": int(epoch)} if epoch else {})}


results = []
if args[0] == "rootfs":
    # as the pinned Trivy (0.76.2): Ubuntu by its lsb-release, Debian by its debian_version; os-release alone is
    # "Unsupported os" (checked on 2026-11-28)
    lsb, deb = root / "etc/lsb-release", root / "etc/debian_version"
    osr = {}
    if lsb.is_file():
        f = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', lsb.read_text(), re.M))
        osr = {"ID": f.get("DISTRIB_ID", "").lower(), "VERSION_ID": f.get("DISTRIB_RELEASE", "")}
    elif deb.is_file():
        osr = {"ID": "debian", "VERSION_ID": deb.read_text().strip()}
    status = root / "var/lib/dpkg/status"
    if osr.get("ID") and status.is_file():
        pkgs, vulns = [], []
        for para in status.read_text().split("\n\n"):
            f = dict(re.findall(r"^([A-Za-z-]+): (.*)$", para, re.M))
            if f.get("Status") != "install ok installed":
                continue
            src = f.get("Source", f["Package"])
            m = re.fullmatch(r"(\S+) \((\S+)\)", src)
            src_name, src_ver = (m.group(1), m.group(2)) if m else (src, f["Version"])
            # as Trivy's dpkg analyzer: the epoch, the upstream version and the revision apart
            pkgs.append({"Name": f["Package"], **split(f["Version"], ""), "SrcName": src_name, **split(src_ver, "Src")})
            if (f["Package"] == "openssl" and f["Version"] == "3.0.2-0ubuntu1.10") or f["Package"].startswith("-"):
                vulns.append({"VulnerabilityID": "CVE-2099-1001", "PkgName": f["Package"], "InstalledVersion": f["Version"],
                              "FixedVersion": "3.0.2-0ubuntu1.18", "Severity": "HIGH", "Title": "sample openssl vulnerability"})
            if f["Version"] == "3.0.2-0ubuntu1.10":
                vulns += [{"VulnerabilityID": cve, "PkgName": f["Package"], "InstalledVersion": f["Version"],
                           "FixedVersion": "3.0.2-0ubuntu1.18", "Severity": sev or "HIGH", "Title": f"sample {cve}"}
                          for pkg, cve, sev in MORE if pkg in (f["Package"], "src:" + src_name)]
            # Ubuntu's advisories of the kernel name its source package: every binary package of it is vulnerable
            for cve, fixed, severity in KERNEL_ADVISORIES.get(src_name, []):
                if key(src_ver) < key(fixed):
                    vulns.append({"VulnerabilityID": cve, "PkgName": f["Package"], "InstalledVersion": f["Version"],
                                  "FixedVersion": fixed, "Severity": severity, "Title": f"sample kernel vulnerability {cve}"})
        results.append({"Target": f"{root} ({osr['ID']} {osr['VERSION_ID']})", "Class": "os-pkgs", "Type": osr["ID"],
                        "Packages": pkgs if "--list-all-pkgs" in args else [], "Vulnerabilities": vulns})
else:
    skip = [Path(args[i + 1]) for i, a in enumerate(args) if a == "--skip-dirs"]
    for p in sorted(root.rglob("Gemfile.lock")):
        if any(s in p.parents for s in skip):
            continue
        vulns = []
        if "rack (2.2.0)" in p.read_text():
            vulns += [{"VulnerabilityID": cve, "PkgName": "rack", "InstalledVersion": "2.2.0",
                       "FixedVersion": "2.2.8", "Severity": "HIGH", "Title": "sample vulnerability"}
                      for cve in ["CVE-2099-0001"] + [c for pkg, c, _ in MORE if pkg == "rack"]]
        results.append({"Target": str(p.relative_to(root)), "Class": "lang-pkgs", "Type": "bundler", "Vulnerabilities": vulns})
out.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": str(root), "ArtifactType": "filesystem", "Results": results}))
'''


class OsChain(Chain):
    """web01, an Ubuntu 22.04 server with its kiz agent; kiz-core's round and the scan container's round."""

    def setUp(self):
        super().setUp()
        trivy = Path(self.scan_env["PATH"].split(":")[0]) / "trivy"
        trivy.write_text(FAKE_TRIVY)
        self.ubuntu()

    def ubuntu(self, status=None, release=OS_RELEASE):
        (self.root / "etc").mkdir(exist_ok=True)
        (self.root / "etc/os-release").write_text(release)
        (self.root / "etc/lsb-release").write_text(LSB_RELEASE)
        (self.root / "var/lib/dpkg").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/dpkg/status").write_text(dpkg_status() if status is None else status)

    def sync(self):
        return agent_apps.sync(self.spool_root, self.scan_dir, self.found, notify=self.sent.append, tz=TZ,
                               unsent_path=self.unsent, db=EolDB(fetch=lambda p: EOL.get(p, []), cache_dir=None),
                               now=self.now)

    def scan(self, fail="", more=""):
        """the scan container's round; more: advisories Trivy's database has gained (FAKE_TRIVY_MORE)"""
        env = {**self.scan_env, **({"FAKE_TRIVY_FAIL": fail} if fail else {}), **({"FAKE_TRIVY_MORE": more} if more else {})}
        return subprocess.run(["sh", str(SCAN)], env=env, capture_output=True, text=True, timeout=60)

    def os_stored(self):
        """what the dashboard reads of the kiz agent's OS look, from the disk"""
        return json.loads((self.found / "kiz-agent-os.json").read_text())

    def os_cards(self, kind=None):
        return [f for f in self.os_stored()["findings"] if kind is None or f["kind"] == kind]

    def os_asset(self):
        return next(a for a in self.os_stored()["assets"] if a["name"] == "web01")

    def shown(self):
        """the cards the dashboard shows for web01's OS packages, from every source on the disk"""
        return [f for src in store.load_all(self.found) for f in src.get("findings") or []
                if f.get("asset") == "web01" and f.get("kind") == "vuln" and not f.get("app")]

    def run_dir(self):
        return self.scan_dir / "in" / "005" / self.latest()["result"]["run"]

    def pc_scan(self, collected, openssl_card=True, kernel_cards=(), kernel_at=None):
        """a PC's ./kiz scan web01 stored at `collected` (ISO time): its OS cards made by the judgement ingest-host
        uses (build.vuln_findings on Trivy's rootfs report), an app card and a package only the PC's list has"""
        vulns = [{"VulnerabilityID": "CVE-2099-1001", "PkgName": "openssl", "InstalledVersion": "3.0.2-0ubuntu1.10",
                  "FixedVersion": "3.0.2-0ubuntu1.18", "Severity": "HIGH", "Title": "sample openssl vulnerability"}]
        report = {"Results": [{"Target": "web01 (ubuntu 22.04)", "Class": "os-pkgs", "Type": "ubuntu",
                               "Vulnerabilities": vulns if openssl_card else []}]}
        cards = build.vuln_findings(report, "web01", "サーバ", "", None)
        app = {"id": "pc-app-card", "kind": "vuln", "level": "high", "asset": "web01", "assetGroup": "サーバ",
               "app": "/srv/shop", "key": "vuln|bundler|rack", "title": "rack に脆弱性", "where": "/srv/shop/Gemfile.lock",
               "next": "x", "cause": "x", "evidence": [], "steps": [], "verify": "x"}
        result = {"source": "web01", "group": "サーバ", "collected": collected, "findings": cards + list(kernel_cards) + [app],
                  "inventory": [], "assets": [{"name": "web01", "group": "サーバ", "packages": [["pc-only", "1.0"]],
                                                "info": {}, **({"kernelAt": kernel_at} if kernel_at else {})}]}
        store.save(result, self.found)

    def iso(self, hours=0):
        return dt.datetime.fromtimestamp(self.now + hours * 3600, TZ).isoformat(timespec="seconds")

    def package_names(self):
        return {p[0] for p in collect.packages(store.load_all(self.found))["hosts"]["web01"]}


class OsPackagesTest(OsChain):

    def test_a_vulnerable_os_package_becomes_a_card_once_the_scan_container_has_scanned_the_list(self):
        self.run_and_keep()
        self.sync()
        self.assertEqual(self.os_cards("vuln"), [])                     # not scanned yet: no card, and said
        self.assertEqual(self.os_asset()["osState"], "scanning")
        self.scan()
        self.sync()
        [card] = self.os_cards("vuln")
        self.assertEqual((card["level"], card["asset"], card["key"]), ("high", "web01", "vuln|ubuntu|openssl"))
        self.assertIn("3.0.2-0ubuntu1.10 → 3.0.2-0ubuntu1.18", card["where"])
        self.assertTrue(any("CVE-2099-1001" in e for e in card["evidence"]), card["evidence"])
        self.assertEqual(self.os_asset()["osState"], "scanned")
        # the new High card is sent once, naming the server
        self.assertEqual(len(self.sent), 1)
        self.assertIn("web01", self.sent[0].message)
        self.sync()
        self.assertEqual(len(self.sent), 1)
        # what the dashboard shows of web01's OS packages
        self.assertEqual([f["key"] for f in self.shown()], ["vuln|ubuntu|openssl"])

    def test_only_the_fields_trivy_judges_by_leave_the_server(self):
        lines = self.run_and_keep()
        self.sync()
        status = (self.run_dir() / "os/var/lib/dpkg/status").read_text()
        self.assertIn("Package: dmsetup\nStatus: install ok installed\n", status)
        self.assertIn("Source: lvm2 (2.03.11-2.1ubuntu4)", status)
        self.assertIn("Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", status)
        for gone in ("Description:", "Conffiles:", "/etc/ssl/openssl.cnf", "Depends:", "It says much more"):
            self.assertNotIn(gone, status)
        self.assertEqual((self.run_dir() / "os/etc/os-release").read_text(), OS_RELEASE)
        self.assertEqual((self.run_dir() / "os/etc/lsb-release").read_text(), LSB_RELEASE)   # Trivy tells Ubuntu by it
        # the list is its own kind of line, not an app: the run's apps count stays the apps'
        self.assertTrue(any(l.get("type") == "os" for l in lines))
        self.assertEqual(self.latest()["result"]["done"]["checked"], 0)

    def test_the_scan_container_runs_trivy_s_rootfs_scan_on_the_list_once_without_asking_the_network(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.round()
        rootfs = [c for c in self.trivy_calls() if c[0] == "rootfs"]
        [call] = rootfs
        for flag in ("--offline-scan", "--skip-version-check", "--disable-telemetry", "--list-all-pkgs", "--ignore-unfixed"):
            self.assertIn(flag, call)
        self.assertEqual(call[-1], str(self.run_dir() / "os"))
        [fs] = [c for c in self.trivy_calls() if c[0] == "fs"]
        self.assertEqual(fs[fs.index("--skip-dirs") + 1], str(self.run_dir() / "os"))   # not judged twice
        self.scan()
        self.assertEqual(len([c for c in self.trivy_calls() if c[0] == "rootfs"]), 1)      # once per run

    def test_the_packages_are_searchable_and_the_os_end_of_life_is_shown(self):
        self.round()
        packages = {tuple(p) for p in self.os_asset()["packages"]}
        names = {p[0] for p in packages}
        # by its source package too (lvm2); dmsetup's epoch (2:) Trivy keeps apart, so it is searched by 1.02.175
        self.assertTrue({"openssl", "libssl3", "lvm2"} <= names, names)
        self.assertIn(("dmsetup", "1.02.175"), packages)
        self.assertNotIn("oldpkg", names)                                                # removed, its config kept
        self.assertTrue({"openssl", "lvm2"} <= self.package_names())                    # the dashboard's search
        self.assertEqual(self.os_cards("eol"), [])                                       # 2032: no card yet
        [row] = [i for i in self.os_stored()["inventory"] if i.get("asset") == "web01"]
        self.assertIn("ubuntu", json.dumps(row, ensure_ascii=False))

    def test_an_updated_package_takes_its_card_away_with_the_next_run(self):
        self.round()
        self.assertEqual(len(self.os_cards("vuln")), 1)
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18"))
        self.later(25)
        self.round()
        self.assertEqual(self.os_cards("vuln"), [])
        self.assertEqual(self.shown(), [])

    def test_the_cards_are_kept_on_disk_and_read_back_by_the_next_round(self):
        self.round()
        before = self.os_stored()
        self.sync()
        self.assertEqual(self.os_stored(), before)


class NotCheckedTest(OsChain):

    def test_a_scan_that_failed_keeps_the_cards_says_so_and_is_tried_again_an_hour_later(self):
        self.round()
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18"))
        self.later(25)
        self.run_and_keep()
        self.sync()
        r = self.scan(fail="rootfs")
        self.assertIn("Trivy failed on the OS packages of agent 005", r.stderr)
        self.sync()
        self.assertEqual(len(self.os_cards("vuln")), 1)                # not checked is not "fixed"
        self.assertEqual(self.os_asset()["osState"], "scan_failed")
        self.scan()
        self.assertEqual(len([c for c in self.trivy_calls() if c[0] == "rootfs"]), 2)      # not again within the hour
        run = self.latest()["result"]["run"]
        failed = self.scan_dir / "out" / "005" / f"{run}.os.failed"
        os.utime(failed, (failed.stat().st_mtime - 3700,) * 2)
        self.scan()
        self.sync()
        self.assertEqual(self.os_cards("vuln"), [])
        self.assertEqual(self.os_asset()["osState"], "scanned")
        self.assertFalse(failed.exists())
        self.assertTrue((self.scan_dir / "out" / "005" / f"{run}.os.json").exists())

    def test_a_list_not_whole_keeps_the_cards_and_says_so(self):
        self.round()
        self.later(25)
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18"))
        self.run_and_keep(drop=lambda l: l.get("type") == "file" and l.get("app") == "os" and l.get("part") == 1)
        self.sync()
        self.assertEqual(len(self.os_cards("vuln")), 1)
        self.later(3)
        self.sync()
        self.assertEqual(len(self.os_cards("vuln")), 1)
        self.assertEqual(self.os_asset()["osState"], "not_whole")

    def test_a_server_without_dpkg_says_its_os_packages_are_not_checked_by_the_kiz_agent(self):
        (self.root / "var/lib/dpkg/status").unlink()
        (self.root / "var/lib/rpm").mkdir(parents=True)
        (self.root / "var/lib/rpm/rpmdb.sqlite").write_bytes(b"SQLite format 3\0")
        self.round()
        self.assertEqual(self.os_cards("vuln"), [])
        self.assertEqual(self.os_asset()["osState"], "unsupported")
        self.assertIn("rpm", self.os_asset()["info"]["kiz agent の OS の検査"])
        self.assertEqual([c for c in self.trivy_calls() if c[0] == "rootfs"], [])

    def test_a_package_database_the_agent_cannot_read_keeps_the_cards(self):
        self.round()
        self.later(25)
        (self.root / "var/lib/dpkg/status").chmod(0)
        if os.access(self.root / "var/lib/dpkg/status", os.R_OK):
            self.skipTest("root reads any file")
        self.round()
        self.assertEqual(len(self.os_cards("vuln")), 1)
        self.assertEqual(self.os_asset()["osState"], "unreadable")

    def test_a_run_of_a_version_3_kiz_agent_has_no_os_look_and_its_apps_are_still_used(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n  specs:\n    rack (2.2.0)\n"})
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        # what a version 3 kiz agent sends: the same, without the OS list
        lines = [l for l in lines if l.get("type") != "os" and l.get("app") != "os"]
        for l in lines:
            if l.get("type") == "done":
                l["agent"] = "3"
        self.run_and_keep(lines=lines)
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "old_agent")
        self.assertEqual(len(self.cards("vuln")), 1)                  # the apps' card (kiz-agent-apps)

    def test_a_report_that_is_not_trivy_s_json_is_a_failed_scan(self):
        self.run_and_keep()
        self.sync()
        self.scan()
        report = next((self.scan_dir / "out" / "005").glob("*.os.json"))
        report.write_text('{"SchemaVersion": 1}')
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "scan_failed")


class NewestLookTest(OsChain):
    """A PC's SSH scan (the source of the server's name) and the kiz agent's look (kiz-agent-os) both judge the OS
    packages: the dashboard shows the newer one."""

    def test_the_kiz_agent_s_newer_look_replaces_an_older_pc_scan_s_os_cards_and_packages(self):
        self.pc_scan(self.iso(-48), openssl_card=True)
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18"))       # updated since the PC looked
        self.round()
        self.assertEqual(self.shown(), [])
        names = self.package_names()
        self.assertIn("lvm2", names)                                 # the kiz agent's list, not the PC's
        self.assertNotIn("pc-only", names)
        # the PC scan's other cards (its apps) stay
        self.assertIn("pc-app-card", [f["id"] for src in store.load_all(self.found) for f in src["findings"]])

    def test_a_pc_scan_newer_than_the_kiz_agent_s_look_is_shown_instead(self):
        self.round()
        self.later(1)
        self.pc_scan(self.iso(), openssl_card=False)                 # fixed and checked again from the PC
        self.assertEqual(self.shown(), [])
        self.sync()                                                  # the agent's report of the run before: not newer
        self.assertEqual(self.shown(), [])
        self.assertEqual(self.package_names(), {"pc-only"})

    def test_a_card_a_pc_scan_already_sent_is_not_sent_again_by_the_kiz_agent_s_first_look(self):
        self.pc_scan(self.iso(-1), openssl_card=True)
        self.round()
        self.assertEqual(len(self.os_cards("vuln")), 1)
        self.assertEqual(self.sent, [])


class ScanScriptTest(OsChain):

    def test_a_run_without_an_os_folder_gets_no_rootfs_scan(self):
        (self.root / "var/lib/dpkg/status").unlink()
        self.round()
        self.assertEqual([c for c in self.trivy_calls() if c[0] == "rootfs"], [])

    def test_the_os_report_of_a_run_kiz_core_no_longer_has_is_removed(self):
        self.round()
        first = self.latest()["result"]["run"]
        self.later(25)
        self.round()
        names = sorted(p.name for p in (self.scan_dir / "out" / "005").iterdir())
        self.assertFalse(any(n.startswith(first) for n in names), names)
        self.assertTrue(any(n.endswith(".os.json") for n in names), names)


class InputTest(OsChain):

    def test_kiz_server_s_own_agent_is_the_server_kiz_server(self):
        self.agent_name = "kiz-server"
        self.round()
        self.assertEqual({a["name"] for a in self.os_stored()["assets"]}, {"kiz server"})

    def test_an_os_list_naming_another_file_is_not_used_and_nothing_is_written_for_it(self):
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        import base64
        shadow = base64.b64encode(b"etc/shadow").decode()
        for l in lines:
            if l.get("type") == "os":
                l["files"][0]["n64"] = shadow
        status64 = base64.b64encode(b"var/lib/dpkg/status").decode()
        for l in lines:
            if l.get("type") == "file" and l.get("app") == "os" and l["n64"] == status64:
                l["n64"] = shadow
        self.run_and_keep(lines=lines)
        self.sync()
        self.assertFalse((self.run_dir() / "os").exists())
        self.assertFalse(any(p.name == "shadow" for p in self.scan_dir.rglob("*")))
        self.assertEqual(self.os_asset()["osState"], "bad")

    def test_a_run_whose_os_line_is_lost_waits_then_keeps_the_cards(self):
        self.round()
        self.later(25)
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18"))
        self.run_and_keep(drop=lambda l: l.get("type") == "os")
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "waiting")
        self.later(3)
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "not_whole")
        self.assertEqual(len(self.os_cards("vuln")), 1)

    def test_a_scan_under_the_name_kiz_agent_os_is_refused(self):
        from kiz_core import __main__ as cli
        self.assertTrue(cli._own_source("kiz-agent-os", "rename it"))


class ReviewTest(OsChain):

    def test_a_debian_server_is_told_by_its_debian_version(self):
        (self.root / "etc/lsb-release").unlink()
        (self.root / "etc/debian_version").write_text("12.8\n")
        self.round()
        self.assertEqual((self.run_dir() / "os/etc/debian_version").read_text(), "12.8\n")
        self.assertEqual(self.os_asset()["osState"], "scanned")
        self.assertEqual([c["key"] for c in self.os_cards("vuln")], ["vuln|debian|openssl"])
        self.assertIn(build.KERNEL_NOT_UBUNTU, self.os_asset()["info"][agent_os.FACT])

    def test_a_server_trivy_cannot_tell_the_os_of_keeps_the_cards_and_says_the_scan_failed(self):
        self.round()
        self.later(25)
        (self.root / "etc/lsb-release").unlink()                       # Trivy: "Unsupported os"
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18"))
        (self.root / "etc/lsb-release").unlink()
        self.round()
        self.assertEqual(len(self.os_cards("vuln")), 1)
        self.assertEqual(self.os_asset()["osState"], "scan_failed")

    def test_a_package_named_like_an_option_makes_no_card(self):
        self.ubuntu(dpkg_status(extra="\n" + stanza("-oops", "1.0")))
        self.round()
        self.assertEqual([c["key"] for c in self.os_cards("vuln")], ["vuln|ubuntu|openssl"])
        self.assertFalse(any("-oops" in json.dumps(c) for c in self.os_cards()))

    def test_an_os_list_with_one_of_its_files_left_out_is_not_used(self):
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        import base64
        release64 = base64.b64encode(b"etc/os-release").decode()
        for l in lines:
            if l.get("type") == "os":
                l["files"] = [i for i in l["files"] if i["n64"] != release64]
        self.run_and_keep(lines=[l for l in lines if not (l.get("app") == "os" and l.get("n64") == release64)])
        self.sync()
        self.assertFalse((self.run_dir() / "os").exists())
        self.assertEqual(self.os_asset()["osState"], "bad")

    def test_a_newer_pc_scan_that_could_not_read_the_packages_does_not_hide_the_kiz_agent_s_look(self):
        self.round()
        self.later(1)
        self.pc_scan(self.iso(), openssl_card=False)
        result = store.previous("web01", self.found)
        result["assets"][0]["packagesAt"] = self.iso(-48)            # the list kept from an older scan
        store.save(result, self.found)
        self.assertEqual([f["key"] for f in self.shown()], ["vuln|ubuntu|openssl"])
        self.assertIn("lvm2", self.package_names())

    def test_kiz_agent_os_is_no_target_of_kiz_scan(self):
        from kiz_core import scan_status
        self.round()
        rows = scan_status.rows(None, store.load_all(self.found), dt.datetime.fromtimestamp(self.now, TZ))
        self.assertNotIn("kiz-agent-os", [r["name"] for r in rows])

    def test_a_report_that_names_the_os_but_lists_no_package_keeps_the_cards(self):
        self.round()
        self.later(25)
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18"))
        self.run_and_keep()
        self.sync()
        self.scan()
        run = self.latest()["result"]["run"]
        report = self.scan_dir / "out" / "005" / f"{run}.os.json"
        report.write_text(json.dumps({"SchemaVersion": 2, "Results": [
            {"Target": "x (ubuntu 22.04)", "Class": "os-pkgs", "Type": "ubuntu", "Packages": [], "Vulnerabilities": []}]}))
        self.sync()
        self.assertEqual(len(self.os_cards("vuln")), 1)
        self.assertEqual(self.os_asset()["osState"], "scan_failed")


class CodeRabbitTest(OsChain):
    """PR #56 and #58's review (2026-11-28)."""

    def test_a_server_whose_kiz_agent_has_sent_no_whole_run_is_not_said_to_have_no_package_database(self):
        (self.root / "opt/kiz-agent/betterleaks").unlink()              # every run: "no_scanner", none used
        lines = self.run_and_keep()
        self.assertEqual(next(l for l in lines if l.get("type") == "done")["status"], "no_scanner")
        self.sync()
        text = self.os_asset()["info"]["kiz agent の OS の検査"]
        self.assertNotIn("データベース（dpkg、rpm）がありません", text)
        self.assertNotEqual(self.os_asset()["osState"], "none")

    def test_a_server_whose_file_cannot_be_read_now_keeps_its_cards_and_says_it_is_not_checked(self):
        self.round()
        host = self.spool_root / "005" / "host.json"
        host.chmod(0)
        if os.access(host, os.R_OK):
            self.skipTest("root reads any file")
        self.addCleanup(host.chmod, 0o644)
        self.sync()
        self.assertEqual(len(self.os_cards("vuln")), 1)
        self.assertEqual(self.os_asset()["osState"], "unreadable")
        self.assertNotIn("検査しました", self.os_asset()["info"]["kiz agent の OS の検査"])

    def test_of_a_pc_scan_and_the_kiz_agent_s_look_one_os_end_of_life_row_is_left(self):
        self.round()
        self.later(1)
        result = {"source": "web01", "group": "サーバ", "collected": self.iso(), "findings": [],
                  "inventory": [{"asset": "web01", "assetGroup": "サーバ", "where": "web01（OS）", "product": "ubuntu",
                                 "cycle": "22.04", "label": "Ubuntu 22.04", "end": "2032-04-01", "days": 1950},
                                {"asset": "web01", "assetGroup": "サーバ", "app": "/srv/shop", "where": "/srv/shop/.ruby-version",
                                 "product": "ruby", "cycle": "3.4", "label": "Ruby 3.4", "end": "2028-03-31", "days": 800}],
                  "assets": [{"name": "web01", "group": "サーバ", "packages": [["pc-only", "1.0"]], "info": {}}]}
        store.save(result, self.found)
        rows = [i for src in store.load_all(self.found) for i in src.get("inventory") or [] if i.get("asset") == "web01"]
        self.assertEqual(len([i for i in rows if i.get("where") == "web01（OS）"]), 1)
        self.assertEqual(len([i for i in rows if i.get("app") == "/srv/shop"]), 1)     # an app's row stays

    def test_the_kiz_agent_s_look_is_as_old_as_its_first_line_not_its_last(self):
        # the run's first line came before a PC scan, its last after: the PC scan is the newer look
        lines = self.run_and_keep(drop=lambda l: l.get("type") == "done")
        self.later(1)
        self.pc_scan(self.iso(), openssl_card=False)
        self.later(1)
        self.run_and_keep(lines=[l for l in lines if l.get("type") == "done"])
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(self.shown(), [])
        self.assertEqual(self.package_names(), {"pc-only"})

    def test_a_list_bigger_unpacked_than_kiz_server_takes_is_said_too_big_by_the_agent_and_keeps_the_cards(self):
        self.round()
        self.later(25)
        # many packages: small once gzipped, over the limit unpacked (the agent's limit made small for the test)
        many = "".join(stanza(f"pkg{i}", "1.0", description=False) + "\n" for i in range(200))
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18", extra="\n" + many))
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0; KIZ_AGENT_FILE_BYTES=20000;")
        [head] = [l for l in lines if l.get("type") == "os"]
        self.assertEqual((head["status"], head["files"]), ("too_big", []))
        self.assertFalse(any(l.get("app") == "os" for l in lines if l.get("type") == "file"))
        self.run_and_keep(lines=lines)
        self.sync()
        self.assertEqual(len(self.os_cards("vuln")), 1)                  # not checked is not "fixed"
        self.assertEqual(self.os_asset()["osState"], "too_big")

    def test_the_list_measured_is_the_list_sent_even_when_dpkg_changes_it_meanwhile(self):
        # dpkg changes the database right after the agent's first read of it: a stand-in awk (the real one, then
        # the change) on the agent's PATH
        status = self.root / "var/lib/dpkg/status"
        changed = dpkg_status(extra="\n" + stanza("later", "1.0"))
        (Path(self.tmp.name) / "changed").write_text(changed)
        bin_dir = Path(self.tmp.name) / "awkbin"
        bin_dir.mkdir()
        real = shutil.which("awk")
        (bin_dir / "awk").write_text(f"""#!/bin/sh
{real} "$@"; rc=$?
for a in "$@"; do
  if [ "$a" = "{status}" ] && [ ! -e "{self.tmp.name}/read" ]; then : > "{self.tmp.name}/read"; cp "{self.tmp.name}/changed" "{status}"; fi
done
exit $rc
""")
        (bin_dir / "awk").chmod(0o755)
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;", env={"PATH": f"{bin_dir}:{os.environ['PATH']}"})
        self.assertIn("Package: later", status.read_text())                      # dpkg did change it
        self.run_and_keep(lines=lines)
        self.sync()
        sent = (self.run_dir() / "os/var/lib/dpkg/status").read_text()
        self.assertNotIn("Package: later", sent)        # what was measured: the first read
        self.assertIn("Package: openssl", sent)



class WayAround(OsChain):
    """When the kiz agent cannot send the OS list, the ledger says how to get the OS checked anyway: the PC's
    ./kiz scan of this server, whose look is then the one shown when it is the newer."""

    def said(self):
        return self.os_asset()["info"][agent_os.FACT]

    def pc_scan_hint(self, name):
        return (f"PC の kiz のフォルダで ./kiz scan {name} を実行すると、kiz agent を通さずに OS を検査します"
                "（kiz agent の結果より新しければ、その結果を画面に出します）")

    def too_big(self):
        # 200 packages: about 25 KB of the fields sent, over the limit made 20 KB for the test (the real one, 5 MB)
        many = "".join(stanza(f"pkg{i}", "1.0", description=False) + "\n" for i in range(200))
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18", extra="\n" + many))
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0; KIZ_AGENT_FILE_BYTES=20000;")
        self.run_and_keep(lines=lines)
        self.sync()


class WayAroundTest(WayAround):

    def test_a_list_too_big_names_the_pc_scan_of_this_server_and_that_scan_is_what_is_shown(self):
        self.round()
        self.later(25)
        self.too_big()
        self.assertEqual(self.os_asset()["osState"], "too_big")
        text = "OS のパッケージの一覧が大きすぎて（5 MB を超える）、kiz agent では送れませんでした。" + self.pc_scan_hint("web01")
        self.assertEqual(self.said(), text)
        self.assertEqual(len(self.shown()), 1)                           # the agent's card from before
        # the user runs the command on the PC: its look at the OS, newer than the agent's last one, is shown
        self.later(1)
        self.pc_scan(self.iso(), openssl_card=False)
        self.sync()
        self.assertEqual(self.shown(), [])
        self.assertEqual(self.package_names(), {"pc-only"})
        self.assertEqual(self.said(), text)                              # still true once the PC's look is shown

    def test_while_a_newer_run_is_awaited_the_way_around_is_still_said(self):
        self.round()
        self.later(25)
        self.too_big()
        self.later(25)
        self.run_and_keep(drop=lambda l: l.get("type") == "os")         # a newer run, its OS line not come yet
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "waiting")
        self.assertEqual(self.said(), "OS のパッケージの一覧が大きすぎて（5 MB を超える）、kiz agent では送れませんでした。"
                         + self.pc_scan_hint("web01") + "。新しい報告の行がそろうのを待っています（最初の行から 2 時間まで）")

    def test_a_list_over_the_run_s_line_limit_names_the_pc_scan_of_this_server(self):
        self.round()
        self.later(25)
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0; KIZ_AGENT_MAX_FILE_LINES=1;")
        [head] = [l for l in lines if l.get("type") == "os"]
        self.assertEqual(head["status"], "over_limit")
        self.run_and_keep(lines=lines)
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "over_limit")
        self.assertEqual(self.said(), "1 回の報告の行の上限を超えるため、kiz agent は OS のパッケージの一覧を送れませんでした。"
                         + self.pc_scan_hint("web01"))

    def test_an_rpm_server_names_the_pc_scan_of_this_server(self):
        (self.root / "var/lib/dpkg/status").unlink()
        (self.root / "var/lib/rpm").mkdir(parents=True)
        (self.root / "var/lib/rpm/rpmdb.sqlite").write_bytes(b"SQLite format 3\0")
        self.round()
        self.assertEqual(self.os_asset()["osState"], "unsupported")
        self.assertEqual(self.said(), "この OS（rpm）のパッケージは、kiz agent ではまだ検査しません。" + self.pc_scan_hint("web01"))

    def test_a_list_the_agent_cannot_read_names_no_pc_scan(self):
        # the agent reads as root: the ssh user of a PC scan reads less, so it is no way around
        self.round()
        self.later(25)
        (self.root / "var/lib/dpkg/status").chmod(0)
        if os.access(self.root / "var/lib/dpkg/status", os.R_OK):
            self.skipTest("root reads any file")
        self.round()
        self.assertEqual(self.os_asset()["osState"], "unreadable")
        self.assertEqual(self.said(), "OS のパッケージの一覧を読めませんでした。前の結果を出しています")


class WayAroundOfKizServerTest(WayAround):
    """kiz server's own kiz agent is named kiz-server: the ledger calls it "kiz server", ./kiz scan kiz-server"""

    agent_name = "kiz-server"

    def os_asset(self):
        return next(a for a in self.os_stored()["assets"] if a["name"] == "kiz server")

    def test_a_list_too_big_names_the_scan_of_kiz_server_by_the_name_kiz_scan_takes(self):
        self.round()
        self.later(25)
        self.too_big()
        self.assertEqual(self.said(), "OS のパッケージの一覧が大きすぎて（5 MB を超える）、kiz agent では送れませんでした。"
                         + self.pc_scan_hint("kiz-server"))


class PendingWordsTest(WayAround):
    """A newer run kiz server cannot read (a day of the spool it may not open) is kiz server's trouble, not the kiz
    agent's: the ledger says so, in the words the apps' ledger uses, not that the agent could not read the list."""

    def unreadable_newer_run(self):
        self.later(25)
        self.run_and_keep()
        day = max((self.spool_root / "005").glob("*.jsonl"))
        day.chmod(0)
        self.addCleanup(day.chmod, 0o640)
        if os.access(day, os.R_OK):
            self.skipTest("root reads any file")
        self.sync()

    def test_a_newer_run_kiz_server_cannot_read_is_said_as_kiz_server_s(self):
        self.round()
        self.unreadable_newer_run()
        self.assertEqual(self.os_asset()["osState"], "unreadable")
        # this PC's own kernel runs the agent here, and the list holds no kernel package: not judged, and said
        self.assertEqual(self.said(), "OS のパッケージ 4 件を検査しました（kiz agent の報告：2026-11-27 01:00）。"
                                      f"{build.KERNEL_UNKNOWN}。"
                                      "kiz server が kiz agent の報告の一部を読めませんでした。前の結果を出しています")
        self.assertEqual(len(self.shown()), 1)                           # the card from the run before stays
        # kiz server can read it again: the newer run is shown, nothing pending said
        for day in (self.spool_root / "005").glob("*.jsonl"):
            day.chmod(0o640)
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "scanned")
        self.assertNotIn("読めませんでした", self.said())

    def test_the_way_around_stays_said_while_a_newer_run_cannot_be_read(self):
        self.round()
        self.later(25)
        self.too_big()
        self.unreadable_newer_run()
        self.assertEqual(self.os_asset()["osState"], "unreadable")
        self.assertEqual(self.said(), "OS のパッケージの一覧が大きすぎて（5 MB を超える）、kiz agent では送れませんでした。"
                         + self.pc_scan_hint("web01") + "。kiz server が kiz agent の報告の一部を読めませんでした。前の結果を出しています")


def kernel(abi, version, parts=("image", "modules", "headers"), src="linux-aws"):
    """the dpkg stanzas of one AWS kernel, as Ubuntu ships it: the image signed apart (linux-signed-aws)"""
    signed = src.replace("linux-", "linux-signed-", 1)
    return "".join("\n" + stanza(f"linux-{p}-{abi}", version, source=signed if p == "image" else src) for p in parts)


META = "\n" + stanza("linux-aws", "6.8.0.1069.70", source="linux-meta-aws")


class KernelTest(OsChain):
    """web01 runs the AWS kernel 6.8.0-1008 and has 6.8.0-1069 installed (Ubuntu keeps the kernel before). The
    stand-in Trivy knows two advisories of linux-aws: CVE-2099-3001 fixed by 6.8.0-1009.9 (so by 1069 too) and
    CVE-2099-3002 fixed by 6.8.0-1070.76 (by no installed kernel)."""

    def setUp(self):
        super().setUp()
        self.ubuntu(dpkg_status(extra=kernel("6.8.0-1008-aws", "6.8.0-1008.8") + kernel("6.8.0-1069-aws", "6.8.0-1069.74")
                                + META))

    def run_on(self, release, drop=lambda line: False):
        """one kiz agent run on web01 while it runs `release` (uname -r), kept by wazuh-forward"""
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;", env=self.bin_dir(uname=f'#!/bin/sh\necho {release}\n'))
        return self.run_and_keep(lines, drop=drop)

    def kernel_cards(self):
        return {f["key"]: f for f in self.os_cards("vuln") if f["key"].startswith("vuln|kernel")}

    def test_the_running_kernel_s_vulnerabilities_become_a_restart_card_and_an_install_card(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        cards = self.kernel_cards()
        self.assertEqual(set(cards), {"vuln|kernel", "vuln|kernel|reboot"})
        # each CVE once, though Trivy names it on every package of the running kernel
        self.assertEqual([e.split()[0] for e in cards["vuln|kernel|reboot"]["evidence"]], ["CVE-2099-3001"])
        self.assertEqual([e.split()[0] for e in cards["vuln|kernel"]["evidence"]], ["CVE-2099-3002"])
        self.assertEqual(cards["vuln|kernel"]["steps"][0]["cmd"],
                         "sudo apt-get update && sudo apt-get install --only-upgrade --no-remove linux-aws")
        self.assertEqual(cards["vuln|kernel"]["level"], "critical")
        # no card per kernel package
        self.assertEqual([f["key"] for f in self.os_cards("vuln") if "linux-" in f["key"]], [])
        # both sent in one alert, and on the dashboard with the other OS cards
        self.assertEqual(len(self.sent), 1)
        self.assertIn("再起動待ち", self.sent[0].message)
        self.assertIn("修正版が入っていない", self.sent[0].message)
        self.assertEqual(sorted(f["key"] for f in self.shown()),
                         ["vuln|kernel", "vuln|kernel|reboot", "vuln|ubuntu|openssl"])

    def test_after_the_restart_only_what_no_installed_kernel_fixes_is_left(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        self.later(24)
        self.run_on("6.8.0-1069-aws")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(set(self.kernel_cards()), {"vuln|kernel"})
        self.assertEqual([e.split()[0] for e in self.kernel_cards()["vuln|kernel"]["evidence"]], ["CVE-2099-3002"])
        self.assertEqual(len(self.sent), 1)                       # nothing new: no second alert

    def test_a_newer_run_not_whole_yet_keeps_the_kernel_cards_and_sends_nothing_again(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        before = self.kernel_cards()
        self.assertEqual(set(before), {"vuln|kernel", "vuln|kernel|reboot"})
        self.later(24)
        # the next run's host line (now the newest in host.json) reached kiz server, its OS list not yet
        self.run_on("6.8.0-1069-aws", drop=lambda line: line.get("type") != "host")
        self.sync()
        self.assertEqual(self.kernel_cards(), before)
        self.assertEqual(len(self.sent), 1)

    def test_a_running_kernel_not_in_the_list_keeps_the_kernel_cards_and_says_it_is_not_known(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        before = self.kernel_cards()
        self.later(24)
        self.run_on("6.18.0-built-here")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(self.kernel_cards(), before)
        self.assertIn(build.KERNEL_UNKNOWN, self.os_asset()["info"][agent_os.FACT])
        self.assertEqual(len(self.sent), 1)
        # the next run that can tell judges again: the words go, the cards are the new judgement's
        self.later(24)
        self.run_on("6.8.0-1069-aws")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(set(self.kernel_cards()), {"vuln|kernel"})
        self.assertNotIn("判定していません", self.os_asset()["info"][agent_os.FACT])

    def test_a_run_whose_host_line_did_not_come_keeps_the_kernel_cards_and_says_the_report_has_no_kernel(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        before = self.kernel_cards()
        self.later(24)
        # the newer run's OS list came whole, its host line not: host.json still has the older run's kernel
        self.run_on("6.8.0-1069-aws", drop=lambda line: line.get("type") == "host")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(self.kernel_cards(), before)
        self.assertIn(build.KERNEL_NOT_SENT, self.os_asset()["info"][agent_os.FACT])

    def test_a_run_is_judged_by_its_own_kernel_though_a_newer_run_s_host_line_came_first(self):
        self.run_on("6.8.0-1008-aws")
        self.later(24)
        self.run_on("6.8.0-1069-aws", drop=lambda line: line.get("type") != "host")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(set(self.kernel_cards()), {"vuln|kernel", "vuln|kernel|reboot"})

    def test_the_kernel_cards_follow_the_newer_look_and_a_pc_scan_s_are_not_sent_again(self):
        # a PC's ./kiz scan web01 an hour before made the same two kernel cards (the ids are of the server and the
        # key), judged from the pinned Trivy's report of a server like it
        report = json.loads((Path(__file__).parent / "fixtures/trivy-ubuntu-24.04-aws-kernels.json").read_text())
        report["Results"][0]["Packages"] = [p for p in report["Results"][0]["Packages"] if "7.0.0" not in p["Name"]]
        pc_cards, _, _ = build.kernel_findings(report, "6.8.0-1008-aws", "web01", "サーバ")
        self.assertEqual(sorted(c["key"] for c in pc_cards), ["vuln|kernel", "vuln|kernel|reboot"])
        self.pc_scan(self.iso(-1), openssl_card=True, kernel_cards=pc_cards)
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(sorted(f["key"] for f in self.shown()), ["vuln|kernel", "vuln|kernel|reboot", "vuln|ubuntu|openssl"])
        # the kiz agent's newer look is the one shown (its stand-in Trivy's CVEs). No card is told new: the PC told
        # them. The stand-in's two CVEs, which the PC's cards (the pinned Trivy's) did not have, are told as come
        self.assertEqual({e.split()[0] for f in self.shown() if f["key"].startswith("vuln|kernel") for e in f["evidence"]},
                         {"CVE-2099-3001", "CVE-2099-3002"})
        [told] = self.sent
        self.assertEqual(told.title, "kiz agent: CVE が増えた対応 2 種類")
        self.assertEqual(sorted(re.findall(r"CVE-[0-9-]+", told.message)), ["CVE-2099-3001", "CVE-2099-3002"])
        # restarted into the fixed kernel and checked again from the PC: the agent's older look is not shown
        self.later(1)
        self.pc_scan(self.iso(), openssl_card=False, kernel_at=self.iso())
        self.sync()
        self.assertEqual(self.shown(), [])

    def test_a_newer_pc_scan_that_cannot_tell_the_kernel_leaves_the_agent_s_kernel_cards_shown(self):
        # web01 was restarted into a kernel built there; the first ./kiz scan web01 from a PC comes after
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        self.later(1)
        self.pc_scan(self.iso(), openssl_card=False)               # no kernelAt: it judged no kernel
        self.assertEqual(sorted(f["key"] for f in self.shown()), ["vuln|kernel", "vuln|kernel|reboot"])
        # a PC scan that judged the kernel is the newer look for it too
        self.later(1)
        self.pc_scan(self.iso(), openssl_card=False, kernel_at=self.iso())
        self.assertEqual(self.shown(), [])

    def test_a_pc_scan_that_judged_the_kernel_last_is_not_undone_by_a_later_agent_look_that_cannot(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        self.later(1)
        self.pc_scan(self.iso(), openssl_card=False, kernel_at=self.iso())    # restarted into a fixed kernel
        self.later(24)
        self.run_on("6.18.0-built-here")                                     # the agent's look keeps its old cards
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(set(self.kernel_cards()), {"vuln|kernel", "vuln|kernel|reboot"})
        self.assertEqual([f["key"] for f in self.shown() if f["key"].startswith("vuln|kernel")], [])

    def test_a_newer_agent_look_that_cannot_tell_the_kernel_leaves_the_pc_scan_s_kernel_cards_shown(self):
        report = json.loads((Path(__file__).parent / "fixtures/trivy-ubuntu-24.04-aws-kernels.json").read_text())
        report["Results"][0]["Packages"] = [p for p in report["Results"][0]["Packages"] if "7.0.0" not in p["Name"]]
        pc_cards, _, _ = build.kernel_findings(report, "6.8.0-1008-aws", "web01", "サーバ")
        self.pc_scan(self.iso(-1), openssl_card=False, kernel_cards=pc_cards, kernel_at=self.iso(-1))
        self.run_on("6.18.0-built-here")
        self.sync()
        self.scan()
        self.sync()
        self.assertIn(build.KERNEL_UNKNOWN, self.os_asset()["info"][agent_os.FACT])
        self.assertEqual(sorted(f["key"] for f in self.shown()), ["vuln|kernel", "vuln|kernel|reboot", "vuln|ubuntu|openssl"])
        # the next agent run's scan fails: the PC scan's cards are still the last judgement of the kernel
        self.later(24)
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan(fail="rootfs")
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "scan_failed")
        self.assertEqual(sorted(f["key"] for f in self.shown() if f["key"].startswith("vuln|kernel")),
                         ["vuln|kernel", "vuln|kernel|reboot"])

    def test_a_failed_agent_scan_keeps_when_the_agent_judged_the_kernel(self):
        # an older PC scan judged the kernel (nothing then); the agent judged it after (two cards); its next scan fails
        self.pc_scan(self.iso(-1), openssl_card=False, kernel_at=self.iso(-1))
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(sorted(f["key"] for f in self.shown() if f["key"].startswith("vuln|kernel")),
                         ["vuln|kernel", "vuln|kernel|reboot"])
        self.later(24)
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan(fail="rootfs")
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "scan_failed")
        self.assertEqual(sorted(f["key"] for f in self.shown() if f["key"].startswith("vuln|kernel")),
                         ["vuln|kernel", "vuln|kernel|reboot"])

    def test_installing_the_fixed_kernel_moves_its_cves_to_the_restart_card(self):
        self.ubuntu(dpkg_status(extra=kernel("6.8.0-1008-aws", "6.8.0-1008.8") + META))
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(set(self.kernel_cards()), {"vuln|kernel"})
        self.assertEqual(sorted(e.split()[0] for e in self.kernel_cards()["vuln|kernel"]["evidence"]),
                         ["CVE-2099-3001", "CVE-2099-3002"])
        self.later(24)
        self.ubuntu(dpkg_status(extra=kernel("6.8.0-1008-aws", "6.8.0-1008.8") + kernel("6.8.0-1069-aws", "6.8.0-1069.74")
                                + META))
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        cards = self.kernel_cards()
        self.assertEqual([e.split()[0] for e in cards["vuln|kernel|reboot"]["evidence"]], ["CVE-2099-3001"])
        self.assertEqual([e.split()[0] for e in cards["vuln|kernel"]["evidence"]], ["CVE-2099-3002"])
        # the restart card is new: one alert says the fix is in and waits for the restart
        self.assertEqual(len(self.sent), 2)
        self.assertIn("再起動待ち", self.sent[1].message)

    def test_a_scan_that_failed_keeps_the_kernel_cards(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        before = self.kernel_cards()
        self.later(24)
        self.run_on("6.8.0-1069-aws")
        self.sync()
        self.scan(fail="rootfs")
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "scan_failed")
        self.assertEqual(self.kernel_cards(), before)


class NewerLineKernelTest(OsChain):
    """web01 runs the AWS kernel 6.8.0-1008; an update brought 7.0.0-1018 in (Ubuntu 24.04's AWS meta packages moved
    to 7.0) and web01 has not restarted. The stand-in Trivy knows no advisory of linux-aws-7.0."""

    def setUp(self):
        super().setUp()
        self.ubuntu(dpkg_status(extra=kernel("6.8.0-1008-aws", "6.8.0-1008.8") + kernel("6.8.0-1069-aws", "6.8.0-1069.74")
                                + kernel("7.0.0-1018-aws", "7.0.0-1018.19~24.04.1", src="linux-aws-7.0")
                                + "\n" + stanza("linux-aws", "7.0.0.1018.19~24.04.1", source="linux-meta-aws-7.0")))

    run_on = KernelTest.run_on
    kernel_cards = KernelTest.kernel_cards

    def test_the_running_6_8_s_cves_wait_for_the_restart_into_7_0_to_be_judged_again(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        cards = self.kernel_cards()
        self.assertEqual(set(cards), {"vuln|kernel|newer"})
        self.assertEqual(sorted(e.split()[0] for e in cards["vuln|kernel|newer"]["evidence"]),
                         ["CVE-2099-3001", "CVE-2099-3002"])
        self.assertEqual([s["cmd"] for s in cards["vuln|kernel|newer"]["steps"]], ["sudo reboot", "uname -r", ""])
        self.assertEqual(len(self.sent), 1)
        self.assertIn("再起動したら、新しいカーネルで判定し直す", self.sent[0].message)

    def test_a_running_kernel_not_in_the_list_keeps_the_newer_kernel_card(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        before = self.kernel_cards()
        self.later(24)
        self.run_on("6.18.0-built-here")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(self.kernel_cards(), before)
        self.assertEqual(set(before), {"vuln|kernel|newer"})

    def test_after_restarting_into_7_0_no_kernel_card_is_left(self):
        self.run_on("6.8.0-1008-aws")
        self.sync()
        self.scan()
        self.sync()
        self.later(24)
        self.run_on("7.0.0-1018-aws")
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(self.kernel_cards(), {})
        self.assertEqual(len(self.sent), 1)



class AddedCvesTest(OsChain):
    """An OS card the user was already told of gains a CVE when Trivy's database learns of a new advisory for the
    same package (docs/decisions.md 78.): the user is told which CVEs came, once, and in one message per scan. A
    card the kiz agent told of is not told again by the PC's first scan of the server, nor the other way round."""

    def tell(self, ev, only=None):
        """the channels, as router.dispatch answers publish: every channel took it"""
        self.sent.append(ev)
        return {"teams": "ok", "slack": "ok"} if only is None else {ch: "ok" for ch in only}

    def sync(self, notify=None):
        return agent_apps.sync(self.spool_root, self.scan_dir, self.found, notify=notify or self.tell, tz=TZ,
                               unsent_path=self.unsent, db=EolDB(fetch=lambda p: EOL.get(p, []), cache_dir=None),
                               now=self.now)

    def day(self, more="", fail=""):
        """a day later: web01's kiz agent runs, kiz-core takes it, the scan container scans, kiz-core tells"""
        self.later(24)
        self.run_and_keep()
        self.sync()
        self.scan(fail=fail, more=more)
        return self.sync()

    def pc_ingest(self, cves, hours=0, libssl3=()):
        """the user's ./kiz scan web01 from the PC, as kiz server stores it: ingest-host reads the scan bundle (tar on
        stdin), stores the cards and sends what is new to the channel set up. What was posted to the channel."""
        import io
        import tarfile
        from types import SimpleNamespace
        from unittest import mock

        from kiz_core import __main__ as cli
        from tests.test_channels import posted_by_kiz_core

        def vuln(pkg, cve):
            return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "3.0.2-0ubuntu1.10",
                    "FixedVersion": "3.0.2-0ubuntu1.18", "Severity": "HIGH", "Title": f"sample {cve}"}
        packages = [{"Name": n, "Version": "3.0.2", "Release": "0ubuntu1.10", "SrcName": "openssl", "SrcVersion": "3.0.2"}
                    for n in ("openssl", "libssl3")]
        files = {"meta.json": {"source": "web01", "group": "サーバ", "collected": self.iso(hours)},
                 "trivy/os.json": {"Results": [{"Target": "web01 (ubuntu 22.04)", "Class": "os-pkgs", "Type": "ubuntu",
                                                "Packages": packages,
                                                "Vulnerabilities": [vuln("openssl", c) for c in cves]
                                                + [vuln("libssl3", c) for c in libssl3]}]}}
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

    def cves_of(self, key):
        """the CVEs of web01's card the dashboard shows, read back from the disk"""
        return next(f for f in self.shown() if f["key"] == key)["cves"]

    def test_a_cve_added_to_a_card_already_told_is_told_by_name_once(self):
        self.round()
        self.assertEqual(len(self.sent), 1)                       # the openssl card, new
        self.day(more="openssl:CVE-2099-1002")
        self.assertEqual(self.cves_of("vuln|ubuntu|openssl"), ["CVE-2099-1001", "CVE-2099-1002"])
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.sent[1].title, "kiz agent: CVE が増えた対応 1 種類")
        self.assertIn("・openssl に脆弱性（web01）: CVE-2099-1002", self.sent[1].message)
        self.assertNotIn("CVE-2099-1001", self.sent[1].message)  # the CVE told before is not told again
        self.day(more="openssl:CVE-2099-1002")                    # nothing more has come: nothing is sent
        self.assertEqual(len(self.sent), 2)

    def test_a_cve_past_the_eight_lines_of_evidence_is_told(self):
        nine = ",".join(f"openssl:CVE-2099-11{i:02d}" for i in range(9))
        self.round()
        self.day(more=nine)
        self.day(more=nine + ",openssl:CVE-2099-1199")
        self.assertEqual(len(self.sent), 3)
        self.assertNotIn("CVE-2099-1199", "\n".join(next(f for f in self.shown()
                                                          if f["key"] == "vuln|ubuntu|openssl")["evidence"]))
        self.assertIn("・openssl に脆弱性（web01）: CVE-2099-1199", self.sent[2].message)

    def test_a_cve_fixed_and_another_come_in_one_scan_tells_the_one_that_came(self):
        self.round()
        self.day(more="openssl:CVE-2099-1002")
        self.day(more="openssl:CVE-2099-1003")                    # 1002 went, 1003 came: as many as before
        self.assertEqual(self.cves_of("vuln|ubuntu|openssl"), ["CVE-2099-1001", "CVE-2099-1003"])
        self.assertEqual(len(self.sent), 3)
        self.assertIn("CVE-2099-1003", self.sent[2].message)
        self.assertNotIn("CVE-2099-1002", self.sent[2].message)

    def test_new_cards_and_added_cves_of_one_scan_go_in_one_message(self):
        self.round()
        self.assertEqual(len(self.sent), 1)                       # the openssl card, new
        # openssl gains four CVEs; libssl3, with none before, gets its first card
        self.day(more="openssl:CVE-2099-1002,openssl:CVE-2099-1003,openssl:CVE-2099-1004,openssl:CVE-2099-1005,"
                      "libssl3:CVE-2099-1006")
        self.assertEqual(len(self.sent), 2)
        msg = self.sent[1]
        self.assertEqual(msg.title, "kiz agent: 新しい対応 1 種類、CVE が増えた対応 1 種類")
        self.assertIn("・libssl3 に脆弱性（1 か所: web01）", msg.message)
        # the first three of the CVEs that came, by name, and how many more
        self.assertIn("・openssl に脆弱性（web01）: CVE-2099-1002, CVE-2099-1003, CVE-2099-1004 ほか 1 件", msg.message)
        self.assertNotIn("CVE-2099-1005", msg.message)

    def test_an_advisory_of_the_source_package_grows_each_card_of_it_in_one_message(self):
        self.round()
        self.day(more="libssl3:CVE-2099-1001")                    # libssl3's card, new
        self.day(more="libssl3:CVE-2099-1001,src:openssl:CVE-2099-1009")
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(self.sent[2].title, "kiz agent: CVE が増えた対応 2 種類")
        self.assertIn("・openssl に脆弱性（web01）: CVE-2099-1009", self.sent[2].message)
        self.assertIn("・libssl3 に脆弱性（web01）: CVE-2099-1009", self.sent[2].message)

    def test_an_app_card_on_the_server_that_gains_a_cve_is_told(self):
        from tests.test_agent_apps import VULNERABLE
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.round()
        self.assertEqual(len(self.sent), 2)                       # rack (the apps), openssl (the OS): new
        self.day(more="rack:CVE-2099-0002")
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(self.sent[2].title, "kiz agent: CVE が増えた対応 1 種類")
        self.assertIn("・rack に脆弱性（web01）: CVE-2099-0002", self.sent[2].message)

    def test_a_card_stored_by_the_kiz_before_this_one_has_no_cve_list_and_is_not_told_as_grown(self):
        # the kiz before this one stored the cards without their CVE list: what it had is not known, so the first
        # scan after the update does not say every CVE of every card came
        self.round()
        path = self.found / "kiz-agent-os.json"
        before = json.loads(path.read_text())
        for f in before["findings"]:
            f.pop("cves", None)
        path.write_text(json.dumps(before))
        self.later(24)
        self.run_and_keep()
        self.sync()
        self.assertNotIn("cves", next(f for f in self.os_cards("vuln")))   # kept as the kiz before stored it
        self.scan(more="openssl:CVE-2099-1002")
        self.sync()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.cves_of("vuln|ubuntu|openssl"), ["CVE-2099-1001", "CVE-2099-1002"])   # known from now on
        self.day(more="openssl:CVE-2099-1002,openssl:CVE-2099-1007")
        self.assertEqual(len(self.sent), 2)
        self.assertIn("CVE-2099-1007", self.sent[1].message)
        self.assertNotIn("CVE-2099-1002", self.sent[1].message)

    def test_a_pc_card_stored_by_the_kiz_before_this_one_does_not_stop_the_agent_telling_what_came(self):
        self.pc_ingest(["CVE-2099-1001"], hours=-1)
        path = self.found / "web01.json"
        before = json.loads(path.read_text())
        for f in before["findings"]:
            f.pop("cves", None)
        path.write_text(json.dumps(before))
        self.round()                                              # the agent's first look: told by the PC already
        self.assertEqual(self.sent, [])
        self.day(more="openssl:CVE-2099-1002")
        self.assertEqual(len(self.sent), 1)
        self.assertIn("CVE-2099-1002", self.sent[0].message)

    def test_a_failed_scan_keeps_the_cards_and_tells_nothing_then_the_next_scan_tells_what_came(self):
        self.round()
        self.day(more="openssl:CVE-2099-1002", fail="rootfs")
        self.assertEqual(self.cves_of("vuln|ubuntu|openssl"), ["CVE-2099-1001"])
        self.assertEqual(len(self.sent), 1)
        self.day(more="openssl:CVE-2099-1002")
        self.assertEqual(len(self.sent), 2)
        self.assertIn("CVE-2099-1002", self.sent[1].message)

    def test_a_card_that_went_away_and_came_back_is_told_as_new(self):
        self.pc_ingest(["CVE-2099-1001"], hours=-1)             # the PC told the openssl card
        self.ubuntu(dpkg_status(openssl="3.0.2-0ubuntu1.18"))   # updated: the agent's newer look has no card
        self.round()
        self.assertEqual(self.shown(), [])
        self.ubuntu()                                             # put back to the vulnerable version
        self.day()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0].title, "kiz agent: 新しい対応 1 種類")

    def test_an_older_look_of_the_kiz_agent_than_the_pc_s_scan_tells_nothing(self):
        self.run_and_keep()                                       # the kiz agent looks at web01 now
        self.sync()
        self.assertEqual(self.pc_ingest([], hours=1), [])         # an hour later, the PC finds openssl fixed
        self.scan()                                               # the agent's older look is judged after
        self.sync()
        self.assertEqual(self.shown(), [])                        # the dashboard shows the PC's newer look
        self.assertEqual(self.sent, [])

    def test_a_send_that_failed_is_tried_again_and_still_names_the_cves_that_came(self):
        self.round()
        self.later(24)
        self.run_and_keep()
        self.sync()
        self.scan(more="openssl:CVE-2099-1002")
        self.sync(notify=lambda ev, only=None: self.sent.append(ev) or {"teams": "error", "slack": "ok"})
        self.assertEqual(len(self.sent), 2)
        self.later(1)
        self.sync()                                               # nothing new: the channel that missed it gets it
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(self.sent[2].title, "kiz agent: CVE が増えた対応 1 種類")
        self.assertIn("・openssl に脆弱性（web01）: CVE-2099-1002", self.sent[2].message)
        self.later(1)
        self.sync()
        self.assertEqual(len(self.sent), 3)

    def test_a_cve_a_channel_missed_and_fixed_since_is_not_sent_again(self):
        self.round()
        self.later(24)
        self.run_and_keep()
        self.sync()
        self.scan(more="openssl:CVE-2099-1002")
        down = lambda ev, only=None: self.sent.append(ev) or {ch: "error" if ch == "teams" else "ok"   # noqa: E731
                                                              for ch in only or ["teams", "slack"]}
        self.sync(notify=down)
        self.assertEqual(len(self.sent), 2)
        self.later(24)                                            # teams is still down the next day
        self.run_and_keep()
        self.sync(notify=down)
        self.assertEqual(len(self.sent), 3)
        self.scan()                                               # Trivy's database: CVE-2099-1002 no more
        self.sync()
        self.assertEqual(self.cves_of("vuln|ubuntu|openssl"), ["CVE-2099-1001"])
        self.assertEqual(len(self.sent), 3)                       # teams is up: CVE-2099-1002 is not said to have come

    def test_a_channel_that_missed_a_cve_gets_it_with_the_one_that_came_next(self):
        self.round()
        self.later(24)
        self.run_and_keep()
        self.sync()
        self.scan(more="openssl:CVE-2099-1002")
        told = []
        self.sync(notify=lambda ev, only=None: told.append((ev, only)) or {"teams": "error", "slack": "ok"})
        # before the retry, Trivy's database learns of another; kiz-core restarts meanwhile (the file is all it has)
        from kiz_core.findings import publish as pub
        pub._LIVE.clear()
        self.later(24)
        self.run_and_keep()
        self.sync(notify=lambda ev, only=None: told.append((ev, only)) or {ch: "ok" for ch in only or ["teams", "slack"]})
        self.scan(more="openssl:CVE-2099-1002,openssl:CVE-2099-1010")
        self.sync(notify=lambda ev, only=None: told.append((ev, only)) or {ch: "ok" for ch in only or ["teams", "slack"]})
        teams = " ".join(ev.message for ev, only in told[1:] if only in (None, ["teams"]))
        slack = " ".join(ev.message for ev, only in told[1:] if only in (None, ["slack"]))
        self.assertIn("CVE-2099-1002", teams)                    # the one teams missed
        self.assertIn("CVE-2099-1010", teams)
        self.assertEqual(slack.count("CVE-2099-1002"), 0)        # slack got it the first time
        self.assertIn("CVE-2099-1010", slack)

    def routed(self, critical_to=("slack",), down=()):
        """the channels as kiz-core sends to them (serve.py: router.dispatch with config.toml's routes): High to
        teams, Critical to critical_to; a channel in down fails to send. What each channel got goes in self.got,
        every try (one that failed too) in self.tried"""
        from kiz_core import router
        from kiz_core.config import Config, Route
        got, tried = self.got, self.tried

        class Channel:
            def __init__(self, name):
                self.name = name

            def send(self, event):
                tried.append((self.name, event))
                if self.name in down:
                    raise OSError("sample: the channel is down")
                got.append((self.name, event))
        cfg = Config(site_name="sample", timezone="Asia/Tokyo", heartbeat_time="09:00",
                     channels={n: Channel(n) for n in ("teams", "slack")},
                     routes=[Route(to=["teams"], severity=["high"]), Route(to=list(critical_to), severity=["critical"])])
        return lambda event, only=None: router.dispatch(cfg, event,
                                                        None if only is None else [c for c in only if c in cfg.channels])

    def missed_then_rose(self, critical_to=("slack",), down_when_rose=()):
        """teams misses the CVE the openssl card gained (High: routed to teams only); the next day, before teams gets
        it again, the card rises to Critical. What each channel got from the day it rose (self.tried: what was tried)"""
        self.got, self.tried = [], []
        self.round()
        self.later(24)
        self.run_and_keep()
        self.sync(notify=self.routed(critical_to, down=("teams",)))
        self.scan(more="openssl:CVE-2099-1002")
        self.sync(notify=self.routed(critical_to, down=("teams",)))
        self.assertEqual(self.got, [])                            # High goes to teams only, and teams is down
        self.later(24)
        self.run_and_keep()
        self.sync(notify=self.routed(critical_to, down=("teams",)))
        self.tried.clear()
        self.scan(more="openssl:CVE-2099-1002,openssl:CVE-2099-1003=CRITICAL")
        self.sync(notify=self.routed(critical_to, down=down_when_rose))
        card = next(f for f in self.shown() if f["key"] == "vuln|ubuntu|openssl")
        self.assertEqual((card["level"], card["cves"]), ("critical", ["CVE-2099-1001", "CVE-2099-1002", "CVE-2099-1003"]))
        return self.got

    def test_a_channel_that_missed_a_cve_gets_it_when_the_card_rises_to_critical_routed_elsewhere(self):
        got = self.missed_then_rose(critical_to=("slack",))
        teams = [ev for ch, ev in got if ch == "teams"]
        self.assertEqual(len(teams), 1)
        self.assertEqual(teams[0].title, "kiz agent: CVE が増えた対応 1 種類")
        self.assertIn("・openssl に脆弱性（web01）: CVE-2099-1002", teams[0].message)
        self.assertNotIn("CVE-2099-1003", teams[0].message)     # what teams missed, not what came since
        self.assertEqual([ev.title for ch, ev in got if ch == "slack"], ["kiz agent: 新しい対応 1 種類"])
        self.got.clear()
        self.later(1)
        self.sync(notify=self.routed())
        self.assertEqual(self.got, [])                            # owed nothing more
        self.assertFalse(self.unsent.with_name("kiz-agent-os-unsent.json").exists())

    def test_a_channel_the_critical_card_goes_to_gets_it_once_and_not_the_cve_it_missed_apart(self):
        got = self.missed_then_rose(critical_to=("teams", "slack"))
        self.assertEqual([(ch, ev.title) for ch, ev in got],
                         [("teams", "kiz agent: 新しい対応 1 種類"), ("slack", "kiz agent: 新しい対応 1 種類")])
        self.got.clear()
        self.later(1)
        self.sync(notify=self.routed(critical_to=("teams", "slack")))
        self.assertEqual(self.got, [])

    def test_a_channel_the_critical_card_failed_on_gets_the_card_once_when_it_is_back(self):
        got = self.missed_then_rose(critical_to=("teams", "slack"), down_when_rose=("teams",))
        self.assertEqual([(ch, ev.title) for ch, ev in got], [("slack", "kiz agent: 新しい対応 1 種類")])
        self.assertEqual([(ch, ev.title) for ch, ev in self.tried],   # not the CVE apart, on top of the card
                         [("teams", "kiz agent: 新しい対応 1 種類"), ("slack", "kiz agent: 新しい対応 1 種類")])
        self.got.clear()
        self.later(1)
        self.sync(notify=self.routed(critical_to=("teams", "slack")))
        self.assertEqual([(ch, ev.title) for ch, ev in self.got], [("teams", "kiz agent: 新しい対応 1 種類")])

    def test_a_channel_that_missed_a_new_card_gets_it_when_it_rises_to_critical_routed_elsewhere(self):
        self.got, self.tried = [], []
        self.run_and_keep()
        self.sync(notify=self.routed(down=("teams",)))
        self.scan()                                               # the openssl card, new and High: teams is down
        self.sync(notify=self.routed(down=("teams",)))
        self.assertEqual(self.got, [])
        self.later(24)
        self.run_and_keep()
        self.sync(notify=self.routed(down=("teams",)))
        self.scan(more="openssl:CVE-2099-1003=CRITICAL")
        self.sync(notify=self.routed())
        self.assertEqual(sorted((ch, ev.title) for ch, ev in self.got),
                         [("slack", "kiz agent: 新しい対応 1 種類"), ("teams", "kiz agent: 新しい対応 1 種類")])
        self.assertEqual(next(ev for ch, ev in self.got if ch == "teams").severity, "critical")   # the card as it is
        self.got.clear()
        self.later(1)
        self.sync(notify=self.routed())
        self.assertEqual(self.got, [])

    def scans_at_once(self, first):
        """the PC's scan of web01 and kiz-core taking the kiz agent's look at it run at once (kiz-core's watchdog
        and an ingest-host: two processes): `first` ("pc" or "agent") has compared its OS cards with what the
        dashboard shows and is about to save them when the other starts. What each told"""
        import threading
        from unittest import mock
        self.run_and_keep()
        self.sync()
        self.scan()                                               # the agent's look, judged: not taken yet
        first_src = "web01" if first == "pc" else agent_os.SOURCE
        held, go = threading.Event(), threading.Event()
        save = store.save

        def holding(result, directory=store.FINDINGS_DIR):
            if result.get("source") == first_src and not go.is_set():
                held.set()
                go.wait(10)
            return save(result, directory)
        told = {"pc": [], "agent": []}

        def pc():
            told["pc"] += self.pc_ingest(["CVE-2099-1001"], hours=-1)

        def agent():
            self.sync(notify=lambda ev, only=None: told["agent"].append(ev) or {"teams": "ok"})
        with mock.patch.object(store, "save", holding):
            runs = {"pc": threading.Thread(target=pc), "agent": threading.Thread(target=agent)}
            runs[first].start()
            self.assertTrue(held.wait(30), f"the {first} did not get to saving")
            other = runs["agent" if first == "pc" else "pc"]
            other.start()
            other.join(2)                                         # done, or waiting for the first to save
            go.set()
            for t in runs.values():
                t.join(30)
                self.assertFalse(t.is_alive())
        return told

    def test_a_pc_scan_and_the_kiz_agent_s_look_at_once_tell_the_card_once(self):
        told = self.scans_at_once("pc")
        self.assertEqual((len(told["pc"]), told["agent"]), (1, []))              # the PC's, saved first
        self.assertIn("・openssl に脆弱性（1 か所: web01）", told["pc"][0]["text"])

    def test_the_kiz_agent_s_look_and_a_pc_scan_at_once_tell_the_card_once(self):
        told = self.scans_at_once("agent")
        self.assertEqual((told["pc"], len(told["agent"])), ([], 1))              # the agent's, saved first
        self.assertIn("・openssl に脆弱性（1 か所: web01）", told["agent"][0].message)

    def test_the_pc_s_first_scan_does_not_tell_again_what_the_kiz_agent_told(self):
        self.round()
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.pc_ingest(["CVE-2099-1001"], hours=1), [])
        # the PC's next scan finds a CVE that came since: told once, by name
        posted = self.pc_ingest(["CVE-2099-1001", "CVE-2099-1002"], hours=2)
        self.assertEqual(len(posted), 1)
        self.assertEqual(posted[0]["title"], "[HIGH] web01: CVE が増えた対応 1 種類")
        self.assertIn("・openssl に脆弱性（web01）: CVE-2099-1002", posted[0]["text"])
        self.assertNotIn("CVE-2099-1001", posted[0]["text"])
        self.assertEqual(self.pc_ingest(["CVE-2099-1001", "CVE-2099-1002"], hours=3), [])

    def test_the_pc_s_first_scan_tells_a_cve_the_kiz_agent_s_card_does_not_have(self):
        self.round()
        posted = self.pc_ingest(["CVE-2099-1001", "CVE-2099-1008"], hours=1)
        self.assertEqual(len(posted), 1)
        self.assertEqual(posted[0]["title"], "[HIGH] web01: CVE が増えた対応 1 種類")
        self.assertIn("・openssl に脆弱性（web01）: CVE-2099-1008", posted[0]["text"])
        self.assertNotIn("CVE-2099-1001", posted[0]["text"])

    def test_the_kiz_agent_does_not_tell_again_what_the_pc_s_scan_told_and_tells_what_came_since(self):
        posted = self.pc_ingest(["CVE-2099-1001"], hours=-1)
        self.assertEqual(len(posted), 1)                          # the openssl card, new
        self.round()                                              # the agent's first look: the same card
        self.assertEqual(self.sent, [])
        self.day(more="openssl:CVE-2099-1011")
        self.assertEqual(len(self.sent), 1)
        self.assertIn("CVE-2099-1011", self.sent[0].message)
        self.assertNotIn("CVE-2099-1001", self.sent[0].message)


class AddedKernelCvesTest(OsChain):
    """web01 runs 6.8.0-1008 with only that kernel installed. The stand-in Trivy knows CVE-2099-3001 (fixed by
    6.8.0-1009.9) and CVE-2099-3002 (fixed by 6.8.0-1070.76) of linux-aws."""

    def setUp(self):
        super().setUp()
        self.ubuntu(dpkg_status(extra=kernel("6.8.0-1008-aws", "6.8.0-1008.8") + META))

    def day(self, extra="", more=""):
        """a day later: web01's kiz agent runs (on 6.8.0-1008), the scan container scans, kiz-core tells"""
        self.later(24)
        self.ubuntu(dpkg_status(extra=kernel("6.8.0-1008-aws", "6.8.0-1008.8") + extra + META))
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;", env=self.bin_dir(uname='#!/bin/sh\necho 6.8.0-1008-aws\n'))
        self.run_and_keep(lines)
        self.sync()
        self.scan(more=more)
        self.sync()

    def kernel_cards(self):
        return {f["key"]: f for f in self.os_cards("vuln") if f["key"].startswith("vuln|kernel")}

    def test_a_kernel_cve_moving_to_the_restart_card_is_not_told_as_come(self):
        self.day()
        self.assertEqual(len(self.sent), 1)                       # the install card {3001, 3002}
        self.day(kernel("6.8.0-1069-aws", "6.8.0-1069.74"))
        self.assertEqual(len(self.sent), 2)                       # the restart card {3001}, new
        self.assertEqual(self.sent[1].title, "kiz agent: 新しい対応 1 種類")
        self.day(kernel("6.8.0-1071-aws", "6.8.0-1071.77"))       # 3002 moves to the restart card: fixed, not new
        cards = self.kernel_cards()
        self.assertEqual(sorted(cards), ["vuln|kernel|reboot"])
        self.assertEqual(cards["vuln|kernel|reboot"]["cves"], ["CVE-2099-3001", "CVE-2099-3002"])
        self.assertEqual(len(self.sent), 2)

    def test_a_kernel_cve_published_since_is_told_by_name(self):
        self.day()
        self.day(more="linux-aws:CVE-2099-3003")
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.sent[1].title, "kiz agent: CVE が増えた対応 1 種類")
        self.assertIn("CVE-2099-3003", self.sent[1].message)
        self.assertNotIn("CVE-2099-3001", self.sent[1].message)
        self.assertNotIn("CVE-2099-3002", self.sent[1].message)

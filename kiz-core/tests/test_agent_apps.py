"""kiz_core.agent_apps and the kiz-agent-scan container (compose/kiz-agent-scan/scan.sh): each server's kiz agent
sends its apps' lock and version files, kiz-core writes the newest whole run where the scan container reads it, the
container runs Trivy on it, and kiz-core turns Trivy's report into the cards of the source "kiz-agent-apps" (the same
judgement as a scan's, findings/build.py). Not checked is not "no problem": a run that is not whole, a scan that
failed, an app the agent could not read keep what was shown before, and the ledger says why.

The chain runs the real kiz agent (tests.test_kiz_agent.AgentRun), the real wazuh.Spool and the real scan script;
only Trivy is a stand-in (FAKE_TRIVY): it finds rack 2.2.0 in a Gemfile.lock, as Trivy's report says it."""

import datetime as dt
import json
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

from kiz_core import agent_apps, agent_files, findings as store
from kiz_core.findings.eol import EolDB

from tests.test_agent_files import DAY, Server

REPO = Path(__file__).resolve().parents[2]
SCAN = REPO / "compose" / "kiz-agent-scan" / "scan.sh"
TZ = dt.timezone.utc
EOL = {"ruby": [{"cycle": "2.7", "eol": "2023-03-31"}, {"cycle": "3.4", "eol": "2028-03-31"}]}

VULNERABLE = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.0)\n\nPLATFORMS\n  ruby\n"
FIXED = VULNERABLE.replace("rack (2.2.0)", "rack (2.2.8)")

# Trivy, as the scan script runs it: `trivy fs <options> -o <report> <folder>`. Its report names each lock file by
# its path under the folder, as Trivy does; it says which arguments it got, and fails when FAKE_TRIVY_FAIL is set.
FAKE_TRIVY = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["FAKE_TRIVY_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
if os.environ.get("FAKE_TRIVY_FAIL"):
    print("FATAL: sample failure", file=sys.stderr)
    sys.exit(1)
out, root = Path(args[args.index("-o") + 1]), Path(args[-1])
results = []
for p in sorted(root.rglob("Gemfile.lock")):
    vulns = []
    if "rack (2.2.0)" in p.read_text():
        vulns.append({"VulnerabilityID": "CVE-2099-0001", "PkgName": "rack", "InstalledVersion": "2.2.0",
                      "FixedVersion": "2.2.8", "Severity": "HIGH", "Title": "sample vulnerability"})
    results.append({"Target": str(p.relative_to(root)), "Class": "lang-pkgs", "Type": "bundler",
                    "Vulnerabilities": vulns})
out.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": str(root), "ArtifactType": "filesystem", "Results": results}))
'''


class Chain(Server):
    """A server (agent 005, web01) whose kiz agent runs, kiz-core's round, and the scan container's round."""

    agent_name = "web01"

    def setUp(self):
        super().setUp()
        base = Path(self.tmp.name)
        self.scan_dir = base / "kiz-agent-scan"
        self.scan_dir.mkdir()                     # the volume, as compose makes it
        self.found = base / "findings"
        self.found.mkdir()
        self.unsent = base / "unsent.json"
        self.sent = []
        bin_dir = base / "bin"
        bin_dir.mkdir()
        (bin_dir / "trivy").write_text(FAKE_TRIVY)
        (bin_dir / "trivy").chmod(0o755)
        self.trivy_log = base / "trivy.log"
        self.scan_env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_TRIVY_LOG": str(self.trivy_log),
                         "KIZ_AGENT_SCAN_DIR": str(self.scan_dir), "KIZ_AGENT_SCAN_ONCE": "1"}

    def sync(self):
        """kiz-core's round (every 5 minutes)"""
        return agent_apps.sync(self.spool_root, self.scan_dir, self.found, notify=self.sent.append, tz=TZ,
                               unsent_path=self.unsent, db=EolDB(fetch=lambda p: EOL.get(p, []), cache_dir=None),
                               now=self.now)

    def scan(self, fail=False):
        """the scan container's round"""
        env = {**self.scan_env, **({"FAKE_TRIVY_FAIL": "1"} if fail else {})}
        return subprocess.run(["sh", str(SCAN)], env=env, capture_output=True, text=True, timeout=60)

    def trivy_calls(self):
        return [json.loads(l) for l in self.trivy_log.read_text().splitlines()] if self.trivy_log.exists() else []

    def stored(self):
        """what the dashboard reads, from the disk"""
        return json.loads((self.found / "kiz-agent-apps.json").read_text())

    def cards(self, kind=None):
        return [f for f in self.stored()["findings"] if kind is None or f["kind"] == kind]

    def asset(self):
        return next(a for a in self.stored()["assets"] if a["name"] == "web01")

    def state(self):
        return self.asset()["appsState"]

    def round(self):
        """one kiz agent run, kept by wazuh-forward; then kiz-core, the scan container and kiz-core again"""
        self.run_and_keep()
        self.sync()
        self.scan()
        return self.sync()

    def later(self, hours):
        self.now += hours * 3600


class VulnerabilityTest(Chain):

    def test_a_vulnerable_lock_file_on_a_server_becomes_a_card_once_the_scan_container_has_scanned_it(self):
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        path = self.app_path("srv/shop")
        self.run_and_keep()
        self.sync()
        self.assertEqual(self.cards("vuln"), [])                       # not scanned yet: no card, and said
        self.assertEqual(self.state(), "scanning")
        run = self.latest()["result"]["run"]
        written = self.scan_dir / "in" / "005" / run / agent_files.app_id(path) / "Gemfile.lock"
        self.assertEqual(written.read_text(), VULNERABLE)
        self.scan()
        self.sync()
        [card] = self.cards("vuln")
        self.assertEqual((card["level"], card["asset"], card["key"], card["scope"]), ("high", "web01", "vuln|bundler|rack", path))
        self.assertEqual(card["where"], f"{path}/Gemfile.lock（2.2.0 → 2.2.8）")
        self.assertTrue(card["steps"][0]["cmd"].startswith(f"cd {shlex.quote(path)} && "), card["steps"])
        self.assertEqual(self.state(), "scanned")
        # the new High card is sent once, naming the server
        self.assertEqual(len(self.sent), 1)
        self.assertIn("web01", self.sent[0].message)
        self.sync()
        self.assertEqual(len(self.sent), 1)

    def test_a_lock_file_in_a_sub_project_is_fixed_in_its_own_folder(self):
        # the kiz agent sends a sub-project's files with its app's (up to 6 levels down)
        self.app("srv/my shop", {"web/Gemfile.lock": VULNERABLE})
        self.round()
        [card] = self.cards("vuln")
        sub = f"{self.app_path('srv/my shop')}/web"
        self.assertEqual(card["where"], f"{sub}/Gemfile.lock（2.2.0 → 2.2.8）")
        self.assertEqual(card["steps"][0]["cmd"], f"cd {shlex.quote(sub)} && bundle update rack --conservative")

    def test_the_scan_container_runs_trivy_once_per_run_and_only_for_vulnerabilities_without_asking_the_network(self):
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.round()
        self.scan()
        [args] = self.trivy_calls()
        self.assertEqual(args[0], "fs")
        for flag, value in (("--scanners", "vuln"), ("--severity", "HIGH,CRITICAL"), ("--format", "json"),
                            ("--cache-dir", str(self.scan_dir / "out" / ".cache"))):
            self.assertEqual(args[args.index(flag) + 1], value, flag)
        for want in ("--offline-scan", "--skip-version-check", "--disable-telemetry", "--ignore-unfixed", "--quiet"):
            self.assertIn(want, args)
        self.assertEqual(args[-1], str(self.scan_dir / "in" / "005" / self.latest()["result"]["run"]))
        self.assertEqual(sorted(p.name for p in (self.scan_dir / "out" / "005").iterdir()),
                         [self.latest()["result"]["run"] + ".json"])            # no half-written report left

    def test_only_lock_and_version_files_reach_the_scan_and_docker_files_only_as_image_references(self):
        self.app("srv/shop", {"Gemfile.lock": FIXED, ".ruby-version": "3.4.1\n", "Dockerfile": "FROM ruby:3.4\nENV SAMPLE_TOKEN=x\n"})
        self.round()
        run_dir = self.scan_dir / "in" / "005" / self.latest()["result"]["run"]
        self.assertEqual(sorted(str(p.relative_to(run_dir)) for p in run_dir.rglob("*") if p.is_file()),
                         sorted(f"{agent_files.app_id(self.app_path('srv/shop'))}/{n}" for n in ("Gemfile.lock", ".ruby-version")))
        [app] = self.asset()["info"]["アプリ"]
        self.assertEqual(app["docker"], {"files": ["Dockerfile"], "images": ["ruby:3.4"]})

    def test_a_fixed_app_s_card_goes_with_the_next_scan_and_the_run_before_is_removed(self):
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.round()
        first = self.latest()["result"]["run"]
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.later(24)
        self.run_and_keep()
        self.sync()
        self.assertEqual(len(self.cards("vuln")), 1)                   # not scanned yet: the card stays
        self.assertEqual(self.state(), "scanning")
        self.assertFalse((self.scan_dir / "in" / "005" / first).exists())
        self.scan()
        self.sync()
        self.assertEqual(self.cards("vuln"), [])
        self.assertEqual(self.state(), "scanned")
        self.assertEqual([p.name for p in (self.scan_dir / "out" / "005").iterdir()],
                         [self.latest()["result"]["run"] + ".json"])

    def test_an_app_gone_from_the_server_takes_its_cards_with_it(self):
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.app("srv/api", {"Gemfile.lock": VULNERABLE})
        self.round()
        self.assertEqual(len(self.cards("vuln")), 2)
        (self.root / "srv/api/Gemfile.lock").unlink()
        self.later(24)
        self.round()
        self.assertEqual([c["scope"] for c in self.cards("vuln")], [self.app_path("srv/shop")])

    def test_an_end_of_life_ruby_becomes_a_card_and_the_ledger_shows_the_app(self):
        self.app("srv/shop", {".ruby-version": "2.7.8\n", "Gemfile.lock": FIXED})
        self.round()
        [card] = self.cards("eol")
        self.assertEqual((card["level"], card["where"]), ("critical", f"{self.app_path('srv/shop')}/.ruby-version"))
        self.assertIn("ruby", [i["product"] for i in self.stored()["inventory"]])
        [app] = self.asset()["info"]["アプリ"]
        self.assertEqual((app["name"], app["dir"]), ("shop", self.app_path("srv/shop")))
        self.assertEqual(app["langs"][0][:3], ["Ruby", "2.7.8", "2023-03-31"])

    def test_the_days_left_of_an_end_of_life_are_stored_again_the_next_day(self):
        self.app("srv/shop", {".ruby-version": "3.4.1\n", "Gemfile.lock": FIXED})
        self.round()
        [before] = [i["days"] for i in self.stored()["inventory"] if i["product"] == "ruby"]
        self.later(24)
        self.sync()
        self.assertEqual([i["days"] for i in self.stored()["inventory"] if i["product"] == "ruby"], [before - 1])

    def test_the_cards_are_kept_on_disk_and_read_back_by_the_next_round(self):
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.round()
        before = self.stored()
        self.assertIsNone(self.sync())                                 # nothing new: nothing written, nothing sent
        self.assertEqual(self.stored(), before)
        self.assertEqual(store.previous("kiz-agent-apps", self.found)["findings"], before["findings"])


class NotCheckedTest(Chain):
    """What could not be checked keeps the cards shown before: they say what was last seen."""

    def setUp(self):
        super().setUp()
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.round()
        self.assertEqual(len(self.cards("vuln")), 1)

    def test_a_newer_run_not_whole_after_two_hours_keeps_the_cards_and_says_so(self):
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.later(24)
        self.run_and_keep(drop=lambda line: line.get("type") == "file")
        self.sync()
        self.assertEqual(self.state(), "waiting")
        self.later(3)
        self.sync()
        self.assertEqual(len(self.cards("vuln")), 1)
        self.assertEqual(self.state(), "not_whole")
        self.assertIn("2 時間", self.asset()["info"]["kiz agent のアプリの検査"])

    def test_a_scan_that_failed_keeps_the_cards_says_so_and_is_tried_again_an_hour_later(self):
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.later(24)
        self.run_and_keep()
        self.sync()
        r = self.scan(fail=True)
        self.assertIn("Trivy failed", r.stderr)
        self.sync()
        self.assertEqual(len(self.cards("vuln")), 1)
        self.assertEqual(self.state(), "scan_failed")
        calls = len(self.trivy_calls())
        self.scan()                                                    # within the hour: not again
        self.assertEqual(len(self.trivy_calls()), calls)
        failed = self.scan_dir / "out" / "005" / (self.latest()["result"]["run"] + ".failed")
        os.utime(failed, (failed.stat().st_mtime - 3700,) * 2)
        self.scan()
        self.sync()
        self.assertEqual(self.cards("vuln"), [])
        self.assertEqual(self.state(), "scanned")

    def test_an_app_the_agent_could_not_look_at_keeps_its_cards(self):
        [before] = self.cards("vuln")
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.later(24)
        _, lines = self.run_agent(pre='KIZ_AGENT_EVERY=0; kiz_owner_ids() { echo "99999 99999 99999"; };')
        self.run_and_keep(lines)
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(self.cards("vuln"), [before])                 # as it was seen, and when
        self.assertEqual(self.state(), "scanned")
        self.assertIn("読み切れなかったアプリ 1 件", self.asset()["info"]["kiz agent のアプリの検査"])

    def test_of_an_app_read_in_part_only_the_cards_of_the_files_not_read_stay(self):
        self.app("srv/shop", {"web/Gemfile.lock": VULNERABLE})
        self.later(24)
        self.round()
        self.assertEqual(len(self.cards("vuln")), 2)
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        (self.root / "srv/shop/web/Gemfile.lock").chmod(0)
        self.addCleanup((self.root / "srv/shop/web/Gemfile.lock").chmod, 0o644)
        self.later(24)
        self.round()
        self.assertEqual([c["where"].split("（")[0] for c in self.cards("vuln")], [f"{self.app_path('srv/shop')}/web/Gemfile.lock"])

    def test_a_folder_the_agent_could_not_open_keeps_the_cards_of_what_was_in_it(self):
        # find cannot go into it: its lock file is not named as unreadable, it is just not seen
        self.app("srv/shop", {"private/Gemfile.lock": VULNERABLE})
        self.later(24)
        self.round()
        self.assertEqual(len(self.cards("vuln")), 2)
        (self.root / "srv/shop/private").chmod(0)
        self.addCleanup((self.root / "srv/shop/private").chmod, 0o755)
        self.later(24)
        self.round()
        self.assertIn(f"{self.app_path('srv/shop')}/private/Gemfile.lock（2.2.0 → 2.2.8）", [c["where"] for c in self.cards("vuln")])

    def test_apps_not_found_by_a_run_that_did_not_finish_looking_keep_their_cards(self):
        self.app("home/u/app", {"Gemfile.lock": VULNERABLE})
        self.later(24)
        self.round()
        self.assertEqual(len(self.cards("vuln")), 2)
        slow_find = '#!/bin/bash\ncase "$*" in *"/home "*-xdev*) sleep 5 ;; esac\nexec /usr/bin/find "$@"\n'
        self.later(24)
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0; KIZ_AGENT_FIND_SECONDS=1;", env=self.bin_dir(find=slow_find))
        self.assertEqual([l["status"] for l in lines if l["type"] == "done"], ["find_incomplete"])
        self.run_and_keep(lines)
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(sorted(c["scope"] for c in self.cards("vuln")),
                         sorted([self.app_path("srv/shop"), self.app_path("home/u/app")]))

    def test_kiz_server_that_cannot_write_the_scan_s_files_keeps_the_cards_and_says_so(self):
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.later(24)
        self.run_and_keep()
        (self.scan_dir / "in" / "005").chmod(0o500)                    # as a full disk refuses the new folder
        self.addCleanup((self.scan_dir / "in" / "005").chmod, 0o755)
        self.sync()
        self.assertEqual(len(self.cards("vuln")), 1)
        self.assertEqual(self.state(), "not_written")

    def test_a_server_whose_lines_are_all_gone_keeps_its_cards(self):
        for day in (self.spool_root / "005").glob("*.jsonl"):
            day.unlink()
        self.later(24 * 9)
        self.sync()
        self.assertEqual(len(self.cards("vuln")), 1)

    def test_a_run_of_a_version_2_kiz_agent_is_not_used(self):
        # version 2 sent no app files, or whole Docker files (docs/decisions.md 74.): ./kiz scan asks for the line again
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.later(24)
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.run_and_keep([{**l, "agent": "2"} if l["type"] == "done" else l for l in lines])
        self.sync()
        self.scan()
        self.sync()
        self.assertEqual(len(self.cards("vuln")), 1)                   # the version 3 run before it stays

    def test_a_report_that_is_not_trivy_s_json_is_a_failed_scan(self):
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.later(24)
        self.run_and_keep()
        self.sync()
        out = self.scan_dir / "out" / "005"
        (out / (self.latest()["result"]["run"] + ".json")).write_text("{not json")
        self.sync()
        self.assertEqual(len(self.cards("vuln")), 1)
        self.assertEqual(self.state(), "scan_failed")


class ReportTest(Chain):
    """Trivy's report is the scan container's word: only what names a lock file kiz-core wrote is used."""

    def test_results_that_name_no_file_kiz_core_wrote_are_left_out(self):
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.run_and_keep()
        self.sync()
        app = agent_files.app_id(self.app_path("srv/shop"))
        vuln = {"VulnerabilityID": "CVE-2099-0001", "PkgName": "rack", "InstalledVersion": "2.2.0", "FixedVersion": "2.2.8",
                "Severity": "HIGH"}
        results = [{"Target": t, "Type": "bundler", "Vulnerabilities": [vuln]}
                   for t in ("../Gemfile.lock", "/etc/Gemfile.lock", f"{app}/other.lock", "0123456789abcdef/Gemfile.lock",
                             f"{app}/../{app}/Gemfile.lock", app)]
        results += ["x", {"Target": 3}]
        out = self.scan_dir / "out" / "005"
        out.mkdir(parents=True)
        (out / (self.latest()["result"]["run"] + ".json")).write_text(json.dumps({"SchemaVersion": 2, "Results": results}))
        self.sync()
        self.assertEqual(self.cards("vuln"), [])
        self.assertEqual(self.state(), "scanned")

    def report(self, report):
        out = self.scan_dir / "out" / "005"
        out.mkdir(parents=True, exist_ok=True)
        (out / (self.latest()["result"]["run"] + ".json")).write_text(json.dumps(report))

    def vulnerable_then(self, report):
        """a card from a real scan, then a newer run whose report is `report`"""
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.round()
        [card] = self.cards("vuln")
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.later(24)
        self.run_and_keep()
        self.sync()
        self.report(report(agent_files.app_id(self.app_path("srv/shop"))))
        self.sync()
        return card

    def test_a_report_not_of_trivy_s_form_keeps_the_cards(self):
        for report in (lambda app: {}, lambda app: {"Results": []}, lambda app: {"SchemaVersion": 1, "Results": []}):
            with self.subTest(report=report("x")):
                self.setUp()
                card = self.vulnerable_then(report)
                self.assertEqual(self.cards("vuln"), [card])
                self.assertEqual(self.state(), "scan_failed")

    def test_values_not_of_trivy_s_types_keep_the_cards_and_say_so(self):
        card = self.vulnerable_then(lambda app: {"SchemaVersion": 2, "Results": [{"Target": f"{app}/Gemfile.lock", "Type": "bundler", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2099-0001", "PkgName": "rack", "InstalledVersion": "2.2.0", "FixedVersion": "2.2.8", "Severity": []}]}]})
        self.assertEqual(self.cards("vuln"), [card])
        self.assertEqual(self.state(), "scan_failed")

    def test_a_lock_file_trivy_gave_no_result_for_keeps_its_cards(self):
        # Trivy lists every lock file it read, a clean one too (seen with 0.76.2): one it did not read was not checked
        card = self.vulnerable_then(lambda app: {"SchemaVersion": 2, "Results": []})
        self.assertEqual(self.cards("vuln"), [card])
        self.assertEqual(self.state(), "scanned")

    def test_a_package_name_that_reads_as_an_option_makes_no_command(self):
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.run_and_keep()
        self.sync()
        app = agent_files.app_id(self.app_path("srv/shop"))
        self.report({"SchemaVersion": 2, "Results": [{"Target": f"{app}/Gemfile.lock", "Type": "bundler", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2099-0001", "PkgName": name, "InstalledVersion": "2.2.0", "FixedVersion": "2.2.8", "Severity": "HIGH"}
            for name in ("--help", "-x", "a b", "rack;id")]}]})
        self.sync()
        self.assertEqual(self.cards("vuln"), [])

    def test_a_report_that_is_a_link_is_not_followed(self):
        self.app("srv/shop", {"Gemfile.lock": FIXED})
        self.run_and_keep()
        self.sync()
        elsewhere = Path(self.tmp.name) / "elsewhere.json"
        elsewhere.write_text(json.dumps({"SchemaVersion": 2, "Results": []}))
        out = self.scan_dir / "out" / "005"
        out.mkdir(parents=True)
        (out / (self.latest()["result"]["run"] + ".json")).symlink_to(elsewhere)
        self.sync()
        self.assertEqual(self.state(), "scan_failed")


class NamesTest(Chain):

    def test_kiz_server_s_own_agent_is_the_server_kiz_server(self):
        self.agent_name = "kiz-server"
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.round()
        self.assertEqual([a["name"] for a in self.stored()["assets"]], ["kiz server"])
        self.assertEqual([c["asset"] for c in self.cards("vuln")], ["kiz server"])

    def test_a_run_with_an_app_it_could_not_name_keeps_the_cards_of_the_apps_it_does_not_list(self):
        old = {"findings": [{"id": "x", "kind": "vuln", "level": "high", "agent": "005", "appDir": "/srv/gone", "scope": "/srv/gone",
                             "file": "Gemfile.lock", "where": "/srv/gone/Gemfile.lock（1 → 2）"}], "assets": [], "inventory": []}
        result = {"run": "0" * 16, "at": 1.0, "apps": {}, "bad": 1,
                  "done": {"status": "ok", "checked": 1, "not_checked": 0, "agent": "3"}}
        st = {"name": "web01", "at": 1.0, "latest": {"result": result, "pending": None}, "scan": "scanned",
              "report": {"SchemaVersion": 2, "Results": []}, "run_dir": Path(self.tmp.name)}
        got = agent_apps.findings({"005": st}, EolDB(fetch=lambda p: [], cache_dir=None), TZ, old)
        self.assertEqual([f["id"] for f in got["findings"]], ["x"])

    def test_of_two_agents_of_one_name_the_one_with_the_newer_host_line_is_shown(self):
        older = {"name": "web01", "at": 1.0, "latest": {"result": None, "pending": "not_whole"}, "scan": "none",
                 "report": None, "run_dir": None}
        newer = {**older, "at": 2.0, "latest": {"result": None, "pending": None}}
        for states in ({"005": older, "009": newer}, {"009": newer, "005": older}):
            got = agent_apps.findings(states, EolDB(fetch=lambda p: [], cache_dir=None), TZ)
            self.assertEqual([(a["agent"], a["appsState"]) for a in got["assets"]], [("009", "none")])

    def test_an_app_whose_folder_name_cannot_be_shown_is_not_carded_and_the_ledger_says_how_many(self):
        self.app("srv/sh\x1bop", {"Gemfile.lock": VULNERABLE})
        self.app("srv/api", {"Gemfile.lock": VULNERABLE})
        self.round()
        self.assertEqual([c["scope"] for c in self.cards("vuln")], [self.app_path("srv/api")])
        self.assertIn("表示できない名前のアプリ 1 件", self.asset()["info"]["kiz agent のアプリの検査"])

    def test_the_cards_are_another_source_s_than_an_ssh_scan_of_the_same_server(self):
        self.app("srv/shop", {"Gemfile.lock": VULNERABLE})
        self.round()
        [card] = self.cards("vuln")
        from kiz_core.findings.build import vuln_findings
        [ssh] = vuln_findings({"Results": [{"Target": "Gemfile.lock", "Type": "bundler", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2099-0001", "PkgName": "rack", "InstalledVersion": "2.2.0", "FixedVersion": "2.2.8",
             "Severity": "HIGH"}]}]}, "web01", "サーバ", self.app_path("srv/shop"), "shop")
        self.assertNotEqual(card["id"], ssh["id"])
        self.assertEqual(card["key"], ssh["key"])                       # one row on the dashboard


class ScanScriptTest(unittest.TestCase):
    """The scan container takes only kiz-core's folders: <agent id>/<run>, of kiz's own forms."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.dir = base / "scan"
        bin_dir = base / "bin"
        bin_dir.mkdir()
        (bin_dir / "trivy").write_text(FAKE_TRIVY)
        (bin_dir / "trivy").chmod(0o755)
        self.log = base / "trivy.log"
        self.env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_TRIVY_LOG": str(self.log),
                    "KIZ_AGENT_SCAN_DIR": str(self.dir), "KIZ_AGENT_SCAN_ONCE": "1"}

    def run_dir(self, agent, run):
        d = self.dir / "in" / agent / run
        d.mkdir(parents=True)
        (d / "Gemfile.lock").write_text(VULNERABLE)
        return d

    def scanned(self):
        subprocess.run(["sh", str(SCAN)], env=self.env, check=True, capture_output=True, timeout=60)
        return [json.loads(l)[-1] for l in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_folders_not_of_kiz_core_s_names_are_not_scanned(self):
        good = self.run_dir("005", "0123456789abcdef")
        self.run_dir("005", "0123456789abcdef.new")       # agent_files.write, still writing
        self.run_dir("005", "0123456789ABCDEF")
        self.run_dir("05", "0123456789abcdef")
        self.run_dir("x05", "0123456789abcdef")
        (self.dir / "in" / "006").mkdir()
        (self.dir / "in" / "006" / "0123456789abcdef").symlink_to(good)
        self.assertEqual(self.scanned(), [str(good)])

    def test_a_run_with_a_report_is_not_scanned_again(self):
        self.run_dir("005", "0123456789abcdef")
        self.assertEqual(len(self.scanned()), 1)
        self.assertEqual(len(self.scanned()), 1)
        self.assertTrue((self.dir / "out" / "005" / "0123456789abcdef.json").is_file())

    def test_the_script_is_posix_sh_for_the_official_trivy_image(self):
        text = SCAN.read_text()
        self.assertTrue(text.startswith("#!/bin/sh\n"))
        self.assertNotIn("[[", text)


class ComposeTest(unittest.TestCase):
    compose = (REPO / "compose.yaml").read_text()

    def block(self, service):
        start = self.compose.index(f"\n  {service}:\n")
        end = self.compose.find("\n\n", start + 1)
        return self.compose[start:end if end > 0 else None]

    def test_the_scan_container_is_the_official_trivy_image_locked_down_on_a_network_of_its_own(self):
        b = self.block("kiz-agent-scan")
        self.assertIn("image: ${TRIVY_IMAGE:-}", b)
        for want in ('user: "10001:10001"', "read_only: true", "cap_drop: [ALL]", 'security_opt: ["no-new-privileges:true"]',
                     "- kiz-agent-scan-in:/var/lib/kiz-agent-scan/in:ro\n", "- kiz-agent-scan-out:/var/lib/kiz-agent-scan/out\n",
                     "- ./compose/kiz-agent-scan/scan.sh:/etc/kiz-agent-scan/scan.sh:ro", "networks: [kiz-agent-scan]",
                     'entrypoint: ["/bin/sh", "/etc/kiz-agent-scan/scan.sh"]'):
            self.assertIn(want, b)
        for not_there in ("kiz-state", "kiz-agent-spool", "docker.sock", "env_file", "ports:", "environment:"):
            self.assertNotIn(not_there, b)
        self.assertIn("\n  kiz-agent-scan:\n", self.compose[self.compose.index("\nnetworks:\n"):])

    def test_kiz_core_writes_what_the_scan_reads_and_only_reads_what_the_scan_writes(self):
        # a scanner taken over cannot put a link where kiz-core writes or deletes
        core = self.block("kiz-core")
        self.assertIn("- kiz-agent-scan-in:/var/lib/kiz-agent-scan/in\n", core)
        self.assertIn("- kiz-agent-scan-out:/var/lib/kiz-agent-scan/out:ro", core)
        services = self.compose[self.compose.index("\nservices:\n"):self.compose.index("\nvolumes:\n")]
        import re
        users = re.findall(r"\n  ([a-z0-9-]+):\n(?:(?!\n  [a-z0-9-]+:\n).)*kiz-agent-scan-", services, re.S)
        self.assertEqual(sorted(users), ["kiz-agent-scan", "kiz-core"])
        volumes = self.compose[self.compose.index("\nvolumes:\n"):self.compose.index("\nsecrets:\n")]
        for v in ("kiz-agent-scan-in", "kiz-agent-scan-out"):
            self.assertIn(f"\n  {v}:\n", volumes)
        # Docker copies the image's folder (its owner too) into a new volume: kiz-core's, made before the scanner's
        docker = (REPO / "kiz-core" / "Dockerfile").read_text()
        made = docker[docker.index("mkdir -p /out/var/lib/kiz "):docker.index("USER")]
        for d in ("/out/var/lib/kiz-agent-scan/in", "/out/var/lib/kiz-agent-scan/out"):
            self.assertEqual(made.count(d), 2, d)                       # made, and given to 10001
        self.assertIn("- kiz-core", self.block("kiz-agent-scan"))

    def test_kiz_watches_the_scan_container_like_its_other_parts(self):
        # stopped, the ledger would say "waiting for the scan" for ever: Zabbix says the part is down instead
        from kiz_core.zabbix import selfmon
        self.assertEqual(dict(selfmon.STACK_CHECKS)["kiz agent app scanner"], 'proc.num[,,,"/etc/kiz-agent-scan/scan.sh"]')
        self.assertEqual(selfmon.SERVICE_OF["kiz agent app scanner"], "kiz-agent-scan")
        self.assertIn('entrypoint: ["/bin/sh", "/etc/kiz-agent-scan/scan.sh"]', self.block("kiz-agent-scan"))

    def test_kiz_core_s_loop_syncs_the_apps_after_the_host_lines(self):
        import inspect
        from unittest import mock

        from kiz_core import serve
        src = inspect.getsource(serve.serve)
        self.assertLess(src.index("sync_agent_hosts(config)"), src.index("sync_agent_apps(config)"))
        cfg = mock.Mock(timezone="Asia/Tokyo", channels={})
        with mock.patch.object(agent_apps, "sync", side_effect=RuntimeError("x")), self.assertLogs(serve.log, "WARNING"):
            serve.sync_agent_apps(cfg)                                 # logged, not raised: the watchdog runs on


if __name__ == "__main__":
    unittest.main()

"""A scan's alert that a channel missed reaches that channel later: the user's ./kiz scan from a PC is stored by
kiz server's kiz-core (python -m kiz_core ingest-host / ingest-aws), which tells the new High and Critical cards;
kiz-core's 5-minute round (serve.py) sends again what a channel missed, while the card is still stored."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

CORE = Path(__file__).resolve().parents[1]
# what the kiz before scans' alerts were sent again stored of CVE-2099-1001, both channels unreachable (made by running it)
BEFORE = CORE / "tests" / "fixtures" / "old-kiz" / "before-scan-retry"

TWO_CHANNELS = ('[notify.channels.teams-sec]\ntype = "teams_workflow"\nurl = "https://teams.invalid/t"\n'
                '[notify.channels.hook]\ntype = "webhook"\nurl = "https://hook.invalid/h"\n'
                '[[notify.routes]]\nseverity = ["critical", "high"]\nto = ["teams-sec", "hook"]\n')
TEAMS_ONLY = ('[notify.channels.teams-sec]\ntype = "teams_workflow"\nurl = "https://teams.invalid/t"\n'
              '[[notify.routes]]\nseverity = ["critical", "high"]\nto = ["teams-sec"]\n')
BY_LEVEL = ('[notify.channels.teams-sec]\ntype = "teams_workflow"\nurl = "https://teams.invalid/t"\n'
            '[notify.channels.hook]\ntype = "webhook"\nurl = "https://hook.invalid/h"\n'
            '[[notify.routes]]\nseverity = ["high"]\nto = ["hook"]\n'
            '[[notify.routes]]\nseverity = ["critical"]\nto = ["teams-sec"]\n')
CRITICAL_ONLY = ('[notify.channels.teams-sec]\ntype = "teams_workflow"\nurl = "https://teams.invalid/t"\n'
                 '[[notify.routes]]\nseverity = ["critical"]\nto = ["teams-sec"]\n')
HIGH_ONLY = ('[notify.channels.hook]\ntype = "webhook"\nurl = "https://hook.invalid/h"\n'
             '[[notify.routes]]\nseverity = ["high"]\nto = ["hook"]\n')
TEAMS, HOOK = "teams.invalid", "hook.invalid"


def bundle(cves: list[str], source: str = "web01", severity: str = "HIGH", meta: dict | None = None) -> bytes:
    """What scan-host.sh sends of a server whose openssl has these CVEs (one card, vuln|ubuntu|openssl); the last
    one has `severity`, the others HIGH. meta: more of meta.json (a newer kernel installed: the reboot card)."""
    vulns = [{"VulnerabilityID": c, "PkgName": "openssl", "InstalledVersion": "3.0.2-0ubuntu1.10",
              "FixedVersion": "3.0.2-0ubuntu1.18", "Severity": severity if i == len(cves) - 1 else "HIGH",
              "Title": f"sample {c}"} for i, c in enumerate(cves)]
    files = {"meta.json": {"source": source, "group": "サーバ", "collected": "2026-12-26T09:00:00+09:00", **(meta or {})},
             "trivy/os.json": {"Results": [{"Target": f"{source} (ubuntu 22.04)", "Class": "os-pkgs", "Type": "ubuntu",
                                            "Packages": [{"Name": "openssl", "Version": "3.0.2",
                                                          "Release": "0ubuntu1.10", "SrcName": "openssl",
                                                          "SrcVersion": "3.0.2"}],
                                            "Vulnerabilities": vulns}]}}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, body in files.items():
            data = json.dumps(body).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


INVENTORY = {"regions": ["ap-northeast-1"],
             "lambda": [{"name": "hello-fn", "runtime": "nodejs12.x", "region": "ap-northeast-1"}]}


def message_of(body: dict) -> str:
    """the alert's text as a channel got it (Teams: text; the webhook: the event)"""
    return body.get("text") or body["event"]["message"]


class Channels:
    """The channels' web endpoints, as urllib reaches them: each post is logged as (host, body); a host in `down`
    answers 503. Anything else kiz-core reaches (endoflife.date, Alertmanager) is offline."""

    def __init__(self):
        self.posts: list[tuple[str, dict]] = []
        self.down: set[str] = set()
        self.stop_at: str | None = None    # a host whose post stops the process (kill), as it is being sent

    def urlopen(self, req, timeout=None):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        host = url.split("/")[2]
        if host not in (TEAMS, HOOK):
            raise urllib.error.URLError("offline")
        if host == self.stop_at:
            raise SystemExit("killed")
        self.posts.append((host, json.loads(req.data)))
        if host in self.down:
            raise urllib.error.HTTPError(url, 503, "Service Unavailable", {}, None)

        class Resp:
            status = 202

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b""
        return Resp()

    def take(self) -> list[tuple[str, dict]]:
        posts, self.posts = self.posts, []
        return posts

    def to(self, posts, host) -> list[dict]:
        return [b for h, b in posts if h == host]


class ScanAlertRetryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.found = self.state / "findings"
        self.owed = self.state / "scan-unsent"
        self.conf = self.state / "kiz.toml"
        self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
        self.ch = Channels()
        from kiz_core import findings
        from kiz_core.findings import publish
        for p in (mock.patch.object(urllib.request, "urlopen", self.ch.urlopen),
                  mock.patch.object(findings, "FINDINGS_DIR", self.found),
                  mock.patch.dict(publish._LIVE, clear=True), mock.patch.object(publish, "_RESUME", [])):
            p.start()
            self.addCleanup(p.stop)

    def ingest_host(self, cves: list[str], source: str = "web01", severity: str = "HIGH",
                    meta: dict | None = None) -> dict:
        """./kiz scan <source> from the PC, as kiz server stores it; what kiz-core printed"""
        from kiz_core import __main__ as cli
        out = io.StringIO()
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(cves, source, severity, meta)))), \
                mock.patch("sys.stdout", out):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        return json.loads(out.getvalue())

    def ingest_aws(self, inventory: dict, profile: str = "acct-main") -> dict:
        """./kiz scan --aws <profile> from the PC, as kiz server stores it"""
        from kiz_core import __main__ as cli
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(json.dumps(inventory))), mock.patch("sys.stdout", out):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-aws", "--source", profile]), 0)
        return json.loads(out.getvalue())

    def kiz_core_round(self, restarted: bool = False, running=None) -> list[tuple[str, dict]]:
        """kiz-core's 5-minute round sends what the scans' alerts still owe (serve.py); restarted: kiz-core started
        again since (nothing kept in memory); running: the kiz.toml kiz-core read when it started, if not the one on
        disk now. What it posted."""
        from kiz_core import serve
        from kiz_core.config import load
        from kiz_core.findings import publish
        if restarted:
            publish._LIVE.clear()
        self.assertEqual(self.ch.posts, [], "a post the test did not look at")
        serve.sync_scan_retries(running or load(self.conf), self.conf)
        return self.ch.take()

    def stored(self, source: str) -> dict:
        return json.loads((self.found / f"{source}.json").read_text())

    def owed_files(self) -> dict[str, dict]:
        return {p.name: json.loads(p.read_text()) for p in self.owed.glob("*.json")} if self.owed.is_dir() else {}

    def test_the_channel_that_missed_a_server_scan_s_alert_gets_it_in_kiz_core_s_round_and_only_it(self):
        for down, name, up in ((HOOK, "hook", TEAMS), (TEAMS, "teams-sec", HOOK)):
            with self.subTest(down=down):
                self.setUp()
                self.ch.down = {down}
                printed = self.ingest_host(["CVE-2099-1001"])
                self.assertEqual(printed["notified"][name], "error: HTTP 503")
                first = self.ch.take()
                self.assertEqual(len(self.ch.to(first, up)), 1)
                missed = self.ch.to(first, down)
                self.assertEqual(len(missed), 1)
                card = self.stored("web01")["findings"][0]
                self.assertEqual(self.owed_files(), {"web01.json": {name: [card["id"]]}})
                # still down: tried again, the channel that got it is not
                self.assertEqual(self.kiz_core_round(), [(down, missed[0])])
                self.ch.down = set()
                self.assertEqual(self.kiz_core_round(restarted=True), [(down, missed[0])])
                # delivered: never again, not after a restart either
                self.assertEqual(self.kiz_core_round(), [])
                self.assertEqual(self.kiz_core_round(restarted=True), [])
                self.assertEqual(self.owed_files(), {})

    def test_the_channel_that_missed_an_aws_scan_s_alert_gets_it_and_the_stored_scan_stays_as_it_was(self):
        self.ch.down = {HOOK}
        printed = self.ingest_aws(INVENTORY)
        self.assertEqual(printed["notified"], {"teams-sec": "ok", "hook": "error: HTTP 503"})
        missed = self.ch.to(self.ch.take(), HOOK)
        self.assertIn("acct-main", missed[0]["event"]["title"])
        stored = (self.found / "acct-main.json").read_bytes()
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual((self.found / "acct-main.json").read_bytes(), stored)   # a round is no scan

    def test_a_card_gone_before_the_round_is_not_sent_again(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        self.ch.down = set()
        printed = self.ingest_host([])                         # fixed: the next scan finds the card no more
        self.assertEqual((printed["notified"], self.ch.take()), ({}, []))
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.stored("web01")["findings"], [])
        self.assertEqual(self.owed_files(), {})

    def test_a_channel_that_owes_only_gone_cards_does_not_hold_back_the_next_channel(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        # written by hand: teams-sec, first in the file, owes only a card no longer stored (a folder removed with
        # ./kiz remove, or a card a newer look hides); the hook still owes the card that is there
        owed = self.owed / "web01.json"
        owed.write_text(json.dumps({"teams-sec": ["gone-card"], **json.loads(owed.read_text())}))
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])
        self.assertEqual(self.owed_files(), {})

    def test_a_scan_that_finds_the_same_card_again_keeps_what_the_channel_owes(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        printed = self.ingest_host(["CVE-2099-1001"])          # nothing new: no alert, and the hook still owes it
        self.assertEqual((printed["notified"], self.ch.take()), ({}, []))
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])

    def test_the_cves_a_channel_missed_go_again_by_name(self):
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001", "CVE-2099-1002"])
        missed = self.ch.to(self.ch.take(), HOOK)
        self.ch.down = set()
        posts = self.kiz_core_round()
        self.assertEqual(posts, [(HOOK, missed[0])])
        self.assertIn("CVE が増えた", posts[0][1]["event"]["title"])
        self.assertIn("CVE-2099-1002", message_of(posts[0][1]))
        self.assertNotIn("CVE-2099-1001", message_of(posts[0][1]))

    def test_a_card_missed_whole_goes_again_whole_with_a_later_alert_that_named_its_new_cves(self):
        # the hook missed the new card, then got the alert of a CVE it gained: that alert does not say the card is new
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        self.ch.down = set()
        self.ingest_host(["CVE-2099-1001", "CVE-2099-1002"])
        later = self.ch.take()
        # with the scan: Teams and the hook get what it found, then the hook what it still owes
        self.assertEqual([h for h, _ in later], [TEAMS, HOOK, HOOK])
        self.assertIn("CVE が増えた", later[1][1]["event"]["title"])
        self.assertEqual(later[2][1]["event"]["title"], missed[0]["event"]["title"])   # 新しい対応
        self.assertIn("CVE-2099-1002", message_of(later[1][1]))
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.owed_files(), {})

    def test_a_card_missed_then_told_whole_as_critical_is_not_sent_again(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        self.ch.down = set()
        self.ingest_host(["CVE-2099-1001", "CVE-2099-1002"], severity="CRITICAL")   # risen: told whole, again
        later = self.ch.take()
        self.assertEqual([(h, b.get("event", {}).get("severity")) for h, b in later], [(TEAMS, None), (HOOK, "critical")])
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.owed_files(), {})

    def test_a_channel_taken_out_of_kiz_toml_is_not_retried(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        self.conf.write_text(TEAMS_ONLY, encoding="utf-8")      # ./kiz update restarts kiz-core with it
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(restarted=True), [])
        self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
        self.assertEqual(self.kiz_core_round(restarted=True), [])   # dropped, not kept for when it comes back

    def test_each_scanned_target_keeps_what_its_own_alert_owes(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"], "web01")
        self.ingest_host(["CVE-2099-1001"], "web 02")            # a name kiz keeps under another file name
        self.ingest_aws(INVENTORY)
        missed = self.ch.to(self.ch.take(), HOOK)
        self.assertEqual(len(missed), 3)
        self.assertEqual(sorted(self.owed_files()), ["acct-main.json", "web01.json", "web_02.json"])
        self.ch.down = set()
        posts = self.kiz_core_round()
        self.assertEqual(sorted(json.dumps(b, sort_keys=True) for h, b in posts if h == HOOK),
                         sorted(json.dumps(b, sort_keys=True) for b in missed))
        self.assertEqual(len(posts), 3)
        self.assertEqual(self.kiz_core_round(), [])

    def test_while_kiz_server_s_disk_is_full_the_round_still_sends_each_alert_once(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        self.owed.chmod(0o500)                                  # full: nothing can be written there
        self.addCleanup(self.owed.chmod, 0o700)
        if os.access(self.owed, os.W_OK):
            self.skipTest("root writes in a read-only folder")
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])   # failed again, kept in memory
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])
        self.assertEqual(self.kiz_core_round(), [])             # delivered: not sent again from the stale file
        self.owed.chmod(0o700)                                  # room again: the stale file goes
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.owed_files(), {})
        self.assertEqual(self.kiz_core_round(restarted=True), [])

    def test_a_scan_stored_while_the_disk_is_full_still_sends_its_alert(self):
        self.owed.parent.mkdir(exist_ok=True)
        self.owed.write_text("not a folder")                    # nothing can be kept there
        self.ch.down = {HOOK}
        printed = self.ingest_host(["CVE-2099-1001"])
        self.assertEqual(printed["notified"], {"teams-sec": "ok", "hook": "error: HTTP 503"})
        self.assertEqual(sorted(h for h, _ in self.ch.take()), [HOOK, TEAMS])
        self.assertEqual(len(self.stored("web01")["findings"]), 1)

    def test_a_scan_stopped_while_its_alert_went_out_has_it_sent_by_kiz_core_s_round(self):
        self.ch.stop_at = TEAMS                                 # killed as it sends to the first channel
        from kiz_core import __main__ as cli
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                mock.patch("sys.stdout", io.StringIO()), self.assertRaises(SystemExit):
            cli.main(["--config", str(self.conf), "ingest-host"])
        self.assertEqual(self.ch.take(), [])
        self.assertEqual(len(self.stored("web01")["findings"]), 1)   # stored before it was sent
        self.ch.stop_at = None
        posts = self.kiz_core_round(restarted=True)
        self.assertEqual(sorted(h for h, _ in posts), [HOOK, TEAMS])  # owed to every channel of its route
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_result_that_cannot_be_read_keeps_what_it_owes_and_the_others_are_sent(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"], "web01")
        self.ingest_host(["CVE-2099-1001"], "web02")
        missed = {b["event"]["title"]: b for b in self.ch.to(self.ch.take(), HOOK)}
        good = (self.found / "web01.json").read_text()
        (self.found / "web01.json").write_text("{broken")
        (self.owed / "web02.json").write_text("{broken too")   # this one's list is lost: put aside, said in the log
        self.ch.down = set()
        with self.assertLogs("kiz_core", "WARNING") as logs:
            self.assertEqual(self.kiz_core_round(), [])
        self.assertTrue(any("web01.json" in m for m in logs.output))
        self.assertTrue(any("put aside" in m for m in logs.output), logs.output)
        aside = [p for p in self.owed.iterdir() if p.name.startswith("web02.json.broken-")]
        self.assertEqual([p.read_text() for p in aside], ["{broken too"])
        (self.found / "web01.json").write_text(good)
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed["web01: 新しい対応 1 種類"])])

    def test_a_list_kept_in_memory_gives_way_to_what_a_later_scan_wrote(self):
        # kiz-core could not write its list (the disk was full) and keeps it in memory; room again, a scan (another
        # process: nothing of kiz-core's memory) writes what the hook missed of it. The round sends that, not the
        # older list it kept: a card told once more is better than one never told
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        first = self.ch.to(self.ch.take(), HOOK)
        self.owed.chmod(0o500)
        self.addCleanup(self.owed.chmod, 0o700)
        if os.access(self.owed, os.W_OK):
            self.skipTest("root writes in a read-only folder")
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(), [(HOOK, first[0])])   # delivered; the stale file stays
        self.owed.chmod(0o700)
        from kiz_core.findings import publish
        kept = dict(publish._LIVE)
        publish._LIVE.clear()                                        # the scan's process has none of it
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001", "CVE-2099-1002"])
        self.ch.take()
        card = self.stored("web01")["findings"][0]["id"]
        # the scan read the stale file: the card whole (tried again with it), and the CVE it gained
        self.assertEqual(sorted(self.owed_files()["web01.json"]["hook"]), [card, f"{card} CVE-2099-1002"])
        publish._LIVE.update(kept)                                   # kiz-core's process again
        self.ch.down = set()
        posts = self.kiz_core_round()
        self.assertEqual(posts, [(HOOK, first[0])])                  # the card the hook owes, whole: not lost
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_card_a_newer_kiz_agent_look_shows_still_goes_to_the_channel_that_missed_it(self):
        # the kiz agent's newer look at web01's OS shows the same card (same id): the PC scan's card is hidden, but
        # the card is on the dashboard, and the hook never got it
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        pc = self.stored("web01")
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        (self.found / "kiz-agent-os.json").write_text(json.dumps({   # a sample of what agent_os stores
            "source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",
            "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}], "findings": [card], "inventory": []}))
        from kiz_core import findings
        self.assertEqual([f["id"] for f in findings.os_shown(findings.load_all(self.found, newest=False))], [card["id"]])
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])
        self.assertEqual(self.kiz_core_round(), [])

    def newer_agent_look(self, *cards: dict) -> None:
        """the kiz agent's look at web01's OS, newer than the PC scans, shows these cards (a sample of agent_os's)"""
        host = next(a for a in self.stored("web01")["assets"] if a["name"] == "web01")
        (self.found / "kiz-agent-os.json").write_text(json.dumps({
            "source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",
            "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}], "findings": list(cards), "inventory": []}))

    def test_a_later_scan_that_tells_another_card_keeps_the_os_card_a_newer_kiz_agent_look_shows(self):
        # the hook missed the OS card; the kiz agent's newer look shows it; then a PC scan finds a reboot pending (a
        # new card, told) and the OS card again, hidden by the newer look: the hook still gets the OS card
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        card = next(f for f in self.stored("web01")["findings"] if f["key"] == "vuln|ubuntu|openssl")
        self.newer_agent_look(card)
        self.ch.down = set()
        printed = self.ingest_host(["CVE-2099-1001"], meta={"kernel": "5.15.0-100-generic",
                                                            "kernels_installed": ["5.15.0-101"]})
        self.assertEqual(printed["notified"], {"teams-sec": "ok", "hook": "ok"})
        got = self.ch.take() + self.kiz_core_round()
        self.assertTrue(any("再起動待ち" in message_of(b) for b in self.ch.to(got, HOOK)), got)
        self.assertIn(missed[0], self.ch.to(got, HOOK))
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.owed_files(), {})

    def test_an_os_card_a_newer_kiz_agent_look_does_not_have_is_not_told(self):
        # the PC's scan started before openssl was updated; the kiz agent looked since: the card is on no page
        self.ingest_host([])
        self.newer_agent_look()
        printed = self.ingest_host(["CVE-2099-1001"])
        self.assertEqual((printed["notified"], self.ch.take()), ({}, []))
        self.assertEqual(self.owed_files(), {})

    def test_a_later_scan_without_the_os_card_a_newer_kiz_agent_look_shows_still_sends_it_to_the_hook(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.assertIn("openssl", message_of(self.ch.to(self.ch.take(), HOOK)[0]))
        self.assertNotEqual(self.owed_files(), {})
        self.newer_agent_look(next(f for f in self.stored("web01")["findings"] if f["key"] == "vuln|ubuntu|openssl"))
        self.ch.down = set()
        self.ingest_host([], meta={"kernel": "5.15.0-100-generic", "kernels_installed": ["5.15.0-101"]})
        self.assertIn("openssl", " ".join(message_of(b) for b in self.ch.to(self.ch.take(), HOOK)))
        self.assertEqual((self.kiz_core_round(), self.owed_files()), ([], {}))

    def test_an_alert_a_channel_missed_is_dropped_by_the_next_scan_once_its_card_is_gone(self):
        # not kept for good, and not told: old-job was removed, new-job came
        def runs(name):
            return {**INVENTORY, "lambda": [{**INVENTORY["lambda"][0], "name": name}]}
        self.ch.down = {HOOK}
        self.ingest_aws(runs("old-job"))
        self.assertIn("old-job", message_of(self.ch.to(self.ch.take(), HOOK)[0]))
        self.assertNotEqual(self.owed_files(), {})
        self.ch.down = set()
        self.ingest_aws(runs("new-job"))
        got = " ".join(message_of(b) for b in self.ch.to(self.ch.take(), HOOK))
        self.assertIn("new-job", got)
        self.assertNotIn("old-job", got)
        self.assertEqual(self.owed_files(), {})

    def test_the_kiz_agent_s_os_card_a_hook_missed_still_goes_when_a_newer_pc_scan_shows_it(self):
        # kiz-core's own OS cards (the kiz agent's look, published every round): the hook missed card A of the
        # agent's look; a newer PC scan shows the same card (not told: the user saw it). The agent's next publish
        # must not drop what the hook owes
        from kiz_core.config import load
        from kiz_core import router
        from kiz_core.findings import publish
        self.ingest_host(["CVE-2099-1001"])                  # only to get web01's card and host as scanned
        pc = self.stored("web01")
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        (self.found / "web01.json").unlink()
        self.ch.take()
        agent = {"source": "kiz-agent-os", "collected": "2026-12-25T09:00:00+09:00",
                 "assets": [{**host, "osAt": "2026-12-25T09:00:00+09:00"}], "findings": [card], "inventory": []}
        (self.found / "kiz-agent-os.json").write_text(json.dumps(agent))
        agent_owed = self.state / "kiz-agent-os-unsent.json"
        agent_owed.write_text(json.dumps({"hook": [card["id"]]}))   # written by hand: the hook missed it
        printed = self.ingest_host(["CVE-2099-1001"])         # the PC's newer scan: the same card, not new
        self.assertEqual((printed["notified"], self.ch.take()), ({}, []))
        publish.publish(agent, self.found, router.notifier(load(self.conf)), agent_owed, "kiz agent",
                        "kiz agent OS", os_cards=True)
        got = self.ch.take()
        self.assertEqual([h for h, _ in got], [HOOK], got)
        self.assertIn("openssl", message_of(got[0][1]))
        self.assertFalse(agent_owed.exists())

    def test_an_alert_missed_by_a_channel_no_longer_in_kiz_toml_is_dropped_by_kiz_core_s_own_look(self):
        from kiz_core import router
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.ingest_host(["CVE-2099-1001"])
        look = {**self.stored("web01"), "source": "wazuh-sca"}
        (self.found / "wazuh-sca.json").write_text(json.dumps(look))
        self.ch.take()
        owed = self.state / "wazuh-sca-unsent.json"
        owed.write_text(json.dumps({"taken-out": [look["findings"][0]["id"]]}))   # written by hand
        publish.publish(look, self.found, router.notifier(load(self.conf)), owed, "OS", "OS configuration")
        self.assertEqual((self.ch.take(), owed.exists()), ([], False))

    def test_a_card_a_newer_kiz_agent_look_no_longer_shows_is_not_sent_again(self):
        # the kiz agent's newer look at web01's OS finds openssl fixed: the PC scan's card is hidden and on no page
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        host = next(a for a in self.stored("web01")["assets"] if a["name"] == "web01")
        (self.found / "kiz-agent-os.json").write_text(json.dumps({   # a sample of what agent_os stores
            "source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",
            "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}], "findings": [], "inventory": []}))
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.owed_files(), {})

    def forget(self, *args: str) -> int:
        """./kiz remove from the PC, as kiz server runs it (python -m kiz_core forget)"""
        from kiz_core import __main__ as cli
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            return cli.main(["--config", str(self.conf), "forget", *args])

    def test_a_target_whose_unreadable_result_kiz_remove_put_aside_owes_nothing(self):
        # ./kiz remove web01 / on a result kiz server cannot read: the file is put aside, so the next scan starts
        # over; what its alert owed goes with it, without a word each round
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        (self.found / "web01.json").write_text("{broken")
        self.assertEqual(self.forget("web01", "--folder", "/"), 0)
        self.assertEqual(sorted(p.name.split("-")[0] for p in self.found.iterdir() if p.suffix != ".lock"),
                         ["web01.json.broken"])
        self.ch.down = set()
        with self.assertNoLogs("kiz_core", "WARNING"):
            self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.owed_files(), {})

    def test_a_scan_stored_while_kiz_toml_is_broken_has_its_alert_sent_by_kiz_core(self):
        # kiz-core runs with the kiz.toml it read when it started; the scan's process reads it again and cannot
        good = self.conf.read_text()
        self.conf.write_text("[notify\n", encoding="utf-8")
        from kiz_core import __main__ as cli
        err = io.StringIO()
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        self.assertIn("kiz-core sends it within 5 minutes", err.getvalue())
        self.assertEqual(self.ch.take(), [])
        self.conf.write_text(good, encoding="utf-8")
        self.assertEqual(sorted(h for h, _ in self.kiz_core_round()), [HOOK, TEAMS])
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_result_of_another_shape_keeps_what_it_owes_and_the_others_are_sent(self):
        for broken in ("null", "{}", '{"source": "web01", "findings": [null]}', "[]",
                       '{"source": "web01", "findings": {}}', '{"source": "web01", "findings": ""}'):
            with self.subTest(broken=broken):
                self.setUp()
                self.ch.down = {HOOK}
                self.ingest_host(["CVE-2099-1001"], "web01")
                self.ingest_host(["CVE-2099-1001"], "web02")
                missed = {b["event"]["title"]: b for b in self.ch.to(self.ch.take(), HOOK)}
                good = (self.found / "web01.json").read_text()
                (self.found / "web01.json").write_text(broken)
                self.ch.down = set()
                with self.assertLogs("kiz_core", "WARNING"):
                    self.assertEqual(self.kiz_core_round(), [(HOOK, missed["web02: 新しい対応 1 種類"])])
                (self.found / "web01.json").write_text(good)
                self.assertEqual(self.kiz_core_round(), [(HOOK, missed["web01: 新しい対応 1 種類"])])

    def test_a_region_removed_with_kiz_remove_is_not_sent_again_and_the_other_region_s_card_is(self):
        two = {"regions": ["ap-northeast-1", "us-east-1"],
               "lambda": INVENTORY["lambda"] + [{"name": "old-job", "runtime": "nodejs12.x", "region": "us-east-1"}]}
        self.ch.down = {HOOK}
        self.ingest_aws(two)
        missed = self.ch.to(self.ch.take(), HOOK)
        self.assertIn("old-job", message_of(missed[0]))
        self.assertEqual(self.forget("acct-main", "--region", "us-east-1"), 0)
        self.ch.down = set()
        posts = self.kiz_core_round()
        self.assertEqual([h for h, _ in posts], [HOOK])
        self.assertIn("hello-fn", message_of(posts[0][1]))
        self.assertNotIn("old-job", message_of(posts[0][1]))
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_list_of_what_a_channel_missed_that_cannot_be_read_is_kept_and_sent_once_it_can(self):
        # the list of what the hook missed cannot be read for a while (a disk error): a scan meanwhile tells what it
        # finds but does not write over the list, and kiz-core's round leaves it for later
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        owed = self.owed / "web01.json"
        before = owed.read_bytes()
        owed.chmod(0)
        self.addCleanup(lambda: owed.exists() and owed.chmod(0o600))
        if os.access(owed, os.R_OK):
            self.skipTest("root reads a file it has no right to")
        self.ch.down = set()
        with self.assertLogs("kiz_core", "WARNING") as logs:
            printed = self.ingest_host(["CVE-2099-1001", "CVE-2099-1002"])
        self.assertEqual(printed["notified"], {"teams-sec": "ok", "hook": "ok"})   # the CVE it gained
        self.assertEqual(sorted(h for h, _ in self.ch.take()), [HOOK, TEAMS])
        self.assertTrue(any("web01.json" in m for m in logs.output), logs.output)
        with self.assertLogs("kiz_core", "WARNING"):
            self.assertEqual(self.kiz_core_round(), [])
        owed.chmod(0o600)
        self.assertEqual(owed.read_bytes(), before)
        posts = self.kiz_core_round()
        self.assertEqual([(h, b["event"]["title"]) for h, b in posts], [(HOOK, missed[0]["event"]["title"])])
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_channel_added_to_kiz_toml_while_kiz_core_runs_gets_what_it_missed(self):
        # kiz-core started with Teams only; the user adds the hook to kiz.toml, and a scan (its own process, reading
        # kiz.toml again) tells both, but the hook is down
        from kiz_core.config import load
        self.conf.write_text(TEAMS_ONLY, encoding="utf-8")
        running = load(self.conf)
        self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        self.assertEqual(self.kiz_core_round(running=running), [(HOOK, missed[0])])
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(running=running), [(HOOK, missed[0])])
        self.assertEqual(self.kiz_core_round(running=running), [])

    def test_a_round_while_kiz_toml_cannot_be_read_sends_by_the_kiz_toml_kiz_core_started_with(self):
        from kiz_core.config import load
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        running = load(self.conf)
        self.conf.write_text("[notify\n", encoding="utf-8")
        self.ch.down = set()
        with self.assertLogs("kiz_core", "WARNING"):
            self.assertEqual(self.kiz_core_round(running=running), [(HOOK, missed[0])])
        self.assertEqual(self.kiz_core_round(running=running), [])

    def scan_stopped(self, cves: list[str], severity: str = "HIGH", meta: dict | None = None) -> None:
        """./kiz scan web01 whose kiz-core process stops (killed) while it sends the alert"""
        from kiz_core import __main__ as cli
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(cves, severity=severity, meta=meta)))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()), \
                self.assertRaises(SystemExit):
            cli.main(["--config", str(self.conf), "ingest-host"])

    def test_a_send_stopped_after_a_channel_got_the_alert_does_not_send_it_to_that_channel_again(self):
        for stopped_in in ("scan", "round"):
            with self.subTest(stopped_in=stopped_in):
                self.setUp()
                if stopped_in == "scan":
                    self.ch.stop_at = HOOK                       # Teams got it; killed as it goes to the hook
                    self.scan_stopped(["CVE-2099-1001"])
                else:
                    # the scan could not read kiz.toml: kiz-core's round owes it to every channel, and is stopped
                    good = self.conf.read_text()
                    self.conf.write_text("[notify\n", encoding="utf-8")
                    from kiz_core import __main__ as cli
                    with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                            mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
                        self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
                    self.conf.write_text(good, encoding="utf-8")
                    self.ch.stop_at = HOOK
                    with self.assertRaises(SystemExit):
                        self.kiz_core_round()
                self.assertEqual([h for h, _ in self.ch.take()], [TEAMS])
                self.ch.stop_at = None
                self.assertEqual([h for h, _ in self.kiz_core_round(restarted=True)], [HOOK])
                self.assertEqual(self.kiz_core_round(), [])

    def test_a_scan_kiz_server_could_not_store_is_not_told_by_kiz_core_s_round(self):
        # told High; then a scan finds it Critical, but its result cannot be saved (the disk is full): what is
        # stored is the High already told
        from kiz_core import __main__ as cli
        from kiz_core import findings
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"], severity="CRITICAL")))), \
                mock.patch("sys.stdout", io.StringIO()), \
                mock.patch.object(findings, "save", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(OSError):
            cli.main(["--config", str(self.conf), "ingest-host"])
        self.assertEqual(self.ch.take(), [])
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.stored("web01")["findings"][0]["level"], "high")
        self.ingest_host(["CVE-2099-1001"], severity="CRITICAL")   # stored now: told as it is
        told = self.ch.take()
        self.assertEqual(sorted((h, b.get("event", {}).get("severity", "critical")) for h, b in told),
                         [(HOOK, "critical"), (TEAMS, "critical")])
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_card_a_newer_kiz_agent_look_told_at_a_higher_level_goes_to_the_hook_again_from_the_scan_s_list(self):
        # the hook missed the PC scan's High; the kiz agent's newer look finds it Critical and tells every channel.
        # The scan's list still owes the hook the card: it goes once more (a channel told twice, not one told never:
        # one list's record cannot tell what another source's channels got; TODO.md)
        from kiz_core import router
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        pc = self.stored("web01")
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        agent = {"source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",   # a sample of agent_os's
                 "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}], "findings": [{**card, "level": "critical"}],
                 "inventory": []}
        self.ch.down = set()
        publish.publish(agent, self.found, router.notifier(load(self.conf)), self.state / "kiz-agent-os-unsent.json",
                        "kiz agent", "kiz agent OS", os_cards=True)
        self.assertEqual(sorted((h, b.get("event", {}).get("severity")) for h, b in self.ch.take()),
                         [(HOOK, "critical"), (TEAMS, None)])
        self.assertEqual([h for h, _ in self.kiz_core_round()], [HOOK])
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.owed_files(), {})

    def test_a_channel_that_stays_down_is_tried_once_a_round_not_once_a_target(self):
        # down: each post waits 15 seconds (the channels' time-out) before it fails
        from kiz_core.findings import publish
        self.ch.down = {HOOK}
        for name in ("web01", "web02", "web03"):
            self.ingest_host(["CVE-2099-1001"], name)
        self.ch.take()
        clock, fast = [0.0], self.ch.urlopen

        def slow(req, timeout=None):
            clock[0] += 15
            return fast(req, timeout)
        with mock.patch.object(urllib.request, "urlopen", slow), \
                mock.patch.object(publish.time, "monotonic", lambda: clock[0]):
            self.assertEqual([h for h, _ in self.kiz_core_round()], [HOOK])
        self.ch.down = set()
        self.assertEqual([h for h, _ in self.kiz_core_round()], [HOOK] * 3)
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_round_that_takes_long_leaves_the_rest_for_the_next_round(self):
        # each post takes 40 seconds (a slow channel): a round starts no target after a minute
        from kiz_core.findings import publish
        self.ch.down = {HOOK}
        for name in ("web01", "web02", "web03"):
            self.ingest_host(["CVE-2099-1001"], name)
        self.ch.take()
        self.ch.down = set()
        clock, fast = [0.0], self.ch.urlopen

        def slow(req, timeout=None):
            clock[0] += 40
            return fast(req, timeout)
        with mock.patch.object(urllib.request, "urlopen", slow), \
                mock.patch.object(publish.time, "monotonic", lambda: clock[0]):
            with self.assertLogs("kiz_core", "WARNING") as logs:
                self.assertEqual(len(self.kiz_core_round()), 2)
            self.assertTrue(any("took 80 seconds" in m for m in logs.output), logs.output)   # 2 posts, 40 s each
            self.assertEqual(len(self.kiz_core_round()), 1)
            self.assertEqual(self.kiz_core_round(), [])

    def test_kiz_core_s_own_list_that_cannot_be_read_is_not_written_over_and_its_new_alerts_still_go(self):
        # kiz-core's own sources (the kiz agent's OS look, every round) keep their list the same way
        from kiz_core import router
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.ingest_host(["CVE-2099-1001"])
        pc = self.stored("web01")
        self.ch.take()
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        (self.found / "web01.json").unlink()
        owed = self.state / "kiz-agent-os-unsent.json"
        owed.write_text(json.dumps({"hook": ["an-earlier-card"]}))
        before = owed.read_bytes()
        owed.chmod(0)
        self.addCleanup(lambda: owed.exists() and owed.chmod(0o600))
        if os.access(owed, os.R_OK):
            self.skipTest("root reads a file it has no right to")
        self.ch.down = {HOOK}
        agent = {"source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",   # a sample of agent_os's
                 "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}], "findings": [card], "inventory": []}
        with self.assertLogs("kiz_core", "WARNING") as logs:
            publish.publish(agent, self.found, router.notifier(load(self.conf)), owed, "kiz agent", "kiz agent OS",
                            os_cards=True)
        self.assertEqual(sorted(h for h, _ in self.ch.take()), [HOOK, TEAMS])
        self.assertTrue(any("kiz-agent-os-unsent.json" in m for m in logs.output), logs.output)
        owed.chmod(0o600)
        self.assertEqual(owed.read_bytes(), before)

    def test_kiz_core_s_loop_reads_kiz_toml_again_for_the_scans_alerts(self):
        # ./kiz start: python -m kiz_core serve; its round sends by the kiz.toml on disk, not the one it read at start
        from kiz_core import __main__ as cli
        from kiz_core import serve
        with mock.patch.object(serve, "serve") as run:
            self.assertEqual(cli.main(["--config", str(self.conf), "serve"]), 0)
        self.assertEqual(Path(run.call_args.args[2]), self.conf)

    def test_a_scan_stopped_right_after_its_result_is_saved_still_has_its_alert_sent_by_kiz_core(self):
        from kiz_core import __main__ as cli
        from kiz_core import findings
        real = findings.save

        def save_then_stop(result, directory=findings.FINDINGS_DIR):
            real(result, directory)
            raise SystemExit("killed")
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch.object(findings, "save", save_then_stop), \
                self.assertRaises(SystemExit):
            cli.main(["--config", str(self.conf), "ingest-host"])
        self.assertEqual(self.ch.take(), [])
        self.assertEqual(len(self.stored("web01")["findings"]), 1)
        self.assertEqual(sorted(h for h, _ in self.kiz_core_round(restarted=True)), [HOOK, TEAMS])
        self.assertEqual(self.kiz_core_round(), [])

    def test_kiz_core_stopped_right_after_saving_its_own_cards_sends_their_alert_at_its_next_round(self):
        from kiz_core import findings, router
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.ingest_host(["CVE-2099-1001"])
        pc = self.stored("web01")
        self.ch.take()
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        (self.found / "web01.json").unlink()
        agent = {"source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",   # a sample of agent_os's
                 "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}], "findings": [card], "inventory": []}
        owed = self.state / "kiz-agent-os-unsent.json"
        real = findings.save

        def save_then_stop(result, directory=findings.FINDINGS_DIR):
            real(result, directory)
            raise SystemExit("killed")

        def look():
            publish.publish(agent, self.found, router.notifier(load(self.conf)), owed, "kiz agent", "kiz agent OS",
                            os_cards=True)
        with mock.patch.object(findings, "save", save_then_stop), self.assertRaises(SystemExit):
            look()
        self.assertEqual(self.ch.take(), [])
        publish._LIVE.clear()
        look()                                               # the next round: the same look, nothing new in it
        self.assertEqual(sorted(h for h, _ in self.ch.take()), [HOOK, TEAMS])
        look()
        self.assertEqual(self.ch.take(), [])

    def test_a_round_while_kiz_toml_is_not_a_file_still_runs_and_sends(self):
        from kiz_core.config import load
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        running = load(self.conf)
        self.conf.unlink()
        self.conf.mkdir()                                    # read as kiz.toml: an error that is not ConfigError
        self.ch.down = set()
        with self.assertLogs("kiz_core", "WARNING"):
            self.assertEqual(self.kiz_core_round(running=running), [(HOOK, missed[0])])

    def test_a_round_reads_kiz_toml_after_the_list_so_a_channel_a_scan_just_owed_is_kept(self):
        # kiz-core started with Teams only. Just before its round reads web01's list, the user adds the hook and a
        # scan writes what the hook missed (written here by hand: the scan's own process held the list then)
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.ingest_host(["CVE-2099-1001"])
        card = self.stored("web01")["findings"][0]["id"]
        self.ch.take()
        self.conf.write_text(TEAMS_ONLY, encoding="utf-8")
        running = load(self.conf)
        real = publish.owed

        def scan_just_before(path, what, *more):
            self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps({"hook": [card]}))
            return real(path, what, *more)
        (self.owed).mkdir(exist_ok=True)
        (self.owed / "web01.json").write_text(json.dumps({"teams-sec": ["gone-card"]}))
        with mock.patch.object(publish, "owed", scan_just_before):
            posts = self.kiz_core_round(running=running)
        self.assertEqual([h for h, _ in posts], [HOOK])

    def test_a_list_that_is_not_text_or_not_lists_of_names_is_put_aside_and_the_scan_s_alert_goes(self):
        for broken in (b"\xff", b'{"hook": 123}', b'{"hook": [1]}', b'{"#staged": null}',
                       b'{"#staged": {"owed": {"hook": ["x"]}}}',
                       b'{"#staged": {"before": [true, false, true], "owed": {"hook": ["x"]}}}'):
            with self.subTest(broken=broken):
                self.setUp()
                self.owed.mkdir()
                (self.owed / "web01.json").write_bytes(broken)
                with self.assertLogs("kiz_core", "WARNING") as logs:
                    printed = self.ingest_host(["CVE-2099-1001"])
                self.assertEqual(printed["notified"], {"teams-sec": "ok", "hook": "ok"})
                self.assertEqual(len(self.ch.take()), 2)
                self.assertTrue(any("put aside" in m for m in logs.output), logs.output)
                aside = [p for p in self.owed.iterdir() if p.name.startswith("web01.json.broken-")]
                self.assertEqual([p.read_bytes() for p in aside], [broken])

    def test_a_card_owed_to_the_hook_and_to_every_channel_goes_once_to_each(self):
        # the hook missed the High; then, while kiz.toml could not be read, a scan found it Critical (owed to every
        # channel); kiz.toml fixed, the round sends it once to each channel
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        good = self.conf.read_text()
        self.conf.write_text("[notify\n", encoding="utf-8")
        from kiz_core import __main__ as cli
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"], severity="CRITICAL")))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        self.conf.write_text(good, encoding="utf-8")
        self.ch.down = set()
        self.assertEqual(sorted(h for h, _ in self.kiz_core_round()), [HOOK, TEAMS])
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_card_risen_elsewhere_still_goes_to_a_channel_the_rise_was_not_routed_to(self):
        # High goes to the hook, Critical to Teams. The hook missed the PC scan's High; the kiz agent's newer look
        # finds it Critical and tells Teams only: the hook never heard of the card
        from kiz_core import router
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.conf.write_text(BY_LEVEL, encoding="utf-8")
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        pc = self.stored("web01")
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        agent = {"source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",   # a sample of agent_os's
                 "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}], "findings": [{**card, "level": "critical"}],
                 "inventory": []}
        self.ch.down = set()
        publish.publish(agent, self.found, router.notifier(load(self.conf)), self.state / "kiz-agent-os-unsent.json",
                        "kiz agent", "kiz agent OS", os_cards=True)
        self.assertEqual([h for h, _ in self.ch.take()], [TEAMS])
        self.assertEqual([h for h, _ in self.kiz_core_round()], [HOOK])
        self.assertEqual(self.kiz_core_round(), [])

    def test_while_kiz_toml_cannot_be_read_what_no_route_of_the_old_one_takes_is_kept(self):
        # kiz-core started with Critical only routed; the user routes High too, but kiz.toml then breaks: a scan's
        # High is owed to every channel, and kiz-core's old kiz.toml routes it nowhere: kept until kiz.toml is read
        from kiz_core.config import load
        self.conf.write_text(CRITICAL_ONLY, encoding="utf-8")
        running = load(self.conf)
        self.conf.write_text("[notify\n", encoding="utf-8")
        from kiz_core import __main__ as cli
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        with self.assertLogs("kiz_core", "WARNING"):
            self.assertEqual(self.kiz_core_round(running=running), [])
        self.assertNotEqual(self.owed_files(), {})
        self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
        self.assertEqual(sorted(h for h, _ in self.kiz_core_round(running=running)), [HOOK, TEAMS])

    def test_a_round_that_cannot_read_kiz_toml_does_not_log_what_is_in_it(self):
        from kiz_core.config import load
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        running = load(self.conf)
        self.conf.write_text('[general]\nlang = "SAMPLE_PRIVATE_VALUE"\n' + TWO_CHANNELS, encoding="utf-8")
        self.ch.down = set()
        with self.assertLogs("kiz_core", "WARNING") as logs:
            self.kiz_core_round(running=running)
        self.assertFalse(any("SAMPLE_PRIVATE_VALUE" in m for m in logs.output), logs.output)

    def test_a_scan_that_could_not_be_saved_is_not_told_after_a_later_scan_is_saved(self):
        # told High; a scan finds it Critical but cannot save it; the next scan finds it High again and is saved
        from kiz_core import __main__ as cli
        from kiz_core import findings
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"], severity="CRITICAL")))), \
                mock.patch("sys.stdout", io.StringIO()), \
                mock.patch.object(findings, "save", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(OSError):
            cli.main(["--config", str(self.conf), "ingest-host"])
        self.assertEqual(self.kiz_core_round(), [])
        printed = self.ingest_host(["CVE-2099-1001"])
        self.assertEqual((printed["notified"], self.ch.take()), ({}, []))
        self.assertEqual(self.kiz_core_round(), [])

    def test_kiz_core_s_own_look_that_could_not_be_saved_is_not_told_when_the_next_look_is_as_before(self):
        from kiz_core import findings, router
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.ingest_host(["CVE-2099-1001"])
        pc = self.stored("web01")
        self.ch.take()
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        (self.found / "web01.json").unlink()
        owed = self.state / "kiz-agent-os-unsent.json"

        def look(level):
            publish.publish({"source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",   # agent_os's
                             "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}],
                             "findings": [{**card, "level": level}], "inventory": []},
                            self.found, router.notifier(load(self.conf)), owed, "kiz agent", "kiz agent OS",
                            os_cards=True)
        look("high")
        self.assertEqual(len(self.ch.take()), 2)
        with mock.patch.object(findings, "save", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(OSError):
            look("critical")
        self.ch.take()
        look("high")
        self.assertEqual(self.ch.take(), [])
        look("high")
        self.assertEqual(self.ch.take(), [])

    def test_a_card_risen_elsewhere_still_goes_to_the_hook_once_kiz_toml_routes_the_rise_there_too(self):
        # High to the hook, Critical to Teams: the hook missed the High, the kiz agent's Critical went to Teams;
        # then the user routes Critical to the hook too. The hook never got the card: it still does
        from kiz_core import router
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.conf.write_text(BY_LEVEL, encoding="utf-8")
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        pc = self.stored("web01")
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        self.ch.down = set()
        publish.publish({"source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",   # agent_os's
                         "assets": [{**host, "osAt": "2026-12-27T09:00:00+09:00"}],
                         "findings": [{**card, "level": "critical"}], "inventory": []},
                        self.found, router.notifier(load(self.conf)), self.state / "kiz-agent-os-unsent.json",
                        "kiz agent", "kiz agent OS", os_cards=True)
        self.assertEqual([h for h, _ in self.ch.take()], [TEAMS])
        self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
        self.assertEqual([h for h, _ in self.kiz_core_round()], [HOOK])

    def test_while_kiz_toml_cannot_be_read_what_is_owed_to_every_channel_waits_for_it(self):
        # kiz-core started with Teams only; the user adds the hook, then kiz.toml breaks; a scan's alert is owed to
        # every channel. kiz-core cannot tell which: it waits, then sends to each channel kiz.toml routes it to
        from kiz_core.config import load
        self.conf.write_text(TEAMS_ONLY, encoding="utf-8")
        running = load(self.conf)
        self.conf.write_text("[notify\n", encoding="utf-8")
        from kiz_core import __main__ as cli
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        with self.assertLogs("kiz_core", "WARNING"):
            self.assertEqual(self.kiz_core_round(running=running), [])
        self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
        self.assertEqual(sorted(h for h, _ in self.kiz_core_round(running=running)), [HOOK, TEAMS])
        self.assertEqual(self.kiz_core_round(running=running), [])

    def test_a_round_that_runs_out_of_time_starts_the_next_round_where_it_stopped(self):
        # the hook is down and each post waits 65 seconds: one target a round, but each target in turn
        from kiz_core.findings import publish
        self.ch.down = {HOOK}
        for name in ("web01", "web02"):
            self.ingest_host(["CVE-2099-1001"], name)
        self.ch.take()
        clock, fast = [0.0], self.ch.urlopen

        def slow(req, timeout=None):
            clock[0] += 65
            return fast(req, timeout)
        with mock.patch.object(urllib.request, "urlopen", slow), \
                mock.patch.object(publish.time, "monotonic", lambda: clock[0]):
            first = [b["event"]["host"] for _, b in self.kiz_core_round()]
            second = [b["event"]["host"] for _, b in self.kiz_core_round()]
        self.assertEqual((first, second), (["web01"], ["web02"]))

    def test_a_scan_while_kiz_toml_is_not_a_file_or_wrong_is_stored_and_says_no_value_of_it(self):
        from kiz_core import __main__ as cli
        for broken in ("folder", "value"):
            with self.subTest(broken=broken):
                self.setUp()
                if broken == "folder":
                    self.conf.unlink()
                    self.conf.mkdir()
                else:
                    self.conf.write_text('[general]\nlang = "SAMPLE_PRIVATE_VALUE"\n' + TWO_CHANNELS, encoding="utf-8")
                err = io.StringIO()
                with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                        mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
                    self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
                self.assertEqual(len(self.stored("web01")["findings"]), 1)
                self.assertIn("kiz-core sends it within 5 minutes", err.getvalue())
                self.assertNotIn("SAMPLE_PRIVATE_VALUE", err.getvalue())

    def test_a_channel_that_refuses_one_target_s_alert_at_once_still_gets_the_others(self):
        # the hook answers web01's alert with an error at once (its content), and takes web02's
        self.ch.down = {HOOK}
        for name in ("web01", "web02"):
            self.ingest_host(["CVE-2099-1001"], name)
        self.ch.take()
        self.ch.down = set()
        fast = self.ch.urlopen

        def refuse_web01(req, timeout=None):
            if "hook" in req.full_url and json.loads(req.data)["event"]["host"] == "web01":
                raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, None)
            return fast(req, timeout)
        with mock.patch.object(urllib.request, "urlopen", refuse_web01):
            self.kiz_core_round()                            # one round: web01's refusal holds nothing back
        self.assertEqual(sorted(self.owed_files()), ["web01.json"])

    def scan_stored_but_not_sent(self) -> None:
        """./kiz scan web01, its process stopped right after the result is saved: the alert is staged"""
        from kiz_core import __main__ as cli
        from kiz_core import findings
        real = findings.save

        def save_then_stop(result, directory=findings.FINDINGS_DIR):
            real(result, directory)
            raise SystemExit("killed")
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch.object(findings, "save", save_then_stop), \
                self.assertRaises(SystemExit):
            cli.main(["--config", str(self.conf), "ingest-host"])

    def scan_refused(self, cves: list[str], severity: str = "HIGH") -> str:
        """./kiz scan web01 that kiz server refuses to store; what it said"""
        from kiz_core import __main__ as cli
        err = io.StringIO()
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(cves, severity=severity)))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 1)
        return err.getvalue()

    def test_a_scan_kiz_server_cannot_tell_whether_the_last_was_saved_is_not_stored_and_the_alert_is_kept(self):
        # the first scan stopped after saving (its alert staged); the next one cannot look at the saved result's
        # file (a disk error): storing over it would lose the alert
        self.scan_stored_but_not_sent()
        result = self.found / "web01.json"
        real = Path.stat

        def stat(path, *a, **k):
            if path == result:
                raise OSError(5, "Input/output error")
            return real(path, *a, **k)
        with mock.patch.object(Path, "stat", stat):
            said = self.scan_refused(["CVE-2099-1001", "CVE-2099-1002"])
        self.assertIn("was not stored", said)
        self.assertEqual(self.stored("web01")["findings"][0]["cves"], ["CVE-2099-1001"])
        self.assertEqual(sorted(h for h, _ in self.kiz_core_round(restarted=True)), [HOOK, TEAMS])

    def test_a_scan_that_cannot_write_what_the_last_comes_to_is_not_stored(self):
        # told High; a scan finds it Critical but cannot save it; the next scan finds High again, and cannot write
        # the list either (the disk is full): it is not stored, and nothing stale is told later
        from kiz_core import __main__ as cli
        from kiz_core import findings
        from kiz_core.findings import publish
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"], severity="CRITICAL")))), \
                mock.patch("sys.stdout", io.StringIO()), \
                mock.patch.object(findings, "save", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(OSError):
            cli.main(["--config", str(self.conf), "ingest-host"])
        with mock.patch.object(publish, "_save_unsent", side_effect=OSError(28, "No space left on device")):
            said = self.scan_refused(["CVE-2099-1001"])
        self.assertIn("was not stored", said)
        printed = self.ingest_host(["CVE-2099-1001"])
        self.assertEqual((printed["notified"], self.ch.take()), ({}, []))
        self.assertEqual(self.kiz_core_round(), [])

    def test_alerts_owed_to_every_channel_go_by_each_card_s_route(self):
        # while kiz.toml cannot be read, one scan finds a High card, the next a Critical one: owed to every channel.
        # kiz.toml routes High only, to the hook: the High card still goes there
        from kiz_core import __main__ as cli
        self.conf.write_text("[notify\n", encoding="utf-8")
        restart = {"kernel": "5.15.0-100-generic", "kernels_installed": ["5.15.0-101"]}   # a High card, in both
        for cves, severity in (([], "HIGH"), (["CVE-2099-1001"], "CRITICAL")):
            with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(cves, severity=severity, meta=restart)))), \
                    mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        self.conf.write_text(HIGH_ONLY, encoding="utf-8")
        posts = self.kiz_core_round()
        self.assertEqual([h for h, _ in posts], [HOOK])
        self.assertIn("再起動待ち", message_of(posts[0][1]))

    def test_another_look_that_cannot_be_read_keeps_what_its_card_owes(self):
        # the hook missed web01's OS card; a newer kiz agent look shows it; then an older PC scan is stored without
        # it. While the agent's look cannot be read, the round cannot tell the card is still shown: it keeps it
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        card = next(f for f in self.stored("web01")["findings"] if f["key"] == "vuln|ubuntu|openssl")
        self.newer_agent_look(card)
        pc = self.stored("web01")
        (self.found / "web01.json").write_text(json.dumps({**pc, "findings": []}))   # the PC's look without it
        agent = self.found / "kiz-agent-os.json"
        real = Path.read_text

        def read_text(path, *a, **k):
            if path == agent:
                raise PermissionError(13, "Permission denied")
            return real(path, *a, **k)
        self.ch.down = set()
        with mock.patch.object(Path, "read_text", read_text):
            self.kiz_core_round()
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])

    def test_one_target_s_slow_failure_does_not_keep_the_others_waiting_round_after_round(self):
        # the hook takes 6 seconds and fails on web01's alert only; web02's goes through, in the next round at most
        from kiz_core.findings import publish
        self.ch.down = {HOOK}
        for name in ("web01", "web02"):
            self.ingest_host(["CVE-2099-1001"], name)
        self.ch.take()
        self.ch.down = set()
        clock, fast = [0.0], self.ch.urlopen

        def slow_on_web01(req, timeout=None):
            if "hook" in req.full_url and json.loads(req.data)["event"]["host"] == "web01":
                clock[0] += 6
                raise urllib.error.HTTPError(req.full_url, 503, "Service Unavailable", {}, None)
            return fast(req, timeout)
        with mock.patch.object(urllib.request, "urlopen", slow_on_web01), \
                mock.patch.object(publish.time, "monotonic", lambda: clock[0]):
            for _ in range(2):
                self.kiz_core_round()
        self.assertEqual(sorted(self.owed_files()), ["web01.json"])

    def test_a_scan_that_cannot_look_at_the_stored_result_before_saving_is_not_stored(self):
        # told High; a scan finds it Critical, cannot look at the result file (a disk error), nor save over it
        from kiz_core import findings
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        result = self.found / "web01.json"
        real = Path.stat

        def stat(path, *a, **k):
            if path == result:
                raise OSError(5, "Input/output error")
            return real(path, *a, **k)
        with mock.patch.object(Path, "stat", stat), \
                mock.patch.object(findings, "save", side_effect=OSError(28, "No space left on device")):
            said = self.scan_refused(["CVE-2099-1001"], severity="CRITICAL")
        self.assertIn("was not stored", said)
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_kernel_cve_a_channel_missed_still_goes_once_it_moves_to_the_restart_card(self):
        # the kiz agent's look: web01's kernel lacks CVE-A's fix, a newer kernel is installed for CVE-B (the restart
        # card). CVE-C comes and the hook misses it; then its fix is installed: CVE-C moves to the restart card, which
        # is not news (findings.to_tell), but the hook never heard of CVE-C
        from kiz_core import router
        from kiz_core.config import load
        from kiz_core.findings import publish
        owed = self.state / "kiz-agent-os-unsent.json"

        def card(key, cves):
            return {"id": f"{key}@web01", "kind": "vuln", "level": "high", "asset": "web01", "assetGroup": "サーバ",
                    "key": key, "title": f"sample {key}", "where": "web01", "cves": cves}

        def look(cards):
            publish.publish({"source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",   # agent_os's
                             "assets": [{"name": "web01", "osAt": "2026-12-27T09:00:00+09:00"}], "findings": cards,
                             "inventory": []},
                            self.found, router.notifier(load(self.conf)), owed, "kiz agent", "kiz agent OS",
                            os_cards=True)
        look([card("vuln|kernel", ["CVE-2099-0001"]), card("vuln|kernel|reboot", ["CVE-2099-0002"])])
        self.ch.take()
        self.ch.down = {HOOK}
        look([card("vuln|kernel", ["CVE-2099-0001", "CVE-2099-0003"]), card("vuln|kernel|reboot", ["CVE-2099-0002"])])
        self.ch.take()
        self.ch.down = set()
        look([card("vuln|kernel", ["CVE-2099-0001"]), card("vuln|kernel|reboot", ["CVE-2099-0002", "CVE-2099-0003"])])
        got = self.ch.take()
        self.assertEqual([h for h, _ in got], [HOOK])
        self.assertIn("CVE-2099-0003", message_of(got[0][1]))
        self.assertFalse(owed.exists())

    def test_a_scan_stopped_on_the_way_keeps_what_was_owed_before_and_what_failed_before_the_stop(self):
        # the hook owes an earlier card (openssl); a new scan's alert (a restart awaited) fails on Teams, and the scan
        # is stopped as it posts to the hook: Teams still owes the new card, the hook both
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        self.ch.down, self.ch.stop_at = {TEAMS}, HOOK
        self.scan_stopped(["CVE-2099-1001"], meta={"kernel": "5.15.0-100-generic", "kernels_installed": ["5.15.0-101"]})
        self.ch.take()
        self.ch.down, self.ch.stop_at = set(), None
        got = self.kiz_core_round(restarted=True)
        self.assertEqual(sorted(h for h, _ in got), [HOOK, TEAMS])
        to_hook = message_of(self.ch.to(got, HOOK)[0])
        self.assertIn("再起動待ち", to_hook)
        self.assertIn("openssl", to_hook)

    def test_what_a_channel_owes_itself_and_what_is_owed_to_every_channel_both_go(self):
        # the hook owes card A; a scan that could not read kiz.toml owes card B to every channel
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        self.ch.take()
        good = self.conf.read_text()
        self.conf.write_text("[notify\n", encoding="utf-8")
        from kiz_core import __main__ as cli
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"], meta={
                "kernel": "5.15.0-100-generic", "kernels_installed": ["5.15.0-101"]})))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        self.conf.write_text(good, encoding="utf-8")
        self.ch.down = set()
        got = self.kiz_core_round()
        to_hook = " ".join(message_of(b) for b in self.ch.to(got, HOOK))
        self.assertIn("openssl", to_hook)
        self.assertIn("再起動待ち", to_hook)

    def test_a_gone_card_first_in_a_channel_s_list_does_not_hold_back_the_rest(self):
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        owed = self.owed / "web01.json"
        owed.write_text(json.dumps({"hook": ["gone-card", *json.loads(owed.read_text())["hook"]]}))
        self.ch.down = set()
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])

    def test_a_scan_while_another_look_cannot_be_read_keeps_what_its_card_owes(self):
        # as kiz-core's round does: a scan that sends what the hook still owes cannot read the kiz agent's look
        # the hook missed the PC scan's openssl card; the kiz agent's newer look shows it; then a PC scan no longer
        # finds it but tells a restart awaited, while the agent's look cannot be read: the card is still shown
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        card = next(f for f in self.stored("web01")["findings"] if f["key"] == "vuln|ubuntu|openssl")
        self.newer_agent_look(card)
        agent = self.found / "kiz-agent-os.json"
        real = Path.read_text

        def read_text(path, *a, **k):
            if path == agent:
                raise PermissionError(13, "Permission denied")
            return real(path, *a, **k)
        self.ch.down = set()
        with mock.patch.object(Path, "read_text", read_text):
            self.ingest_host([], meta={"kernel": "5.15.0-100-generic", "kernels_installed": ["5.15.0-101"]})
        self.assertNotIn(missed[0], self.ch.to(self.ch.take(), HOOK))
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])

    def test_a_scan_whose_channel_fails_slowly_is_stored_and_the_channel_owes_it(self):
        from kiz_core.findings import publish
        clock, fast = [0.0], self.ch.urlopen

        def slow(req, timeout=None):
            clock[0] += 15
            return fast(req, timeout)
        self.ch.down = {HOOK}
        with mock.patch.object(urllib.request, "urlopen", slow), \
                mock.patch.object(publish.time, "monotonic", lambda: clock[0]):
            printed = self.ingest_host(["CVE-2099-1001"])
        self.assertEqual(printed["notified"]["hook"], "error: HTTP 503")
        self.assertEqual(list(self.owed_files()["web01.json"]), ["hook"])

    def test_kiz_core_s_own_look_while_another_cannot_be_read_keeps_what_its_card_owes(self):
        # the hook missed the kiz agent's openssl card; a newer PC scan shows it. The agent's next look no longer
        # finds it, while the PC's result cannot be read: the card may still be shown, so the hook still owes it
        from kiz_core import router
        from kiz_core.config import load
        from kiz_core.findings import publish
        self.ingest_host(["CVE-2099-1001"])
        pc = self.stored("web01")
        card = next(f for f in pc["findings"] if f["key"] == "vuln|ubuntu|openssl")
        host = next(a for a in pc["assets"] if a["name"] == "web01")
        self.ch.take()
        owed = self.state / "kiz-agent-os-unsent.json"
        owed.write_text(json.dumps({"hook": [card["id"]]}))   # written by hand: the hook missed the agent's card
        pc_file = self.found / "web01.json"
        real = Path.read_text

        def read_text(path, *a, **k):
            if path == pc_file:
                raise PermissionError(13, "Permission denied")
            return real(path, *a, **k)

        def look(findings_now):
            publish.publish({"source": "kiz-agent-os", "collected": "2026-12-25T09:00:00+09:00",   # agent_os's
                             "assets": [{**host, "osAt": "2026-12-25T09:00:00+09:00"}], "findings": findings_now,
                             "inventory": []},
                            self.found, router.notifier(load(self.conf)), owed, "kiz agent", "kiz agent OS",
                            os_cards=True)
        with mock.patch.object(Path, "read_text", read_text):
            look([])
        self.assertEqual(self.ch.take(), [])
        self.assertTrue(owed.exists())
        look([])
        self.assertEqual([h for h, _ in self.ch.take()], [HOOK])

    def what_each_channel_got(self, posts) -> dict[str, list[str]]:
        return {host: sorted(message_of(b) for h, b in posts if h == host) for host in sorted({h for h, _ in posts})}

    def test_an_alert_owed_to_every_channel_goes_where_the_scan_s_own_alert_would_have(self):
        # one scan finds openssl Critical and a restart awaited (High); its alert is one message, routed at its
        # highest level. Sent later by kiz-core (kiz.toml could not be read then), each channel gets the same
        from kiz_core import __main__ as cli
        restart = {"kernel": "5.15.0-100-generic", "kernels_installed": ["5.15.0-101"]}
        for routes in (BY_LEVEL, CRITICAL_ONLY):
            with self.subTest(routes=routes):
                self.setUp()
                self.conf.write_text(routes, encoding="utf-8")
                self.ingest_host(["CVE-2099-1001"], severity="CRITICAL", meta=restart)
                normal = self.what_each_channel_got(self.ch.take())
                self.setUp()
                self.conf.write_text("[notify\n", encoding="utf-8")
                with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(
                        ["CVE-2099-1001"], severity="CRITICAL", meta=restart)))), \
                        mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
                    self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
                self.conf.write_text(routes, encoding="utf-8")
                self.assertEqual(self.what_each_channel_got(self.kiz_core_round()), normal)
                self.assertEqual(self.kiz_core_round(), [])

    def test_a_round_over_many_targets_reads_each_stored_result_a_few_times(self):
        # 20 servers whose hook missed an OS card: one round reads the stored results about once each, not once per
        # target (each server's OS cards are compared with every other look)
        self.ch.down = {HOOK}
        names = [f"web{n:02}" for n in range(20)]
        for name in names:
            self.ingest_host(["CVE-2099-1001"], name)
        self.ch.take()
        self.ch.down = set()
        reads, real = [0], Path.read_text

        def read_text(path, *a, **k):
            if path.parent == self.found and path.suffix == ".json":
                reads[0] += 1
            return real(path, *a, **k)
        with mock.patch.object(Path, "read_text", read_text):
            self.assertEqual(len(self.kiz_core_round()), 20)
        self.assertLessEqual(reads[0], 3 * len(names))
        from kiz_core import findings
        self.assertIsNone(findings._READ)            # nothing of them kept once the round is over (tens of MB)

    def test_an_alert_owed_to_every_channel_whose_highest_card_was_fixed_still_goes_where_it_was_routed(self):
        # one alert: openssl Critical and a restart awaited (High); Critical goes to Teams only. openssl is fixed
        # before the alert goes again: the restart card still goes to Teams, whether the alert was owed to every
        # channel (kiz.toml could not be read) or to Teams (Teams was down)
        from kiz_core import __main__ as cli
        restart = {"kernel": "5.15.0-100-generic", "kernels_installed": ["5.15.0-101"]}
        for owed_to in ("every channel", "teams-sec"):
            with self.subTest(owed_to=owed_to):
                self.setUp()
                self.conf.write_text(CRITICAL_ONLY if owed_to == "teams-sec" else "[notify\n", encoding="utf-8")
                self.ch.down = {TEAMS}
                with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(
                        ["CVE-2099-1001"], severity="CRITICAL", meta=restart)))), \
                        mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
                    self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
                self.ch.take()
                self.assertIn('"*critical-' if owed_to != "teams-sec" else '"teams-sec"',
                              (self.owed / "web01.json").read_text())
                self.ch.down = set()
                self.conf.write_text(CRITICAL_ONLY, encoding="utf-8")
                self.ingest_host([], meta=restart)                  # openssl fixed: nothing new to tell
                self.ch.take()
                got = self.kiz_core_round()
                self.assertEqual([h for h, _ in got], [TEAMS])
                self.assertIn("再起動待ち", message_of(got[0][1]))
                self.assertNotIn("openssl", message_of(got[0][1]))

    def test_an_alert_owed_to_every_channel_is_kept_while_another_look_cannot_be_read(self):
        # owed to every channel (kiz.toml could not be read); the card is then shown by the kiz agent's newer look
        # only, and that look cannot be read for a round: the card may still be shown, so the alert is kept
        from kiz_core import __main__ as cli
        self.conf.write_text("[notify\n", encoding="utf-8")
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
        card = next(f for f in self.stored("web01")["findings"] if f["key"] == "vuln|ubuntu|openssl")
        self.newer_agent_look(card)
        pc = self.stored("web01")
        (self.found / "web01.json").write_text(json.dumps({**pc, "findings": []}))   # the PC's look without it
        agent = self.found / "kiz-agent-os.json"
        real = Path.read_text

        def read_text(path, *a, **k):
            if path == agent:
                raise PermissionError(13, "Permission denied")
            return real(path, *a, **k)
        with mock.patch.object(Path, "read_text", read_text):
            self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(sorted(h for h, _ in self.kiz_core_round()), [HOOK, TEAMS])

    def test_another_look_stored_in_another_shape_keeps_what_its_card_owes(self):
        # as an unreadable look: the kiz agent's newer look, the only one showing the card, holds JSON that is no
        # result (null) for a round; the card may still be shown, so the hook still owes it
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        card = next(f for f in self.stored("web01")["findings"] if f["key"] == "vuln|ubuntu|openssl")
        self.newer_agent_look(card)
        pc = self.stored("web01")
        (self.found / "web01.json").write_text(json.dumps({**pc, "findings": []}))   # the PC's look without it
        agent = self.found / "kiz-agent-os.json"
        good = agent.read_text()
        self.ch.down = set()
        for broken in ("null", "[]", '"text"'):
            agent.write_text(broken)
            self.assertEqual(self.kiz_core_round(), [])
        agent.write_text(good)
        self.assertEqual(self.kiz_core_round(), [(HOOK, missed[0])])

    def test_an_alert_owed_to_every_channel_still_goes_to_its_route_when_a_later_scan_tells_the_card_elsewhere(self):
        # High goes to the hook, Critical to Teams. While kiz.toml could not be read, a scan found openssl High (owed
        # to every channel); then a scan finds it Critical and tells Teams only: the hook still gets the card
        from kiz_core import __main__ as cli
        self.conf.write_text("[notify\n", encoding="utf-8")
        with mock.patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bundle(["CVE-2099-1001"])))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["--config", str(self.conf), "ingest-host"]), 0)
        self.conf.write_text(BY_LEVEL, encoding="utf-8")
        self.ingest_host(["CVE-2099-1001"], severity="CRITICAL")
        got = self.ch.take() + self.kiz_core_round()
        self.assertEqual(len(self.ch.to(got, TEAMS)), 1)
        self.assertEqual(len(self.ch.to(got, HOOK)), 1)
        self.assertIn("openssl", message_of(self.ch.to(got, HOOK)[0]))
        self.assertEqual(self.kiz_core_round(), [])

    def test_a_restart_card_a_channel_missed_whole_goes_whole_when_a_kernel_cve_moves_to_it(self):
        # the kiz agent's look: the hook missed the restart card (new) and a CVE the kernel card gained; that CVE then
        # moves to the restart card: the hook gets the restart card whole, once
        from kiz_core import router
        from kiz_core.config import load
        from kiz_core.findings import publish
        owed = self.state / "kiz-agent-os-unsent.json"

        def card(key, cves):
            return {"id": f"{key}@web01", "kind": "vuln", "level": "high", "asset": "web01", "assetGroup": "サーバ",
                    "key": key, "title": f"sample {key}", "where": "web01", "cves": cves}

        def look(cards):
            publish.publish({"source": "kiz-agent-os", "collected": "2026-12-27T09:00:00+09:00",   # agent_os's
                             "assets": [{"name": "web01", "osAt": "2026-12-27T09:00:00+09:00"}], "findings": cards,
                             "inventory": []},
                            self.found, router.notifier(load(self.conf)), owed, "kiz agent", "kiz agent OS",
                            os_cards=True)
        look([card("vuln|kernel", ["CVE-2099-0001"])])
        self.ch.take()
        self.ch.down = {HOOK}
        look([card("vuln|kernel", ["CVE-2099-0001", "CVE-2099-0003"]), card("vuln|kernel|reboot", ["CVE-2099-0002"])])
        self.ch.take()
        self.ch.down = set()
        look([card("vuln|kernel", ["CVE-2099-0001"]), card("vuln|kernel|reboot", ["CVE-2099-0002", "CVE-2099-0003"])])
        got = self.ch.to(self.ch.take(), HOOK)
        self.assertEqual(len(got), 1)
        self.assertIn("新しい対応", got[0]["event"]["title"])
        self.assertNotIn("CVE が増えた", got[0]["event"]["title"])
        self.assertEqual(message_of(got[0]).count("sample vuln|kernel|reboot"), 1)
        self.assertFalse(owed.exists())

    def test_a_round_with_nothing_owed_sends_nothing(self):
        self.ingest_host(["CVE-2099-1001"])
        self.assertEqual(sorted(h for h, _ in self.ch.take()), [HOOK, TEAMS])
        self.assertEqual(self.kiz_core_round(), [])
        self.assertEqual(self.owed_files(), {})

    def test_kiz_core_s_loop_sends_it_again_round_after_round(self):
        # serve(): the watchdogs and the new monitoring stand aside (they reach Zabbix and Alertmanager)
        from kiz_core import metrics, serve
        from kiz_core.config import load
        self.ch.down = {HOOK}
        self.ingest_host(["CVE-2099-1001"])
        missed = self.ch.to(self.ch.take(), HOOK)
        rounds: list[list] = []

        def sleep(_):
            rounds.append(self.ch.take())
            self.ch.down = set()
            if len(rounds) == 3:
                raise StopIteration
        quiet = SimpleNamespace(tick=lambda: None, title="")
        with mock.patch.object(serve, "watchdogs", lambda *a: [quiet]), mock.patch.object(metrics, "start"), \
                mock.patch.object(serve.time, "sleep", sleep), \
                mock.patch.object(serve, "next_run", lambda now, hhmm: now + dt.timedelta(days=1)), \
                self.assertRaises(StopIteration):
            serve.serve(load(self.conf), "http://zabbix.invalid", self.conf)
        self.assertEqual(rounds, [[(HOOK, missed[0])], [(HOOK, missed[0])], []])


class ProcessesTest(unittest.TestCase):
    """kiz server as it runs: ingest is its own process (docker compose exec kiz-core python -m kiz_core ingest-host),
    finding the state folder from KIZ_STATE_DIR; kiz-core's round is another."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "state"
        self.state.mkdir()
        self.conf = self.state / "kiz.toml"
        self.conf.write_text(TWO_CHANNELS, encoding="utf-8")
        self.cwd = Path(tmp.name)

    def ingest(self, code: Path, cves: list[str]):
        """ingest-host by the kiz in `code`, both channels unreachable (no network)"""
        env = {**os.environ, "PYTHONPATH": str(code), "KIZ_STATE_DIR": str(self.state),
               "https_proxy": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"}
        r = subprocess.run([sys.executable, "-m", "kiz_core", "--config", str(self.conf), "ingest-host"],
                           input=bundle(cves), env=env, capture_output=True, timeout=120, cwd=self.cwd)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        return json.loads(r.stdout)

    def round(self):
        from kiz_core import findings, serve
        from kiz_core.config import load
        from kiz_core.findings import publish
        ch = Channels()
        with mock.patch.object(urllib.request, "urlopen", ch.urlopen), \
                mock.patch.object(findings, "FINDINGS_DIR", self.state / "findings"), \
                mock.patch.dict(publish._LIVE, clear=True):
            serve.sync_scan_retries(load(self.conf))
        return ch.take()

    def test_what_an_ingest_process_could_not_send_is_sent_by_kiz_core(self):
        printed = self.ingest(CORE, ["CVE-2099-1001"])
        self.assertEqual(set(printed["notified"]), {"teams-sec", "hook"})
        self.assertTrue(all(v != "ok" for v in printed["notified"].values()))
        posts = self.round()
        self.assertEqual(sorted(h for h, _ in posts), [HOOK, TEAMS])
        self.assertEqual(self.round(), [])

    def test_a_kiz_server_upgraded_from_before_sends_nothing_old_then_keeps_what_new_scans_owe(self):
        shutil.copytree(BEFORE, self.state / "findings")   # the kiz before: both channels missed it, and nothing kept that
        self.assertEqual(self.round(), [])
        # this kiz: the card is known (stored before); only the CVE it gained is told, and kept while unsent
        printed = self.ingest(CORE, ["CVE-2099-1001", "CVE-2099-1002"])
        self.assertTrue(all(v != "ok" for v in printed["notified"].values()))
        posts = self.round()
        self.assertEqual(sorted(h for h, _ in posts), [HOOK, TEAMS])
        for _, body in posts:
            self.assertIn("CVE-2099-1002", message_of(body))
            self.assertNotIn("CVE-2099-1001", message_of(body))
        self.assertEqual(self.round(), [])


if __name__ == "__main__":
    unittest.main()

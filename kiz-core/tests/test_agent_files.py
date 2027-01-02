"""kiz_core.agent_files: kiz-core puts each server's app files back together from the kiz agent's file lines, as
wazuh-forward keeps them in the spool, and checks them before anything reads them
(docs/decisions.md 11.: a run is used once it is whole and its hashes match; not whole after
2 hours, the result before it stays and the server is said not checked)."""

import base64
import datetime as dt
import gzip
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kiz_core import agent_files, scan_status, wazuh

from tests.test_kiz_agent import AgentRun
from tests.test_wazuh import kiz_line

DAY = dt.datetime(2026, 11, 27, 1, 0, 0, tzinfo=dt.timezone.utc).timestamp()


def as_wazuh(value):
    """What Wazuh's JSON decoder makes of a kiz agent line: numbers and booleans become strings, at every level
    (seen on the dev EC2 on 2026-11-27: "part", "of", and "of" inside the "files" list)."""
    if isinstance(value, dict):
        return {k: as_wazuh(v) for k, v in value.items()}
    if isinstance(value, list):
        return [as_wazuh(v) for v in value]
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return value


class Server(AgentRun):
    """A server's kiz agent runs (the real script, see AgentRun), and kiz server's spool of them."""

    agent_name = "kiz-server"   # the agent's name, as Wazuh checked it

    def setUp(self):
        super().setUp()
        self.spool_root = Path(self.tmp.name) / "spool"
        self.spool_root.mkdir()   # the volume, as compose makes it
        self.now = DAY
        self.spool = wazuh.Spool(self.spool_root, now=lambda: self.now)
        self.spool.feed([])
        self.alerts = 0

    def run_and_keep(self, lines=None, wazuh_types=True, drop=lambda line: False):
        """One run of the kiz agent, its lines kept by wazuh-forward as they reach it (through Wazuh's decoder)."""
        if lines is None:
            _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        feed = []
        for line in lines:
            if drop(line):
                continue
            self.alerts += 1
            feed.append(kiz_line(as_wazuh(line) if wazuh_types else line, alert_id=f"{self.now:.0f}.{self.alerts}",
                                 agent=self.agent_name,
                                 ts=dt.datetime.fromtimestamp(self.now, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")))
        self.spool.feed(feed)
        return lines

    def latest(self):
        return agent_files.latest(self.spool_root / "005", now=self.now)

    def app_path(self, path):
        return f"{self.root}/{path}"


class PutTogetherTest(Server):

    def test_a_whole_run_gives_each_app_s_files_as_they_are_on_the_server(self):
        big = "".join(f"pkg-{i} ({hashlib.sha256(str(i).encode()).hexdigest()})\n" for i in range(3000))
        self.app("srv/shop", {"Gemfile.lock": big, ".ruby-version": "3.4.1\n", "docker/Dockerfile": "FROM ruby:3.4\n"})
        self.app("srv/api", {"go.sum": "x\n"})
        self.run_and_keep()
        got = self.latest()
        self.assertIsNone(got["pending"])
        apps = got["result"]["apps"]
        self.assertEqual(apps[self.app_path("srv/shop")]["files"], {"Gemfile.lock": big.encode(), ".ruby-version": b"3.4.1\n"})
        # a Docker file comes as its image references only (docs/decisions.md 74.)
        self.assertEqual(apps[self.app_path("srv/shop")]["images"], {"docker/Dockerfile": {"refs": ["ruby:3.4"], "unresolved": 0}})
        self.assertEqual(apps[self.app_path("srv/shop")]["status"], "ok")
        self.assertEqual(apps[self.app_path("srv/api")]["files"], {"go.sum": b"x\n"})
        self.assertEqual(got["result"]["done"], {"status": "ok", "checked": 2, "not_checked": 0, "agent": scan_status.KIZ_AGENT_VERSION})

    def test_the_numbers_are_read_both_as_wazuh_sends_them_and_as_the_agent_prints_them(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep(wazuh_types=False)
        self.assertEqual(self.latest()["result"]["apps"][self.app_path("srv/shop")]["files"], {"Gemfile.lock": b"GEM\n"})

    def test_what_the_agent_could_not_read_is_said_per_app(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        (self.root / "srv/shop/package-lock.json").write_bytes(b"x" * (5 * 1024 * 1024 + 1))
        self.app("srv/api", {"go.sum": "x\n", "web/Gemfile.lock": "y\n"})
        (self.root / "srv/api/web/Gemfile.lock").chmod(0)
        self.addCleanup((self.root / "srv/api/web/Gemfile.lock").chmod, 0o644)
        self.run_and_keep()
        apps = self.latest()["result"]["apps"]
        shop, api = apps[self.app_path("srv/shop")], apps[self.app_path("srv/api")]
        self.assertEqual((shop["status"], shop["big"], list(shop["files"])), ("big", {"package-lock.json": 5 * 1024 * 1024 + 1}, ["Gemfile.lock"]))
        self.assertEqual((api["status"], api["unreadable"], list(api["files"])), ("unreadable", ["web/Gemfile.lock"], ["go.sum"]))

    def test_an_app_the_agent_could_not_look_at_has_no_files_and_says_why(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        _, lines = self.run_agent(pre='KIZ_AGENT_EVERY=0; kiz_owner_ids() { echo "99999 99999 99999"; };')
        self.run_and_keep(lines)
        app = self.latest()["result"]["apps"][self.app_path("srv/shop")]
        self.assertEqual((app["status"], app["files"]), ("moved", {}))

    def test_a_run_across_kiz_server_s_midnight_is_put_together(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n", "go.sum": "x\n"})
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        first = [l for l in lines if l["type"] != "done"][: len(lines) // 2]
        self.now = dt.datetime(2026, 11, 26, 23, 59, 50, tzinfo=dt.timezone.utc).timestamp()   # kiz server's day before
        self.run_and_keep(first)
        self.now = DAY
        self.run_and_keep([l for l in lines if l not in first])
        self.assertTrue((self.spool_root / "005" / "2026-11-26.jsonl").exists())
        self.assertEqual(self.latest()["result"]["apps"][self.app_path("srv/shop")]["files"],
                         {"Gemfile.lock": b"GEM\n", "go.sum": b"x\n"})


class ManyRunsTest(Server):
    """What one server sends, within the spool's own limits, must not hold kiz-core's round (it serves every server)."""

    def done(self, n, checked="1"):
        return {"kiz": "agent", "v": "1", "type": "done", "run": f"{n:016x}", "agent": scan_status.KIZ_AGENT_VERSION,
                "status": "ok", "apps": checked, "checked": checked, "not_checked": "0"}

    def reads(self):
        """(latest()'s answer, how many times it went through the spool)"""
        with mock.patch.object(agent_files, "_records", wraps=agent_files._records) as read:
            return self.latest(), read.call_count

    def test_runs_that_lack_an_app_s_list_are_not_read_again_and_the_whole_one_before_is_used(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        before = self.latest()["result"]
        self.now += 3600
        self.run_and_keep([self.done(n) for n in range(1, 41)])   # each says it checked an app, and lists none
        got, reads = self.reads()
        self.assertEqual(got, {"result": before, "pending": "waiting"})
        self.assertEqual(reads, 2)

    def test_runs_that_only_look_whole_are_read_again_a_few_times_at_most(self):
        for n in range(1, 41):
            run = {"kiz": "agent", "v": "1", "run": f"{n:016x}"}
            path = base64.b64encode(b"/srv/a").decode()
            lock = {"n64": base64.b64encode(b"go.sum").decode(), "sha": "a" * 64, "of": "1"}   # its part never comes
            self.run_and_keep([{**run, "type": "os", "status": "none", "files": []},
                               {**run, "type": "files", "app": agent_files.app_id("/srv/a"), "app64": path,
                                "status": "ok", "part": "1", "of": "1", "files": [lock]}, self.done(n)])
        got, reads = self.reads()
        self.assertEqual(got, {"result": None, "pending": "waiting"})
        self.assertLessEqual(reads, 1 + agent_files.READ_AGAIN)
        with mock.patch.object(agent_files, "LOOK_SECONDS", 0):   # a spool so large that one reading takes long
            got, reads = self.reads()
        self.assertEqual((got, reads), ({"result": None, "pending": "waiting"}, 2))

    def test_a_run_with_longer_lists_than_an_agent_sends_is_not_used(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        self.assertIsNotNone(self.latest()["result"])
        with mock.patch.object(agent_files, "RUN_LIST_BYTES", 100):
            self.assertEqual(self.latest(), {"result": None, "pending": "waiting"})
        with mock.patch.object(agent_files, "RUN_LINES", 0):
            self.assertIsNone(self.latest()["result"])

    def test_every_line_sent_three_times_counts_once(self):
        # Wazuh may hand a line over again under a new alert id: within the limits it is still the agent's run
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        lines = self.run_and_keep()
        self.run_and_keep(lines)
        self.run_and_keep(lines)
        sizes = sum(len(json.dumps(l)) for l in lines if l["type"] in ("files", "os"))
        with mock.patch.object(agent_files, "RUN_LIST_BYTES", 2 * sizes):
            self.assertEqual(list(self.latest()["result"]["apps"]), [self.app_path("srv/shop")])

    def test_a_line_whose_type_is_no_text_is_left_out(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        lines = self.run_and_keep()
        self.run_and_keep([{**lines[0], "type": t} for t in ([], {}, None, 1)], wazuh_types=False)
        self.assertEqual(list(self.latest()["result"]["apps"]), [self.app_path("srv/shop")])

    def test_a_run_gone_between_the_two_reads_is_no_whole_run_of_no_apps(self):
        self.run_and_keep([{**self.done(1, checked="0"), "agent": "3"}])        # a server without apps, no OS list
        self.assertEqual(self.latest()["result"]["apps"], {})
        records, calls = agent_files._records, []

        def dropped(*a):
            calls.append(a)
            return records(*a) if len(calls) == 1 else iter(())
        with mock.patch.object(agent_files, "_records", dropped):
            self.assertIsNone(self.latest()["result"])

    def test_a_day_dropped_between_the_two_reads_gives_no_result_without_its_apps(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        whole = agent_files._lines
        with mock.patch.object(agent_files, "_lines", lambda *a: {**whole(*a), "files": [], "file": []}):
            self.assertIsNone(self.latest()["result"])


class NotWholeTest(Server):

    def lose_a_part(self, line):
        return line.get("type") == "file" and line.get("part") == 2

    def big_app(self):
        big = "".join(f"pkg-{i} ({hashlib.sha256(str(i).encode()).hexdigest()})\n" for i in range(3000))
        self.app("srv/shop", {"Gemfile.lock": big})
        return big

    def test_a_run_with_a_part_missing_waits_two_hours_then_is_said_not_whole_and_the_one_before_stays(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n  rails (8.1.3)\n"})
        self.run_and_keep()
        before = self.latest()["result"]
        self.big_app()
        self.now += 86400
        self.run_and_keep(drop=self.lose_a_part)
        got = self.latest()
        self.assertEqual(got["pending"], "waiting")
        self.assertEqual(got["result"], before)            # what was checked before is not dropped meanwhile
        self.now += 2 * 3600 + 1
        got = self.latest()
        self.assertEqual(got["pending"], "not_whole")      # said: the server's apps were not checked this time
        self.assertEqual(got["result"], before)

    def test_a_part_that_comes_late_completes_the_run(self):
        big = self.big_app()
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.run_and_keep(lines, drop=self.lose_a_part)
        self.assertEqual(self.latest()["pending"], "waiting")
        self.now += 60
        self.run_and_keep([l for l in lines if self.lose_a_part(l)])
        got = self.latest()
        self.assertIsNone(got["pending"])
        self.assertEqual(got["result"]["apps"][self.app_path("srv/shop")]["files"], {"Gemfile.lock": big.encode()})

    def test_a_run_without_its_done_line_is_waited_for(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep(drop=lambda l: l["type"] == "done")
        got = self.latest()
        self.assertEqual((got["pending"], got["result"]), ("waiting", None))
        self.now += 2 * 3600 + 1
        self.assertEqual(self.latest()["pending"], "not_whole")

    def test_a_run_that_read_no_app_does_not_replace_the_one_before(self):
        # no Betterleaks, no state, no namespaces: the agent looked at no app, and said why in its done line
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        before = self.latest()["result"]
        for status in ("no_scanner", "bad_hash", "no_isolation", "no_key", "no_state"):
            with self.subTest(status):
                self.now += 3600
                self.run_and_keep([{"kiz": "agent", "v": "1", "type": "done", "run": f"{int(self.now):016x}"[-16:],
                                    "agent": "2", "status": status, "apps": 0, "checked": 0, "not_checked": 0}])
                self.assertEqual(self.latest(), {"result": before, "pending": None})

    def test_a_run_that_lost_every_line_of_one_app_is_not_whole(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.app("srv/api", {"go.sum": "x\n"})
        api = hashlib.sha256(self.app_path("srv/api").encode()).hexdigest()[:16]
        self.run_and_keep(drop=lambda l: l.get("app") == api)
        got = self.latest()
        self.assertEqual((got["result"], got["pending"]), (None, "waiting"))   # done says 2 apps were checked

    def test_a_newer_run_that_sent_only_its_host_line_is_waited_for(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        before = self.latest()["result"]
        self.now += 86400
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.run_and_keep([l for l in lines if l["type"] == "host"])
        self.assertEqual(self.latest(), {"result": before, "pending": "waiting"})
        self.now += agent_files.WAIT - 1
        self.assertEqual(self.latest()["pending"], "waiting")
        self.now += 1                                             # two hours since its last line, to the second
        self.assertEqual(self.latest()["pending"], "not_whole")

    def test_lines_sent_again_change_nothing(self):
        # a forwarder restart reads alerts.json again; the spool drops the same alert, not the same line sent twice
        self.app("srv/shop", {"Gemfile.lock": "GEM\n" * 3000})
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.run_and_keep(lines)
        before = self.latest()
        self.now += 60
        self.run_and_keep(lines)
        self.assertEqual(self.latest(), before)

    def test_an_older_run_sent_again_after_a_newer_one_does_not_come_back(self):
        # sent again under new alert ids (a broken forwarder, or a server broken into): the spool keeps it
        self.app("srv/shop", {"Gemfile.lock": "A\n"})
        _, first = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.run_and_keep(first)
        self.now += 3600
        (self.root / "srv/shop/Gemfile.lock").write_text("B\n")
        _, second = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.run_and_keep(second)
        self.now += 3600
        self.run_and_keep(first)
        self.assertEqual(self.latest()["result"]["run"], second[0]["run"])

    def test_a_run_not_whole_is_not_waited_for_longer_because_its_lines_come_again(self):
        self.big_app()
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        lost = [l for l in lines if l.get("type") == "file" and l.get("part") == 2]
        self.assertTrue(lost)
        self.run_and_keep([l for l in lines if l not in lost])
        self.now += agent_files.WAIT - 60
        self.run_and_keep([l for l in lines if l not in lost])   # the same lines, under new alert ids
        self.now += 60
        self.assertEqual(self.latest()["pending"], "not_whole")

    def test_of_two_whole_runs_kept_at_once_the_later_one_is_used(self):
        self.app("srv/shop", {"Gemfile.lock": "A\n"})
        _, first = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        (self.root / "srv/shop/Gemfile.lock").write_text("B\n")
        _, second = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.run_and_keep(first + second)                        # one round of the forwarder: the same time for both
        got = self.latest()["result"]
        self.assertEqual(got["run"], second[0]["run"])
        self.assertEqual(got["apps"][self.app_path("srv/shop")]["files"], {"Gemfile.lock": b"B\n"})

    def test_a_day_kiz_core_cannot_read_is_said_and_the_result_before_stays(self):
        self.app("srv/shop", {"Gemfile.lock": "A\n"})
        self.now = DAY - 86400
        self.run_and_keep()
        before = self.latest()["result"]
        self.now = DAY
        (self.root / "srv/shop/Gemfile.lock").write_text("B\n")
        self.run_and_keep()
        day = self.spool_root / "005" / "2026-11-27.jsonl"
        day.chmod(0)
        self.addCleanup(day.chmod, 0o640)
        self.assertEqual(self.latest(), {"result": before, "pending": "unreadable"})
        day.chmod(0o640)
        self.assertEqual(self.latest()["result"]["apps"][self.app_path("srv/shop")]["files"], {"Gemfile.lock": b"B\n"})

    def test_a_server_whose_agent_sent_no_files_yet_has_nothing(self):
        self.assertEqual(self.latest(), {"result": None, "pending": None})
        self.run_and_keep([{"kiz": "agent", "v": "1", "type": "done", "run": "00000000000000aa", "agent": "2",
                            "status": "ok", "apps": 0, "checked": 0, "not_checked": 0}])
        self.assertEqual(self.latest()["result"]["apps"], {})

    def test_a_skipped_run_is_not_a_run(self):
        # once an hour: a start within the hour sends only that it skipped
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        before = self.latest()["result"]
        self.now += 60
        self.run_and_keep([{"kiz": "agent", "v": "1", "type": "done", "run": "00000000000000bb", "agent": "2",
                            "skipped": "hourly"}])
        self.assertEqual(self.latest(), {"result": before, "pending": None})


class TamperedTest(Server):
    """Lines that are not what a kiz agent sends: a server broken into, or a forged line that got past the rules.
    The app is not taken as checked; nothing reaches the folder Trivy reads."""

    def app_status(self, change):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.app("srv/api", {"go.sum": "x\n"})
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        shop = hashlib.sha256(self.app_path("srv/shop").encode()).hexdigest()[:16]
        self.run_and_keep([change(dict(l)) if l.get("app") == shop else l for l in lines])
        apps = self.latest()["result"]["apps"]
        self.assertEqual(apps[self.app_path("srv/api")]["status"], "ok")   # the other app is not held back
        return apps.get(self.app_path("srv/shop"))

    def test_a_count_below_zero_is_not_the_agents(self):
        # -1 as a JSON number (Wazuh's decoder makes strings of numbers; a forged line need not): Hypothesis found
        # it taken as a count, 2026-12-18
        app = self.app_status(lambda l: {**l, "part": -1} if l["type"] == "file" else l)
        self.assertEqual(app["status"], "bad")

    def test_base64_only_as_the_agent_writes_it(self):
        # "QR==" is read as "A" too (bits after the last byte): the agent writes "QQ==" only (the review, 2026-12-18)
        self.assertEqual(agent_files._b64("QQ=="), b"A")
        for text in ("QR==", "QUJ="):
            with self.subTest(text=text), self.assertRaises(agent_files.Bad):
                agent_files._b64(text)

    def test_a_record_nested_too_deep_is_left_out_and_the_next_one_is_read(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        day = next((self.spool_root / "005").glob("*.jsonl"))
        day.write_text("[" * 100000 + "\n" + day.read_text())
        self.assertEqual(self.latest()["result"]["apps"][self.app_path("srv/shop")]["status"], "ok")

    def test_a_part_that_does_not_match_the_hash(self):
        def change(l):
            if l["type"] == "file":
                l["gz64"] = base64.b64encode(gzip.compress(b"GEM\n  evil (1.0)\n")).decode()
            return l
        app = self.app_status(change)
        self.assertEqual((app["status"], app["files"]), ("bad", {}))

    def test_content_that_unpacks_to_more_than_5_mb(self):
        bomb = base64.b64encode(gzip.compress(b"\0" * (5 * 1024 * 1024 + 1))).decode()

        def change(l):
            if l["type"] == "file":
                l["gz64"] = bomb
                l["sha"] = hashlib.sha256(bomb.encode()).hexdigest()
            if l["type"] == "files":
                l["files"] = [{**x, "sha": hashlib.sha256(bomb.encode()).hexdigest()} for x in l["files"]]
            return l
        app = self.app_status(change)
        self.assertEqual((app["status"], app["files"]), ("bad", {}))

    def test_content_that_is_not_gzip(self):
        junk = base64.b64encode(b"not gzip at all").decode()

        def change(l):
            if l["type"] == "file":
                l["gz64"], l["sha"] = junk, hashlib.sha256(junk.encode()).hexdigest()
            if l["type"] == "files":
                l["files"] = [{**x, "sha": hashlib.sha256(junk.encode()).hexdigest()} for x in l["files"]]
            return l
        self.assertEqual(self.app_status(change)["status"], "bad")

    def test_numbers_too_big_to_be_true(self):
        for field in ("of", "part"):
            with self.subTest(field):
                self.setUp()

                def change(l, field=field):
                    if l["type"] in ("files", "file"):
                        l[field] = "9999999999999999"
                    return l
                app = self.app_status(change)
                self.assertTrue(app is None or (app["status"], app["files"]) == ("bad", {}))

    def test_fields_of_another_type(self):
        cases = {"app64 a list": ("files", "app64", ["x"]), "status an object": ("files", "status", {"a": 1}),
                 "files not a list": ("files", "files", "x"), "no files": ("files", "files", None),
                 "an item not an object": ("files", "files", ["x"]), "gz64 a number": ("file", "gz64", 5)}
        for case, (kind, field, value) in cases.items():
            with self.subTest(case):
                self.setUp()

                def change(l, kind=kind, field=field, value=value):
                    if l["type"] == kind:
                        if value is None:
                            l.pop(field)
                        else:
                            l[field] = value
                    return l
                app = self.app_status(change)
                self.assertTrue(app is None or (app["status"], app["files"]) == ("bad", {}), app)

    def test_parts_that_disagree_on_how_many_there_are(self):
        def change(l):
            if l["type"] == "file":
                l["of"] = "2"
            return l
        app = self.app_status(change)
        self.assertEqual((app["status"], app["files"]), ("bad", {}))

    def test_gzip_with_more_after_its_end(self):
        tail = base64.b64encode(gzip.compress(b"GEM\n") + b"more").decode()

        def change(l):
            if l["type"] == "file":
                l["gz64"], l["sha"] = tail, hashlib.sha256(tail.encode()).hexdigest()
            if l["type"] == "files":
                l["files"] = [{**x, "sha": hashlib.sha256(tail.encode()).hexdigest()} for x in l["files"]]
            return l
        self.assertEqual(self.app_status(change)["status"], "bad")

    def test_a_part_sent_twice_with_another_content(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.app("srv/api", {"go.sum": "x\n"})
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        shop = hashlib.sha256(self.app_path("srv/shop").encode()).hexdigest()[:16]
        other = [dict(l, gz64=base64.b64encode(gzip.compress(b"EVIL\n")).decode()) for l in lines
                 if l["type"] == "file" and l["app"] == shop]
        self.run_and_keep(lines + other)
        apps = self.latest()["result"]["apps"]
        self.assertEqual(apps[self.app_path("srv/shop")]["status"], "bad")
        self.assertEqual(apps[self.app_path("srv/api")]["status"], "ok")

    def test_an_image_reference_that_is_not_one(self):
        def change(l):
            if l["type"] == "files":
                l["files"] = l["files"] + [{"n64": base64.b64encode(b"Dockerfile").decode(),
                                            "images": ["user:pw@host/x"], "unresolved": "0"}]
            return l
        self.assertEqual(self.app_status(change)["status"], "bad")

    def test_a_docker_file_sent_as_a_file(self):
        gz = base64.b64encode(gzip.compress(b"FROM ruby\nENV KEY=x\n")).decode()

        def change(l):
            if l["type"] == "files":
                l["files"] = l["files"] + [{"n64": base64.b64encode(b"Dockerfile").decode(),
                                            "sha": hashlib.sha256(gz.encode()).hexdigest(), "of": "1"}]
            return l
        self.assertEqual(self.app_status(change)["status"], "bad")

    def test_the_run_s_size_stops_the_unpacking_of_one_app_s_files(self):
        from unittest import mock
        self.app("srv/a", {f"p{i}/Gemfile.lock": f"{i}" * 3000 for i in range(5)})
        self.run_and_keep()
        seen = []
        real = agent_files.zlib.decompressobj

        def counting(*a):
            z = real(*a)

            class Z:
                eof = property(lambda self: z.eof)
                unconsumed_tail = property(lambda self: z.unconsumed_tail)
                unused_data = property(lambda self: z.unused_data)

                def decompress(self, data, cap):
                    seen.append(cap)
                    return z.decompress(data, cap)
            return Z()
        with mock.patch.object(agent_files, "RUN_BYTES", 7000), mock.patch.object(agent_files.zlib, "decompressobj", counting):
            app = self.latest()["result"]["apps"][self.app_path("srv/a")]
        self.assertEqual((app["status"], app["files"]), ("bad", {}))
        self.assertLessEqual(len(seen), 3)                       # not all five unpacked before the size is seen

    def test_a_file_that_would_be_a_folder_of_another(self):
        gz = base64.b64encode(gzip.compress(b"x\n")).decode()
        sha = hashlib.sha256(gz.encode()).hexdigest()

        def change(l):
            if l["type"] == "files":
                l["files"] = [{"n64": base64.b64encode(b"go.mod").decode(), "sha": sha, "of": "1"},
                              {"n64": base64.b64encode(b"go.mod/go.sum").decode(), "sha": sha, "of": "1"}]
            if l["type"] == "file":
                l["gz64"], l["sha"] = gz, sha
            return l
        self.assertEqual(self.app_status(change)["status"], "bad")

    def test_a_status_the_agent_does_not_send_or_files_where_it_sends_none(self):
        for status in ("great", "odd_output", "timeout"):
            with self.subTest(status):
                self.setUp()

                def change(l, status=status):
                    if l["type"] == "files":
                        l["status"] = status
                    return l
                self.assertEqual(self.app_status(change)["status"], "bad")

    def test_an_app_number_that_is_not_text_is_not_counted_as_an_app(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        extra = dict(self.of(lines, "files")[0], app=["x"])
        done = dict(self.of(lines, "done")[0], checked="2")
        self.run_and_keep([l for l in lines if l["type"] != "done"] + [extra, done])
        self.assertEqual(self.latest()["pending"], "waiting")    # 2 said checked, 1 app's lines

    def test_a_part_with_a_character_that_is_not_base64(self):
        def change(l):
            if l["type"] == "file":
                l["gz64"] = l["gz64"][:-4] + "\udc80AAA"
            return l
        self.assertEqual(self.app_status(change)["status"], "bad")

    def test_the_size_of_an_app_that_is_not_used_does_not_count(self):
        from unittest import mock
        self.app("srv/a", {"Gemfile.lock": "A" * 4000})
        self.app("srv/b", {"Gemfile.lock": "B" * 4000})
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        a = hashlib.sha256(self.app_path("srv/a").encode()).hexdigest()[:16]
        # srv/a's files line is not of the agent's form: its 4,000 bytes are not used, and not counted
        self.run_and_keep([dict(l, status={"x": 1}) if l["type"] == "files" and l["app"] == a else l for l in lines])
        with mock.patch.object(agent_files, "RUN_BYTES", 5000):
            apps = self.latest()["result"]["apps"]
        self.assertEqual(apps[self.app_path("srv/b")]["files"], {"Gemfile.lock": b"B" * 4000})

    def test_an_app_number_that_is_not_the_one_of_its_path(self):
        # the number is the agent's; kiz-core works it out again from the path
        def change(l):
            if l["type"] == "files":
                l["app64"] = base64.b64encode(self.app_path("srv/other").encode()).decode()
            return l
        self.assertIsNone(self.app_status(change))        # which app it is, is not known
        result = self.latest()["result"]
        self.assertNotIn(self.app_path("srv/other"), result["apps"])   # a path the line chose is not shown
        self.assertEqual(result["bad"], 1)                  # said for the server

    def test_a_name_kiz_does_not_take_or_one_out_of_the_app(self):
        for name in (b"../../etc/cron.d/x", b"/etc/go.sum", b"config/master.key", b"a/b/c/d/e/f/go.sum", b"./go.sum"):
            with self.subTest(name):
                self.setUp()

                def change(l, n64=base64.b64encode(name).decode()):
                    if l["type"] == "file":
                        l["n64"] = n64
                    if l["type"] == "files":
                        l["files"] = [{**x, "n64": n64} for x in l["files"]]
                    return l
                app = self.app_status(change)
                self.assertEqual((app["status"], app["files"]), ("bad", {}))


class WriteTest(Server):

    def test_the_files_are_written_under_the_app_s_folder_and_replace_the_ones_before(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n", "web/package-lock.json": "{}", "go.sum": "x\n"})
        self.run_and_keep()
        dest = Path(self.tmp.name) / "work"
        made = agent_files.write(self.latest()["result"], dest)
        shop = made[self.app_path("srv/shop")]
        self.assertEqual(shop.parent, dest)
        self.assertEqual(sorted(str(p.relative_to(shop)) for p in shop.rglob("*") if p.is_file()),
                         ["Gemfile.lock", "go.sum", "web/package-lock.json"])
        (self.root / "srv/shop/go.sum").unlink()
        self.now += 86400
        self.run_and_keep()
        shop = agent_files.write(self.latest()["result"], dest)[self.app_path("srv/shop")]
        self.assertEqual(sorted(str(p.relative_to(shop)) for p in shop.rglob("*") if p.is_file()),
                         ["Gemfile.lock", "web/package-lock.json"])
        self.assertEqual([p.name for p in dest.iterdir()], [shop.name])   # nothing of the run before is left

    def test_a_folder_that_is_a_link_is_not_written_through(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        dest = Path(self.tmp.name) / "work"
        dest.symlink_to(outside)
        with self.assertRaises(OSError):
            agent_files.write(self.latest()["result"], dest)
        self.assertEqual(list(outside.iterdir()), [])

    def test_a_write_that_fails_halfway_leaves_the_files_before(self):
        from unittest import mock
        self.app("srv/shop", {"Gemfile.lock": "A\n"})
        self.run_and_keep()
        dest = Path(self.tmp.name) / "work"
        agent_files.write(self.latest()["result"], dest)
        (self.root / "srv/shop/Gemfile.lock").write_text("B\n")
        self.app("srv/api", {"go.sum": "x\n"})
        self.now += 86400
        self.run_and_keep()
        real, calls = os.open, []

        def failing(path, flags, *a, **kw):   # the second file kiz-core writes: a full disk
            if flags & os.O_EXCL:
                calls.append(path)
                if len(calls) == 2:
                    raise OSError(28, "No space left on device")
            return real(path, flags, *a, **kw)
        with mock.patch.object(agent_files.os, "open", failing), self.assertRaises(OSError):
            agent_files.write(self.latest()["result"], dest)
        shop = dest / hashlib.sha256(self.app_path("srv/shop").encode()).hexdigest()[:16]
        self.assertEqual((shop / "Gemfile.lock").read_bytes(), b"A\n")
        self.assertEqual([p.name for p in dest.iterdir()], [shop.name])

    def test_a_failed_switch_to_the_new_files_keeps_the_ones_before_and_the_next_write_works(self):
        from unittest import mock
        self.app("srv/shop", {"Gemfile.lock": "A\n"})
        self.run_and_keep()
        dest = Path(self.tmp.name) / "work"
        agent_files.write(self.latest()["result"], dest)
        shop = dest / hashlib.sha256(self.app_path("srv/shop").encode()).hexdigest()[:16]
        (self.root / "srv/shop/Gemfile.lock").write_text("B\n")
        self.now += 86400
        self.run_and_keep()
        real = Path.rename

        def failing(self_, target):
            if str(self_).endswith(".new"):
                raise OSError(5, "Input/output error")
            return real(self_, target)
        with mock.patch.object(Path, "rename", failing), self.assertRaises(OSError):
            agent_files.write(self.latest()["result"], dest)
        self.assertEqual((shop / "Gemfile.lock").read_bytes(), b"A\n")
        agent_files.write(self.latest()["result"], dest)
        self.assertEqual((shop / "Gemfile.lock").read_bytes(), b"B\n")

    def test_nothing_is_written_through_a_link_left_in_the_folder(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_and_keep()
        dest = Path(self.tmp.name) / "work"
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        dest.mkdir()
        shop_id = hashlib.sha256(self.app_path("srv/shop").encode()).hexdigest()[:16]
        (dest / shop_id).symlink_to(outside)
        agent_files.write(self.latest()["result"], dest)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((dest / shop_id).is_symlink())


if __name__ == "__main__":
    unittest.main()

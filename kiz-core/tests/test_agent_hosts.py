"""What the kiz agent says of its server (its host line), as the dashboard shows it, without SSH: whether the OS asks
for a restart (a card), how long it has run, the kernel it runs and its running containers (the ledger). kiz-core
reads wazuh-forward's host.json of each server every 5 minutes (agent_hosts.sync), stores it as the findings of the
source "kiz-agent" and notifies a new restart card once."""

import base64
import datetime as dt
import json
import os
import tempfile
import unittest
from pathlib import Path

from kiz_core import agent_hosts
from kiz_core import findings as store
from kiz_core.dashboard import collect
from kiz_core.findings import publish
from tests.test_dashboard import FakeAPI, host

NOW = dt.datetime(2026, 11, 27, 3, 0, tzinfo=dt.timezone.utc).timestamp()
TZ = dt.timezone(dt.timedelta(hours=9))


def b64(text):
    return base64.b64encode(text.encode()).decode()


def line(**change):
    """A host line as wazuh-forward keeps it: Wazuh's JSON decoder gives the top level numbers as text."""
    data = {"kiz": "agent", "v": "1", "type": "host", "run": "0123456789abcdef", "uptime": "788123",
            "kernel64": b64("6.8.0-49-generic"), "reboot": "no", "why": "reboot-required", "pkgs": [],
            "docker": "ok", "containers": [{"n64": b64("web"), "i64": b64("nginx:1.27")}], "more": "false"}
    data.update(change)
    return data


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.spool = Path(self.tmp.name) / "spool"
        self.spool.mkdir()
        self.found = Path(self.tmp.name) / "findings"
        self.sent = []
        publish._LIVE.clear()
        self.addCleanup(publish._LIVE.clear)

    def put(self, agent_id="002", name="app01", at=NOW, **change):
        d = self.spool / agent_id
        d.mkdir(exist_ok=True)
        (d / "host.json").write_text(json.dumps({"at": at, "name": name, "data": line(**change)}))

    def result(self):
        return agent_hosts.findings(agent_hosts.read(self.spool), TZ)

    def asset(self, name="app01"):
        [a] = [a for a in self.result()["assets"] if a["name"] == name]
        return a

    def sync(self):
        return agent_hosts.sync(self.spool, self.found, notify=self.sent.append, tz=TZ,
                                unsent_path=Path(self.tmp.name) / "agent-unsent.json")


class RestartTest(Base):
    def test_a_debian_that_asks_for_a_restart_gets_a_high_card_with_the_packages(self):
        self.put(reboot="yes", pkgs=["linux-image-6.8.0-51-generic", "libc6"])
        [f] = self.result()["findings"]
        self.assertEqual((f["kind"], f["level"], f["asset"], f["key"]), ("reboot", "high", "app01", "reboot|required"))
        self.assertEqual(f["title"], "再起動待ち（OS が再起動を求めています）")
        self.assertIn("linux-image-6.8.0-51-generic", f["cause"])
        self.assertIn("/var/run/reboot-required: あり", f["evidence"])
        self.assertIn("sudo reboot", [s["cmd"] for s in f["steps"]])
        self.assertEqual(f["by"], "kiz_agent")
        self.assertIn("2026-11-27 12:00", " ".join(f["evidence"]))       # when the kiz agent said it, in kiz's zone

    def test_a_rhel_that_asks_for_a_restart_says_needs_restarting(self):
        self.put(reboot="yes", why="needs-restarting")
        [f] = self.result()["findings"]
        self.assertIn("needs-restarting -r: 再起動が必要", f["evidence"])

    def test_no_restart_needed_is_no_card(self):
        self.put()
        self.assertEqual(self.result()["findings"], [])
        self.assertEqual(self.asset()["info"]["再起動待ち"], "なし")

    def test_a_rhel_that_cannot_say_gets_the_command_that_lets_it(self):
        # "not known" is never shown as "no restart needed"
        self.put(reboot="unknown", why="no-needs-restarting")
        [f] = self.result()["findings"]
        self.assertEqual((f["level"], f["key"]), ("warning", "reboot|unknown"))
        # the report does not say the release, and CentOS 7 has no dnf; yum is also on RHEL 9 and Amazon Linux 2023
        self.assertEqual([s["cmd"] for s in f["steps"]], ["sudo yum install -y yum-utils"])
        self.assertTrue(self.asset()["info"]["再起動待ち"].startswith("分かりません"))

    def test_other_reasons_it_cannot_say_are_said_in_the_ledger(self):
        for why in ("needs-restarting-failed", "unknown-os", "x;y"):
            with self.subTest(why=why):
                self.put(reboot="unknown", why=why)
                self.assertEqual(self.result()["findings"], [])
                self.assertTrue(self.asset()["info"]["再起動待ち"].startswith("分かりません"))

    def test_kiz_server_s_own_agent_is_the_kiz_server_asset(self):
        self.put(agent_id="001", name="kiz-server", reboot="yes")
        self.assertEqual(self.result()["findings"][0]["asset"], "kiz server")

    def test_two_agents_of_one_name_show_the_newest(self):
        # a server removed and registered again: the old agent's file stays until wazuh-forward drops it
        self.put(agent_id="002", at=NOW - 3600, reboot="yes", uptime="100")
        self.put(agent_id="009", at=NOW)
        self.assertEqual(self.result()["findings"], [])
        [a] = self.result()["assets"]
        self.assertEqual(a["info"]["稼働"], "9 日")                         # agent 009's


    def test_a_restart_card_names_only_packages_of_debian_s_form(self):
        self.put(reboot="yes", pkgs=["libc6", "$(id)", 5, "Bad:Name"] + [f"p{i}" for i in range(30)])
        [f] = self.result()["findings"]
        text = json.dumps(f, ensure_ascii=False)
        self.assertNotIn("$(id)", text)
        self.assertNotIn("Bad:Name", text)
        self.assertEqual(len(f["cause"].split("、")[0]) > 0, True)
        self.assertNotIn("p20", text)                                       # 20 at most: libc6 and p0..p18
        self.put(reboot="yes", pkgs="libc6")                                # a text, not a list
        [f] = self.result()["findings"]
        self.assertNotIn("l, i, b", f["cause"])
        self.assertNotIn("（", f["cause"].split("求めています")[1][:1])

    def test_a_restart_answer_of_another_form_is_not_known(self):
        for reboot in ("YES", "maybe", ["yes"], None, 1):
            with self.subTest(reboot=reboot):
                self.put(reboot=reboot)
                self.assertEqual(self.result()["findings"], [])
                self.assertTrue(self.asset()["info"]["再起動待ち"].startswith("分かりません"))

    def test_the_server_is_named_by_the_agent_wazuh_checked_not_by_the_line(self):
        self.put(reboot="yes", name="app01", asset="web-01", **{"server": "kiz-server"})
        self.assertEqual([f["asset"] for f in self.result()["findings"]], ["app01"])
        (self.spool / "003").mkdir()
        (self.spool / "003" / "host.json").write_text(json.dumps({"at": NOW, "name": "a b;c", "data": line(reboot="yes")}))
        self.assertEqual([a["name"] for a in self.result()["assets"]], ["app01"])


class LedgerTest(Base):
    def test_uptime_kernel_and_containers(self):
        self.put()
        info = self.asset()["info"]
        self.assertEqual(info["稼働"], "9 日")
        self.assertEqual(info["カーネル"], "6.8.0-49-generic")
        self.assertEqual(info["コンテナ"], ["web（nginx:1.27）"])
        self.assertEqual(info["kiz agent の報告"], "2026-11-27 12:00")

    def test_docker_that_did_not_answer_is_not_shown_as_no_containers(self):
        self.put(docker="unreadable", containers=[])
        self.assertEqual(self.asset()["info"]["コンテナ"], ["読めませんでした（Docker が応答しませんでした）"])
        self.put(docker="none", containers=[])
        self.assertEqual(self.asset()["info"]["コンテナ"], [])

    def test_uptime_under_a_day_and_of_other_forms(self):
        for up, want in (("3600", "1 日未満"), (86399, "1 日未満"), ("86400", "1 日"), ("9999999999", "115740 日"),
                         ("", ""), (None, ""), ("-5", ""), (True, "")):
            with self.subTest(up=up):
                self.put(uptime=up)
                self.assertEqual(self.asset()["info"]["稼働"], want)

    def test_containers_of_another_form_are_left_out_and_more_false_adds_nothing(self):
        for containers in ({"n64": b64("a")}, "web", None):
            with self.subTest(containers=containers):
                self.put(containers=containers)
                self.assertEqual(self.asset()["info"]["コンテナ"], [])
        for more in ("false", False, "no"):
            self.put(more=more)
            self.assertEqual(self.asset()["info"]["コンテナ"], ["web（nginx:1.27）"])
        for docker in ("OK", "", None, "maybe"):
            with self.subTest(docker=docker):
                self.put(docker=docker)
                self.assertEqual(self.asset()["info"]["コンテナ"], ["読めませんでした（kiz agent の答えの形が違いました）"])

    def test_names_with_control_or_direction_characters_are_left_out(self):
        # they would reach a Teams card or a terminal: a newline, an escape, a right-to-left override, a zero width
        for bad in ("a\nb", "a\x1b[31mb", "a\u202eb", "a\u200bb", "\ufffd"):
            with self.subTest(bad=bad):
                self.put(containers=[{"n64": b64(bad), "i64": b64("img:1")}], kernel64=b64("6.8" + bad))
                info = self.asset()["info"]
                self.assertEqual((info["コンテナ"], info["カーネル"]), ([], ""))
        self.put(containers=[{"n64": base64.b64encode(b"\xff\xfe").decode(), "i64": b64("i")}])   # not UTF-8
        self.assertEqual(self.asset()["info"]["コンテナ"], [])

    def test_more_containers_than_one_line_holds_are_said(self):
        self.put(more="true")
        self.assertEqual(self.asset()["info"]["コンテナ"][-1], "ほかにもあります（kiz agent の 1 行に入りきりませんでした）")

    def test_what_the_server_sent_that_is_not_of_kiz_s_form_is_left_out(self):
        # the server may be taken over: base64 that is not, a kernel name of another form, numbers that are not
        self.put(uptime="x", kernel64=b64("6.8;rm -rf /"), containers=[{"n64": "%%%", "i64": b64("a")},
                 {"n64": b64("ok"), "i64": b64("img:1")}, "x", {"n64": b64("n" * 500), "i64": b64("i")}],
                 pkgs=["libc6", "$(id)", 5])
        info = self.asset()["info"]
        self.assertEqual((info["稼働"], info["カーネル"]), ("", ""))
        self.assertEqual(info["コンテナ"], ["ok（img:1）"])

    def test_a_host_file_that_cannot_be_read_is_left_out(self):
        self.put(agent_id="002")
        for name, text in (("003", "{"), ("004", json.dumps({"at": "x", "name": "a", "data": {}})),
                           ("005", "[" * 50000 + "]" * 50000), ("006", " " * 70000 + "{}")):
            (self.spool / name).mkdir()
            (self.spool / name / "host.json").write_text(text)
        outside = Path(self.tmp.name) / "outside.json"
        outside.write_text(json.dumps({"at": NOW, "name": "evil", "data": line(reboot="yes")}))
        (self.spool / "007").mkdir()
        (self.spool / "007" / "host.json").symlink_to(outside)
        (self.spool / "x08").mkdir()
        (self.spool / "x08" / "host.json").write_text(json.dumps({"at": NOW, "name": "bad", "data": line()}))
        self.assertEqual([a["name"] for a in self.result()["assets"]], ["app01"])


class StartingStateTest(Base):
    """What there is before this version: a version 1 kiz agent (no host line yet), old SSH scans."""

    def test_an_agent_folder_without_a_host_line_is_no_server(self):
        d = self.spool / "005"
        d.mkdir()
        (d / "last.json").write_text(json.dumps({"at": NOW, "name": "kiz-server", "agent": "1", "status": "ok", "skip": ""}))
        (d / "2026-11-26.jsonl").write_text(json.dumps({"alert": "1", "at": NOW, "name": "kiz-server",
                                                         "data": {"kiz": "agent", "type": "done"}}) + "\n")
        self.assertEqual(agent_hosts.read(self.spool), {})
        self.sync()
        saved = json.loads((self.found / "kiz-agent.json").read_text())
        self.assertEqual((saved["findings"], saved["assets"]), ([], []))

    def test_an_empty_spool_shows_nothing_and_a_missing_one_keeps_what_was_shown(self):
        self.put(reboot="yes")
        self.sync()
        (self.spool / "002" / "host.json").unlink()
        (self.spool / "002").rmdir()
        self.sync()                                                        # every server gone: none
        self.assertEqual(json.loads((self.found / "kiz-agent.json").read_text())["findings"], [])

    def test_a_findings_file_that_cannot_be_read_is_written_again(self):
        self.found.mkdir()
        (self.found / "kiz-agent.json").write_text("{")
        self.put(reboot="yes")
        self.sync()
        self.assertEqual(len(json.loads((self.found / "kiz-agent.json").read_text())["findings"]), 1)


class SyncTest(Base):
    def test_a_new_restart_card_is_stored_and_notified_once(self):
        self.put(reboot="yes")
        self.sync()
        saved = json.loads((self.found / "kiz-agent.json").read_text())
        self.assertEqual([f["key"] for f in saved["findings"]], ["reboot|required"])
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0].severity, "high")
        self.sync()                                                        # nothing new: no second message
        self.assertEqual(len(self.sent), 1)

    def channels(self, answers):
        calls, it = [], iter(answers)

        def notify(event, only=None):
            calls.append((event, only))
            return next(it)
        return calls, notify

    def test_the_message_names_the_server_the_card_and_the_command(self):
        self.put(reboot="yes")
        self.sync()
        text = self.sent[0].title + "\n" + self.sent[0].message
        self.assertIn("app01", text)
        self.assertIn("再起動待ち", text)

    def test_a_warning_is_not_notified_and_its_turning_into_a_restart_is(self):
        self.put(reboot="unknown", why="no-needs-restarting")
        self.sync()
        self.assertEqual(self.sent, [])
        self.put(reboot="yes")
        self.sync()
        self.assertEqual(len(self.sent), 1)
        self.put(reboot="no")
        self.sync()
        self.put(reboot="yes")                                             # needed again after the restart
        self.sync()
        self.assertEqual(len(self.sent), 2)

    def test_a_channel_that_failed_gets_it_again_and_only_that_channel_also_after_a_restart(self):
        self.put(reboot="yes")
        unsent = Path(self.tmp.name) / "agent-unsent.json"
        calls, notify = self.channels([{"teams": "error: 503", "slack": "ok"}, {"teams": "ok"}])
        agent_hosts.sync(self.spool, self.found, notify=notify, tz=TZ, unsent_path=unsent)
        publish._LIVE.clear()                                              # kiz-core restarted
        agent_hosts.sync(self.spool, self.found, notify=notify, tz=TZ, unsent_path=unsent)
        agent_hosts.sync(self.spool, self.found, notify=notify, tz=TZ, unsent_path=unsent)
        self.assertEqual([only for _, only in calls], [None, ["teams"]])

    def test_its_retry_list_is_its_own_not_the_os_configuration_checks(self):
        from unittest import mock
        state = Path(self.tmp.name) / "state"
        with mock.patch.dict(os.environ, {"KIZ_STATE_DIR": str(state)}), mock.patch.object(publish, "publish",
                                                                                         return_value=False) as pub:
            agent_hosts.sync(self.spool, self.found)
        self.assertEqual(pub.call_args.args[3], state / "kiz-agent-unsent.json")

    def test_a_restart_done_takes_the_card_away(self):
        self.put(reboot="yes")
        self.sync()
        self.put(reboot="no")
        self.sync()
        self.assertEqual(json.loads((self.found / "kiz-agent.json").read_text())["findings"], [])

    def test_a_restart_card_stays_when_the_next_line_cannot_say(self):
        # needs-restarting timed out: not known is not "no restart needed" (docs/code-review.md)
        self.put(reboot="yes", why="needs-restarting")
        self.sync()
        self.put(reboot="unknown", why="needs-restarting-failed")
        self.sync()
        [f] = json.loads((self.found / "kiz-agent.json").read_text())["findings"]
        self.assertEqual(f["key"], "reboot|required")
        self.assertIn("最新の報告では確かめられませんでした（needs-restarting -r が失敗しました）", f["evidence"])
        self.assertEqual(len(self.sent), 1)                                # the same card: not sent again

    def test_a_server_whose_host_file_cannot_be_read_keeps_its_card_and_facts(self):
        self.put(reboot="yes")
        self.put(agent_id="003", name="app02")
        self.sync()
        (self.spool / "002" / "host.json").write_text("{")                # being replaced, or broken
        self.sync()
        saved = json.loads((self.found / "kiz-agent.json").read_text())
        self.assertEqual([f["asset"] for f in saved["findings"]], ["app01"])
        self.assertEqual(sorted(a["name"] for a in saved["assets"]), ["app01", "app02"])
        self.assertEqual(len(self.sent), 1)

    def test_a_spool_that_cannot_be_read_keeps_what_was_shown(self):
        self.put(reboot="yes")
        self.sync()
        os.rename(self.spool, self.spool.with_name("gone"))
        self.assertIsNone(self.sync())
        self.assertEqual(len(json.loads((self.found / "kiz-agent.json").read_text())["findings"]), 1)


class DashboardTest(Base):
    """The user's view: the card and the ledger's facts, next to what an older SSH scan of the same server stored."""

    def state(self, hosts=()):
        self.sync()
        return collect.state(FakeAPI(list(hosts), [], []), sources=store.load_all(self.found))

    def scan(self, name, collected, info):
        self.found.mkdir(exist_ok=True)
        store.save({"source": name, "group": "サーバ", "collected": collected, "findings": [], "inventory": [],
                    "assets": [{"name": name, "group": "サーバ", "info": info}]}, self.found)

    def test_the_card_is_on_the_dashboard_as_found_by_the_kiz_agent(self):
        self.put(reboot="yes")
        [g] = self.state()["groups"]
        self.assertEqual((g["title"], g["by"]), ("再起動待ち（OS が再起動を求めています）", "kiz_agent"))

    def test_the_kiz_agent_s_newer_facts_win_over_an_older_scan_s(self):
        self.scan("app01", "2026-11-01T10:00:00+09:00", {"稼働": "3 日", "OS": "Ubuntu 24.04", "コンテナ": ["old（x:1）"]})
        self.put()
        cells = [h for r in self.state()["map"] for h in r["hosts"] if h["name"] == "app01"]
        self.assertEqual(len(cells), 1)
        info = cells[0]["info"]
        self.assertEqual((info["稼働"], info["コンテナ"], info["OS"]), ("9 日", ["web（nginx:1.27）"], "Ubuntu 24.04"))

    def test_no_containers_now_is_newer_than_an_older_scan_s_list(self):
        # docker answered: none run now. Not known ("" for a fact) leaves the older value
        self.scan("app01", "2026-11-01T10:00:00+09:00", {"コンテナ": ["web（x:1）"], "稼働": "3 日"})
        self.put(docker="none", containers=[], uptime="x")
        cells = [h for r in self.state()["map"] for h in r["hosts"] if h["name"] == "app01"]
        self.assertNotIn("コンテナ", {k: v for k, v in cells[0]["info"].items() if v})
        self.assertEqual(cells[0]["info"]["稼働"], "3 日")

    def test_a_card_says_when_its_own_server_reported(self):
        # another server's newer report does not make it look fresh
        self.put(agent_id="002", name="app01", at=NOW - 2 * 86400, reboot="yes")
        self.put(agent_id="003", name="app02", at=NOW)
        self.sync()
        [f] = json.loads((self.found / "kiz-agent.json").read_text())["findings"]
        self.assertTrue(f["checked"].startswith("2026-11-25T12:00"), f["checked"])

    def test_a_newer_scan_s_facts_win_over_an_older_kiz_agent_line(self):
        self.put(at=NOW - 86400 * 3)
        self.scan("app01", "2026-11-27T11:00:00+09:00", {"稼働": "1 日"})
        cells = [h for r in self.state()["map"] for h in r["hosts"] if h["name"] == "app01"]
        self.assertEqual(cells[0]["info"]["稼働"], "1 日")

    def test_each_server_s_facts_are_as_new_as_its_own_line(self):
        # one source holds every server's line: each server is judged by when its own line came
        self.put(agent_id="002", name="app01", at=NOW - 86400 * 3, uptime="100")
        self.put(agent_id="003", name="app02", at=NOW)
        self.scan("app01", "2026-11-26T12:00:00+09:00", {"稼働": "1 日"})
        self.scan("app02", "2026-11-22T12:00:00+09:00", {"稼働": "5 日"})
        cells = {h["name"]: h for r in self.state()["map"] for h in r["hosts"]}
        self.assertEqual((cells["app01"]["info"]["稼働"], cells["app02"]["info"]["稼働"]), ("1 日", "9 日"))

    def test_kiz_server_s_line_and_its_old_scan_are_one_cell(self):
        self.scan("kiz server", "2026-11-01T10:00:00+09:00", {"稼働": "3 日", "カーネル": "6.8.0-40-generic", "OS": "Ubuntu"})
        self.put(agent_id="005", name="kiz-server")
        cells = [h for r in self.state()["map"] for h in r["hosts"] if "kiz" in h["name"]]
        self.assertEqual([c["name"] for c in cells], ["kiz server"])
        self.assertEqual((cells[0]["info"]["稼働"], cells[0]["info"]["カーネル"], cells[0]["info"]["OS"]),
                         ("9 日", "6.8.0-49-generic", "Ubuntu"))

    def test_a_server_without_a_kiz_agent_keeps_its_scan_s_facts(self):
        # worker01: Wazuh and Zabbix agents and an old scan, no kiz agent yet
        self.scan("web-01", "2026-11-01T10:00:00+09:00", {"稼働": "3 日", "コンテナ": ["db（postgres:18）"]})
        self.put(agent_id="005", name="kiz-server")
        [cell] = [h for r in self.state(hosts=[host(1)])["map"] for h in r["hosts"] if h["name"] == "web-01"]
        self.assertEqual((cell["info"]["稼働"], cell["info"]["コンテナ"]), ("3 日", ["db（postgres:18）"]))
        self.assertNotIn("kiz agent の報告", cell["info"])

    def test_a_server_zabbix_watches_gets_its_card_on_its_own_cell(self):
        self.put(name="web-01", reboot="yes")
        st = self.state(hosts=[host(1)])
        [g] = [g for g in st["groups"] if g["by"] == "kiz_agent"]
        self.assertEqual([h["hostid"] for h in g["hosts"]], ["1"])
        self.assertEqual([h["name"] for r in st["map"] for h in r["hosts"]].count("web-01"), 1)

    def test_a_server_zabbix_watches_takes_the_newer_facts_whichever_source_comes_first(self):
        for older_name in ("a-old", "zz-old"):          # the files load in name order
            with self.subTest(older_name=older_name):
                for f in self.found.glob("*.json") if self.found.exists() else []:
                    f.unlink()
                self.found.mkdir(exist_ok=True)
                store.save({"source": older_name, "group": "サーバ", "collected": "2026-11-01T10:00:00+09:00",
                            "findings": [], "inventory": [],
                            "assets": [{"name": "web-01", "group": "サーバ", "info": {"稼働": "3 日", "OS": "Ubuntu"}}]}, self.found)
                self.put(name="web-01")
                [cell] = [h for r in self.state(hosts=[host(1)])["map"] for h in r["hosts"] if h["name"] == "web-01"]
                self.assertEqual((cell["info"]["稼働"], cell["info"]["OS"]), ("9 日", "Ubuntu"))

    def test_a_server_zabbix_watches_gets_both_sources_facts_too(self):
        self.scan("web-01", "2026-11-01T10:00:00+09:00", {"稼働": "3 日", "OS": "Ubuntu 24.04"})
        self.put(name="web-01")
        st = self.state(hosts=[host(1)])
        [cell] = [h for r in st["map"] for h in r["hosts"] if h["name"] == "web-01"]
        self.assertEqual((cell["info"]["稼働"], cell["info"]["OS"]), ("9 日", "Ubuntu 24.04"))


class OwnNameTest(Base):
    def test_an_aws_account_named_like_kiz_core_s_own_sources_is_refused(self):
        # ./kiz scan --aws <profile>: the profile names the file; kiz-core's own results are in kiz-agent.json
        import subprocess
        import sys
        here = Path(__file__).resolve().parents[1]
        for name in ("kiz-agent", "wazuh-sca"):
            with self.subTest(name=name):
                r = subprocess.run([sys.executable, "-m", "kiz_core", "ingest-aws", "--source", name], input="{}",
                                   capture_output=True, text=True, cwd=here, timeout=60,
                                   env={**os.environ, "KIZ_STATE_DIR": self.tmp.name, "PYTHONPATH": str(here),
                                        "KIZ_CONFIG": "/nonexistent"})
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("cannot be scanned under the name", r.stderr)
                self.assertFalse((Path(self.tmp.name) / "findings" / f"{name}.json").exists())


class ServeTest(Base):
    def test_kiz_core_s_round_stores_the_card_and_sends_it_through_the_channels_still_configured(self):
        from unittest import mock

        from kiz_core import serve
        self.put(reboot="yes")
        from kiz_core.config import Route
        cfg = mock.Mock(timezone="Asia/Tokyo", channels={"teams": object()},
                        routes=[Route(to=["teams"], severity=["critical", "high"])])
        with mock.patch.object(agent_hosts.wazuh, "SPOOL", self.spool), mock.patch.object(store, "FINDINGS_DIR", self.found), \
                mock.patch.dict(os.environ, {"KIZ_STATE_DIR": self.tmp.name}), \
                mock.patch.object(serve.router, "dispatch", return_value={"teams": "ok"}) as dispatch:
            serve.sync_agent_hosts(cfg)
        self.assertEqual(len(json.loads((self.found / "kiz-agent.json").read_text())["findings"]), 1)
        self.assertEqual(len(dispatch.call_args_list), 1)
        self.assertEqual(dispatch.call_args.args[2], ["teams"])            # each channel of the route on its own
        self.assertIn("app01", dispatch.call_args.args[1].message)

    def test_the_loop_calls_it_every_round(self):
        import inspect

        from kiz_core import serve
        src = inspect.getsource(serve.serve)
        self.assertLess(src.index("sync_sca(config)"), src.index("sync_agent_hosts(config)"))

    def test_kiz_core_s_loop_syncs_the_kiz_agents_lines(self):
        from unittest import mock

        from kiz_core import serve
        cfg = mock.Mock(timezone="Asia/Tokyo", channels={})
        with mock.patch.object(agent_hosts, "sync") as sync:
            serve.sync_agent_hosts(cfg)
        sync.assert_called_once()
        with mock.patch.object(agent_hosts, "sync", side_effect=RuntimeError("x")), self.assertLogs(serve.log, "WARNING"):
            serve.sync_agent_hosts(cfg)                                    # logged, not raised: the watchdog runs on


class ChainTest(Base):
    """The one chain: the kiz agent's own output, through wazuh-forward's spool, to the card and the ledger."""

    def test_the_kiz_agent_s_line_becomes_the_card_and_the_ledger(self):
        from kiz_core import wazuh
        from tests.test_kiz_agent import HostLineTest
        from tests.test_wazuh import kiz_line
        HostLineTest.setUpClass()
        self.addCleanup(HostLineTest.tearDownClass)
        t = HostLineTest("test_the_line_says_how_long_it_ran_and_the_kernel_it_runs")
        t.setUp()
        self.addCleanup(t.tmp.cleanup)
        (t.root / "var/lib/dpkg").mkdir(parents=True)
        (t.root / "var/lib/dpkg/status").write_text("")
        (t.root / "var/run").mkdir(parents=True)
        (t.root / "var/run/reboot-required").write_text("")
        (t.root / "var/run/reboot-required.pkgs").write_text("libc6\n")
        h, _ = t.host(docker=HostLineTest.DOCKER)
        # Wazuh's JSON decoder gives the top level numbers and booleans as text
        alert = {k: (str(v).lower() if isinstance(v, bool) else str(v) if isinstance(v, int) else v) for k, v in h.items()}
        wazuh.Spool(self.spool, now=lambda: NOW).feed([kiz_line(alert, agent_id="002", agent="app01", alert_id="9.1")])
        self.sync()
        st = collect.state(FakeAPI([], [], []), sources=store.load_all(self.found))
        [g] = st["groups"]
        self.assertEqual((g["title"], g["by"]), ("再起動待ち（OS が再起動を求めています）", "kiz_agent"))
        self.assertIn("libc6", g["cause"])
        [cell] = [c for r in st["map"] for c in r["hosts"] if c["name"] == "app01"]
        self.assertEqual(cell["info"]["カーネル"], "6.8.0-49-generic")
        self.assertEqual(cell["info"]["コンテナ"], ["web（registry.example.com/shop/web:1.4）", "db（postgres:18.6@sha256:abc）"])
        self.assertEqual(len(self.sent), 1)


if __name__ == "__main__":
    unittest.main()

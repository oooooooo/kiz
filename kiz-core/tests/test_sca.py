"""OS configuration checks (Wazuh's CIS benchmark scans, "SCA") on the dashboard: a few chosen items only.

Wazuh checks every agent against a CIS benchmark (here: 121 of 279 items fail on a plain Ubuntu). All of
them would bury what matters, so kiz picks the few that lead straight to a break-in and can be fixed with
one command, and shows each as one card (kind "config") across servers. Wazuh writes a check's result
when the agent first scans and then only when it changes, so kiz keeps the last result per server.
"""
import datetime as dt
import gzip
import json
import re
import tempfile
import unittest
from pathlib import Path

from kiz_core import sca, sources
from kiz_core.findings import publish

UBUNTU = "CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0."
AL2023 = "CIS Benchmark for Amazon Linux 2023 Benchmark v1.0.0."
DEBIAN = "CIS Debian Linux 12 Benchmark v1.1.0."
RHEL9 = "CIS Red Hat Enterprise Linux 9 Benchmark v1.0.0."


def event(title, result, agent="web-01", agent_id="003", ts="2026-11-14T03:00:00.000+0000", policy=UBUNTU, cid="35659"):
    level = {"failed": 7, "passed": 3}.get(result, 3)
    return json.dumps({"timestamp": ts, "rule": {"level": level, "id": "19007", "groups": ["sca"]},
                       "agent": {"id": agent_id, "name": agent},
                       "data": {"sca": {"type": "check", "policy": policy,
                                        "check": {"id": cid, "title": title, "result": result,
                                                  "compliance": {"cis": "5.1.20"}}}}})


ROOT_UBUNTU = "Ensure sshd PermitRootLogin is disabled."
ROOT_AL2023 = "Ensure SSH root login is disabled."


class StateTest(unittest.TestCase):
    def test_a_failed_chosen_check_becomes_one_high_card(self):
        st = sca.State()
        self.assertTrue(st.feed([event(ROOT_UBUNTU, "failed")]))
        [f] = sca.findings(st.data)["findings"]
        self.assertEqual((f["kind"], f["level"], f["asset"]), ("config", "high", "web-01"))
        self.assertEqual(f["key"], "config|sca|ssh-root-login")
        self.assertEqual(f["title"], "SSH で root がログインできる")
        for field in ("next", "cause", "verify"):
            self.assertTrue(f[field], field)
        cmds = [s["cmd"] for s in f["steps"] if s["cmd"]]
        self.assertTrue(cmds)
        for c in cmds:
            self.assertNotIn("<", c)                                   # copied as is: nothing to fill in
        self.assertTrue(any(UBUNTU.rstrip(".") in e for e in f["evidence"]))   # which benchmark said so

    def test_the_same_item_is_one_card_per_way_to_fix_it(self):
        # Wazuh's titles and numbers differ by OS: kiz matches by meaning, not by number. The commands differ by OS
        # family, and a card's commands are pasted as one block: one card per family
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", agent="web-01", agent_id="003"),
                 event(ROOT_AL2023, "failed", agent="app-01", agent_id="004", policy=AL2023, cid="31139")])
        keys = {(f["asset"], f["key"]) for f in sca.findings(st.data)["findings"]}
        self.assertEqual(keys, {("web-01", "config|sca|ssh-root-login"), ("app-01", "config|sca|ssh-root-login|rhel")})

    def test_a_fixed_item_goes_away(self):
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", ts="2026-11-14T03:00:00.000+0000")])
        st.feed([event(ROOT_UBUNTU, "passed", ts="2026-11-14T15:00:00.000+0000")])
        self.assertEqual(sca.findings(st.data)["findings"], [])

    def test_an_older_result_read_later_does_not_win(self):
        # the archived files are read at the first start: an old "failed" must not undo a newer "passed"
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "passed", ts="2026-11-14T15:00:00.000+0000")])
        self.assertFalse(st.feed([event(ROOT_UBUNTU, "failed", ts="2026-11-01T03:00:00.000+0000")]))
        self.assertEqual(sca.findings(st.data)["findings"], [])

    def test_not_applicable_is_not_a_problem(self):
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", ts="2026-11-14T03:00:00.000+0000"),
                 event(ROOT_UBUNTU, "not applicable", ts="2026-11-14T15:00:00.000+0000")])
        self.assertEqual(sca.findings(st.data)["findings"], [])

    def test_only_the_chosen_items_and_real_servers(self):
        st = sca.State()
        self.assertFalse(st.feed([
            event("Ensure nosuid option set on /dev/shm partition.", "failed"),        # not chosen
            event("Ensure permissions on /etc/shadow- are configured.", "failed"),     # the backup file: not chosen
            event(ROOT_UBUNTU, "failed", agent="wazuh.manager", agent_id="000"),       # the manager's container
            "not json", json.dumps({"rule": {"groups": ["sshd"]}}),
        ]))
        self.assertEqual(sca.findings(st.data)["findings"], [])

    def test_every_chosen_item_is_matched_on_both_oses(self):
        titles = {
            "ssh-root-login": (ROOT_UBUNTU, ROOT_AL2023),
            "ssh-empty-passwords": ("Ensure sshd PermitEmptyPasswords is disabled.", "Ensure SSH PermitEmptyPasswords is disabled."),
            "shadow-permissions": ("Ensure permissions on /etc/shadow are configured.",),
            "empty-passwords": ("Ensure /etc/shadow password fields are not empty.",),
        }
        self.assertEqual(set(titles), {c.key for c in sca.CHECKS})
        for key, ts in titles.items():
            for t in ts:
                self.assertEqual(sca.match(t).key, key, t)

    def test_two_agents_with_the_same_name_stay_apart(self):
        # the agent id, not the name, is the identity: one passing must not clear the other's failure
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", agent="web", agent_id="003", ts="2026-11-14T03:00:00.000+0000"),
                 event(ROOT_UBUNTU, "passed", agent="web", agent_id="004", ts="2026-11-14T04:00:00.000+0000")])
        self.assertEqual(len(sca.findings(st.data)["findings"]), 1)

    def test_a_renamed_agent_keeps_one_card_under_its_new_name(self):
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", agent="old", agent_id="003", ts="2026-11-14T03:00:00.000+0000"),
                 event("Ensure /etc/shadow password fields are not empty.", "passed", agent="new", agent_id="003",
                       ts="2026-11-14T04:00:00.000+0000")])
        [f] = sca.findings(st.data)["findings"]
        self.assertEqual(f["asset"], "new")

    def test_a_broken_record_does_not_stop_the_ones_after_it(self):
        st = sca.State()
        broken = json.loads(event(ROOT_UBUNTU, "failed"))
        broken["data"]["sca"]["check"] = []
        odd = json.loads(event(ROOT_UBUNTU, "failed"))
        odd["agent"] = "web-01"
        self.assertTrue(st.feed([json.dumps(broken), json.dumps(odd), event(ROOT_UBUNTU, "failed", agent="ok")]))
        self.assertEqual([f["asset"] for f in sca.findings(st.data)["findings"]], ["ok"])

    def test_the_servers_are_on_the_map_too(self):
        # a server watched only by Wazuh (no Zabbix host, not scanned) would have a card but no map cell
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", agent="web-01")])
        self.assertEqual(sca.findings(st.data)["assets"], [{"name": "web-01", "group": "サーバ", "info": {}}])

    def card(self, title, policy):
        st = sca.State()
        st.feed([event(title, "failed", policy=policy)])
        [f] = sca.findings(st.data)["findings"]
        return f

    def test_the_ssh_cards_restart_the_service_each_os_has(self):
        # Ubuntu 24.04 has no sshd.service (only ssh.service): "reload sshd" failed there and the setting was not used
        for ubuntu_title, al_title, option in (
                (ROOT_UBUNTU, ROOT_AL2023, "PermitRootLogin"),
                ("Ensure sshd PermitEmptyPasswords is disabled.", "Ensure SSH PermitEmptyPasswords is disabled.",
                 "PermitEmptyPasswords")):
            for title, policy, service in ((ubuntu_title, UBUNTU, "ssh.service"), (ubuntu_title, DEBIAN, "ssh.service"),
                                           (al_title, AL2023, "sshd.service"), (al_title, RHEL9, "sshd.service")):
                with self.subTest(option=option, policy=policy):
                    steps = self.card(title, policy)["steps"]
                    cmds = [s["cmd"] for s in steps]
                    self.assertIn(f"sudo sshd -t && sudo systemctl restart {service}", cmds)
                    self.assertFalse([c for c in cmds if "sed " in c or "tee " in c], cmds)   # no command kiz made up
                    self.assertTrue(any(f"{option} no" in s["text"] and "1 行目" in s["text"] for s in steps))

    def test_the_ssh_cards_look_for_the_lines_that_still_allow_it(self):
        # a Match block's "yes" wins over line 1 for root, and Wazuh fails PermitEmptyPasswords while a "yes" is left
        for title in (ROOT_UBUNTU, "Ensure sshd PermitEmptyPasswords is disabled."):
            option = "PermitRootLogin" if title == ROOT_UBUNTU else "PermitEmptyPasswords"
            f = self.card(title, UBUNTU)
            self.assertIn(f"sudo grep -RinE '^[[:space:]]*{option}[[:space:]=]' /etc/ssh",
                          [s["cmd"] for s in f["steps"]])
            self.assertTrue(any("Match" in s["text"] and "no 以外" in s["text"] for s in f["steps"]))
            self.assertIn("sshd -T -C user=root", f["verify"])   # root's own value, Match blocks included

    def test_an_os_kiz_does_not_know_gets_no_command_that_changes_it(self):
        for policy in ("", "CIS SUSE Linux Enterprise 15 Benchmark v1.1.1."):
            for title in (ROOT_UBUNTU, "Ensure permissions on /etc/shadow are configured.",
                          "Ensure /etc/shadow password fields are not empty."):
                with self.subTest(policy=policy, title=title):
                    f = self.card(title, policy)
                    self.assertFalse([s["cmd"] for s in f["steps"] if re.search("systemctl|chmod|chown|passwd -l", s["cmd"])])
                    self.assertTrue(f["steps"][-1]["source"]["url"].startswith("https://"))

    def test_the_source_is_the_benchmark_that_failed(self):
        for policy, page in ((UBUNTU, "cis_ubuntu24-04"), (DEBIAN, "cis_debian12"), (AL2023, "cis_amazon_linux_2023"),
                             (RHEL9, "cis_rhel9_linux"), ("CIS Ubuntu Linux 20.04 LTS Benchmark v1.1.0.", "/ruleset/sca")):
            with self.subTest(policy=policy):
                urls = [s["source"]["url"] for s in self.card("Ensure permissions on /etc/shadow are configured.", policy)["steps"]
                        if s.get("source")]
                self.assertTrue([u for u in urls if page in u], urls)

    def test_a_card_whose_steps_are_the_same_everywhere_is_one(self):
        title = "Ensure /etc/shadow password fields are not empty."
        self.assertEqual(self.card(title, UBUNTU)["key"], self.card(title, RHEL9)["key"])
        # in one row, a server kiz has no steps for would be shown the others' "passwd -l"
        self.assertNotEqual(self.card(title, UBUNTU)["key"], self.card(title, "CIS SUSE Linux Enterprise 15 Benchmark v1.1.1.")["key"])

    def test_the_root_login_card_never_locks_the_admin_out(self):
        self.assertIn("root 以外", self.card(ROOT_UBUNTU, UBUNTU)["steps"][0]["text"])

    def test_the_linked_definitions_are_of_the_wazuh_kiz_runs(self):
        versions = (Path(__file__).resolve().parents[2] / "versions.env").read_text()
        running = re.search(r"^WAZUH_VERSION=(.+)$", versions, re.M)[1]
        for source in (sources.WAZUH, sources.benchmark("CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0.")):
            self.assertIn(f"/v{running}/", source[1])

    def test_shadow_gets_the_owner_and_mode_its_os_checks(self):
        title = "Ensure permissions on /etc/shadow are configured."
        # Wazuh's own remediation (chmod u-x,g-wx,o-rwx) leaves 600 as it is, which its Debian 12 check fails
        debian = "sudo chown root:shadow /etc/shadow && sudo chmod 640 /etc/shadow"
        redhat = "sudo chown root:root /etc/shadow && sudo chmod 0000 /etc/shadow"
        for policy, cmd in ((UBUNTU, debian), (DEBIAN, debian), (AL2023, redhat), (RHEL9, redhat)):
            with self.subTest(policy=policy):
                self.assertIn(cmd, [s["cmd"] for s in self.card(title, policy)["steps"]])

    def test_every_card_names_where_its_fix_comes_from(self):
        for title in (ROOT_UBUNTU, "Ensure sshd PermitEmptyPasswords is disabled.",
                      "Ensure permissions on /etc/shadow are configured.", "Ensure /etc/shadow password fields are not empty."):
            with self.subTest(title=title):
                sources = [s["source"] for s in self.card(title, UBUNTU)["steps"] if s.get("source")]
                self.assertTrue(sources)
                for x in sources:
                    self.assertTrue(x["url"].startswith("https://") or "kiz が作成" in x["name"], x)
                self.assertTrue([x for x in sources if x["url"]])

    def test_kiz_servers_agent_is_the_kiz_server_asset(self):
        # the same name the scan uses, so the card and the 台帳 point at one server
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", agent="kiz-server", agent_id="001")])
        self.assertEqual(sca.findings(st.data)["findings"][0]["asset"], "kiz server")

    def test_a_server_on_several_cards_and_cards_on_several_servers_get_stable_ids(self):
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", agent="a", agent_id="003"), event(ROOT_UBUNTU, "failed", agent="b", agent_id="004"),
                 event("Ensure /etc/shadow password fields are not empty.", "failed", agent="a", agent_id="003")])
        ids = [f["id"] for f in sca.findings(st.data)["findings"]]
        self.assertEqual(len(set(ids)), 3)
        self.assertEqual(ids, [f["id"] for f in sca.findings(st.data)["findings"]])


class FileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_the_state_survives_a_restart(self):
        path = self.root / "sca-state.json"
        st = sca.State.load(path)
        st.feed([event(ROOT_UBUNTU, "failed")])
        st.save(path)
        self.assertEqual(len(sca.findings(sca.State.load(path).data)["findings"]), 1)

    def test_the_first_start_reads_the_archived_days_in_order(self):
        # Wazuh wrote every check at the agent's first scan, possibly months ago, then only changes
        logs = self.root / "logs" / "alerts"
        day = logs / "2026" / "Oct"
        day.mkdir(parents=True)
        with gzip.open(day / "ossec-alerts-30.json.gz", "wt") as f:
            f.write(event(ROOT_UBUNTU, "failed", agent="a", agent_id="003", ts="2026-10-30T01:00:00.000+0000") + "\n")
            f.write(event(ROOT_UBUNTU, "failed", agent="b", agent_id="004", ts="2026-10-30T01:00:00.000+0000") + "\n")
        nov = logs / "2026" / "Nov"
        nov.mkdir()
        with gzip.open(nov / "ossec-alerts-02.json.gz", "wt") as f:
            f.write(event(ROOT_UBUNTU, "passed", agent="b", agent_id="004", ts="2026-11-02T01:00:00.000+0000") + "\n")
        (logs / "alerts.json").write_text(event("Ensure /etc/shadow password fields are not empty.", "failed",
                                                agent="c", agent_id="005", ts="2026-11-14T01:00:00.000+0000") + "\n")
        st = sca.State()
        st.backfill(logs)
        got = {(f["asset"], f["key"]) for f in sca.findings(st.data)["findings"]}
        self.assertEqual(got, {("a", "config|sca|ssh-root-login"), ("c", "config|sca|empty-passwords")})

    def test_a_restart_reads_the_days_not_yet_compressed(self):
        # stopped on the 14th, started on the 16th before the 15th was compressed: its checks were skipped and
        # no later start went back to it (2026-11-16 review)
        logs = self.root / "alerts"
        nov = logs / "2026" / "Nov"
        nov.mkdir(parents=True)
        (nov / "ossec-alerts-15.json").write_text(event(ROOT_UBUNTU, "failed", ts="2026-11-15T01:00:00.000+0000") + "\n")
        (logs / "alerts.json").write_text("")
        st = sca.State()
        st.backfill(logs, since=dt.datetime(2026, 11, 14, 12, tzinfo=dt.timezone.utc).timestamp())
        self.assertEqual(len(sca.findings(st.data)["findings"]), 1)

    def test_a_broken_archive_does_not_stop_the_rest(self):
        logs = self.root / "alerts"
        (logs / "2026" / "Nov").mkdir(parents=True)
        (logs / "2026" / "Nov" / "ossec-alerts-01.json.gz").write_bytes(b"not gzip")
        good = gzip.compress(b"x" * 200)
        (logs / "2026" / "Nov" / "ossec-alerts-02.json.gz").write_bytes(good[:10] + b"\xff" * 30 + good[40:])  # bad data
        (logs / "alerts.json").write_text(event(ROOT_UBUNTU, "failed") + "\n")
        st = sca.State()
        st.backfill(logs)
        self.assertEqual(len(sca.findings(st.data)["findings"]), 1)


class SyncTest(unittest.TestCase):
    """kiz-core turns the state into findings, stores them and notifies new High items (it holds the channels)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / "sca-state.json"
        self.found = self.root / "findings"
        self.sent = []
        publish._LIVE.clear()
        self.addCleanup(publish._LIVE.clear)

    def sync(self):
        return sca.sync(self.state, self.found, notify=self.sent.append)

    def write(self, *events):
        st = sca.State.load(self.state)
        st.feed(list(events))
        st.save(self.state)

    def test_new_high_items_are_stored_and_notified_once(self):
        self.write(event(ROOT_UBUNTU, "failed"))
        self.sync()
        saved = json.loads((self.found / "wazuh-sca.json").read_text())
        self.assertEqual(len(saved["findings"]), 1)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0].severity, "high")
        self.sync()                                                     # nothing new: no second message
        self.assertEqual(len(self.sent), 1)

    def test_nothing_yet_stores_nothing(self):
        self.sync()                                                     # no state file: the forwarder has not run
        self.assertFalse((self.found / "wazuh-sca.json").exists())
        self.assertEqual(self.sent, [])

    def test_a_fixed_item_is_removed_from_the_store(self):
        self.write(event(ROOT_UBUNTU, "failed", ts="2026-11-14T03:00:00.000+0000"))
        self.sync()
        self.write(event(ROOT_UBUNTU, "passed", ts="2026-11-14T15:00:00.000+0000"))
        self.sync()
        self.assertEqual(json.loads((self.found / "wazuh-sca.json").read_text())["findings"], [])

    def test_a_broken_state_file_keeps_the_cards_shown_before(self):
        self.write(event(ROOT_UBUNTU, "failed"))
        self.sync()
        self.state.write_text("{broken")
        self.sync()
        self.assertEqual(len(json.loads((self.found / "wazuh-sca.json").read_text())["findings"]), 1)

    def test_new_details_are_stored_even_when_the_same_items_fail(self):
        self.write(event(ROOT_UBUNTU, "failed", ts="2026-11-14T03:00:00.000+0000", policy="CIS old"))
        self.sync()
        self.write(event(ROOT_UBUNTU, "failed", ts="2026-11-14T15:00:00.000+0000", policy="CIS new"))
        self.sync()
        saved = json.loads((self.found / "wazuh-sca.json").read_text())
        self.assertTrue(any("CIS new" in e for e in saved["findings"][0]["evidence"]))
        self.assertEqual(len(self.sent), 1)                                   # still one message

    def channels(self, answers):
        """A notify stand-in: logs (title, only) and answers in turn; each answer is {channel: result}."""
        calls, it = [], iter(answers)

        def notify(event, only=None):
            calls.append((event.title, only))
            return next(it)
        return calls, notify

    def test_a_channel_that_failed_gets_the_alert_again_and_only_that_channel(self):
        self.write(event(ROOT_UBUNTU, "failed"))
        calls, notify = self.channels([{"teams": "error: 503", "slack": "ok"}, {"teams": "error: 503"}, {"teams": "ok"}])
        for _ in range(4):                                              # the 4th finds nothing left to send
            sca.sync(self.state, self.found, notify=notify)
        self.assertEqual([only for _, only in calls], [None, ["teams"], ["teams"]])
        self.assertTrue(all("OS の設定" in t for t, _ in calls))

    def test_an_item_fixed_before_the_retry_is_not_sent_again(self):
        self.write(event(ROOT_UBUNTU, "failed", ts="2026-11-14T03:00:00.000+0000"))
        calls, notify = self.channels([{"teams": "error: 503"}])
        sca.sync(self.state, self.found, notify=notify)
        self.write(event(ROOT_UBUNTU, "passed", ts="2026-11-14T15:00:00.000+0000"))
        sca.sync(self.state, self.found, notify=notify)
        sca.sync(self.state, self.found, notify=notify)
        self.assertEqual(len(calls), 1)

    def test_a_channel_no_longer_configured_is_not_retried(self):
        self.write(event(ROOT_UBUNTU, "failed"))
        calls, notify = self.channels([{"old": "error: 503"}, {}, {}])   # {}: not a channel any more
        for _ in range(3):
            sca.sync(self.state, self.found, notify=notify)
        self.assertEqual([only for _, only in calls], [None, ["old"]])

    def test_a_notify_that_broke_is_retried_on_every_channel_until_each_got_it(self):
        self.write(event(ROOT_UBUNTU, "failed"))
        answers = iter([OSError("bug"), {"teams": "error: 503", "slack": "ok"}, {"teams": "ok"}])
        calls = []

        def notify(event, only=None):
            calls.append(only)
            a = next(answers)
            if isinstance(a, Exception):
                raise a
            return a
        for _ in range(4):
            sca.sync(self.state, self.found, notify=notify)
        self.assertEqual(calls, [None, None, ["teams"]])

    def test_an_item_both_unsent_and_newly_raised_goes_once_to_each_channel(self):
        # unsent to teams as High, then Critical: one message with it to every channel, not a second to teams
        from unittest import mock
        self.write(event(ROOT_UBUNTU, "failed"))
        calls, notify = self.channels([{"teams": "error: 503", "slack": "ok"}, {"teams": "ok", "slack": "ok"}])
        sca.sync(self.state, self.found, notify=notify)
        real = sca.findings

        def worse(data, tz=None):
            r = real(data, tz)
            for f in r["findings"]:
                f["level"] = "critical"
            return r
        with mock.patch.object(sca, "findings", worse):
            sca.sync(self.state, self.found, notify=notify)
        self.assertEqual([only for _, only in calls], [None, None])

    def test_a_retry_that_fails_on_a_channel_keeps_what_that_channel_still_owes(self):
        # A failed everywhere (its notify raised), B on teams only. A's retry now fails on teams, then B's
        # retry reaches teams: teams still owes A (2026-11-16 review: B's success dropped A from the list)
        self.write(event(ROOT_UBUNTU, "failed"), event(ROOT_UBUNTU, "failed", agent="web-02", agent_id="004"))
        sca.sync(self.state, self.found, notify=lambda e, only=None: {"teams": "ok"})
        a, b = sorted(f["id"] for f in json.loads((self.found / "wazuh-sca.json").read_text())["findings"])
        unsent = self.state.with_name("sca-unsent.json")
        unsent.write_text(json.dumps({"": [a], "teams": [b]}))
        calls, notify = self.channels([{"teams": "error: 503", "slack": "ok"}, {"teams": "ok"}])
        sca.sync(self.state, self.found, notify=notify)
        self.assertEqual([only for _, only in calls], [None, ["teams"]])
        self.assertEqual(json.loads(unsent.read_text()), {"teams": [a]})

    def test_a_new_alert_is_sent_after_kiz_core_stopped_before_sending_it(self):
        # the findings are saved first: stopped before the alert went out, the next sync saw nothing new and the
        # retry list did not have it, so it was never sent (2026-11-16 review)
        from unittest import mock
        self.write(event(ROOT_UBUNTU, "failed"))
        with mock.patch.object(publish, "_notify", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            sca.sync(self.state, self.found, notify=self.sent.append)   # stopped while sending
        calls, notify = self.channels([{"teams": "ok"}])
        sca.sync(self.state, self.found, notify=notify)
        self.assertEqual([only for _, only in calls], [None])            # to every channel, once
        self.assertFalse(self.state.with_name("sca-unsent.json").exists())

    def disk_full_after_sending(self):
        """One sync in which the retry list before sending is written and none after (the disk fills up in
        between); [the lists it tried to write]."""
        from unittest import mock
        real, saves = publish._save_unsent, []

        def save(path, unsent, staged=None):
            saves.append(publish._join(unsent, (staged or {}).get("owed", {})))   # staged: owed once saved
            if len(saves) >= 2:
                raise OSError("disk full")
            real(path, unsent, staged)
        with mock.patch.object(publish, "_save_unsent", save), self.assertLogs(publish.log, "WARNING"):
            sca.sync(self.state, self.found, notify=self.notify)
        return saves

    def test_a_channel_that_failed_while_the_disk_was_full_gets_it_and_only_it(self):
        # the list after sending could not be written: teams still owes it, slack got it (2026-11-16 review)
        self.write(event(ROOT_UBUNTU, "failed"))
        calls, self.notify = self.channels([{"teams": "error: 503", "slack": "ok"}, {"teams": "ok"}])
        saves = self.disk_full_after_sending()
        # put down first as one alert owed to every channel of its route ("*<n>": its channels cannot be told here)
        self.assertEqual([k[0] for k in saves[0]], ["*"])
        sca.sync(self.state, self.found, notify=self.notify)
        sca.sync(self.state, self.found, notify=self.notify)   # got it: not sent again
        self.assertEqual([only for _, only in calls], [None, ["teams"]])

    def test_a_restart_while_the_disk_was_full_still_sends_what_teams_missed(self):
        # what was written before sending stays: after a restart it goes to every channel again, not to none
        self.write(event(ROOT_UBUNTU, "failed"))
        calls, self.notify = self.channels([{"teams": "error: 503", "slack": "ok"}, {"teams": "ok", "slack": "ok"}])
        self.disk_full_after_sending()
        publish._LIVE.clear()                                   # kiz-core restarted
        sca.sync(self.state, self.found, notify=self.notify)
        self.assertEqual([only for _, only in calls], [None, None])
        self.assertFalse(self.state.with_name("sca-unsent.json").exists())

    def test_a_disk_full_for_several_syncs_keeps_owing_until_teams_gets_it(self):
        self.write(event(ROOT_UBUNTU, "failed"))
        calls, self.notify = self.channels([{"teams": "error: 503", "slack": "ok"}, {"teams": "error: 503"},
                                            {"teams": "ok"}])
        from unittest import mock
        with mock.patch.object(publish, "_save_unsent", side_effect=OSError("disk full")), self.assertLogs(publish.log, "WARNING"):
            sca.sync(self.state, self.found, notify=self.notify)
            sca.sync(self.state, self.found, notify=self.notify)
        sca.sync(self.state, self.found, notify=self.notify)   # the disk has room again
        sca.sync(self.state, self.found, notify=self.notify)
        self.assertEqual([only for _, only in calls], [None, ["teams"], ["teams"]])
        self.assertEqual(publish._LIVE, {})

    def test_the_findings_are_stored_even_when_the_retry_list_cannot_be_written(self):
        from unittest import mock
        self.write(event(ROOT_UBUNTU, "failed"))
        calls, notify = self.channels([{"teams": "error: 503"}, {"teams": "error: 503"}, {"teams": "error: 503"}])
        with mock.patch.object(publish, "_save_unsent", side_effect=OSError("disk full")), self.assertLogs(publish.log, "WARNING"):
            sca.sync(self.state, self.found, notify=notify)
            sca.sync(self.state, self.found, notify=notify)
        self.assertTrue((self.found / "wazuh-sca.json").exists())
        # not to everyone again and again: kiz-core keeps what teams owes while it cannot be written
        self.assertEqual([only for _, only in calls], [None, ["teams"]])

    def test_a_failing_notification_does_not_lose_the_findings(self):
        self.write(event(ROOT_UBUNTU, "failed"))

        def broken(_):
            raise OSError("Teams unreachable")
        sca.sync(self.state, self.found, notify=broken)
        self.assertTrue((self.found / "wazuh-sca.json").exists())


class ForwarderTest(unittest.TestCase):
    def test_configuration_checks_still_do_not_go_to_zabbix_as_intrusions(self):
        from kiz_core import wazuh
        self.assertEqual(wazuh.items_for([event(ROOT_UBUNTU, "failed")], min_level=0), [])


if __name__ == "__main__":
    unittest.main()


class WiringTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_the_forwarder_backfills_at_its_first_start_and_then_keeps_the_state(self):
        from kiz_core import wazuh
        logs = self.root / "alerts"
        logs.mkdir()
        (logs / "alerts.json").write_text(event(ROOT_UBUNTU, "failed") + "\n")
        state = self.root / "sca-state.json"
        st = wazuh.sca_state(logs, state)
        self.assertTrue(state.exists())                                  # saved right away
        self.assertIn("003", st.data["agents"])
        (logs / "alerts.json").write_text("")                             # rotated
        self.assertIn("003", wazuh.sca_state(logs, state).data["agents"])

    def test_a_restart_catches_up_on_the_days_it_missed(self):
        # changes written while the forwarder was stopped may already sit in an archived day
        from kiz_core import wazuh
        logs = self.root / "alerts"
        (logs / "2026" / "Nov").mkdir(parents=True)
        (logs / "alerts.json").write_text("")
        state = self.root / "sca-state.json"
        st = wazuh.sca_state(logs, state)
        st.data["read_until"] = sca._clock("2026-11-13T00:00:00.000+0000")
        st.save(state)
        with gzip.open(logs / "2026" / "Nov" / "ossec-alerts-13.json.gz", "wt") as f:
            f.write(event(ROOT_UBUNTU, "failed", ts="2026-11-13T05:00:00.000+0000") + "\n")
        with gzip.open(logs / "2026" / "Nov" / "ossec-alerts-01.json.gz", "wt") as f:   # read before: not again
            f.write(event("Ensure /etc/shadow password fields are not empty.", "failed", agent="x", agent_id="009",
                          ts="2026-11-01T05:00:00.000+0000") + "\n")
        st = wazuh.sca_state(logs, state)
        self.assertEqual([f["asset"] for f in sca.findings(st.data)["findings"]], ["web-01"])

    def test_a_day_it_could_not_read_is_read_again_at_the_next_start(self):
        # reading on (read_until moves to now) must not leave an unread archived day behind for good
        from unittest import mock

        from kiz_core import wazuh
        logs = self.root / "alerts"
        (logs / "2026" / "Nov").mkdir(parents=True)
        day = logs / "2026" / "Nov" / "ossec-alerts-05.json.gz"
        day.write_bytes(b"not gzip yet")                                  # e.g. still being compressed
        (logs / "alerts.json").write_text("")
        state = self.root / "sca-state.json"
        tail = wazuh.Tail(logs / "alerts.json", self.root / "pos.json")
        checks = wazuh.sca_state(logs, state)
        with (logs / "alerts.json").open("a") as f:
            f.write('{"rule": {"level": 5, "groups": ["sshd"]}}\n')
        with mock.patch.object(wazuh.time, "time", return_value=sca._clock("2026-11-20T00:00:00.000+0000")):
            wazuh.read_batch(tail, checks, state)
        with gzip.open(day, "wt") as f:
            f.write(event(ROOT_UBUNTU, "failed", ts="2026-11-05T05:00:00.000+0000") + "\n")
        st = wazuh.sca_state(logs, state)
        self.assertEqual([f["asset"] for f in sca.findings(st.data)["findings"]], ["web-01"])
        self.assertNotIn("retry_from", st.data)                           # read now: not again next time

    def test_what_was_read_is_remembered_even_without_configuration_checks(self):
        # they are written only when a result changes: a restart must not reread months of archives
        from unittest import mock

        from kiz_core import wazuh
        logs = self.root / "alerts"
        logs.mkdir()
        (logs / "alerts.json").write_text("")
        state = self.root / "sca-state.json"
        tail = wazuh.Tail(logs / "alerts.json", self.root / "pos.json")
        checks = wazuh.sca_state(logs, state)
        with (logs / "alerts.json").open("a") as f:
            f.write('{"rule": {"level": 5, "groups": ["sshd"]}}\n')
        with mock.patch.object(wazuh.time, "time", return_value=1794600000.0):
            wazuh.read_batch(tail, checks, state)
        self.assertEqual(sca.State.load(state).data["read_until"], 1794600000.0)

    def test_a_broken_state_file_is_rebuilt_from_the_archives(self):
        from kiz_core import wazuh
        logs = self.root / "alerts"
        logs.mkdir()
        (logs / "alerts.json").write_text(event(ROOT_UBUNTU, "failed") + "\n")
        state = self.root / "sca-state.json"
        state.write_text("{broken")
        self.assertEqual(len(sca.findings(wazuh.sca_state(logs, state).data)["findings"]), 1)

    def test_the_read_position_moves_only_after_the_state_is_saved(self):
        # a crash between reading and saving would otherwise skip those lines for good
        from unittest import mock

        from kiz_core import wazuh
        logs = self.root / "alerts"
        logs.mkdir()
        (logs / "alerts.json").write_text("")
        state = self.root / "sca-state.json"
        tail = wazuh.Tail(logs / "alerts.json", self.root / "pos.json")
        checks = wazuh.sca_state(logs, state)
        with (logs / "alerts.json").open("a") as f:
            f.write(event(ROOT_UBUNTU, "failed") + "\n")
        with mock.patch.object(sca.State, "save", side_effect=OSError(28, "No space left on device")):
            lines, _, error = wazuh.read_batch(tail, checks, state)    # forwarding goes on (a full disk)
        self.assertEqual(len(lines), 1)
        self.assertIn("No space left on device", error)
        again = wazuh.Tail(logs / "alerts.json", self.root / "pos.json")
        self.assertEqual(len(again.read()), 1)                            # the line is read again

    def test_kiz_core_syncs_on_every_watchdog_round_and_sends_through_its_channels(self):
        from unittest import mock

        from kiz_core import serve
        cfg = mock.Mock(timezone="Asia/Tokyo", channels={"teams": object()})
        with mock.patch.object(serve.sca, "sync") as sync, mock.patch.object(serve.router, "dispatch") as dispatch:
            serve.sync_sca(cfg)
            notify = sync.call_args.kwargs["notify"]
            notify("event")
            notify("again", ["teams", "gone"])                          # a retry: only channels still configured
        self.assertEqual(dispatch.call_args_list, [mock.call(cfg, "event", None), mock.call(cfg, "again", ["teams"])])

    def test_a_broken_sync_does_not_stop_the_watchdog(self):
        from unittest import mock

        from kiz_core import serve
        with mock.patch.object(serve.sca, "sync", side_effect=OSError("disk full")) as sync:
            serve.sync_sca(mock.Mock(timezone="Asia/Tokyo"))             # logged, not raised
        sync.assert_called_once()


class TimeTest(unittest.TestCase):
    def test_times_are_in_the_configured_time_zone(self):
        # the container's clock is UTC; the dashboard shows the time as written
        from zoneinfo import ZoneInfo
        st = sca.State()
        st.feed([event(ROOT_UBUNTU, "failed", ts="2026-11-14T05:26:00.000+0000")])
        r = sca.findings(st.data, tz=ZoneInfo("Asia/Tokyo"))
        self.assertTrue(r["collected"].startswith("2026-11-14T14:26"), r["collected"])   # when Wazuh last checked
        self.assertIn("検査：2026-11-14 14:26", r["findings"][0]["evidence"])

    def test_sync_passes_the_time_zone_on(self):
        from unittest import mock

        from kiz_core import serve
        cfg = mock.Mock(timezone="Asia/Tokyo")
        with mock.patch.object(serve.sca, "sync") as sync:
            serve.sync_sca(cfg)
        self.assertEqual(str(sync.call_args.kwargs["tz"]), "Asia/Tokyo")

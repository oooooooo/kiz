import json
import datetime as dt
import gzip
import os
import re
import signal
import socket
import socketserver
import struct
import tempfile
import threading
import time
import unittest

AS_ROOT = os.geteuid() == 0   # root writes through 0o500: the tests that need a refused write cannot run
from pathlib import Path

from kiz_core import wazuh


def alert(level, desc="sshd: brute force", agent="web-01", rule="5712", srcip=None, ts="2026-11-06T01:21:16.288+0000",
          groups=("syslog", "sshd")):
    a = {"timestamp": ts, "rule": {"level": level, "description": desc, "id": rule, "groups": list(groups)},
         "agent": {"id": "001", "name": agent}, "id": "1793928076.0"}
    if srcip:
        a["data"] = {"srcip": srcip}
    return json.dumps(a)


class ParseTest(unittest.TestCase):
    def test_an_alert_with_fields_of_other_shapes_is_still_told(self):
        """Fields of a shape Wazuh does not write (found by ./dev fuzz, 2026-12-18: a dict in groups raised
        TypeError) lose only that field: the alert itself, a level 10 one here, still reaches Zabbix."""
        base = json.loads(alert(10, srcip="203.0.113.5"))
        shapes = [("rule", "groups", [{"rule": 1}, ["x"], "syslog"]), ("rule", "groups", "sshd"),
                  ("rule", "groups", {"a": 1}), ("rule", "description", ["x"]), ("rule", "id", {"x": 1}),
                  ("", "agent", "web-01"), ("", "agent", ["x"]), ("agent", "name", {"x": 1}),
                  ("", "data", "x"), ("", "data", [1]), ("data", "srcip", {"x": 1}),
                  ("", "syscheck", "x"), ("syscheck", "path", ["/etc/passwd"]), ("", "timestamp", 5)]
        for where, key, value in shapes:
            with self.subTest(where=where, key=key, value=value):
                a = json.loads(json.dumps(base))
                (a.setdefault(where, {}) if where else a)[key] = value
                got = wazuh.parse(json.dumps(a))
                self.assertIsNotNone(got)
                self.assertEqual(got["level"], 10)
                self.assertTrue(got["text"].startswith("L10 "), got["text"])
                self.assertIsInstance(got["clock"], int)
                self.assertEqual(len(wazuh.items_for([json.dumps(a)])), 2)

    def test_a_level_that_is_no_whole_number_is_no_alert_and_no_error(self):
        """Infinity or 1e400 (JSON numbers Python reads as float inf): int() raised OverflowError, which would stop
        wazuh-forward (the review of 2026-12-18)."""
        for level in ("Infinity", "-Infinity", "NaN", "1e400", "true", "[10]"):
            with self.subTest(level=level):
                line = '{"rule": {"level": %s, "id": "1"}, "agent": {"name": "a"}}' % level
                self.assertIsNone(wazuh.parse(line))
                self.assertEqual(wazuh.items_for([line, alert(10)])[0]["value"], "10")   # the next one is told
        self.assertEqual(wazuh.parse('{"rule": {"level": "12"}}')["level"], 12)       # a string of digits stays
        self.assertEqual(wazuh.parse('{"rule": {"level": 10.0}}')["level"], 10)

    def test_groups_of_other_shapes_still_stop_the_alerts_that_are_no_intrusion(self):
        groups = next(iter(wazuh.NOT_INTRUSION))
        self.assertIsNone(wazuh.parse(alert(10, groups=(groups, "x"))))
        a = json.loads(alert(10, groups=(groups,)))
        a["rule"]["groups"] = [groups, {"x": 1}]
        self.assertIsNone(wazuh.parse(json.dumps(a)))

    def test_summary_line_and_level(self):
        a = wazuh.parse(alert(10, srcip="203.0.113.5"))
        self.assertEqual(a["level"], 10)
        self.assertEqual(a["text"], "L10 web-01 rule 5712: sshd: brute force (from 203.0.113.5)")
        self.assertEqual(a["clock"], 1793928076)

    def test_a_changed_file_is_named(self):
        # "Integrity checksum changed." alone does not say what to look at (.env? a script?)
        a = json.loads(alert(7, desc="Integrity checksum changed.", agent="kiz-server", rule="550", groups=("ossec", "syscheck")))
        a["syscheck"] = {"path": "/opt/kiz/.env", "event": "modified", "mode": "realtime"}
        self.assertEqual(wazuh.parse(json.dumps(a))["text"],
                         "L7 kiz-server rule 550: Integrity checksum changed. /opt/kiz/.env")

    def test_configuration_checks_are_not_intrusions(self):
        # SCA (CIS benchmark) results come as level-7 alerts; a failed check is not a sign of intrusion.
        sca = alert(7, "CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0.: Ensure ufw default deny", rule="19007", groups=["sca"])
        score = alert(7, "CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0.: Score less than 50% (40)", rule="19004", groups=["sca"])
        self.assertIsNone(wazuh.parse(sca))
        self.assertIsNone(wazuh.parse(score))
        self.assertEqual(wazuh.items_for([sca, score, alert(10)], min_level=7)[0]["value"], "10")

    def test_a_full_disk_is_not_an_intrusion(self):
        # The agent's df check: disks are watched one by one elsewhere (and read-only ones left out);
        # on WSL2 the read-only kernel disks are always 100% and raised this every few hours.
        full = alert(7, "Partition usage reached 100% (disk space monitor).", agent="kiz-server", rule="531",
                     groups=["ossec", "low_diskspace"])
        self.assertIsNone(wazuh.parse(full))

    def test_a_full_disk_on_a_target_still_counts(self):
        # A target added with only the Wazuh agent has no other disk watch: dropping it loses the problem.
        full = alert(7, "Partition usage reached 100% (disk space monitor).", agent="app01", rule="531",
                     groups=["ossec", "low_diskspace"])
        self.assertIsNotNone(wazuh.parse(full))

    def test_broken_line_is_skipped(self):
        self.assertIsNone(wazuh.parse("{not json"))
        self.assertIsNone(wazuh.parse(json.dumps({"rule": {}})))


class TailTest(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.log, self.state = self.d / "alerts.json", self.d / "offset.json"

    def test_starts_at_the_end_then_reads_only_new_complete_lines(self):
        self.log.write_text(alert(3) + "\n")
        t = wazuh.Tail(self.log, self.state)
        self.assertEqual(t.read(), [])                      # history is not replayed on first start
        with self.log.open("a") as f:
            f.write(alert(10) + "\n" + alert(12)[:20])     # second line still being written
        self.assertEqual([wazuh.parse(x)["level"] for x in t.read()], [10])
        with self.log.open("a") as f:
            f.write(alert(12)[20:] + "\n")
        self.assertEqual([wazuh.parse(x)["level"] for x in t.read()], [12])

    def test_position_survives_a_restart(self):
        self.log.write_text("")
        wazuh.Tail(self.log, self.state).read()
        with self.log.open("a") as f:
            f.write(alert(10) + "\n")
        self.assertEqual(len(wazuh.Tail(self.log, self.state).read()), 1)
        self.assertEqual(wazuh.Tail(self.log, self.state).read(), [])

    def test_rotated_file_is_read_from_the_start(self):
        self.log.write_text(alert(3) + "\n" + alert(3) + "\n")
        t = wazuh.Tail(self.log, self.state)
        t.read()
        self.log.unlink()
        self.log.write_text(alert(11) + "\n")               # new file (Wazuh rotates daily)
        self.assertEqual([wazuh.parse(x)["level"] for x in t.read()], [11])


class RotationTest(unittest.TestCase):
    """Wazuh's alerts.json is a hard link to the day's file (alerts/2026/Nov/ossec-alerts-14.json); at
    midnight the link moves to the new day's file, and the old one is compressed later."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.log, self.state = self.d / "alerts.json", self.d / "offset.json"
        (self.d / "2026" / "Nov").mkdir(parents=True)
        self.day(14).write_text(alert(3) + "\n")
        os.link(self.day(14), self.log)

    def day(self, n):
        return self.d / "2026" / "Nov" / f"ossec-alerts-{n}.json"

    def late_line_then_midnight(self):
        with self.day(14).open("a") as f:                 # written after the last read, before midnight
            f.write(alert(10) + "\n")
        self.log.unlink()
        self.day(15).write_text(alert(11) + "\n")
        os.link(self.day(15), self.log)

    def levels(self, lines):
        return [wazuh.parse(x)["level"] for x in lines]

    def test_the_lines_written_just_before_midnight_are_read(self):
        t = wazuh.Tail(self.log, self.state)
        self.assertEqual(t.read(), [])
        self.late_line_then_midnight()
        self.assertEqual(self.levels(t.read()), [10, 11])

    def test_a_restart_across_midnight_reads_the_old_day_to_its_end(self):
        wazuh.Tail(self.log, self.state).read()             # the forwarder stops here
        self.late_line_then_midnight()
        self.assertEqual(self.levels(wazuh.Tail(self.log, self.state).read()), [10, 11])

    def test_an_old_day_already_compressed_is_named_in_the_log(self):
        wazuh.Tail(self.log, self.state).read()
        self.late_line_then_midnight()
        self.day(14).unlink()                               # gzip took it
        with self.assertLogs(wazuh.log, "WARNING") as logs:
            self.assertEqual(self.levels(wazuh.Tail(self.log, self.state).read()), [11])
        self.assertIn("not read", "\n".join(logs.output))

    def midnight(self, n, level):
        """alerts.json moves on to day n, which gets one line at this level."""
        self.log.unlink()
        self.day(n).write_text(alert(level) + "\n")
        os.link(self.day(n), self.log)

    def compress(self, n):
        with self.day(n).open("rb") as src, gzip.open(self.d / "2026" / "Nov" / f"ossec-alerts-{n}.json.gz", "wb") as dst:
            dst.write(src.read())
        self.day(n).unlink()

    def test_a_restart_after_two_midnights_reads_the_day_in_between(self):
        # stopped on the 14th, started on the 16th: the 15th was never alerts.json while it ran (2026-11-16 review)
        wazuh.Tail(self.log, self.state).read()
        self.late_line_then_midnight()                      # 14th: 10, 15th: 11
        self.midnight(16, 12)
        self.assertEqual(self.levels(wazuh.Tail(self.log, self.state).read()), [10, 11, 12])

    def test_days_compressed_while_it_was_stopped_are_read_from_the_archive(self):
        wazuh.Tail(self.log, self.state).read()
        self.late_line_then_midnight()
        self.midnight(16, 12)
        self.compress(14)                                   # read from where it stopped, inside the archive
        self.compress(15)
        self.assertEqual(self.levels(wazuh.Tail(self.log, self.state).read()), [10, 11, 12])

    def test_a_position_saved_before_the_day_was_kept_still_reads_the_days_since(self):
        # a state file from before this version has no "day": the day it was saved on is the file's own date
        wazuh.Tail(self.log, self.state).read()
        saved = json.loads(self.state.read_text())
        self.state.write_text(json.dumps({"inode": saved["inode"], "offset": saved["offset"]}))
        stamp = dt.datetime(2026, 11, 14, 12).timestamp()
        os.utime(self.state, (stamp, stamp))
        self.late_line_then_midnight()
        self.midnight(16, 12)
        self.compress(14)
        self.assertEqual(self.levels(wazuh.Tail(self.log, self.state).read()), [10, 11, 12])

    def test_a_midnight_while_it_reads_loses_and_repeats_nothing(self):
        # alerts.json looked at on the 15th, opened after the next midnight: the 16th's bytes were counted as a
        # position in the 15th (2026-11-16 review)
        from unittest import mock
        t = wazuh.Tail(self.log, self.state)
        t.read()
        self.late_line_then_midnight()                      # 14th: 10, 15th: 11
        real, moved = Path.open, []

        def open_after_midnight(path, *a, **k):            # the 16th starts just as alerts.json is opened
            if path == self.log and not moved:
                moved.append(1)
                self.midnight(16, 12)
            return real(path, *a, **k)
        with mock.patch.object(Path, "open", open_after_midnight):
            first = t.read()
        self.assertTrue(moved)
        self.assertEqual(sorted(self.levels(first + t.read())), [10, 11, 12])

    def test_a_day_that_cannot_be_read_is_named_and_the_rest_are_read(self):
        wazuh.Tail(self.log, self.state).read()
        self.late_line_then_midnight()
        self.midnight(16, 12)
        self.day(15).unlink()                               # gone (removed by hand)
        with self.assertLogs(wazuh.log, "WARNING") as logs:
            self.assertEqual(self.levels(wazuh.Tail(self.log, self.state).read()), [10, 12])
        self.assertIn("ossec-alerts-15", "\n".join(logs.output))


class Receiver(socketserver.BaseRequestHandler):
    got: list = []

    def handle(self):
        head = self.request.recv(13)
        size = struct.unpack("<Q", head[5:13])[0]
        body = b""
        while len(body) < size:
            body += self.request.recv(size - len(body))
        Receiver.got.append(json.loads(body))
        n = len(Receiver.got[-1]["data"])
        reply = json.dumps({"response": "success", "info": f"processed: {n}; failed: 0; total: {n}"}).encode()
        self.request.sendall(b"ZBXD\x01" + struct.pack("<Q", len(reply)) + reply)


class SenderTest(unittest.TestCase):
    def test_sends_zabbix_sender_protocol(self):
        Receiver.got = []
        srv = socketserver.TCPServer(("127.0.0.1", 0), Receiver)
        threading.Thread(target=srv.handle_request, daemon=True).start()
        port = srv.server_address[1]
        res = wazuh.send("127.0.0.1", port, [{"host": "h", "key": "k", "value": "1", "clock": 5}], timeout=10)
        srv.server_close()
        self.assertEqual(res, {"processed": 1, "failed": 0})
        self.assertEqual(Receiver.got[0]["request"], "sender data")
        self.assertEqual(Receiver.got[0]["data"][0], {"host": "h", "key": "k", "value": "1", "clock": 5})

    def test_unreachable_server_raises(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(OSError):
            wazuh.send("127.0.0.1", port, [{"host": "h", "key": "k", "value": "1"}], timeout=1)


class ItemsTest(unittest.TestCase):
    def test_only_alerts_at_or_above_the_level_become_two_items(self):
        lines = [alert(3), alert(7, desc="x"), "garbage"]
        items = wazuh.items_for(lines, min_level=7)
        self.assertEqual([i["key"] for i in items], ["wazuh.alert.level", "wazuh.alert"])
        self.assertEqual(items[0]["value"], "7")
        self.assertEqual(items[0]["host"], wazuh.HOST)
        self.assertTrue(items[1]["value"].startswith("L7 web-01"))


def guess(rule="5712", level=10, program="sshd", scenario=None, src="203.0.113.5", agent="web-01",
          ts="2026-11-06T01:21:16.288+0000"):
    """An alerts.json line as Wazuh writes it for a password tried again and again (shapes seen on kiz server, 2027-01-02)."""
    a = json.loads(alert(level, desc="guessing", agent=agent, rule=rule, srcip=src, ts=ts,
                         groups=("kiz_crowdsec",) if scenario else ("syslog", "authentication_failures")))
    if program:
        a["predecoder"] = {"program_name": program}
    if scenario:
        a["data"]["scenario"] = scenario
    return json.dumps(a)


class SshGuessingTest(unittest.TestCase):
    """Alerts of SSH passwords being guessed come all day on a server open to the internet: they go to items of their
    own, so their card does not stand in for every other intrusion alert of the level (kiz server, 2026-12-28 to
    2027-01-01: one card open for four days, one message)."""

    def keys(self, line):
        return [i["key"] for i in wazuh.items_for([line], min_level=7)]

    GUESS = ["wazuh.guess.level", "wazuh.guess"]
    OTHER = ["wazuh.alert.level", "wazuh.alert"]

    def test_ssh_guessing_goes_to_its_own_items_with_the_same_text(self):
        lines = {f"rule {r}": guess(r) for r in ("5703", "5705", "5712", "5719", "5720", "5763", "5551", "2502", "40111")}
        lines |= {f"rule {r}, no program named": guess(r, program=None) for r in ("5712", "5719", "5720", "5763")}
        lines |= {f"rule {r}, sshd of OpenSSH 9.8": guess(r, program="sshd-session") for r in ("5551", "2502", "40111")}
        lines["a rule's number as a number"] = guess(5712)
        lines |= {s: guess("100520", program=None, scenario=f"crowdsecurity/{s}")
                  for s in ("ssh-bf", "ssh-bf_user-enum", "ssh-slow-bf", "ssh-slow-bf_user-enum")}
        for name, line in lines.items():
            with self.subTest(name):
                self.assertEqual(self.keys(line), self.GUESS)
                level, text = wazuh.items_for([line])
                self.assertEqual(level["value"], "10")
                self.assertRegex(text["value"], r"^L10 web-01 rule \d+: guessing \(from 203\.0\.113\.5\)$")

    def test_only_the_high_levels_are_set_apart(self):
        for scenario, rule in ((None, "5712"), ("crowdsecurity/ssh-bf", "100520")):
            for level, want in ((9, self.OTHER), (10, self.GUESS), (11, self.GUESS), (12, self.OTHER)):
                with self.subTest(rule=rule, level=level):
                    self.assertEqual(self.keys(guess(rule, level=level, scenario=scenario)), want)

    def test_every_ssh_scenario_of_crowdsec_kiz_installs_is_set_apart(self):
        rules = (Path(__file__).resolve().parents[2] / "compose" / "wazuh-manager" / "kiz_rules.xml").read_text()
        scenarios = set(re.findall(r"crowdsecurity/ssh[\w-]*", rules))
        self.assertGreaterEqual(len(scenarios), 4)
        for s in scenarios:
            with self.subTest(s):
                self.assertEqual(self.keys(guess("100520", program=None, scenario=s)), self.GUESS)

    def test_what_is_not_ssh_guessing_stays_with_the_other_alerts(self):
        odd = json.loads(guess("5551"))
        odd["predecoder"] = ["sshd"]
        lines = {
            "sudo's password guessed on the server": guess("5551", program="sudo"),
            "su's password guessed on the server": guess("2502", program="su"),
            "no program named": guess("5551", program=None),
            "a program that only starts like sshd": guess("2502", program="sshd-other"),
            "another service's failures counted together": guess("40111", program="sudo"),
            "another CrowdSec scenario of SSH": guess("100520", program=None, scenario="crowdsecurity/ssh-cve"),
            "a program of another shape": json.dumps(odd),
            "guessed, then a login that worked": guess("40112", level=12),
            "a guessing rule raised to critical": guess("5712", level=12),
            "one connection's too many tries": guess("5758", level=8),
            "CrowdSec: a web server probed": guess("100520", program=None, scenario="crowdsecurity/http-probing"),
            "another rule's scenario field": guess("100510", program=None, scenario="crowdsecurity/ssh-bf"),
            "Falco: a file in /etc written": guess("100510", program=None),
        }
        for name, line in lines.items():
            with self.subTest(name):
                self.assertEqual(self.keys(line), self.OTHER)


def kiz_line(data, agent_id="005", agent="kiz-server", alert_id="1793928076.1", rule="100500", level=3,
             groups=("kiz_agent",), ts="2026-11-16T01:00:00.000+0000"):
    """An alerts.json line of kiz's rules: what the kiz agent printed is under data (Wazuh's JSON decoder)."""
    return json.dumps({"timestamp": ts, "id": alert_id, "location": "command_kiz-agent",
                       "rule": {"level": level, "description": "kiz agent", "id": rule, "groups": list(groups)},
                       "agent": {"id": agent_id, "name": agent}, "data": data})


def started(spool):
    """A spool past its first round, which sends the day's "OK" values (KizProblemsClearTest): the tests that use it
    are about lines."""
    spool.feed([])
    return spool


DONE = {"kiz": "agent", "v": "1", "type": "done", "run": "0123456789abcdef"}
NOW = dt.datetime(2026, 11, 16, 1, 0, 30, tzinfo=dt.timezone.utc).timestamp()


class SpoolTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.spool = started(wazuh.Spool(self.root, now=lambda: NOW))

    def stored(self, agent_id="005", day="2026-11-16"):
        f = self.root / agent_id / f"{day}.jsonl"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def test_a_kiz_agent_line_is_kept_under_the_agent_wazuh_knows_and_kiz_servers_day(self):
        items = self.spool.feed([kiz_line(DONE)])
        self.assertEqual(items, [])
        self.assertEqual(self.stored(), [{"alert": "1793928076.1", "at": NOW, "name": "kiz-server", "data": DONE}])

    def test_the_lines_own_agent_fields_do_not_choose_where_it_is_kept(self):
        self.spool.feed([kiz_line({**DONE, "agent": {"id": "004", "name": "batch"}, "id": "004"})])
        self.assertEqual(len(self.stored("005")), 1)
        self.assertFalse((self.root / "004").exists())

    def test_kiz_agent_lines_never_go_to_zabbix(self):
        self.assertEqual(wazuh.items_for([kiz_line(DONE, level=12)], min_level=3), [])

    def test_a_forged_line_goes_to_zabbix_as_an_alert_and_is_not_kept(self):
        forged = kiz_line(DONE, rule="100501", level=10, groups=("kiz_forged",))
        self.assertEqual(self.spool.feed([forged]), [])
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(wazuh.items_for([forged], min_level=7)[0]["value"], "10")

    def test_an_agent_id_or_name_kiz_cannot_use_as_a_folder_is_not_kept(self):
        self.spool.feed([kiz_line(DONE, agent_id="../x"), kiz_line(DONE, agent_id="005", agent="a b"),
                         kiz_line(DONE, agent_id="")])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_lines_over_the_days_limit_are_not_kept_and_say_so_once_as_critical_but_done_is_kept(self):
        lines = [kiz_line({"kiz": "agent", "type": "x", "n": str(i)}, alert_id=f"1.{i}")
                 for i in range(wazuh.SPOOL_DAY_LINES + 3)]
        items = self.spool.feed(lines)
        items += self.spool.feed([kiz_line({"kiz": "agent", "type": "x"}, alert_id="2.0"), kiz_line(DONE, alert_id="3.0")])
        kept = self.stored()
        self.assertEqual(len(kept), wazuh.SPOOL_DAY_LINES + 1)
        self.assertEqual(kept[-1]["data"], DONE)                      # the done line has a limit of its own
        [text] = [i["value"] for i in items if i["key"] == "kiz.agent.limit"]
        self.assertIn("kiz-server", text)
        self.assertIn(str(wazuh.SPOOL_DAY_LINES), text)
        self.assertFalse([i for i in items if i["key"].startswith("wazuh.")])      # not an intrusion alert

    def test_done_lines_have_a_small_limit_of_their_own(self):
        # decisions 19.: the summary line comes in through a separate limit, not without one
        lines = [kiz_line(DONE, alert_id=f"1.{i}") for i in range(wazuh.SPOOL_DAY_DONE + 5)]
        items = self.spool.feed(lines)
        self.assertEqual(len(self.stored()), wazuh.SPOOL_DAY_DONE)
        self.assertEqual(len([i for i in items if i["key"] == "kiz.agent.limit"]), 1)

    HOST = {"kiz": "agent", "v": "1", "type": "host", "run": "0123456789abcdef", "uptime": "788123",
            "kernel64": "Ni44LjAtNDktZ2VuZXJpYw==", "reboot": "yes", "why": "reboot-required", "pkgs": ["libc6"],
            "docker": "ok", "containers": [{"n64": "d2Vi", "i64": "bmdpbng6MQ=="}], "more": "false"}

    def test_the_last_host_line_is_kept_apart_for_kiz_core(self):
        # kiz-core reads it every 5 minutes; the days may be large and are not read (as last.json for ./kiz scan)
        self.spool.feed([kiz_line(self.HOST, alert_id="1.h1")])
        kept = json.loads((self.root / "005" / "host.json").read_text())
        self.assertEqual(kept, {"at": NOW, "name": "kiz-server", "made": 1794790800.0, "data": self.HOST})
        # a newer one takes its place; a done line leaves it
        newer = {**self.HOST, "reboot": "no", "run": "fedcba9876543210"}
        self.spool.feed([kiz_line(newer, alert_id="1.h2"), kiz_line(DONE, alert_id="1.d")])
        self.assertEqual(json.loads((self.root / "005" / "host.json").read_text())["data"]["reboot"], "no")

    def test_a_host_line_too_long_to_keep_does_not_take_the_place_of_the_last_one(self):
        self.spool.feed([kiz_line(self.HOST, alert_id="1.h1")])
        huge = {**self.HOST, "reboot": "no", "pkgs": ["p" * 100] * 400}            # over 32 KB
        self.spool.feed([kiz_line(huge, alert_id="1.h2")])
        self.assertEqual(json.loads((self.root / "005" / "host.json").read_text())["data"]["reboot"], "yes")

    def test_a_host_line_waits_with_the_rest_while_the_disk_is_full_and_is_kept_after(self):
        from unittest import mock
        with mock.patch.object(wazuh.Spool, "_replace", side_effect=OSError(28, "No space left on device")), \
                self.assertLogs(wazuh.log, "WARNING"):
            self.spool.feed([kiz_line(self.HOST, alert_id="1.h1")])
        self.assertFalse((self.root / "005" / "host.json").exists())
        self.spool.now = lambda: NOW + 120
        self.spool.feed([])                                                       # the next round tries again
        self.assertEqual(json.loads((self.root / "005" / "host.json").read_text())["data"]["run"], self.HOST["run"])

    def test_a_host_line_read_again_after_a_restart_is_kept_if_its_file_was_not_written(self):
        # the day's file took the line, host.json did not (a full disk), then wazuh-forward restarted and read it again
        from unittest import mock
        real = wazuh.Spool._replace

        def only_last(d, name, record):
            if name == "host.json":
                raise OSError(28, "No space left on device")
            real(d, name, record)
        with mock.patch.object(wazuh.Spool, "_replace", side_effect=only_last), self.assertLogs(wazuh.log, "WARNING"):
            self.spool.feed([kiz_line(self.HOST, alert_id="1.h1")])
            self.spool.now = lambda: NOW + 3 * 3600                          # it gave up waiting
            self.spool.feed([])
        self.assertFalse((self.root / "005" / "host.json").exists())
        again = started(wazuh.Spool(self.root, now=lambda: NOW + 4 * 3600))
        again.feed([kiz_line(self.HOST, alert_id="1.h1")])
        self.assertEqual(json.loads((self.root / "005" / "host.json").read_text())["data"]["run"], self.HOST["run"])
        # an older line read again does not take the place of a newer one
        newer = {**self.HOST, "run": "fedcba9876543210"}
        again.feed([kiz_line(newer, alert_id="1.h3", ts="2026-11-16T02:00:00.000+0000")])
        again2 = started(wazuh.Spool(self.root, now=lambda: NOW + 5 * 3600))
        again2.feed([kiz_line(self.HOST, alert_id="1.h1")])
        self.assertEqual(json.loads((self.root / "005" / "host.json").read_text())["data"]["run"], "fedcba9876543210")

    def test_a_host_line_read_again_that_cannot_be_written_for_an_hour_is_said(self):
        from unittest import mock
        self.spool.feed([kiz_line(DONE, alert_id="1.d")])
        (self.root / "005" / "2026-11-16.jsonl").write_text(
            json.dumps({"alert": "1.h1", "at": NOW, "name": "kiz-server", "data": self.HOST}) + "\n")
        again = started(wazuh.Spool(self.root, now=lambda: NOW))
        with mock.patch.object(wazuh.Spool, "_replace", side_effect=OSError(28, "No space left on device")), \
                self.assertLogs(wazuh.log, "WARNING"):
            again.feed([kiz_line(self.HOST, alert_id="1.h1")])           # read again: kept in the day's file
            again.now = lambda: NOW + 2 * 3600
            items = again.feed([])
        self.assertTrue([i for i in items if i["key"] == "kiz.agent.lost"], items)

    def test_a_host_line_from_elsewhere_than_the_kiz_agent_is_not_kept(self):
        # the forged rule (100501): someone wrote a kiz-shaped line into a log the agent reads
        self.spool.feed([kiz_line(self.HOST, alert_id="1.f", rule="100501", level=10, groups=("kiz_forged",))])
        self.assertFalse((self.root / "005" / "host.json").exists())

    def test_the_host_file_is_not_written_through_a_link(self):
        outside = self.root.parent / "outside.json"
        outside.write_text("keep")
        (self.root / "005").mkdir(parents=True, exist_ok=True)
        (self.root / "005" / "host.json").symlink_to(outside)
        self.spool.feed([kiz_line(self.HOST, alert_id="1.l")])
        self.assertEqual(outside.read_text(), "keep")
        self.assertEqual(json.loads((self.root / "005" / "host.json").read_text())["data"]["run"], self.HOST["run"])

    def test_the_last_report_is_kept_small_for_kiz_scan(self):
        self.spool.feed([kiz_line(DONE), kiz_line({"kiz": "agent", "type": "x"}, alert_id="1.2")])
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text()), {"at": NOW, "name": "kiz-server", "agent": "", "status": "", "skip": ""})

    def test_the_last_report_keeps_whether_the_kiz_agent_could_look(self):
        # no Betterleaks (github.com out of reach), changed files...: ./kiz scan says so, not "ok"
        self.spool.feed([kiz_line({**DONE, "agent": "1", "status": "no_scanner"}, alert_id="1.1")])
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["status"], "no_scanner")
        # a run skipped (at most once an hour) says nothing of it: the last status stays, also after a restart
        spool = started(wazuh.Spool(self.root, now=lambda: NOW))
        spool.feed([kiz_line({**DONE, "agent": "1", "skipped": "hourly"}, alert_id="1.2")])
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["status"], "no_scanner")
        for status, kept in (("ok", "ok"), ("bad;x", ""), (5, "")):
            spool.feed([kiz_line({**DONE, "agent": "1", "status": status}, alert_id=f"1.s{status}")])
            self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["status"], kept)

    def test_a_skipped_run_read_with_the_one_before_it_keeps_that_one_s_status(self):
        # two starts of the agent within seconds: wazuh-forward reads both done lines in one go
        self.spool.feed([kiz_line({**DONE, "agent": "1", "status": "ok"}, alert_id="1.0")])
        self.spool.feed([kiz_line({**DONE, "agent": "1", "status": "no_scanner"}, alert_id="1.1"),
                         kiz_line({**DONE, "agent": "1", "skipped": "hourly"}, alert_id="1.2")])
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["status"], "no_scanner")

    def test_the_last_report_keeps_which_list_of_files_to_skip_the_agent_uses(self):
        for skip, kept in (("0123456789abcdef", "0123456789abcdef"), ("XYZ", ""), (3, ""), (None, "")):
            with self.subTest(skip=skip):
                done = {**DONE, "agent": "1", "status": "ok", **({"skip": skip} if skip is not None else {})}
                self.spool.feed([kiz_line(done, alert_id=f"1.k{skip}")])
                self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["skip"], kept)

    def test_the_last_report_says_which_kiz_agent_sent_it(self):
        # a server whose line put the stub there reports too: ./kiz scan tells it to run the new line
        for agent, kept in (("1", "1"), ("stub-1", "stub-1"), (7, ""), ("x" * 40, ""), ("1;rm", ""), (None, "")):
            with self.subTest(agent=agent):
                done = {**DONE, "agent": agent} if agent is not None else DONE
                self.spool.feed([kiz_line(done, alert_id=f"1.{agent!s:.5}")])
                self.assertEqual(json.loads((self.root / "005" / "last.json").read_text()),
                                 {"at": NOW, "name": "kiz-server", "agent": kept, "status": "", "skip": ""})
        # a skipped run's done line says which agent too: a new agent's first (skipped) run is not "old"
        self.spool.feed([kiz_line({**DONE, "agent": "1", "skipped": "hourly"}, alert_id="1.skip")])
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["agent"], "1")

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_a_spool_that_cannot_be_written_never_stops_the_forwarder_and_says_why(self):
        # a full disk: wazuh-forward would stop on the same line at every restart, and every Wazuh alert with it
        self.root.chmod(0o500)
        self.addCleanup(self.root.chmod, 0o755)
        self.assertEqual(self.spool.feed([kiz_line(DONE)]), [])
        self.assertIn("could not keep", self.spool.error)
        self.spool.prune()

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_a_day_that_cannot_be_written_says_why_until_it_can(self):
        # one server's folder of another owner: the other rounds must not look fine (the heartbeat goes on otherwise)
        (self.root / "005").mkdir(mode=0o500)
        self.addCleanup((self.root / "005").chmod, 0o755)
        self.spool.feed([kiz_line(DONE)])
        self.assertIn("kiz-server", self.spool.error)
        self.spool.feed([])                                          # a round without its lines
        self.assertIn("kiz-server", self.spool.error)
        (self.root / "005").chmod(0o755)
        self.spool.now = lambda: NOW + 61
        self.spool.feed([kiz_line(DONE, alert_id="1.9")])
        self.assertIsNone(self.spool.error)

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_lines_that_could_not_be_written_are_written_once_the_folder_works_even_without_new_lines(self):
        (self.root / "005").mkdir(mode=0o500)
        self.addCleanup((self.root / "005").chmod, 0o755)
        self.spool.feed([kiz_line({"kiz": "agent", "type": "x"}, alert_id="1.1")])
        self.spool.feed([kiz_line(DONE, alert_id="1.2")])               # within the minute before the next try
        self.assertTrue(self.spool.error)
        (self.root / "005").chmod(0o755)
        self.spool.now = lambda: NOW + 61
        self.spool.feed([])                                              # no new line: tried again anyway
        self.assertIsNone(self.spool.error)
        self.assertEqual([r["alert"] for r in self.stored()], ["1.1", "1.2"])
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["name"], "kiz-server")

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_lines_that_came_while_the_folder_could_not_be_opened_are_written_once_it_can(self):
        self.root.chmod(0o500)                                  # the agent's folder cannot be made
        self.addCleanup(self.root.chmod, 0o755)
        self.spool.feed([kiz_line(DONE)])
        self.assertTrue(self.spool.error)
        self.root.chmod(0o755)
        self.spool.now = lambda: NOW + 61
        self.spool.feed([])
        self.assertIsNone(self.spool.error)
        self.assertEqual([r["alert"] for r in self.stored()], ["1793928076.1"])

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_lines_that_wait_too_long_are_given_up_and_said_at_once_as_critical(self):
        # memory and the reread after a restart stay bounded: an hour at most, then the read position moves on
        (self.root / "005").mkdir(mode=0o500)
        self.addCleanup((self.root / "005").chmod, 0o755)
        self.spool.feed([kiz_line(DONE)])
        self.spool.now = lambda: NOW + 3601
        items = self.spool.feed([])
        self.assertIsNone(self.spool.error)
        # kiz server's problem, not the target's: an item of its own (its card points at kiz server's disk)
        [said] = [i["value"] for i in items if i["key"] == "kiz.agent.lost"]
        self.assertIn("kiz-server", said)
        self.assertIn("could not keep 1 of its lines", said)
        self.assertFalse([i for i in items if i["key"] == "kiz.agent.limit"])

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_lines_waiting_for_a_folder_that_cannot_be_opened_are_counted_once(self):
        # they are tried again every minute: an hour of tries is still one line
        self.root.chmod(0o500)
        self.addCleanup(self.root.chmod, 0o755)
        self.spool.feed([kiz_line(DONE)])
        items = []
        for minute in range(1, 62):
            self.spool.now = lambda m=minute: NOW + 60 * m + 1
            items += self.spool.feed([])
        [said] = [i["value"] for i in items if i["key"] == "kiz.agent.lost"]
        self.assertIn("could not keep 1 of its lines", said)

    def test_only_the_server_that_waited_an_hour_is_given_up(self):
        # another server's lines that began to wait a moment ago stay (the read position keeps them readable again)
        from unittest import mock
        (self.root / "005").mkdir()
        (self.root / "006").mkdir()
        with mock.patch.object(wazuh.Spool, "_write", side_effect=OSError(28, "No space left on device")):
            self.spool.feed([kiz_line(DONE)])
            self.spool.now = lambda: NOW + 3590
            self.spool.feed([kiz_line(DONE, agent_id="006", agent="app06", alert_id="2.1")])
            self.spool.now = lambda: NOW + 3601
            items = self.spool.feed([])
        lost = [i["value"] for i in items if i["key"] == "kiz.agent.lost"]
        self.assertEqual(len(lost), 1)
        self.assertIn("kiz-server", lost[0])
        self.assertEqual(list(self.spool.waiting), ["006"])
        self.assertTrue(self.spool.error)                        # app06 still waits: the position stays

    def test_lines_that_wait_beyond_the_memory_limit_are_given_up_and_said(self):
        from unittest import mock
        (self.root / "005").mkdir()
        with mock.patch.object(wazuh, "SPOOL_WAIT_BYTES", 10), \
                mock.patch.object(wazuh.Spool, "_write", side_effect=OSError(28, "No space left on device")):
            items = self.spool.feed([kiz_line(DONE)])
        self.assertIsNone(self.spool.error)
        self.assertEqual(len([i for i in items if i["key"] == "kiz.agent.lost"]), 1)

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_lines_that_waited_keep_the_time_kiz_server_received_them(self):
        # 27 hours without the folder: the done line is that old, not as new as the moment it could be written
        self.root.chmod(0o500)
        self.addCleanup(self.root.chmod, 0o755)
        self.spool.feed([kiz_line(DONE)])
        self.root.chmod(0o755)
        self.spool.now = lambda: NOW + 61
        self.spool.feed([])
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["at"], NOW)
        self.assertEqual(self.stored()[0]["at"], NOW)

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_lines_given_up_no_longer_count_toward_the_days_limit(self):
        (self.root / "005").mkdir(mode=0o500)
        self.addCleanup((self.root / "005").chmod, 0o755)
        self.spool.feed([kiz_line({"kiz": "agent", "type": "x"}, alert_id=f"1.{i}") for i in range(10)])
        self.spool.now = lambda: NOW + 3601
        self.spool.feed([])                                          # given up
        self.assertEqual(self.spool.counts[("005", "2026-11-16")], [0, 0])

    def test_a_last_report_that_cannot_be_written_keeps_the_day_and_is_tried_again(self):
        (self.root / "005").mkdir()
        (self.root / "005" / "last.json").mkdir()                       # a folder in its place: replace fails
        self.spool.feed([kiz_line(DONE)])
        self.assertEqual([r["alert"] for r in self.stored()], ["1793928076.1"])
        self.assertTrue(self.spool.error)
        self.assertEqual([p.name for p in (self.root / "005").iterdir() if p.name.startswith("last.json.")], [])
        (self.root / "005" / "last.json").rmdir()
        self.spool.now = lambda: NOW + 61
        self.spool.feed([])
        self.assertIsNone(self.spool.error)
        self.assertEqual(len(self.stored()), 1)                       # the day's line was not written again
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["name"], "kiz-server")

    def test_yesterdays_file_is_read_once(self):
        calls = []
        real = wazuh.Spool._count.__func__
        self.spool._count = lambda d, name: calls.append(name) or real(wazuh.Spool, d, name)
        self.spool.feed([kiz_line(DONE)])
        self.spool.now = lambda: NOW + 86400
        self.spool.feed([kiz_line(DONE, alert_id="2.1")])
        self.assertEqual(calls.count("2026-11-16.jsonl"), 1)

    def test_a_write_cut_short_leaves_no_half_line(self):
        # a full disk: write() stops halfway; the next record would be glued to the half line
        (self.root / "005").mkdir()
        f = self.root / "005" / "2026-11-16.jsonl"
        f.write_text('{"alert":"0.1","at":1,"name":"kiz-server","data":{}}\n')
        real = os.write
        calls = []

        def short(fd, b):
            calls.append(1)
            if len(calls) == 1:
                real(fd, b[:10])
                raise OSError(28, "No space left on device")
            return real(fd, b)
        from unittest import mock
        with mock.patch("os.write", short):
            self.spool.feed([kiz_line(DONE)])
        self.assertEqual(f.read_text(), '{"alert":"0.1","at":1,"name":"kiz-server","data":{}}\n')
        self.assertIn("No space left on device", self.spool.error)

    def test_a_nested_done_does_not_count_as_a_done_line_after_a_restart(self):
        # a taken-over target could fill the done lines' limit with lines that only contain "type":"done" inside
        lines = [kiz_line({"kiz": "agent", "type": "x", "inner": {"type": "done"}}, alert_id=f"1.{i}")
                 for i in range(wazuh.SPOOL_DAY_DONE + 1)]
        self.spool.feed(lines)
        again = started(wazuh.Spool(self.root, now=lambda: NOW))
        again.feed([kiz_line(DONE, alert_id="2.0")])
        self.assertEqual(json.loads((self.root / "005" / "last.json").read_text())["name"], "kiz-server")
        self.assertEqual(again.counts[("005", "2026-11-16")][1], 1)

    def test_a_line_read_again_after_midnight_is_not_kept_twice(self):
        self.spool.feed([kiz_line(DONE)])
        later = started(wazuh.Spool(self.root, now=lambda: NOW + 86400))      # restarted after midnight, reads it again
        later.feed([kiz_line(DONE)])
        self.assertFalse((self.root / "005" / "2026-11-17.jsonl").exists())

    def test_a_too_long_line_read_again_is_not_said_again(self):
        big = kiz_line({"kiz": "agent", "type": "x", "v": "a" * 40000})
        self.spool.feed([big])
        again = started(wazuh.Spool(self.root, now=lambda: NOW))
        self.assertEqual(again.feed([big]), [])

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_a_folder_that_cannot_be_opened_is_not_tried_again_for_every_line(self):
        self.root.chmod(0o500)
        self.addCleanup(self.root.chmod, 0o755)
        calls = []
        real = self.spool._dir
        self.spool._dir = lambda *a, **k: calls.append(a) or real(*a, **k)
        self.spool.feed([kiz_line({"kiz": "agent", "type": "x"}, alert_id=f"1.{i}") for i in range(100)])
        self.assertLessEqual(len(calls), 2)

    def test_a_line_read_again_is_neither_kept_nor_counted_twice(self):
        # the position could not be saved and the forwarder restarted: the same alerts come again
        lines = [kiz_line({"kiz": "agent", "type": "x"}, alert_id=f"1.{i}") for i in range(30)] + [kiz_line(DONE)]
        self.spool.feed(lines)
        started(wazuh.Spool(self.root, now=lambda: NOW)).feed(lines)
        again = started(wazuh.Spool(self.root, now=lambda: NOW))
        again.feed(lines)
        self.assertEqual(len(self.stored()), 31)
        self.assertEqual(again.counts[("005", "2026-11-16")], [30, 1])

    def test_a_limit_zabbix_did_not_take_is_said_again(self):
        lines = [kiz_line({"kiz": "agent", "type": "x"}, alert_id=f"1.{i}") for i in range(wazuh.SPOOL_DAY_LINES + 1)]
        [item] = [i for i in self.spool.feed(lines) if i["key"] == "kiz.agent.limit"]
        self.spool.unsay([item["_said"]])                    # run(): the value of this key did not reach Zabbix
        items = self.spool.feed([kiz_line({"kiz": "agent", "type": "x"}, alert_id="2.0")])
        self.assertEqual(len([i for i in items if i["key"] == "kiz.agent.limit"]), 1)

    def test_a_connection_lost_halfway_keeps_only_what_was_not_sent(self):
        items = [{"host": "h", "key": "wazuh.alert", "value": str(i), "clock": 1} for i in range(300)]
        calls = []

        def send(batch):
            calls.append(batch)
            if len(calls) == 2:
                raise OSError("reset")
            return {"failed": 0}

        class S:
            def unsay(self, keys): pass
        left = wazuh.send_pending(items, S(), send=send)
        self.assertEqual([i["value"] for i in left], [str(i) for i in range(250, 300)])

    def test_send_pending_says_again_only_what_zabbix_rejected(self):
        sent = []
        items = [{"host": "h", "key": "kiz.agent.limit", "value": "a", "clock": 1, "_said": ("005", "d", "lines")},
                 {"host": "h", "key": "wazuh.alert", "value": "b", "clock": 1}]

        class S:
            unsaid = []
            def unsay(self, keys): self.unsaid += list(keys)
        spool = S()
        left = wazuh.send_pending(items, spool, send=lambda batch: sent.append(batch) or {"failed": 1})
        self.assertEqual([i["value"] for i in left], ["b"])        # the alert waits to go again; the notice is said again
        self.assertEqual(spool.unsaid, [("005", "d", "lines")])
        self.assertNotIn("_said", sent[0][0])                  # Zabbix gets only its own fields


    def test_the_days_count_survives_a_restart(self):
        self.spool.feed([kiz_line({"kiz": "agent", "type": "x"}, alert_id=f"1.{i}")
                         for i in range(wazuh.SPOOL_DAY_LINES)])
        again = started(wazuh.Spool(self.root, now=lambda: NOW))
        items = again.feed([kiz_line({"kiz": "agent", "type": "x"}, alert_id="2.0")])
        self.assertEqual(len(self.stored()), wazuh.SPOOL_DAY_LINES)
        self.assertEqual(len([i for i in items if i["key"] == "kiz.agent.limit"]), 1)
        self.assertEqual(again.feed([kiz_line({"kiz": "agent"}, alert_id="2.1")]), [])     # once while it runs
        # nothing on disk says "sent": Zabbix may not have taken it before a restart, so a restart says it again
        self.assertEqual(sorted(p.name for p in (self.root / "005").iterdir()), ["2026-11-16.jsonl"])

    def test_a_line_over_32_kb_is_kept_as_dropped_and_said_once_as_critical(self):
        items = self.spool.feed([kiz_line({"kiz": "agent", "type": "x", "v": "a" * 40000}),
                                 kiz_line({"kiz": "agent", "type": "x", "v": "b" * 40000}, alert_id="1.2")])
        self.assertEqual([k["dropped"] for k in self.stored()], ["too long", "too long"])
        self.assertNotIn("data", self.stored()[0])
        self.assertEqual(len([i for i in items if i["key"] == "kiz.agent.limit"]), 1)

    def test_a_deeply_nested_line_is_skipped_and_the_forwarder_goes_on(self):
        # a taken-over target chooses the JSON: json.loads raises RecursionError, which would stop the forwarder on
        # the same line at every restart, and every Wazuh alert with it
        deep = '{"timestamp":"2026-11-16T01:00:00.000+0000","id":"9.9","rule":{"level":3,"id":"100500",' \
               '"groups":["kiz_agent"]},"agent":{"id":"005","name":"kiz-server"},"data":' + "[" * 10**6 + "]" * 10**6 + "}"   # 10**5 parses where the stack is 16 MB
        items = self.spool.feed([deep, kiz_line(DONE)])
        self.assertEqual(items, [])
        self.assertEqual([r["data"] for r in self.stored()], [DONE])
        self.assertEqual(wazuh.items_for([deep, alert(10)], min_level=7)[0]["value"], "10")

    def test_days_older_than_eight_are_removed_without_following_links(self):
        outside = Path(tempfile.mkdtemp()) / "keep.jsonl"
        outside.write_text("x\n")
        d = self.root / "005"
        d.mkdir()
        for day in ("2026-11-07", "2026-11-08", "2026-11-16"):
            (d / f"{day}.jsonl").write_text("{}\n")
        (d / "2026-11-01.jsonl").symlink_to(outside)
        self.spool.prune()
        self.assertEqual(sorted(p.name for p in d.iterdir()), ["2026-11-08.jsonl", "2026-11-16.jsonl"])
        self.assertTrue(outside.exists())

    def test_a_folder_that_is_a_link_is_not_followed(self):
        outside = Path(tempfile.mkdtemp())
        (outside / "2026-11-01.jsonl").write_text("x\n")
        (self.root / "007").symlink_to(outside)
        self.spool.feed([kiz_line(DONE, agent_id="007", agent="app07")])
        self.spool.prune()
        self.assertEqual([p.name for p in outside.iterdir()], ["2026-11-01.jsonl"])



class ReadBatchSpoolTest(unittest.TestCase):
    def test_an_unexpected_error_in_the_spool_keeps_the_read_position(self):
        d = Path(tempfile.mkdtemp())
        alerts = d / "alerts.json"
        alerts.write_text("")
        tail = wazuh.Tail(alerts, d / "state.json")
        tail.read()                      # a first start begins at the end of the file
        with alerts.open("a") as f:
            f.write(kiz_line(DONE) + "\n")

        class Checks:
            data = {}
            def feed(self, lines): return False
            def save(self, path): pass

        (d / "spool").mkdir()

        class Broken(wazuh.Spool):
            def feed(self, lines):
                raise OSError("disk full")

        with self.assertRaises(OSError):
            wazuh.read_batch(tail, Checks(), d / "sca.json", Broken(d / "spool"))
        # the position did not move: the next read gets the line again
        spool = started(wazuh.Spool(d / "spool", now=lambda: NOW))
        wazuh.read_batch(wazuh.Tail(alerts, d / "state.json"), Checks(), d / "sca.json", spool)
        self.assertEqual(len((d / "spool" / "005" / "2026-11-16.jsonl").read_text().splitlines()), 1)

class KizProblemsClearTest(unittest.TestCase):
    def test_a_new_day_of_kiz_server_says_ok_for_the_limits_and_the_lost_lines(self):
        root = Path(tempfile.mkdtemp())
        spool = wazuh.Spool(root, now=lambda: NOW)
        first = spool.feed([])                                  # a start: what was said before a restart clears too
        self.assertEqual(sorted((i["key"], i["value"]) for i in first),
                         [("kiz.agent.limit", "OK"), ("kiz.agent.lost", "OK")])
        self.assertTrue(all(i.get("_keep") for i in first))
        self.assertEqual(spool.feed([]), [])                     # the same day: nothing
        spool.now = lambda: NOW + 86400
        self.assertEqual(len(spool.feed([])), 2)


class SendPendingTest(unittest.TestCase):
    def test_kizs_own_notices_go_in_batches_of_their_own(self):
        # Zabbix says only how many values of a batch failed: an alert it rejects must not make a notice it took
        # count as rejected
        sent = []
        notice = {"host": "h", "key": "kiz.agent.limit", "value": "n", "clock": 1, "_said": ("005", "d", "lines")}
        alerts = [{"host": "h", "key": "wazuh.alert", "value": str(i), "clock": 1} for i in range(3)]

        class S:
            unsaid = []
            def unsay(self, keys): self.unsaid += list(keys)
        spool = S()
        wazuh.send_pending(alerts + [notice], spool,
                           send=lambda batch: sent.append(batch) or {"failed": int(any(i["key"] == "wazuh.alert" for i in batch))})
        self.assertEqual(spool.unsaid, [])
        self.assertTrue(any(all(i["key"] == "kiz.agent.limit" for i in b) for b in sent))


class LostLinesAreSaidTest(unittest.TestCase):
    def test_a_notice_of_lost_lines_is_kept_until_zabbix_takes_it(self):
        # the lines are gone and the read position moved on: the notice is all that says so
        lost = {"host": "h", "key": "kiz.agent.lost", "value": "x", "clock": 1, "_said": ("005", "d", "lost"),
                "_keep": True}

        class S:
            def unsay(self, keys): pass
        left = wazuh.send_pending([lost], S(), send=lambda batch: {"failed": 1})
        self.assertEqual([i["value"] for i in left], ["x"])
        crowd = [{"host": "h", "key": "wazuh.alert", "value": str(i), "clock": 1} for i in range(6000)]

        def down(batch):
            raise OSError("unreachable")
        left = wazuh.send_pending([lost] + crowd, S(), send=down)
        self.assertIn("x", [i["value"] for i in left])                  # not dropped from a full queue


class ForwarderKeepsGoingTest(unittest.TestCase):
    """A full disk (the spool shares it) must never stop the forwarding of Wazuh's alerts."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.alerts = self.d / "alerts.json"
        self.alerts.write_text("")

    def test_checks_that_cannot_be_saved_still_give_the_lines_and_say_why(self):
        tail = wazuh.Tail(self.alerts, self.d / "state.json")
        with self.alerts.open("a") as f:
            f.write(alert(10) + "\n")

        class Checks:   # a change only in the first round
            data = {}
            fed = 0
            def feed(self, lines):
                self.fed += 1
                return self.fed == 1
            def save(self, path): raise OSError(28, "No space left on device")

        checks = Checks()
        lines, extra, error = wazuh.read_batch(tail, checks, self.d / "sca.json", None)
        self.assertEqual(len(lines), 1)
        self.assertIn("the OS configuration checks: No space left on device", error)
        # the next round has no new line and no change: the checks are tried again instead of all looking well
        lines, _, error = wazuh.read_batch(tail, checks, self.d / "sca.json", None)
        self.assertEqual(lines, [])                                               # in memory: moved on
        self.assertIn("the OS configuration checks", error)

    def test_only_the_position_that_cannot_be_saved(self):
        tail = wazuh.Tail(self.alerts, self.d / "state.json")
        with self.alerts.open("a") as f:
            f.write(alert(10) + "\n")

        class Checks:
            data = {}
            def feed(self, lines): return False
            def save(self, path): pass

        tail._save = lambda: (_ for _ in ()).throw(OSError(28, "No space left on device"))
        lines, _, error = wazuh.read_batch(tail, Checks(), self.d / "sca.json", None)
        self.assertEqual(len(lines), 1)
        self.assertIn("the read position of Wazuh's alerts: No space left on device", error)

    @unittest.skipIf(AS_ROOT, "root ignores the folder's mode")
    def test_a_first_start_that_cannot_save_its_position_goes_on(self):
        (self.d / "ro").mkdir(mode=0o500)
        self.addCleanup((self.d / "ro").chmod, 0o755)
        tail = wazuh.Tail(self.alerts, self.d / "ro" / "state.json")
        with self.alerts.open("a") as f:
            f.write(alert(10) + "\n")
        self.assertEqual(len(tail.read(save=False)), 1)

    def test_the_spool_is_given_every_round_even_without_new_lines(self):
        tail = wazuh.Tail(self.alerts, self.d / "state.json")
        fed = []

        class Checks:
            data = {}
            def feed(self, lines): return False
            def save(self, path): pass

        class Spool:
            error = None
            def feed(self, lines): fed.append(lines); return []
        wazuh.read_batch(tail, Checks(), self.d / "sca.json", Spool())
        self.assertEqual(fed, [[]])

    def test_lines_the_spool_could_not_keep_are_read_again_after_a_restart(self):
        tail = wazuh.Tail(self.alerts, self.d / "state.json")
        with self.alerts.open("a") as f:
            f.write(kiz_line(DONE) + "\n")

        class Checks:
            data = {}
            def feed(self, lines): return False
            def save(self, path): pass

        class Failing:
            error = "kiz server could not keep the kiz agent's lines of kiz-server: No space left on device"
            def feed(self, lines): return []
        wazuh.read_batch(tail, Checks(), self.d / "sca.json", Failing())
        self.assertEqual(len(wazuh.Tail(self.alerts, self.d / "state.json").read()), 1)

    def test_the_heartbeat_only_when_every_save_worked(self):
        hb = wazuh.Heartbeat(now=lambda: 1000.0)
        self.assertEqual([i["key"] for i in hb.items(None)], ["kiz.forward.alive"])
        self.assertEqual(hb.items(None), [])                                   # once a minute
        hb.now = lambda: 1061.0
        items = hb.items("the read position: No space left on device")
        self.assertEqual([i["key"] for i in items], ["kiz.forward.error"])     # no heartbeat: the problem shows
        self.assertEqual(hb.items("the read position: No space left on device"), [])  # the reason once an hour
        hb.now = lambda: 1122.0
        self.assertEqual([i["key"] for i in hb.items(None)], ["kiz.forward.alive"])




class FakeZabbix(socketserver.ThreadingTCPServer):
    """A Zabbix server for the sender protocol. refused(values) says how many of a request's values it refuses;
    None closes the connection without a reply (Zabbix cannot be reached); (size, body) replies with that header's
    size and that body, then closes; a function answers on the socket itself."""
    daemon_threads = True

    def __init__(self, refused, clock):
        self.refused, self.clock, self.got = refused, clock, []   # got: (time, values, how many refused or None)

        def read(sock, n):
            b = b""
            while len(b) < n:
                chunk = sock.recv(n - len(b))
                if not chunk:
                    raise OSError("closed")
                b += chunk
            return b

        class Handler(socketserver.BaseRequestHandler):
            def handle(h):
                head = read(h.request, 13)
                data = json.loads(read(h.request, struct.unpack("<Q", head[5:13])[0]))["data"]
                failed = self.refused(data)
                self.got.append((self.clock[0], data, failed))
                if failed is None:
                    return
                if callable(failed):   # it answers on the socket as it likes (holds it open, dribbles)
                    failed(h.request)
                    return
                if isinstance(failed, tuple):
                    size, body = failed
                    h.request.sendall(b"ZBXD\x01" + struct.pack("<Q", size) + body)
                    return
                n = len(data)
                reply = json.dumps({"response": "success",
                                    "info": f"processed: {n - failed}; failed: {failed}; total: {n}"}).encode()
                h.request.sendall(b"ZBXD\x01" + struct.pack("<Q", len(reply)) + reply)
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def stop(self):
        self.shutdown()
        self.server_close()


ALERT_KEYS = {"wazuh.alert.level", "wazuh.alert", "wazuh.guess.level", "wazuh.guess"}
T0 = 1_800_000_000.0                 # 2027-01-15 08:00:00 UTC
NEAR_T0 = "2027-01-15T08:00:05.000+0000"


def refused_alerts(data):
    return sum(v["key"] in ALERT_KEYS for v in data)


class ZabbixRefusesForAWhileTest(unittest.TestCase):
    """`./kiz update` makes the alert items again and Zabbix 8.0 refuses their values for about a minute
    (decision-reasons: 2026-11-17): an intrusion alert that comes then still reaches Zabbix, and one Zabbix keeps
    refusing shows as kiz's own problem, not only in a log."""

    def setUp(self):
        import shutil
        from unittest import mock
        from kiz_core import sca
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.alerts = d / "alerts" / "alerts.json"
        self.alerts.parent.mkdir()
        self.alerts.write_text("")
        (d / "spool").mkdir()
        for target, name, value in ((wazuh, "ALERTS", self.alerts), (wazuh, "STATE", d / "state.json"),
                                    (wazuh, "SPOOL", d / "spool"), (sca, "STATE", d / "sca-state.json")):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.clock = [T0]

    def forward(self, refused, rounds, lines_at=None, stop_at=None):
        """Run wazuh-forward against a fake Zabbix in rounds of 10 s (round 1 at T0); lines_at: {n: alerts.json lines
        written after round n}; stop_at: the round after which kiz server stops the forwarder."""
        zabbix = FakeZabbix(refused, self.clock)
        self.addCleanup(zabbix.stop)
        lines_at = lines_at or {}
        done = [0]

        def sleep(s):
            done[0] += 1
            if done[0] == stop_at:   # docker stop
                os.kill(os.getpid(), signal.SIGTERM)
            self.clock[0] += s
            with self.alerts.open("a") as f:
                f.writelines(line + "\n" for line in lines_at.get(done[0], []))
        try:
            wazuh.run("127.0.0.1", zabbix.server_address[1], rounds=rounds, now=lambda: self.clock[0], sleep=sleep,
                      send_timeout=getattr(self, "send_timeout", 10.0))
        except SystemExit:
            pass
        return zabbix.got

    @staticmethod
    def tries(got, text):
        """When the alert's text was sent, and whether Zabbix took that request whole."""
        return [(t, failed == 0) for t, data, failed in got for v in data
                if v["key"] in ("wazuh.alert", "wazuh.guess") and text in v["value"]]

    @staticmethod
    def values(got, key):
        """(time sent, value, clock) of what Zabbix took of a key."""
        return [(t, v["value"], v["clock"]) for t, data, failed in got if failed == 0 for v in data if v["key"] == key]

    def test_an_alert_zabbix_refused_just_after_an_update_reaches_it_a_minute_later_once(self):
        refused = lambda data: refused_alerts(data) if self.clock[0] < T0 + 65 else 0
        got = self.forward(refused, rounds=30, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
        self.assertEqual(self.tries(got, "rootkit found"), [(T0 + 10, False), (T0 + 70, True)])
        [took] = [data for _, data, failed in got if failed == 0 and any("rootkit" in v["value"] for v in data)]
        self.assertEqual([(v["key"], v["value"]) for v in took][:1], [("wazuh.alert.level", "12")])   # in one request
        self.assertEqual({v["clock"] for v in took}, {int(T0) + 5})        # the alert's own time

    def test_ssh_guessing_zabbix_refused_goes_again_like_any_alert(self):
        # right after the ./kiz update that makes its items, Zabbix refuses their values for about a minute
        refused = lambda data: refused_alerts(data) if self.clock[0] < T0 + 65 else 0
        got = self.forward(refused, rounds=30, lines_at={1: [guess(ts=NEAR_T0)]})
        self.assertEqual([t for t, _, _ in self.values(got, "wazuh.guess")], [T0 + 70])
        [took] = [data for _, data, failed in got if failed == 0 and any(v["key"] == "wazuh.guess" for v in data)]
        self.assertEqual([v["key"] for v in took], ["wazuh.guess.level", "wazuh.guess"])
        reasons = [v for _, v, _ in self.values(got, "kiz.forward.error")]
        self.assertTrue(any("1 Wazuh alert of 2027-01-15" in r for r in reasons), reasons)

    def test_guessing_refused_with_another_alert_does_not_hold_up_the_next_alert(self):
        # just after ./kiz update Zabbix may take the old items' values and refuse the new ones': part of a request
        refused = lambda data: sum(v["key"].startswith("wazuh.guess") for v in data) if self.clock[0] < T0 + 65 else 0
        got = self.forward(refused, rounds=30, lines_at={
            1: [guess(ts=NEAR_T0), alert(10, desc="kiz: Falco: first", rule="100510", ts=NEAR_T0)],
            2: [alert(10, desc="kiz: Falco: second", rule="100510", ts=NEAR_T0)]})
        self.assertEqual(self.tries(got, "Falco: second"), [(T0 + 20, True)])
        self.assertEqual(self.tries(got, "guessing")[-1], (T0 + 70, True))
        self.assertEqual(self.tries(got, "Falco: first")[-1], (T0 + 70, True))

    def test_an_alert_refused_five_times_is_given_up_and_kiz_says_so_until_its_problem_shows(self):
        with self.assertLogs(wazuh.log, "WARNING") as logs:
            got = self.forward(refused_alerts, rounds=330, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
        sent = [t for t, _ in self.tries(got, "rootkit found")]
        self.assertEqual([b - a for a, b in zip(sent, sent[1:])], [60, 120, 240, 480])   # less and less often
        given_up = [line for line in logs.output if re.search(r"\b1 Wazuh alert of 2027-01-15\b.*not sent", line)]
        self.assertEqual(len(given_up), 1, logs.output)
        self.assertIn("up to 1 Wazuh alert", given_up[0])   # Zabbix says how many of a request it took, not which
        alive = [t for t, _, _ in self.values(got, "kiz.forward.alive")]
        # the heartbeat stops while the alert waits and for 30 minutes after: the problem "not all forwarded" shows
        self.assertEqual([t for t in alive if T0 + 10 < t < sent[-1] + 1800 + 120], [])
        self.assertTrue([t for t in alive if t >= sent[-1] + 1800])
        said = [t for t, _, _ in self.values(got, "kiz.forward.error")]
        self.assertTrue(all(b - a >= 60 for a, b in zip(said, said[1:])), said)   # not every round
        reasons = [v for t, v, _ in self.values(got, "kiz.forward.error")]
        self.assertTrue(any("1 Wazuh alert" in r and "again" in r for r in reasons), reasons)
        self.assertTrue(any(re.search(r"\b1 Wazuh alert of 2027-01-15\b.*not sent", r) for r in reasons), reasons)

    def test_alerts_dropped_over_5000_values_stop_the_heartbeat_longer_than_its_problem_needs(self):
        # nodata(kiz.forward.alive,30m) is checked on a timer: a gap of exactly 30 minutes may never show it
        lines = [alert(12, desc=f"event {n:04d}", ts=NEAR_T0) for n in range(2600)]
        refused = lambda data: refused_alerts(data) if self.clock[0] < T0 + 125 else 0
        with self.assertLogs(wazuh.log, "WARNING"):
            got = self.forward(refused, rounds=260, lines_at={6: lines})
        alive = [t for t, _, _ in self.values(got, "kiz.forward.alive")]
        self.assertGreater(max(b - a for a, b in zip(alive, alive[1:])), 1800 + 120)

    def test_the_same_reason_goes_again_when_alerts_wait_again_after_the_heartbeat_came_back(self):
        # the dashboard shows a reason only when it is newer than the last heartbeat
        refused = lambda data: refused_alerts(data) if self.clock[0] in (T0 + 10, T0 + 710) else 0
        got = self.forward(refused, rounds=80, lines_at={1: [alert(12, desc="first", ts=NEAR_T0)],
                                                          71: [alert(12, desc="second", ts=NEAR_T0)]})
        said = [t for t, v, _ in self.values(got, "kiz.forward.error") if "go again" in v]
        self.assertEqual(len([t for t in said if t < T0 + 700]), 1)
        self.assertEqual(len([t for t in said if t > T0 + 700]), 1)

    def test_a_reason_that_could_not_be_sent_goes_once_zabbix_answers(self):
        refused = lambda data: None if T0 + 15 < self.clock[0] < T0 + 45 else refused_alerts(data)
        got = self.forward(refused, rounds=20, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
        self.assertTrue([t for t, v, _ in self.values(got, "kiz.forward.error") if "go again" in v])

    def test_a_reason_whose_count_changes_every_round_goes_at_most_once_a_minute(self):
        got = self.forward(refused_alerts, rounds=20, lines_at={n: [alert(12, desc=f"event {n}", ts=NEAR_T0)] for n in range(1, 20)})
        said = [t for t, _, _ in self.values(got, "kiz.forward.error")]
        self.assertGreater(len(said), 1)
        self.assertTrue(all(b - a >= 60 for a, b in zip(said, said[1:])), said)

    def test_alerts_dropped_every_round_are_one_sentence_of_the_reason_with_their_total(self):
        lines = {1: [alert(12, desc=f"event {n:04d}", ts=NEAR_T0) for n in range(2600)]}
        lines.update({r: [alert(12, desc=f"more {r}-{n}", ts=NEAR_T0) for n in range(50)] for r in range(2, 20)})
        with self.assertLogs(wazuh.log, "WARNING"):
            got = self.forward(refused_alerts, rounds=20, lines_at=lines)
        last = [v for _, v, _ in self.values(got, "kiz.forward.error")][-1]
        self.assertEqual(last.count("were not sent: more than 5000"), 1, last)
        total = int(re.search(r"(\d+) Wazuh alerts of 2027-01-15 [\d:]+ UTC were not sent", last).group(1))
        self.assertGreater(total, 100 + 50)        # the first round's drop and later ones together

    def test_an_alert_zabbix_answered_without_taking_it_goes_again(self):
        answers = [json.dumps({"response": "success", "info": ""}).encode(),            # no counts
                   json.dumps({"response": "failed", "info": "processed: 0; failed: 0; total: 0"}).encode(),
                   b""]                                                              # an empty body
        for body in answers:
            with self.subTest(body=body):
                self.clock[0] = T0
                odd = lambda data: (len(body), body) if refused_alerts(data) and self.clock[0] < T0 + 65 else 0
                got = self.forward(odd, rounds=10, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
                self.assertEqual(self.tries(got, "rootkit found")[-1:], [(T0 + 70, True)])

    def test_a_reply_cut_short_or_unreadable_keeps_the_forwarder_running_and_the_alert(self):
        # what is not Zabbix on 10051 (decision-reasons: the network of kiz server's containers): JSON nested too deep
        # for Python, and a header that says more than any answer of Zabbix (it is not read to the end)
        for size, body in ((100, b'{"response": "succ'), (5, b"nope!"), (200_000, b"[" * 200_000),
                           (2 ** 40, b"x" * 65536)):
            with self.subTest(body=body):
                self.clock[0] = T0
                odd = lambda data: (size, body) if refused_alerts(data) and self.clock[0] < T0 + 15 else 0
                got = self.forward(odd, rounds=10, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)],
                                                             5: [alert(10, desc="sshd: brute force")]})
                self.assertEqual([took for _, took in self.tries(got, "rootkit found")].count(True), 1)
                self.assertEqual([took for _, took in self.tries(got, "sshd: brute force")], [True])   # still running

    def short_timeout(self, seconds=0.5):
        self.send_timeout = seconds   # the forwarder's own wait for an answer

    def test_an_answer_bigger_than_zabbixs_is_counted_as_unread_at_once(self):
        # a header that says 1 TB, then silence: not waited on as if Zabbix were away (that would never count a try)
        self.short_timeout()

        def silent(sock):
            sock.sendall(b"ZBXD\x01" + struct.pack("<Q", 2 ** 40))
            time.sleep(1.5)
        odd = lambda data: silent if refused_alerts(data) and self.clock[0] < T0 + 15 else 0
        got = self.forward(odd, rounds=10, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
        self.assertEqual(self.tries(got, "rootkit found"), [(T0 + 10, False), (T0 + 70, True)])

    def test_an_answer_that_trickles_in_is_cut_off_and_counted_as_unread(self):
        # one byte at a time, each before the wait for the next ran out: the whole answer has a deadline
        self.short_timeout()

        def trickle(sock):
            sock.sendall(b"ZBXD\x01" + struct.pack("<Q", 1000))
            for _ in range(8):
                time.sleep(0.2)
                sock.sendall(b" ")
        odd = lambda data: trickle if refused_alerts(data) and self.clock[0] < T0 + 15 else 0
        began = time.monotonic()
        got = self.forward(odd, rounds=10, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
        self.assertLess(time.monotonic() - began, 1.5)
        self.assertEqual(self.tries(got, "rootkit found"), [(T0 + 10, False), (T0 + 70, True)])

    def test_an_answer_whose_header_is_not_the_one_kiz_reads_says_so(self):
        # 0x03: compressed (two 4-byte lengths, not one 8-byte one): read as one, the length would be nonsense
        import zlib
        body = zlib.compress(json.dumps({"response": "success", "info": "processed: 2; failed: 0; total: 2"}).encode())
        odd = lambda data: (lambda sock: sock.sendall(b"ZBXD\x03" + struct.pack("<II", len(body), 80) + body)) \
            if refused_alerts(data) and self.clock[0] < T0 + 15 else 0
        with self.assertLogs(wazuh.log, "WARNING") as logs:
            got = self.forward(odd, rounds=10, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
        self.assertEqual(self.tries(got, "rootkit found"), [(T0 + 10, False), (T0 + 70, True)])
        self.assertTrue([line for line in logs.output if "flags 0x3" in line], logs.output)

    def test_a_configuration_check_nested_too_deep_is_skipped_and_the_alerts_go_on(self):
        deep = '{"rule": {"level": 3, "groups": ["sca"]}, "data": {"sca": ' + "[" * 100_000 + "]" * 100_000 + "}}"
        got = self.forward(lambda data: 0, rounds=5, lines_at={1: [deep], 2: [alert(12, desc="rootkit found")]})
        self.assertEqual([took for _, took in self.tries(got, "rootkit found")], [True])

    def test_an_answer_shorter_than_zabbix_said_is_not_taken_as_its_answer(self):
        # the connection closed before the rest came: what came is not known to be all Zabbix said
        whole = json.dumps({"response": "success", "info": "processed: 2; failed: 0; total: 2"}).encode()
        odd = lambda data: (len(whole) + 50, whole) if refused_alerts(data) and self.clock[0] < T0 + 15 else 0
        got = self.forward(odd, rounds=10, lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
        self.assertEqual(len(self.tries(got, "rootkit found")), 2)

    def test_alerts_zabbix_always_answers_unreadably_are_given_up_and_kiz_says_so(self):
        # something else on 10051, or a broken trapper: tried five times like a refusal, never every round for ever
        with self.assertLogs(wazuh.log, "WARNING") as logs:
            got = self.forward(lambda data: (5, b"nope!"), rounds=200,
                               lines_at={1: [alert(12, desc="rootkit found", ts=NEAR_T0)]})
        self.assertEqual(len(self.tries(got, "rootkit found")), 5)
        self.assertTrue([line for line in logs.output if "could not be read" in line], logs.output)
        self.assertTrue([line for line in logs.output if re.search(r"\b1 Wazuh alert of 2027-01-15\b.*not sent", line)])

    def test_alerts_zabbix_took_just_before_a_stop_are_not_named_as_not_sent(self):
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))

        def stop_at_the_second_request(data):   # the first took 125 alerts; kiz server stops the forwarder now
            if refused_alerts(data) and len(data) < 250:
                os.kill(os.getpid(), signal.SIGTERM)
                return None
            return 0
        with self.assertLogs(wazuh.log, "WARNING") as logs:
            self.forward(stop_at_the_second_request, rounds=None, stop_at=5,
                         lines_at={1: [alert(12, desc=f"event {n:03d}", ts=NEAR_T0) for n in range(130)]})
        stop = [line for line in logs.output if "stopped while they waited" in line]
        self.assertEqual(len(stop), 1, logs.output)
        self.assertRegex(stop[0], r"\b5 Wazuh alerts of 2027-01-15\b")

    def test_a_heartbeat_zabbix_refuses_neither_comes_again_nor_holds_back_the_alerts(self):
        refused = lambda data: sum(v["key"].startswith("kiz.forward.") for v in data)
        with self.assertLogs(wazuh.log, "WARNING") as logs:
            got = self.forward(refused, rounds=40, lines_at={1: [alert(12, desc="rootkit found")],
                                                              30: [alert(10, desc="sshd: brute force")]})
        self.assertEqual(self.tries(got, "rootkit found"), [(T0 + 10, True)])
        self.assertEqual(self.tries(got, "sshd: brute force"), [(T0 + 300, True)])
        clocks = [v["clock"] for _, data, _ in got for v in data if v["key"] == "kiz.forward.alive"]
        self.assertTrue(clocks)
        self.assertEqual(len(clocks), len(set(clocks)))   # a new one comes every minute: an old one is not sent late
        self.assertFalse([line for line in logs.output if "not sent" in line])

    def test_heartbeats_from_while_zabbix_was_unreachable_are_not_sent_once_it_answers(self):
        got = self.forward(lambda data: None if self.clock[0] < T0 + 600 else 0, rounds=70)
        clocks = [v["clock"] for _, data, failed in got if failed == 0 for v in data if v["key"] == "kiz.forward.alive"]
        self.assertTrue(clocks)
        self.assertEqual([c for c in clocks if c < T0 + 600], [])

    def test_a_new_alert_is_sent_at_once_and_not_given_up_with_one_that_waits(self):
        refused = lambda data: refused_alerts(data) if any("rootkit" in v["value"] for v in data) else 0
        got = self.forward(refused, rounds=100, lines_at={1: [alert(12, desc="rootkit found")],
                                                           7: [alert(10, desc="sshd: brute force")]})
        self.assertEqual(self.tries(got, "sshd: brute force"), [(T0 + 70, True)])   # the round the other is due again
        self.assertEqual(len(self.tries(got, "rootkit found")), 5)

    def test_only_the_batch_zabbix_refused_is_sent_again(self):
        once = []

        def refused(data):
            if not once and len(data) < 250 and refused_alerts(data):
                once.append(1)
                return refused_alerts(data)
            return 0
        got = self.forward(refused, rounds=10, lines_at={1: [alert(12, desc=f"event {n:03d}") for n in range(130)]})
        self.assertEqual([len(self.tries(got, f"event {n:03d}")) for n in range(130)], [1] * 125 + [2] * 5)
        self.assertTrue(all(took for n in range(130) for _, took in self.tries(got, f"event {n:03d}")[-1:]))

    def test_alerts_kept_beyond_5000_values_drop_the_oldest_whole_and_the_log_says_how_many_and_when(self):
        lines = [alert(12, desc=f"event {n:04d}", ts=NEAR_T0) for n in range(2600)]
        with self.assertLogs(wazuh.log, "WARNING") as logs:
            got = self.forward(refused_alerts, rounds=8, lines_at={1: lines})
        again = [data for t, data, _ in got if t == T0 + 70 and refused_alerts(data)]
        keys = [v["key"] for data in again for v in data]
        self.assertEqual(len(keys), 5000)
        self.assertEqual(keys, ["wazuh.alert.level", "wazuh.alert"] * 2500)         # no level without its alert
        self.assertEqual(self.tries(got, "event 0099"), [(T0 + 10, False)])
        self.assertEqual(len(self.tries(got, "event 0100")), 2)
        self.assertTrue([line for line in logs.output if re.search(r"\b100 Wazuh alerts of 2027-01-15\b.*not sent", line)],
                        logs.output)

    def test_an_alert_that_came_while_zabbix_was_unreachable_has_its_tries_once_zabbix_answers(self):
        def refused(data):
            if self.clock[0] < T0 + 2000:
                return None
            return refused_alerts(data) if self.clock[0] < T0 + 2065 else 0
        got = self.forward(refused, rounds=230, lines_at={1: [alert(12, desc="rootkit found")]})
        tries = [x for x in self.tries(got, "rootkit found") if x[0] >= T0 + 2000]
        self.assertEqual(tries, [(T0 + 2000, False), (T0 + 2060, False), (T0 + 2180, True)])

    def test_an_alert_refused_once_and_then_unreachable_for_two_hours_still_reaches_zabbix(self):
        def refused(data):
            if self.clock[0] < T0 + 20:
                return refused_alerts(data)
            return None if self.clock[0] < T0 + 7200 else 0
        got = self.forward(refused, rounds=730, lines_at={1: [alert(12, desc="rootkit found")]})
        self.assertEqual([t for t, took in self.tries(got, "rootkit found") if took], [T0 + 7200])

    def test_reasons_said_while_zabbix_was_unreachable_reach_it_as_the_newest_one_only(self):
        # the card shows the last reason only: older ones would pile up in memory for as long as Zabbix is away
        def refused(data):
            if self.clock[0] < T0 + 20:
                return refused_alerts(data)
            return None if self.clock[0] < T0 + 3 * 3600 else 0
        got = self.forward(refused, rounds=3 * 360 + 10, lines_at={1: [alert(12, desc="rootkit found")]})
        reasons = [(t, clock) for t, _, clock in self.values(got, "kiz.forward.error")]
        self.assertEqual(len(reasons), 1, reasons)
        self.assertGreater(reasons[0][1], T0 + 2 * 3600)   # said again within the last hour

    def test_alerts_waiting_when_kiz_server_stops_the_forwarder_are_named_in_the_log(self):
        self.addCleanup(signal.signal, signal.SIGTERM, signal.getsignal(signal.SIGTERM))
        for line in (alert(12, desc="rootkit found", ts=NEAR_T0), guess(ts=NEAR_T0)):
            with self.subTest(line=line), self.assertLogs(wazuh.log, "WARNING") as logs:
                self.forward(refused_alerts, rounds=None, stop_at=3, lines_at={1: [line]})
                self.assertTrue([x for x in logs.output if re.search(r"\b1 Wazuh alert of 2027-01-15\b.*not sent", x)],
                                logs.output)


class SendPendingRetryTest(unittest.TestCase):
    class S:
        def unsay(self, keys): pass

    def pair(self, n):
        return [{"host": "h", "key": "wazuh.alert.level", "value": "12", "clock": n},
                {"host": "h", "key": "wazuh.alert", "value": f"a{n}", "clock": n}]

    @staticmethod
    def texts(items):
        return sorted(i["value"] for i in items if i["key"] == "wazuh.alert")

    def test_a_batch_zabbix_refused_part_of_is_sent_again_whole(self):
        # Zabbix says only how many failed, not which: the accepted ones come twice (the triggers take the max)
        left = wazuh.send_pending(self.pair(1) + self.pair(2), self.S(), send=lambda b: {"failed": 1}, now=lambda: 100.0)
        self.assertEqual(self.texts(left), ["a1", "a2"])
        sent = []
        wazuh.send_pending(left, self.S(), send=lambda b: sent.append(b) or {"failed": 0}, now=lambda: 100.0 + 60)
        self.assertEqual(self.texts([i for b in sent for i in b]), ["a1", "a2"])
        self.assertTrue(all(not k.startswith("_") for b in sent for i in b for k in i))   # Zabbix gets its fields only

    def test_alerts_that_wait_are_not_sent_before_their_time_and_kept_while_zabbix_cannot_be_reached(self):
        left = wazuh.send_pending(self.pair(1), self.S(), send=lambda b: {"failed": 2}, now=lambda: 100.0)
        sent = []

        def down(batch):
            sent.append(batch)
            raise OSError("unreachable")
        left = wazuh.send_pending(left + self.pair(2), self.S(), send=down, now=lambda: 100.0 + 30)
        self.assertEqual(self.texts([i for b in sent for i in b]), ["a2"])
        self.assertEqual(self.texts(left), ["a1", "a2"])

    def test_a_refused_reason_is_not_kept(self):
        error = {"host": "h", "key": "kiz.forward.error", "value": "x", "clock": 1}
        self.assertEqual(wazuh.send_pending([error], self.S(), send=lambda b: {"failed": 1}, now=lambda: 1.0), [])

    def test_a_notice_of_lost_lines_goes_every_round_and_is_never_given_up_with_an_alert(self):
        lost = {"host": "h", "key": "kiz.agent.lost", "value": "x", "clock": 1, "_said": ("005", "d", "lost"),
                "_keep": True}
        sent, left = [], [lost] + self.pair(1)
        for n in range(200):    # 2000 s: the alert is given up after its fifth try
            left = wazuh.send_pending(left, self.S(), send=lambda b: sent.append(b) or {"failed": len(b)},
                                      now=lambda: 100.0 + 10 * n)
        self.assertEqual(sum(1 for b in sent for i in b if i["key"] == "kiz.agent.lost"), 200)
        self.assertEqual(sum(1 for b in sent for i in b if i["key"] == "wazuh.alert"), 5)
        self.assertEqual([i["key"] for i in left], ["kiz.agent.lost"])
        self.assertTrue(all(len({i["key"] == "kiz.agent.lost" for i in b}) == 1 for b in sent))   # never together


if __name__ == "__main__":
    unittest.main()

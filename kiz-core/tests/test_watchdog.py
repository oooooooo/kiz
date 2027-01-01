import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kiz_core import serve
from kiz_core.config import parse

RAW = {"notify": {"channels": {"t": {"type": "webhook", "url": "https://x.invalid"}},
                  "routes": [{"severity": ["high"], "to": ["t"]}]}}


class WatchdogTest(unittest.TestCase):
    def run_ticks(self, results):
        sent = []
        it = iter(results)
        wd = serve.Watchdog(parse(RAW, {}), lambda: next(it), failures=2)
        with mock.patch.object(serve.router, "dispatch", lambda cfg, ev, only=None: sent.append(ev) or {"t": "ok"}):
            for _ in results:
                wd.tick()
        return sent

    def test_alerts_once_after_consecutive_failures_and_once_on_recovery(self):
        down = ["Zabbix API: down"]
        sent = self.run_ticks([[], down, down, down, [], []])
        self.assertEqual([e.resolved for e in sent], [False, True])
        self.assertEqual(sent[0].severity, "high")
        self.assertIn("Zabbix API: down", sent[0].message)
        self.assertEqual(sent[0].title, "kiz: Zabbix is not working")

    def test_a_channel_that_failed_gets_the_alert_at_the_next_tick(self):
        # a channel down when Zabbix broke must still hear of it, and the one that got it only once
        RAW2 = {"notify": {"channels": {"t": {"type": "webhook", "url": "https://x.invalid"},
                                        "s": {"type": "webhook", "url": "https://y.invalid"}},
                           "routes": [{"severity": ["high"], "to": ["t", "s"]}]}}
        calls, answers = [], iter([{"t": "ok", "s": "error: down"}, {"s": "error: down"}, {"s": "ok"}])
        down = ["Zabbix API: down"]
        it = iter([down, down, down, down, down])
        wd = serve.Watchdog(parse(RAW2, {}), lambda: next(it), failures=1)

        def dispatch(cfg, ev, only=None):
            calls.append((ev.resolved, only))
            return next(answers)
        with mock.patch.object(serve.router, "dispatch", dispatch):
            for _ in range(5):
                wd.tick()
        self.assertEqual(calls, [(False, None), (False, ["s"]), (False, ["s"])])

    def run_two_channels(self, checks, answers):
        RAW2 = {"notify": {"channels": {"t": {"type": "webhook", "url": "https://x.invalid"},
                                        "s": {"type": "webhook", "url": "https://y.invalid"}},
                           "routes": [{"severity": ["high"], "to": ["t", "s"]}]}}
        calls, it, ans = [], iter(checks), iter(answers)
        wd = serve.Watchdog(parse(RAW2, {}), lambda: next(it), failures=1)

        def dispatch(cfg, ev, only=None):
            calls.append((ev.resolved, only))
            return next(ans)
        with mock.patch.object(serve.router, "dispatch", dispatch):
            for _ in checks:
                wd.tick()
        return calls

    def test_a_channel_that_missed_the_recovery_gets_it_at_the_next_tick(self):
        down = ["Zabbix API: down"]
        calls = self.run_two_channels([down, [], [], []], [{"t": "ok", "s": "ok"}, {"t": "ok", "s": "error: x"}, {"s": "ok"}])
        self.assertEqual(calls, [(False, None), (True, None), (True, ["s"])])

    def test_a_missed_alert_is_not_sent_once_zabbix_works_again(self):
        # only the recovery goes out then: a late "Zabbix is not working" would be wrong
        down = ["Zabbix API: down"]
        calls = self.run_two_channels([down, [], []], [{"t": "ok", "s": "error: x"}, {"t": "ok", "s": "ok"}])
        self.assertEqual(calls, [(False, None), (True, None)])

    def test_a_missed_recovery_is_not_sent_while_zabbix_is_failing_again(self):
        # recovered, the recovery missed one channel, then Zabbix fails once more (not yet an alert)
        RAW2 = {"notify": {"channels": {"t": {"type": "webhook", "url": "https://x.invalid"},
                                        "s": {"type": "webhook", "url": "https://y.invalid"}},
                           "routes": [{"severity": ["high"], "to": ["t", "s"]}]}}
        down = ["Zabbix API: down"]
        calls, it = [], iter([down, down, [], down])
        ans = iter([{"t": "ok", "s": "ok"}, {"t": "ok", "s": "error: x"}])
        wd = serve.Watchdog(parse(RAW2, {}), lambda: next(it), failures=2)

        def dispatch(cfg, ev, only=None):
            calls.append((ev.resolved, only))
            return next(ans)
        with mock.patch.object(serve.router, "dispatch", dispatch):
            for _ in range(4):
                wd.tick()
        self.assertEqual(calls, [(False, None), (True, None)])

    def test_single_failure_is_ignored(self):
        self.assertEqual(self.run_ticks([["x"], [], ["x"], []]), [])


class RestartTest(unittest.TestCase):
    """kiz-core starts again (./kiz update, a reboot, a crash) while a part is down: its watchdogs go on from what
    they had told, kept in kiz-core's state folder (/var/lib/kiz)."""

    TWO = {"notify": {"channels": {"t": {"type": "webhook", "url": "https://x.invalid"},
                                   "s": {"type": "webhook", "url": "https://y.invalid"}},
                      "routes": [{"severity": ["high"], "to": ["t", "s"]}]}}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.down = {}          # part -> its problem lines; a part not here answers
        self.sent = []          # (title, resolved, only) as each channel was asked
        self.answers = []       # what dispatch answers next; {} (every channel ok) when empty
        self.messages = []      # each message's text, as the channels show it
        self.ids = []           # each message's event id (PagerDuty and webhooks group by it)
        self.asked = []         # the Zabbix address the Zabbix watchdog asked

    def start(self, raw=None):
        """kiz-core as serve() starts it: the Zabbix watchdog and one for each part of the new monitoring."""
        return serve.watchdogs(parse(raw or self.TWO, {}), "http://zabbix.invalid", self.state)

    def tick(self, dogs, times=1):
        def dispatch(cfg, ev, only=None):
            self.sent.append((ev.title, ev.resolved, only))
            self.messages.append(ev.message)
            self.ids.append(ev.event_id)
            answer = self.answers.pop(0) if self.answers else {}
            return {c: answer.get(c, "ok") for c in (only or ["t", "s"])}
        def zabbix(url):
            self.asked.append(url)
            return self.down.get("zabbix", [])
        with mock.patch.object(serve, "self_check", zabbix), \
                mock.patch.object(serve.metrics, "self_check",
                                  lambda names=None: [x for n in names for x in self.down.get(n, [])]), \
                mock.patch.object(serve.router, "dispatch", dispatch):
            for _ in range(times):
                for d in dogs:
                    d.tick()

    def test_the_return_of_a_part_told_down_before_the_restart_is_told(self):
        self.down["zabbix"] = ["Zabbix API: down"]
        self.tick(self.start(), 2)
        self.assertEqual(self.sent, [("kiz: Zabbix is not working", False, None)])
        dogs = self.start()               # kiz-core started again
        del self.down["zabbix"]
        self.tick(dogs)
        self.assertEqual(self.sent[1:], [("kiz: Zabbix is not working", True, None)])
        self.assertEqual(self.messages[-1], "Reachable again.")
        self.assertEqual(self.ids, ["kiz-watchdog", "kiz-watchdog"])
        self.assertEqual(set(self.asked), {"http://zabbix.invalid"})

    def test_a_plain_restart_reads_its_records_without_a_warning(self):
        for down in ({}, {"zabbix": ["Zabbix API: down"]}):
            with self.subTest(down=down):
                self.down = dict(down)
                self.tick(self.start(), 2)
                with self.assertNoLogs("kiz_core.serve", "WARNING"):
                    self.start()

    def test_a_channel_that_missed_the_return_gets_it_after_the_restart_while_the_part_still_works(self):
        self.down["zabbix"] = ["Zabbix API: down"]
        self.tick(self.start(), 2)
        del self.down["zabbix"]
        self.answers = [{"s": "error: down"}]
        self.tick(self.start())
        self.tick(self.start())           # still working: s gets the return
        self.assertEqual(self.sent[1:], [("kiz: Zabbix is not working", True, None),
                                         ("kiz: Zabbix is not working", True, ["s"])])

    def test_a_missed_return_is_not_sent_after_the_restart_once_the_part_fails_again(self):
        self.down["zabbix"] = ["Zabbix API: down"]
        self.tick(self.start(), 2)
        del self.down["zabbix"]
        self.answers = [{"s": "error: down"}]
        self.tick(self.start())
        self.down["zabbix"] = ["Zabbix API: down"]
        self.tick(self.start())           # one failure again: an old "Reachable again." would be wrong
        self.assertEqual(len(self.sent), 2)

    def test_a_part_still_down_after_the_restart_is_not_told_again(self):
        self.down["zabbix"] = ["Zabbix API: down"]
        self.tick(self.start(), 2)
        self.tick(self.start(), 3)
        self.assertEqual(self.sent, [("kiz: Zabbix is not working", False, None)])

    def test_a_channel_that_missed_the_alert_gets_it_after_the_restart(self):
        self.down["zabbix"] = ["Zabbix API: down"]
        self.answers = [{"s": "error: down"}]
        self.tick(self.start(), 2)
        self.tick(self.start())
        self.assertEqual(self.sent, [("kiz: Zabbix is not working", False, None),
                                     ("kiz: Zabbix is not working", False, ["s"])])
        self.tick(self.start())           # s took it: not sent again
        self.assertEqual(len(self.sent), 2)

    def test_one_failure_before_and_one_after_a_restart_is_no_alert(self):
        # ./kiz update restarts Zabbix with kiz-core: it fails as it stops and as it starts, and is not broken
        self.down["zabbix"] = ["Zabbix API: down"]
        self.tick(self.start())
        self.tick(self.start())
        self.assertEqual(self.sent, [])
        self.tick(self.start(), 2)        # two in a row after the restart: told
        self.assertEqual(self.sent, [("kiz: Zabbix is not working", False, None)])

    def test_each_part_remembers_only_itself(self):
        self.down["vmalert"] = ["vmalert: down"]
        self.tick(self.start(), 2)
        self.assertEqual(self.sent, [("kiz: vmalert が動いていません", False, None)])
        dogs = self.start()
        del self.down["vmalert"]
        self.tick(dogs)
        self.assertEqual(self.sent[1:], [("kiz: vmalert が動いていません", True, None)])   # Zabbix: nothing
        self.assertEqual(self.ids, ["kiz-watchdog-vmalert", "kiz-watchdog-vmalert"])
        self.assertEqual(sorted(p.name for p in self.state.iterdir()),
                         ["kiz-watchdog-alertmanager.json", "kiz-watchdog-victoriametrics.json",
                          "kiz-watchdog-vmalert.json", "kiz-watchdog.json"])

    def test_a_channel_removed_from_kiz_toml_since_is_not_asked(self):
        self.down["zabbix"] = ["Zabbix API: down"]
        self.answers = [{"s": "error: down"}]
        self.tick(self.start(), 2)
        one = {"notify": {"channels": {"t": {"type": "webhook", "url": "https://x.invalid"}},
                          "routes": [{"severity": ["high"], "to": ["t"]}]}}
        self.tick(self.start(one), 2)
        self.assertEqual(self.sent, [("kiz: Zabbix is not working", False, None)])

    def test_a_state_folder_that_cannot_be_written_still_lets_the_alert_go(self):
        # a full or read-only disk may be why Zabbix stopped: the alert goes, the watching goes on
        self.state.chmod(0o500)
        self.addCleanup(self.state.chmod, 0o700)
        self.down["zabbix"] = ["Zabbix API: down"]
        dogs = self.start()
        with self.assertLogs("kiz_core.serve", "WARNING") as logs:
            self.tick(dogs, 3)
        self.assertEqual(self.sent, [("kiz: Zabbix is not working", False, None)])
        self.assertIn(f"watchdog kiz-watchdog: {self.state / 'kiz-watchdog.json'} not written: [Errno 13]",
                      "\n".join(logs.output))

    def test_a_record_that_cannot_be_read_starts_over_and_the_watchdog_keeps_working(self):
        for name, text in (("garbage", "{not json"), ("not an object", "[1, 2]"),
                           ("alerted not true or false", '{"alerted": 3, "unsent": [], "last": null}'),
                           ("unsent not a list", '{"alerted": true, "unsent": "s", "last": null}'),
                           ("unsent of other than names", '{"alerted": true, "unsent": [1], "last": null}'),
                           ("last not an event", '{"alerted": true, "unsent": [], "last": 5}'),
                           ("an event of another shape", '{"alerted": true, "last": {"severity": "nope"}}')):
            with self.subTest(name):
                for p in self.state.iterdir():
                    p.unlink()
                self.sent.clear()
                self.down = {"zabbix": ["Zabbix API: down"]}
                for n in ("kiz-watchdog", "kiz-watchdog-victoriametrics", "kiz-watchdog-vmalert",
                          "kiz-watchdog-alertmanager"):
                    (self.state / f"{n}.json").write_text(text)
                with self.assertLogs("kiz_core.serve", "WARNING") as logs:
                    dogs = self.start()
                self.assertIn(f"watchdog kiz-watchdog: {self.state / 'kiz-watchdog.json'} could not be read, starting over: ",
                              "\n".join(logs.output))
                self.tick(dogs, 2)
                self.assertEqual(self.sent, [("kiz: Zabbix is not working", False, None)])
                self.assertEqual(json.loads((self.state / "kiz-watchdog.json").read_text())["alerted"], True)

    def test_without_a_state_folder_it_still_watches(self):
        self.state = self.state / "missing" / "deeper"
        self.down["zabbix"] = ["Zabbix API: down"]
        self.tick(self.start(), 2)
        self.assertEqual(self.sent, [("kiz: Zabbix is not working", False, None)])
        self.assertTrue((self.state / "kiz-watchdog.json").exists())


class ServeKeepsTheRecordsTest(unittest.TestCase):
    def test_kiz_core_keeps_its_watchdogs_records_in_its_state_folder(self):
        class Started(Exception):
            pass
        got = []

        def watchdogs(config, zabbix_url, state_dir):
            got.append(state_dir)
            raise Started
        with mock.patch.object(serve, "watchdogs", watchdogs), self.assertRaises(Started):
            serve.serve(parse(RAW, {}), "http://zabbix.invalid")
        self.assertEqual(got, [serve.STATE_DIR])
        self.assertEqual(serve.STATE_DIR, Path("/var/lib/kiz"))   # the volume kiz-state (compose.yaml)


class HeartbeatTest(unittest.TestCase):
    def test_titles_say_kiz(self):
        cfg = parse(RAW, {})
        for problems, title in [([], "kiz is alive"), (["Zabbix API: down"], "kiz self-check failed")]:
            sent = []
            with mock.patch.object(serve, "self_check", lambda url, p=problems: p), \
                 mock.patch.object(serve.router, "dispatch", lambda c, ev: sent.append(ev) or {}):
                serve.heartbeat(cfg, "http://zabbix")
            self.assertEqual(sent[0].title, title)


if __name__ == "__main__":
    unittest.main()

"""kiz-core's loop (serve.serve), round after round on a clock of the test's: what it looks at, what it tells and
when. Each look's own work is tested in its file."""

from __future__ import annotations

import datetime as dt
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from zoneinfo import ZoneInfo

from kiz_core import serve
from kiz_core.config import parse
from kiz_core.zabbix.api import ZabbixError

TOKYO = ZoneInfo("Asia/Tokyo")
ZABBIX = "http://zabbix.invalid"


class Stop(Exception):
    """the test has seen enough rounds"""


class LoopTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.config = parse({"general": {"site_name": "kiz-sample", "timezone": "Asia/Tokyo", "heartbeat_time": "08:30"},
                             "notify": {"channels": {"t": {"type": "webhook", "url": "https://x.invalid"}},
                                        "routes": [{"severity": ["high", "info"], "to": ["t"]}]}}, {})
        self.down: dict[str, list[str]] = {}      # part -> its problem lines; a part not here answers
        self.answers: list[str] = []              # what the channel answers next; "ok" when empty
        self.told: list[tuple[str, str, bool]] = []   # (the time in Tokyo, title, resolved)
        self.events: list = []                        # the same, whole
        self.only: list[list[str] | None] = []        # the channels asked each time (None: all of the routes')
        self.slept: list[float] = []

    def run_rounds(self, start: str, rounds: int, **patches) -> None:
        """kiz-core started at `start` (Tokyo), for that many rounds"""
        clock = dt.datetime.fromisoformat(start).replace(tzinfo=TOKYO)

        class Clock(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                # without a zone: the machine's, UTC in kiz-core's container
                return clock.astimezone(tz or dt.UTC)

        def sleep(seconds):
            nonlocal clock
            self.slept.append(seconds)
            clock += dt.timedelta(seconds=seconds)
            if len(self.slept) >= rounds:
                raise Stop

        def dispatch(config, event, only=None):
            self.assertIs(config, self.config)
            self.told.append((clock.strftime("%d %H:%M"), event.title, event.resolved))
            self.only.append(only)
            self.events.append(event)
            return {"t": self.answers.pop(0) if self.answers else "ok"}

        def zabbix(url):
            self.assertEqual(url, ZABBIX)
            return self.down.get("zabbix", [])
        syncs = {name: mock.DEFAULT for name in (
            "sync_metrics", "sync_sca", "sync_agent_hosts", "sync_agent_apps", "sync_otel_cards", "sync_scan_retries")}
        with mock.patch.object(serve, "dt", SimpleNamespace(datetime=Clock, timedelta=dt.timedelta)), \
                mock.patch.object(serve.time, "sleep", sleep), mock.patch.object(serve, "STATE_DIR", self.state), \
                mock.patch.object(serve.router, "dispatch", dispatch), mock.patch.object(serve, "self_check", zabbix), \
                mock.patch.object(serve.metrics, "self_check", lambda names: [x for n in names for x in self.down.get(n, [])]), \
                mock.patch.object(serve.metrics, "start"), mock.patch.multiple(serve, **syncs) as self.looks, \
                self.assertRaises(Stop):
            serve.serve(self.config, ZABBIX, Path("/etc/kiz.toml"))

    def test_the_heartbeat_goes_at_the_time_of_kiz_toml_once_a_day(self):
        self.run_rounds("2027-01-01T08:22:00", 2 + 288 + 1)
        self.assertEqual(self.told, [("01 08:30", "kiz is alive", False), ("02 08:30", "kiz is alive", False)])
        # every 5 minutes, but never past the heartbeat's time
        self.assertEqual(self.slept[:3], [300, 180, 300])

    def test_right_before_the_heartbeat_it_does_not_spin(self):
        self.run_rounds("2027-01-01T08:29:59.900000", 1)
        self.assertEqual(self.slept, [1.0])

    def test_a_dead_zabbix_or_part_of_the_new_monitoring_is_told_in_the_second_round_and_its_return_too(self):
        part = next(iter(serve.metrics.PARTS))
        for name, title in (("zabbix", "kiz: Zabbix is not working"), (part, f"kiz: {part} が動いていません")):
            with self.subTest(name=name):
                self.setUp()
                self.down[name] = ["no answer", "its port is closed"]
                self.run_rounds("2027-01-01T12:00:00", 3)
                self.assertEqual(self.told, [("01 12:05", title, False)])
                [event] = self.events
                self.assertEqual((event.severity, event.category, event.host, event.message),
                                 ("high", "selfcheck", "kiz-sample", "no answer\nits port is closed"))
                self.slept.clear()
                self.down.clear()
                self.run_rounds("2027-01-01T13:00:00", 2)      # restarted since: it goes on from its records
                self.assertEqual(self.told[1:], [("01 13:00", title, True)])

    def test_a_channel_that_missed_it_gets_it_in_the_next_round(self):
        self.down["zabbix"] = ["no answer"]
        self.answers = ["error: down"]
        self.run_rounds("2027-01-01T12:00:00", 4)
        self.assertEqual([(at, resolved) for at, _, resolved in self.told], [("01 12:05", False), ("01 12:10", False)])
        self.assertEqual(self.only, [None, ["t"]])

    def test_every_round_takes_every_look_with_the_kiz_toml_it_started_with(self):
        self.run_rounds("2027-01-01T12:00:00", 2)
        for name, args in (("sync_metrics", ()), ("sync_sca", (self.config,)), ("sync_agent_hosts", (self.config,)),
                           ("sync_agent_apps", (self.config,)), ("sync_otel_cards", (self.config,)),
                           ("sync_scan_retries", (self.config, Path("/etc/kiz.toml")))):
            with self.subTest(name=name):
                self.assertEqual(self.looks[name].call_args_list, [mock.call(*args)] * 2)

    def test_each_look_is_told_the_channels_and_the_time_zone_and_one_that_breaks_is_logged_with_why(self):
        for look, module in ((serve.sync_sca, serve.sca), (serve.sync_agent_hosts, serve.agent_hosts),
                             (serve.sync_agent_apps, serve.agent_apps), (serve.sync_otel_cards, serve.otel_cards)):
            with self.subTest(look=look.__name__):
                with mock.patch.object(module, "sync") as sync:
                    look(self.config)
                [call] = sync.call_args_list
                self.assertIs(call.kwargs["notify"].config, self.config)
                self.assertEqual(call.kwargs["tz"], TOKYO)
                with mock.patch.object(module, "sync", side_effect=ValueError("a line it cannot read")), \
                        self.assertLogs("kiz_core.serve", "WARNING") as logs:
                    look(self.config)
                self.assertRegex(logs.records[0].getMessage(), "not updated: ValueError: a line it cannot read$")

    def test_new_monitoring_cards_that_cannot_be_updated_do_not_stop_the_loop(self):
        with mock.patch.object(serve.metrics, "sync", side_effect=ValueError("not JSON")), \
                self.assertLogs("kiz_core.serve", "WARNING") as logs:
            serve.sync_metrics()
        self.assertRegex(logs.records[0].getMessage(), "not updated: ValueError: not JSON$")

    def test_the_scans_alerts_that_cannot_be_sent_again_are_logged_with_why(self):
        from kiz_core.findings import publish
        with mock.patch.object(publish, "retry_scans", side_effect=OSError(5, "Input/output error")), \
                self.assertLogs("kiz_core.serve", "WARNING") as logs:
            serve.sync_scan_retries(self.config)
        self.assertRegex(logs.records[0].getMessage(), r"not sent again: OSError: \[Errno 5\] Input/output error$")

    def test_a_kiz_toml_that_cannot_be_read_again_is_said_once_a_round_with_its_path_and_why(self):
        from kiz_core.findings import publish
        path = self.state / "kiz.toml"
        path.write_text("[notify\n", encoding="utf-8")
        with mock.patch.object(publish, "retry_scans", lambda directory, notifier: [notifier() for _ in range(3)]), \
                self.assertLogs("kiz_core.serve", "WARNING") as logs:
            serve.sync_scan_retries(self.config, path)
        [record] = logs.records
        self.assertIn(f"{path} could not be read again (ConfigError; fix config/kiz.toml on kiz server)", record.getMessage())


class SelfCheckTest(unittest.TestCase):
    """What the watchdog and the heartbeat ask Zabbix, with a real port and a stand-in API"""

    def test_a_dead_api_and_a_dead_server_are_each_told_with_why(self):
        with socket.create_server(("127.0.0.1", 0)) as listening:
            alive = listening.getsockname()
            for api_error in (None, ZabbixError("no answer")):
                with self.subTest(api_error=api_error), mock.patch.object(serve.ZabbixAPI, "version", side_effect=api_error):
                    self.assertEqual(serve.self_check(ZABBIX, alive), ["Zabbix API: no answer"] if api_error else [])
        with mock.patch.object(serve.ZabbixAPI, "version", side_effect=ZabbixError("no answer")):
            api, server = serve.self_check(ZABBIX, alive)       # its port is closed now
        self.assertEqual(api, "Zabbix API: no answer")
        self.assertRegex(server, rf"^Zabbix server 127\.0\.0\.1:{alive[1]}: .*refused")

    def test_the_heartbeat_says_what_is_wrong_and_goes_the_way_of_its_kind(self):
        config = parse({"general": {"site_name": "kiz-sample"},
                        "notify": {"channels": {"t": {"type": "webhook", "url": "https://x.invalid"}},
                                   "routes": [{"severity": ["high"], "to": ["t"]}]}}, {})
        for problems, kind, words in (([], ("info", "heartbeat"), "Daily heartbeat"),
                                      (["Zabbix API: a", "Zabbix server b"], ("high", "selfcheck"),
                                       "Zabbix API: a\nZabbix server b")):
            with self.subTest(problems=problems), mock.patch.object(serve, "self_check", return_value=problems), \
                    mock.patch.object(serve.router, "dispatch") as dispatch:
                serve.heartbeat(config, ZABBIX)
                [event] = [c.args[1] for c in dispatch.call_args_list]
                self.assertEqual((event.severity, event.category, event.host), (*kind, "kiz-sample"))
                self.assertIn(words, event.message)


if __name__ == "__main__":
    unittest.main()

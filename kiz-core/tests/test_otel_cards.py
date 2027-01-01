"""Cards for the target servers' Collectors that kiz-core makes from what the gateway and ./kiz agent-key noted:
a server given a token whose values never came, a certificate the server did not renew, a server silent for longer
than vmalert looks back (30 days). The user sees them on the dashboard and in one message each."""

import datetime as dt
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from kiz_core import findings as store
from kiz_core import otel_cards

DAY = 86400
NOW = 1_800_000_000.0
TZ = dt.timezone(dt.timedelta(hours=9))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.seen = self.d / "seen.json"
        self.enrolled = self.d / "otel-tokens.json"
        self.found = self.d / "findings"
        self.found.mkdir()
        self.told = []

    def write_seen(self, data):
        self.seen.write_text(json.dumps(data))

    def write_tokens(self, data):
        self.enrolled.write_text(json.dumps(data))

    def sync(self, now=NOW):
        def notify(event, only=None):
            self.told.append(event)
            return {"teams-sec": "ok"}   # router.dispatch: each channel's answer
        return otel_cards.sync(seen=self.seen, enrolled=self.enrolled, findings_dir=self.found, notify=notify,
                               tz=TZ, now=now, unsent_path=self.d / "unsent.json")

    def cards(self):
        got = store.previous(otel_cards.SOURCE, self.found)
        return {(f["asset"], f["key"]): f for f in (got or {}).get("findings") or []}

    def ok(self, end_in_days=6, seen_ago=60):
        return {"lastSeen": NOW - seen_ago, "notAfter": NOW + end_in_days * DAY, "serial": "1",
                "machines": {"0123456789abcdef": NOW - seen_ago}}


class NeverSentTest(Base):
    def test_a_server_given_a_token_half_an_hour_ago_whose_values_never_came_is_a_card_and_one_message(self):
        self.write_seen({})
        self.write_tokens({"app01": NOW - 31 * 60})
        self.sync()
        card = self.cards()[("app01", "otel|never")]
        self.assertEqual(card["level"], "high")
        self.assertIn("app01", card["cause"])
        self.assertIn("./kiz scan app01", [s["cmd"] for s in card["steps"]])
        self.assertEqual(len(self.told), 1)
        self.sync(NOW + 300)   # the next round: told once
        self.assertEqual(len(self.told), 1)

    def test_a_token_given_less_than_half_an_hour_ago_is_no_card_yet(self):
        self.write_seen({})
        self.write_tokens({"app01": NOW - 29 * 60})
        self.sync()
        self.assertEqual(self.cards(), {})
        self.assertEqual(self.told, [])

    def test_the_card_goes_once_the_server_sends(self):
        self.write_seen({})
        self.write_tokens({"app01": NOW - 3600})
        self.sync()
        self.write_seen({"app01": self.ok()})
        self.sync(NOW + 300)
        self.assertEqual(self.cards(), {})

    def test_a_server_that_sent_before_its_new_token_is_no_never_card(self):
        self.write_seen({"app01": self.ok(seen_ago=2 * 3600)})
        self.write_tokens({"app01": NOW - 3600})
        self.sync()
        self.assertNotIn(("app01", "otel|never"), self.cards())


class CertificateTest(Base):
    def test_a_certificate_with_fewer_than_4_days_left_is_a_card_saying_when_it_ends(self):
        self.write_seen({"app01": self.ok(end_in_days=3)})
        self.write_tokens({})
        self.sync()
        card = self.cards()[("app01", "otel|renewal")]
        self.assertEqual(card["level"], "high")
        self.assertIn("kiz-otel-renew", " ".join(s["cmd"] for s in card["steps"]))
        self.assertEqual(len(self.told), 1)

    def test_a_certificate_renewed_in_time_is_no_card(self):
        self.write_seen({"app01": self.ok(end_in_days=6)})
        self.write_tokens({})
        self.sync()
        self.assertEqual(self.cards(), {})

    def test_an_ended_certificate_says_it_ended_and_how_to_get_a_new_one(self):
        self.write_seen({"app01": self.ok(end_in_days=-1, seen_ago=2 * DAY)})
        self.write_tokens({})
        self.sync()
        card = self.cards()[("app01", "otel|ended")]
        self.assertIn("切れ", card["title"] + card["cause"])
        self.assertIn("./kiz scan app01", [s["cmd"] for s in card["steps"]])


class SilentLongTest(Base):
    def test_a_server_silent_for_more_than_30_days_is_a_card_vmalert_no_longer_gives(self):
        self.write_seen({"app01": self.ok(end_in_days=-20, seen_ago=31 * DAY)})
        self.write_tokens({})
        self.sync()
        card = self.cards()[("app01", "otel|silent")]
        self.assertEqual(card["level"], "high")
        self.assertIn("ssh -- app01 uptime", [s["cmd"] for s in card["steps"]])
        self.assertNotIn(("app01", "otel|renewal"), self.cards())   # one card says the server is gone

    def test_a_server_silent_for_less_than_30_days_is_left_to_vmalert(self):
        self.write_seen({"app01": self.ok(seen_ago=29 * DAY, end_in_days=-22)})
        self.write_tokens({})
        self.sync()
        self.assertNotIn(("app01", "otel|silent"), self.cards())

    def test_a_name_kiz_gives_no_certificate_makes_no_card_nor_command(self):
        """seen.json is the gateway's, written with certificate names only: another name is a damaged or edited
        file, and must not reach a card's text or a command the user copies."""
        self.write_seen({"a;b": self.ok(end_in_days=-20, seen_ago=31 * DAY), "kiz-server": self.ok(end_in_days=1)})
        self.write_tokens({"x y": NOW - DAY})
        self.sync()
        self.assertEqual(self.cards(), {})


class TransitionTest(Base):
    def test_a_certificate_that_ends_is_told_again_with_its_new_remedy(self):
        """Near its end: look at the renewal on the server. Ended: run the line again. Two remedies, two messages."""
        self.write_seen({"app01": self.ok(end_in_days=1)})
        self.write_tokens({})
        self.sync()
        self.assertEqual(len(self.told), 1)
        # it sent until its end (a minute before), then the gateway refused it
        self.write_seen({"app01": {"lastSeen": NOW + DAY - 60, "notAfter": NOW + DAY, "serial": "1"}})
        self.sync(NOW + 2 * DAY)
        self.assertEqual(len(self.told), 2)
        self.assertIn(("app01", "otel|ended"), self.cards())
        self.assertNotIn(("app01", "otel|renewal"), self.cards())

    def test_exactly_half_an_hour_after_the_token_is_a_card(self):
        self.write_seen({})
        self.write_tokens({"app01": NOW - 30 * 60})
        self.sync()
        self.assertIn(("app01", "otel|never"), self.cards())

    def test_the_messages_go_as_the_monitoring_s(self):
        """routed like the monitoring's own alerts (category metrics), not like a scan"""
        self.write_seen({"app01": self.ok(end_in_days=1)})
        self.write_tokens({})
        self.sync()
        self.assertEqual(self.told[0].category, "metrics")


class SilentServerTest(Base):
    def test_a_server_that_stopped_sending_gets_no_renewal_card_vmalert_says_it(self):
        """A server off (or the gateway down) for 3 days: vmalert's 'values do not come' says it; a renewal card
        would send a second message with commands for a machine that may be off."""
        self.write_seen({"app01": self.ok(end_in_days=3, seen_ago=3 * 3600)})
        self.write_tokens({})
        self.sync()
        self.assertEqual(self.cards(), {})

    def test_a_token_record_that_cannot_be_read_keeps_its_cards_and_the_others_are_made(self):
        self.write_seen({})
        self.write_tokens({"app01": NOW - 3600})
        self.sync()
        self.enrolled.write_text("{damaged")
        self.write_seen({"app02": self.ok(end_in_days=1)})
        self.sync(NOW + 300)
        self.assertEqual(set(self.cards()), {("app01", "otel|never"), ("app02", "otel|renewal")})


class ShapeTest(Base):
    def test_one_server_s_damaged_times_do_not_stop_another_s_card(self):
        self.write_seen({"app01": {"lastSeen": NOW - 60, "notAfter": -1e300}, "app04": {"lastSeen": float("nan"), "notAfter": NOW},
                         "app02": self.ok(end_in_days=1)})
        self.write_tokens({"app03": float("inf")})
        self.sync()
        self.assertIn(("app02", "otel|renewal"), self.cards())

    def test_a_server_the_gateway_forgot_is_still_the_one_kiz_core_saw(self):
        """The gateway puts a damaged seen.json aside and starts a new one: a server it lost is not 'never sent',
        and its card stays."""
        self.write_seen({"app01": self.ok(end_in_days=1)})
        self.write_tokens({"app01": NOW - DAY})
        self.sync()
        self.seen.unlink()
        self.sync(NOW + 300)
        self.assertEqual(set(self.cards()), {("app01", "otel|renewal")})
        self.write_seen({})
        self.sync(NOW + 600)
        self.assertEqual(set(self.cards()), {("app01", "otel|renewal")})
        self.assertEqual(len(self.told), 1)

    def test_an_install_from_before_with_servers_and_no_token_record_gets_their_cards(self):
        self.write_seen({"app01": self.ok(end_in_days=1), "app02": self.ok()})
        self.sync()
        self.assertEqual(set(self.cards()), {("app01", "otel|renewal")})


class UnreadableTest(Base):
    def test_a_record_that_cannot_be_read_keeps_the_cards_shown(self):
        self.write_seen({"app01": self.ok(end_in_days=3)})
        self.write_tokens({})
        self.sync()
        self.seen.write_text("{not json")
        self.sync(NOW + 300)
        self.assertIn(("app01", "otel|renewal"), self.cards())

    def test_no_files_yet_is_no_card(self):
        self.sync()
        self.assertEqual(self.cards(), {})


class NoteTokenTest(unittest.TestCase):
    """./kiz agent-key --print otel <name> on kiz server notes the name in kiz-core (python -m kiz_core otel-token)."""

    def run_core(self, *args, state):
        env = dict(os.environ, KIZ_STATE_DIR=str(state), PYTHONPATH=str(Path(__file__).resolve().parents[1]))
        return subprocess.run([sys.executable, "-m", "kiz_core", "otel-token", *args], env=env,
                              capture_output=True, text=True, timeout=60)

    def test_the_name_is_noted_with_when(self):
        state = Path(tempfile.mkdtemp())
        r = self.run_core("app01", state=state)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads((state / "otel-tokens.json").read_text())
        self.assertAlmostEqual(data["app01"], __import__("time").time(), delta=60)

    def test_other_servers_stay_and_a_new_token_keeps_the_first_one_s_time(self):
        state = Path(tempfile.mkdtemp())
        (state / "otel-tokens.json").write_text(json.dumps({"app01": 1_700_000_000.0, "app02": 1_700_000_100.0}))
        self.assertEqual(self.run_core("app02", state=state).returncode, 0)
        self.assertEqual(json.loads((state / "otel-tokens.json").read_text()),
                         {"app01": 1_700_000_000.0, "app02": 1_700_000_100.0})

    def test_a_record_that_cannot_be_read_is_left_as_it_is_and_no_token_is_noted(self):
        state = Path(tempfile.mkdtemp())
        (state / "otel-tokens.json").write_text("{damaged")
        r = self.run_core("app01", state=state)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot be read", r.stderr)
        self.assertEqual((state / "otel-tokens.json").read_text(), "{damaged")

    def test_a_name_kiz_gives_no_token_is_not_noted(self):
        state = Path(tempfile.mkdtemp())
        for name in ("kiz-server", "../x", "a", "-x", "a b"):
            with self.subTest(name=name):
                self.assertNotEqual(self.run_core(name, state=state).returncode, 0)
        self.assertFalse((state / "otel-tokens.json").exists())



class KizCoreLoopTest(Base):
    """What kiz-core's loop does every 5 minutes (serve.sync_otel_cards), up to the message and the dashboard."""

    def test_the_loop_stores_the_card_sends_one_message_and_the_dashboard_shows_it(self):
        import http.client
        import threading
        from http.server import ThreadingHTTPServer
        from unittest import mock

        from kiz_core import serve
        from kiz_core.dashboard import server
        from tests.test_dashboard import FakeAPI

        now = time.time()   # the loop reads the clock
        self.write_seen({"app01": {"lastSeen": now - 60, "notAfter": now + 2 * DAY, "serial": "1"}})
        self.write_tokens({})
        cfg = mock.Mock(timezone="Asia/Tokyo", channels={"teams": object()})
        with mock.patch.object(otel_cards, "SEEN", self.seen), mock.patch.object(otel_cards, "TOKENS", self.enrolled), \
                mock.patch.object(otel_cards, "STATE_DIR", self.d), mock.patch.object(store, "FINDINGS_DIR", self.found), \
                mock.patch.object(serve.router, "dispatch", return_value={"teams": "ok"}) as dispatch:
            serve.sync_otel_cards(cfg)
            serve.sync_otel_cards(cfg)
        self.assertEqual(len(dispatch.call_args_list), 1)
        self.assertIn("app01", dispatch.call_args.args[1].message)
        api = FakeAPI([], [], [])
        p = mock.patch.object(server.Source, "_api", lambda _: api)
        p.start()
        self.addCleanup(p.stop)
        source = server.Source("http://zabbix.invalid/x", findings_dir=self.found)   # where kiz-core saved them
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.handler_for(source))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
        c.request("GET", "/api/state", headers={"Host": "localhost"})
        st = json.loads(c.getresponse().read())
        g = [g for g in st["groups"] if g["key"] == "other|otel|renewal"]
        self.assertEqual(len(g), 1, [x["key"] for x in st["groups"]])
        self.assertEqual([h["name"] for h in g[0]["hosts"]], ["app01"])

    def test_the_loop_calls_it_every_round_and_a_failure_is_logged_not_raised(self):
        import inspect
        from unittest import mock

        from kiz_core import serve
        self.assertIn("sync_otel_cards(config)", inspect.getsource(serve.serve))
        cfg = mock.Mock(timezone="Asia/Tokyo", channels={})
        with mock.patch.object(otel_cards, "sync", side_effect=RuntimeError("x")), self.assertLogs(serve.log, "WARNING"):
            serve.sync_otel_cards(cfg)


class SecondReviewTest(Base):
    def test_a_huge_number_or_a_damaged_kept_view_does_not_stop_another_server_s_card(self):
        self.write_seen({"app01": {"lastSeen": 10 ** 400, "notAfter": NOW}, "app02": self.ok(end_in_days=1)})
        (self.d / "otel-view.json").write_text(json.dumps({"app03": {"lastSeen": None, "notAfter": NOW + DAY}}))
        self.write_tokens({})
        self.sync()
        self.assertIn(("app02", "otel|renewal"), self.cards())

    def test_a_server_that_sends_loses_its_never_card_while_the_token_record_cannot_be_read(self):
        self.write_seen({})
        self.write_tokens({"app01": NOW - 3600})
        self.sync()
        self.enrolled.write_text("{damaged")
        self.write_seen({"app01": self.ok()})
        self.sync(NOW + 300)
        self.assertEqual(self.cards(), {})

    def test_a_view_that_cannot_be_written_still_makes_the_cards(self):
        (self.d / "otel-view.json").mkdir()   # cannot be written over
        self.write_seen({"app02": self.ok()})
        self.write_tokens({"app01": NOW - 3600})
        self.sync()
        self.assertIn(("app01", "otel|never"), self.cards())

    def test_an_old_deadline_of_a_server_silent_long_before_it_is_not_said_to_have_ended(self):
        """The gateway was down for days: the server renewed with the CA meanwhile, kiz-core only has the old end."""
        self.write_seen({"app01": self.ok(end_in_days=-1, seen_ago=4 * DAY)})
        self.write_tokens({})
        self.sync()
        self.assertNotIn(("app01", "otel|ended"), self.cards())

    def test_the_renewal_card_turns_the_timer_on_for_the_next_boots_too(self):
        self.write_seen({"app01": self.ok(end_in_days=3)})
        self.write_tokens({})
        self.sync()
        cmds = " ".join(s["cmd"] for s in self.cards()[("app01", "otel|renewal")]["steps"])
        self.assertIn("systemctl enable --now kiz-otel-renew.timer", cmds)


if __name__ == "__main__":
    unittest.main()

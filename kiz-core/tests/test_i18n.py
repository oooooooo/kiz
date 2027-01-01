"""The dashboard in Japanese or English: kiz.toml's [general] lang is kiz server's default (./kiz passes it to the
dashboard as KIZ_LANG, with KIZ_TIMEZONE), and each viewer can switch (the page sends ?lang=). Moved to both
languages so far: kiz's own problem "not all forwarded and kept" and the reasons it shows."""
import datetime as dt
import http.client
import json
import re
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from kiz_core import config, wazuh
from kiz_core.config import ConfigError
from kiz_core.dashboard import server
from kiz_core.zabbix import wazuhmon
from tests.test_dashboard import FakeAPI, host, prob, trig

REPO = Path(__file__).resolve().parents[2]
EXAMPLE = REPO / "config" / "kiz.example.toml"
PAGE = REPO / "kiz-core" / "kiz_core" / "dashboard" / "static" / "index.html"
KIZ = [{"tag": "scope", "value": "kiz"}, {"tag": "source", "value": "kiz"}]
CLOCK = int(dt.datetime(2027, 1, 15, 8, 0, 5, tzinfo=dt.timezone.utc).timestamp())   # 17:00 in Tokyo


def alerts(*clocks):
    """The forwarder's values for one alert at each clock (wazuh.items_for)."""
    lines = [json.dumps({"timestamp": dt.datetime.fromtimestamp(c, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
                         "rule": {"level": 12, "description": f"x{c}", "id": "1"}, "agent": {"name": "web-01"}})
             for c in clocks]
    return wazuh.items_for(lines)


def given_up(*clocks):
    """What wazuh-forward says of alerts it gave up after its five tries (its own code)."""
    pending, lost = alerts(*clocks), []
    for t in (0.0, 60.0, 180.0, 420.0, 900.0):
        pending = wazuh.send_pending(pending, None, send=lambda b: {"processed": 0, "failed": len(b)},
                                     now=lambda: t, lost=lost)
    assert not pending
    return wazuh.waiting_reason([], lost, 900.0)


def waiting(*clocks):
    pending = wazuh.send_pending(alerts(*clocks), None, send=lambda b: {"processed": 0, "failed": len(b)},
                                 now=lambda: 0.0)
    return wazuh.waiting_reason(pending, [], 0.0)


def dropped(n):
    lost = []
    with mock.patch.object(wazuh, "KEEP_VALUES", 4):
        wazuh.send_pending(alerts(*[CLOCK + i for i in range(n + 2)]), None,
                           send=lambda b: {"processed": 0, "failed": len(b)}, now=lambda: 0.0, lost=lost)
        return wazuh.waiting_reason([], lost, 0.0)


def save_failed():
    """read_batch's reason when neither the read position nor the kiz agents' lines can be kept (its own code)."""
    class Tail:
        def read(self, save=True): return ["x"]
        def save(self): raise OSError(28, "No space left on device")

    class Checks:
        data, kiz_unsaved = {}, False
        def feed(self, lines): return True
        def save(self, path): raise OSError(28, "No space left on device")

    class Spool:
        error = "kiz server could not keep the kiz agent's lines of app01 (No space left on device); app02 (Permission denied)"
        def feed(self, lines): return []
    return wazuh.read_batch(Tail(), Checks(), Path("/nonexistent"), Spool())[2]


class SiteLanguageTest(unittest.TestCase):
    def load(self, text):
        d = Path(tempfile.mkdtemp())
        (d / "kiz.toml").write_text(text)
        return config.load(d / "kiz.toml", env={"TEAMS_SEC_URL": "https://example.invalid/x"})

    def test_the_example_says_japanese_and_english_is_taken(self):
        text = EXAMPLE.read_text()
        self.assertIn('lang = "ja"', text)
        self.assertEqual(self.load(text.replace('lang = "ja"', 'lang = "en"')).lang, "en")

    def test_an_installed_kiz_toml_without_lang_is_japanese(self):
        self.assertEqual(self.load(re.sub(r'(?m)^lang = "ja"\n', "", EXAMPLE.read_text())).lang, "ja")

    def test_a_language_kiz_does_not_have_is_refused_by_name(self):
        with self.assertRaises(ConfigError) as e:
            self.load(EXAMPLE.read_text().replace('lang = "ja"', 'lang = "fr"'))
        self.assertIn("general.lang", str(e.exception))
        self.assertIn('"ja" or "en"', str(e.exception))


class CheckConfigTest(unittest.TestCase):
    def test_check_config_refuses_a_language_kiz_does_not_have(self):
        # ./kiz install and ./kiz update stop on it (scripts/install.sh, scripts/update.sh)
        import os
        import subprocess
        import sys
        d = Path(tempfile.mkdtemp())
        (d / "kiz.toml").write_text(EXAMPLE.read_text().replace('lang = "ja"', 'lang = "fr"'))
        r = subprocess.run([sys.executable, "-m", "kiz_core", "--config", str(d / "kiz.toml"), "check-config"],
                           capture_output=True, text=True, cwd=REPO / "kiz-core",
                           env={**os.environ, "TEAMS_SEC_URL": "https://example.invalid/x"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("general.lang", r.stderr)


class ReasonTest(unittest.TestCase):
    """Every reason the forwarder makes, from its own code: a change of its words fails here, not on the screen."""

    def ja(self, text):
        return server.i18n.reason(text, "ja", "Asia/Tokyo")

    def en(self, text):
        return server.i18n.reason(text, "en", "Asia/Tokyo")

    def test_alerts_given_up(self):
        r = given_up(CLOCK, CLOCK + 30, CLOCK + 600)
        self.assertEqual(self.ja(r), "Zabbix が 3 件のアラート（2027-01-15 17:00〜17:10）の一部か全部を 5 回断りました。"
                                     "kiz server は送り直すのをやめました（Zabbix が受け取った分もあります。侵入検知の画面には残っています）")
        self.assertEqual(self.en(r), "Zabbix refused up to 3 Wazuh alerts of 2027-01-15 17:00 to 17:10 "
                                     "(Asia/Tokyo) 5 times; they were not sent (Wazuh's own screen still has them)")

    def test_the_english_steps_word_is_in_both_refusals(self):
        from kiz_core.dashboard import runbook
        step = next(s["text"] for s in runbook.forward_card("en")["steps"] if s["cmd"] == "./kiz update")
        word = re.search(r"says (\w+)", step).group(1)
        self.assertIn(word, self.en(waiting(CLOCK)))
        self.assertIn(word, self.en(given_up(CLOCK)))

    def test_alerts_whose_answer_could_not_be_read_are_not_said_to_be_refused(self):
        pending = wazuh.send_pending(alerts(CLOCK), None, now=lambda: 0.0,
                                     send=lambda b: {"processed": 0, "failed": len(b), "unread": "x"})
        r = wazuh.waiting_reason(pending, [], 0.0)
        self.assertNotIn("refused", r)
        self.assertIn("could not be read", r)
        self.assertEqual(self.ja(r), "Zabbix の返事を読めなかったため、kiz server が 1 件のアラート（2027-01-15 17:00）を"
                                     "送り直しています")

    def test_a_kiz_agents_folder_that_could_not_be_opened_is_japanese(self):
        r = "kiz server could not save kiz server could not keep the kiz agent's lines of app01 (its folder could not be opened)"
        self.assertEqual(self.ja(r), "kiz server が保存できなかったもの：kiz agent の行（app01（保存先のフォルダを開けませんでした））")

    def test_many_servers_keep_the_reason_short_and_the_alerts_first(self):
        spool = wazuh.Spool(Path(tempfile.mkdtemp()))
        spool.waiting = {f"{n:03d}": {"name": f"app{n:02d}", "why": "No space left on device"} for n in range(40)}
        r = wazuh.forward_reason(spool.error, waiting(CLOCK))
        self.assertLess(len(r), 1000)
        self.assertTrue(r.startswith("Zabbix refused 1 Wazuh alert"), r)   # what the card's steps point at
        self.assertIn("app00 (No space left on device)", r)
        self.assertIn("and 35 more servers", r)
        self.assertIn("、ほか 35 台", self.ja(r))
        self.assertNotIn("; ", self.ja(r))                                # Japanese joins with 、

    def test_a_reason_cut_at_1000_characters_is_not_half_translated(self):
        cut = ("kiz server could not save the OS configuration checks: " + "x" * 2000)[:1000]
        self.assertEqual(self.ja(cut), cut)

    def test_one_alert_and_a_utc_day_that_is_two_days_in_tokyo(self):
        late = int(dt.datetime(2027, 1, 15, 14, 30, tzinfo=dt.timezone.utc).timestamp())   # 23:30 in Tokyo
        r = given_up(late, late + 3600)
        self.assertIn("2 件のアラート（2027-01-15 23:30〜2027-01-16 00:30）", self.ja(r))
        self.assertIn("1 Wazuh alert of 2027-01-15 17:00 (Asia/Tokyo)", self.en(given_up(CLOCK)))

    def test_alerts_that_wait_and_alerts_dropped(self):
        self.assertEqual(self.ja(waiting(CLOCK)), "Zabbix が 1 件のアラート（2027-01-15 17:00）を断りました。"
                                                  "kiz server が送り直しています")
        # 4 values are 2 alerts: the user counts alerts, not Zabbix's values
        self.assertEqual(self.ja(dropped(1)), "Zabbix に送るのを待つアラートが上限（2 件）を超えたため、kiz server は古い方の "
                                              "1 件のアラート（2027-01-15 17:00）を送るのをやめました（侵入検知の画面には残っています）")

    def test_the_cards_step_names_words_both_refusals_say(self):
        # "set kiz server up again" is for alerts Zabbix keeps refusing, waiting or given up
        from kiz_core.dashboard import runbook
        step = next(s["text"] for s in runbook.forward_card("ja")["steps"] if s["cmd"] == "./kiz update")
        word = re.search(r"「(.+?)」", step).group(1)
        self.assertIn(word, self.ja(waiting(CLOCK)))
        self.assertIn(word, self.ja(given_up(CLOCK)))

    def test_what_could_not_be_saved_is_japanese_and_keeps_the_systems_own_words_and_names(self):
        r = save_failed()
        ja = self.ja(r)
        self.assertEqual(ja, "kiz server が保存できなかったもの：kiz agent の行（app01 (No space left on device)、app02 "
                             "(Permission denied)）、OS の設定の検査の結果（No space left on device）")
        self.assertEqual(self.en(r), r)                              # English as it came

    def test_reasons_joined_as_the_forwarder_joins_them(self):
        r = "; ".join([save_failed(), waiting(CLOCK)])
        self.assertTrue(self.ja(r).endswith("（No space left on device）。Zabbix が 1 件のアラート（2027-01-15 17:00）を"
                                            "断りました。kiz server が送り直しています"))   # sentences end with 。
        self.assertEqual(self.ja(wazuh.forward_reason(save_failed(), waiting(CLOCK))).count("。kiz server が保存できなかった"), 1)

    def test_a_reason_of_an_older_kiz_or_cut_at_1000_characters_is_shown_as_it_came(self):
        old = "Zabbix refused up to 3 Wazuh alerts of 2027-01-14 to 2027-01-15 5 times; they were not sent (Wazuh's own screen still has them)"
        self.assertEqual(self.ja(old), old)
        cut = given_up(CLOCK)[:60]
        self.assertEqual(self.ja(cut), cut)
        self.assertEqual(self.ja("something new"), "something new")


class DashboardLanguageTest(unittest.TestCase):
    def serve(self, reason: str | None, env=None, share=None, name=wazuhmon.FORWARD):
        t = trig("31", wazuhmon.FORWARD, [1], prio="4", tags=KIZ)
        t["comments"] = next(x[3]["comments"] for x in wazuhmon.KIZ_TRIGGERS if x[0] == wazuhmon.FORWARD)   # its own
        items = [{"hostid": "1", "key_": "kiz.forward.alive", "lastvalue": "1", "lastclock": str(CLOCK - 100)}]
        if reason is not None:
            items.append({"hostid": "1", "key_": "kiz.forward.error", "lastvalue": reason, "lastclock": str(CLOCK)})
        self.api = FakeAPI([host(1)], [prob(1, "31", "4", name)], [t], items=items)
        p = mock.patch.object(server.Source, "_api", lambda _: self.api)
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.dict("os.environ", {**(env or {}), **(share or {})}, clear=False):
            handler = server.handler_for(server.Source("http://zabbix.invalid/api_jsonrpc.php"))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return httpd.server_address[1]

    def get(self, port, path, hostname="localhost"):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", path, headers={"Host": hostname})
        r = c.getresponse()
        return r.status, r.read()

    def state(self, port, path="/api/state"):
        st = json.loads(self.get(port, path)[1])
        return st, next(g for g in st["groups"] if g["key"].endswith("|" + wazuhmon.FORWARD))

    EN = {"KIZ_LANG": "en", "KIZ_TIMEZONE": "Asia/Tokyo"}
    JA = {"KIZ_LANG": "ja", "KIZ_TIMEZONE": "Asia/Tokyo"}

    def test_kiz_servers_language_is_the_default_and_times_are_in_its_time_zone(self):
        st, g = self.state(self.serve(given_up(CLOCK), self.EN))
        self.assertEqual(st["lang"], "en")
        self.assertEqual(g["next"], "Check kiz server's disk and parts")
        self.assertIn("./kiz update", [s["cmd"] for s in g["steps"]])
        self.assertTrue(all(ord(ch) < 128 for s in g["steps"] for ch in s["text"]), g["steps"])
        self.assertIn("35 minutes", g["verify"])
        self.assertEqual(g["evidence"], ["Last reason (2027-01-15 17:00 Asia/Tokyo): Zabbix refused up to 1 Wazuh alert of 2027-01-15 "
                                         "17:00 (Asia/Tokyo) 5 times; they were not sent (Wazuh's own screen still has them)"])

    def test_no_japanese_reaches_an_english_viewer_on_the_card_and_no_english_a_japanese_one(self):
        cjk = re.compile(r"[\u3000-\u30ff\u4e00-\u9fff\uff00-\uffef]")

        def texts(v):
            if isinstance(v, str):
                yield v
            elif isinstance(v, dict):
                for k, x in v.items():
                    if k not in ("hosts", "reason"):   # the places as they are named; the reason as it came
                        yield from texts(x)
            elif isinstance(v, list):
                for x in v:
                    yield from texts(x)
        port = self.serve(given_up(CLOCK), self.EN)
        _, en = self.state(port)
        self.assertEqual([t for t in texts(en) if cjk.search(t)], [])
        _, ja = self.state(port, "/api/state?lang=ja")
        for field in ("title", "kindLabel", "cause", "next", "verify"):   # levelLabel is "High" in both
            self.assertRegex(ja[field], cjk, field)

    def test_the_alerts_not_sent_open_on_wazuhs_screen_by_their_time_in_both_languages(self):
        port = self.serve(wazuh.forward_reason(None, "; ".join(
            [waiting(CLOCK + 1200), given_up(CLOCK, CLOCK + 600)])), self.EN)
        for path in ("/api/state", "/api/state?lang=ja"):
            _, g = self.state(port, path)
            [step] = [s for s in g["steps"] if s["cmd"].startswith("http")]
            # from the first alert's minute to the minute after the last one (UTC: the URL carries the zone)
            self.assertEqual(step["cmd"], "http://localhost:5492/app/data-explorer/discover#?_a=(discover:(columns:!(agent.name,rule.level,rule.description,data.srcip),isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))&_g=(time:(from:'2027-01-15T08:00:00.000Z',to:'2027-01-15T08:21:00.000Z'))"
                                          "&_q=(query:(language:kuery,query:'rule.level>=7'))")   # the levels kiz sends
            self.assertNotRegex(step["cmd"], r"\s")   # copied as one word
            for word in ("ssh kiz", "admin", "KIZ_WAZUH_ADMIN_PASSWORD"):
                self.assertIn(word, step["text"])

    def test_a_reason_without_alerts_offers_no_link(self):
        _, g = self.state(self.serve(save_failed(), self.JA))
        self.assertEqual([s["cmd"] for s in g["steps"]], ["", "df -h", "./kiz status", "./kiz update"])   # the others stay

    def test_a_reason_with_a_time_that_is_no_time_shows_as_it_came_and_the_page_stays(self):
        # the forwarder writes these times; one that is not a date (a bug, or a value sent by something else) must not
        # take the whole page of problems down
        cases = [("2026-13-40 25:61", env) for env in (self.JA, self.EN)] + [
            ("9999-12-31 23:59", self.JA),                                          # past the last date in Tokyo
            ("0001-01-01 00:00", {"KIZ_LANG": "en", "KIZ_TIMEZONE": "America/New_York"})]   # before the first one
        for when, env in cases:
            bad = f"Zabbix refused 1 Wazuh alert of {when} UTC; they go again"
            with self.subTest(when=when, lang=env["KIZ_LANG"]):
                port = self.serve(bad, env)
                status, _ = self.get(port, "/api/state")
                self.assertEqual(status, 200)
                _, g = self.state(port)
                self.assertTrue(g["evidence"][0].endswith(bad), g["evidence"])
                self.assertIn("./kiz update", [s["cmd"] for s in g["steps"]])   # the card keeps its steps

    def test_no_reason_at_all_links_from_before_the_card_came(self):
        # the forwarder stopped or hangs: what it did not send is not known, so from the window before the card
        _, g = self.state(self.serve(None, self.EN))
        [link] = [s["cmd"] for s in g["steps"] if s["cmd"].startswith("http")]
        self.assertIn(f"(from:'{server.i18n.dt.datetime.fromtimestamp(g['since'] - 1800, server.i18n.dt.timezone.utc):%Y-%m-%dT%H:%M:%S}.000Z',to:now)", link)

    def test_a_problem_zabbix_still_names_as_before_is_still_in_the_viewers_language(self):
        # Zabbix keeps an open problem's name from when it opened: the card is found by its trigger, not its name
        _, g = self.state(self.serve(given_up(CLOCK), self.EN, name="KIZ: an older name of it"))
        self.assertEqual(g["next"], "Check kiz server's disk and parts")

    def test_japanese_by_default_and_for_a_viewer_who_switched(self):
        for env, path in ((self.JA, "/api/state"), (self.EN, "/api/state?lang=ja"), ({}, "/api/state")):
            with self.subTest(env=env, path=path):
                st, g = self.state(self.serve(given_up(CLOCK), env), path)
                self.assertEqual(st["lang"], "ja")
                self.assertIn("35 分", g["verify"])
                at = "17:00 Asia/Tokyo" if env else "08:00 UTC"     # no KIZ_TIMEZONE: UTC, and said so
                at = at.replace(" ", "、")                           # the time zone once, in the heading
                self.assertTrue(g["evidence"][0].startswith(f"最後の理由（2027-01-15 {at}）：Zabbix が 1 件のアラート"), g["evidence"])

    def test_a_language_or_time_zone_kiz_does_not_have_falls_back_and_says_why(self):
        with self.assertLogs(server.i18n.log, "WARNING") as logs:
            st, g = self.state(self.serve(given_up(CLOCK), {"KIZ_LANG": "fr", "KIZ_TIMEZONE": "Mars/Base"}))
        self.assertEqual(st["lang"], "ja")
        self.assertIn("2027-01-15 08:00、UTC", g["evidence"][0])
        said = "\n".join(logs.output)
        self.assertIn("KIZ_LANG", said)
        self.assertIn("KIZ_TIMEZONE", said)

    def test_what_a_viewer_asks_for_is_never_echoed(self):
        port = self.serve(given_up(CLOCK), self.EN)
        for q in ("?lang=EN", "?lang=", "?lang=%3Cscript%3E", "?lang=fr"):
            self.assertEqual(self.state(port, f"/api/state{q}")[0]["lang"], "en", q)
        self.assertEqual(self.state(port, "/api/state?lang=ja&lang=en")[0]["lang"], "ja")

    def test_both_languages_come_from_one_question_to_zabbix_and_keep_their_cards(self):
        port = self.serve(given_up(CLOCK), self.JA)
        ja, gja = self.state(port, "/api/state?lang=ja")
        asked = len(self.api.calls)
        en, gen = self.state(port, "/api/state?lang=en")
        _, gja2 = self.state(port, "/api/state?lang=ja")
        self.assertEqual(len(self.api.calls), asked)                 # cached once, whatever the language
        self.assertEqual((gja["id"], gja["key"]), (gen["id"], gen["key"]))   # the open card stays open on a switch
        self.assertEqual(gja2["evidence"], gja["evidence"])
        self.assertNotEqual(gja["evidence"], gen["evidence"])

    def test_no_reason_is_said_in_each_language(self):
        port = self.serve(None, self.EN)
        self.assertEqual(self.state(port)[1]["evidence"], ["No reason has come (a part of kiz server may have stopped)"])
        self.assertIn("理由は届いていません", self.state(port, "/api/state?lang=ja")[1]["evidence"][0])

    def test_a_state_kiz_could_not_get_still_says_its_language(self):
        port = self.serve(given_up(CLOCK), self.EN)
        with mock.patch.object(server.collect, "state", side_effect=server.ZabbixError("down")):
            st = json.loads(self.get(port, "/api/state")[1])
        self.assertEqual((st["lang"], st["error"]), ("en", "down"))

    def test_a_language_does_not_open_the_shared_name_without_access(self):
        port = self.serve(given_up(CLOCK), self.EN, share={"KIZ_SHARE_HOST": "kiz.example.com"})
        status, body = self.get(port, "/api/state?lang=ja", hostname="kiz.example.com")
        self.assertEqual(status, 403)
        self.assertNotIn(b"Zabbix", body)


class PageTest(unittest.TestCase):
    """The page's switch (its logic is search.js chooseLang / stateUrl, tested with node --test)."""

    def setUp(self):
        self.page = PAGE.read_text()

    def test_every_state_request_asks_in_the_viewers_language(self):
        self.assertNotIn('"/api/state"', self.page)
        self.assertGreaterEqual(self.page.count("await loadState()"), 3)
        self.assertIn("latestLoader(lang => load(stateUrl(lang)))", self.page)   # its logic: node --test

    def test_the_switch_offers_both_and_kiz_servers_own(self):
        sel = self.page[self.page.index('<select id="lang"'):self.page.index("</select>")]
        for value in ('value=""', 'value="ja"', 'value="en"'):
            self.assertIn(value, sel)

    def test_the_choice_is_kept_in_the_browser_safely_and_the_page_says_its_language(self):
        script = self.page[self.page.index("function setLang("):]
        script = script[:script.index("\n}\n")]
        self.assertIn("try", script)                                 # private windows refuse localStorage
        self.assertNotIn("documentElement.lang", self.page)          # most of it is still Japanese (TODO.md)
        self.assertIn("ui.state = null", script)                     # asked again at once, not in 30 s


class KizPassesTheLanguageTest(unittest.TestCase):
    """./kiz writes kiz.toml's lang and timezone into the generated compose file, for kiz-dashboard only: a change
    makes ./kiz update recreate it (no file of kiz.toml is mounted into the dashboard)."""

    def generated(self, general):
        from tests.test_kiz_cli import KizCliTest
        t = KizCliTest("test_other_words_still_go_to_docker_compose")
        t.setUp()
        self.addCleanup(t.doCleanups)
        t._installed()
        head = "" if general.startswith("[general]") else "[general]\n"
        (t.root / "config" / "kiz.toml").write_text(f"{head}{general}\n[notify]\n")
        r = t.kiz("top")
        self.assertEqual(r.returncode, 0, r.stderr)
        return (t.root / "compose" / "notify.generated.yml").read_text()

    def dashboard(self, text):
        return text[text.index("  kiz-dashboard:"):]

    def test_kiz_toml_s_language_and_time_zone_go_to_the_dashboard(self):
        d = self.dashboard(self.generated('site_name = "x"\nlang = "en"\ntimezone = \'Asia/Tokyo\''))
        self.assertIn('KIZ_LANG: "en"', d)
        self.assertIn('KIZ_TIMEZONE: "Asia/Tokyo"', d)

    def test_without_them_japanese_and_utc_and_a_strange_value_is_not_written(self):
        d = self.dashboard(self.generated('lang = "en\\" x: y"\ntimezone = "$(id)"'))
        self.assertIn('KIZ_LANG: "ja"', d)
        self.assertIn('KIZ_TIMEZONE: "UTC"', d)
        self.assertEqual(self.dashboard(self.generated('site_name = "x"')).count('"ja"'), 1)

    def test_toml_kiz_toml_may_hold_a_header_comment_a_quoted_key_and_crlf(self):
        d = self.dashboard(self.generated('[general] # this site\r\n"lang" = "en"\r\ntimezone = "Asia/Tokyo" # JST\r'))
        self.assertIn('KIZ_LANG: "en"', d)
        self.assertIn('KIZ_TIMEZONE: "Asia/Tokyo"', d)

    def test_only_general_s_keys_count(self):
        d = self.dashboard(self.generated('site_name = "x"\n[secrets]\nlang = "en"'))
        self.assertIn('KIZ_LANG: "ja"', d)


if __name__ == "__main__":
    unittest.main()

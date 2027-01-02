import json
import re
import shutil
import subprocess
import unittest

from kiz_core.events import Event
from kiz_core.notify import CHANNEL_TYPES
from kiz_core.zabbix.bootstrap import macro_name
from tests.tools import missing, needs

CFG = {"teams_workflow": {"url": "https://x.invalid/t"}, "slack": {"url": "https://x.invalid/s"},
       "pagerduty": {"routing_key": "k"}, "webhook": {"url": "https://x.invalid/w"}}


def make(type_name):
    return CHANNEL_TYPES[type_name]("ch-1", CFG[type_name])


class SecretsStayOutOfErrorsTest(unittest.TestCase):
    """Webhook URLs and keys are secrets: errors go to logs and to the screen, so they must not carry them."""

    def test_a_url_that_is_not_https_is_refused_without_showing_it(self):
        with self.assertRaises(ValueError) as e:
            CHANNEL_TYPES["teams_workflow"]("t", {"url": "http://x.invalid/SECRET"})
        self.assertIn("https://", str(e.exception))
        self.assertNotIn("SECRET", str(e.exception))

    def test_a_url_python_cannot_open_does_not_show_up_in_the_error(self):
        from kiz_core.notify.base import ChannelError, post_json
        for url in ("https://exa mple.invalid/SECRET", "https://x.invalid/\r\nSECRET"):
            with self.subTest(url=url), self.assertRaises(ChannelError) as e:
                post_json(url, {})
            self.assertNotIn("SECRET", str(e.exception))
            self.assertNotIn("exa mple", str(e.exception))

    def test_the_error_body_of_the_receiver_is_not_passed_on(self):
        import http.server
        import threading
        from kiz_core.notify.base import ChannelError, post_json

        class Echo(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"bad request for https://x.invalid/hooks/SECRET")

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Echo)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        with self.assertRaises(ChannelError) as e:
            post_json(f"http://127.0.0.1:{srv.server_port}/", {})
        self.assertIn("HTTP 400", str(e.exception))
        self.assertNotIn("SECRET", str(e.exception))

    def test_the_zabbix_script_does_not_pass_on_the_body_either(self):
        from kiz_core.notify.base import ZABBIX_JS_PRELUDE
        self.assertNotIn("+ resp", ZABBIX_JS_PRELUDE)


class PayloadTest(unittest.TestCase):
    def test_every_type_builds_json_payload(self):
        for t in CHANNEL_TYPES:
            with self.subTest(t):
                body = make(t).payload(Event("high", "Disk full", "95%", host="web01", event_id="42"))
                json.dumps(body)  # must be serializable

    def test_teams_card(self):
        body = make("teams_workflow").payload(Event("critical", "Webshell", host="web01"))
        card = body["attachments"][0]["content"]
        self.assertEqual(card["type"], "AdaptiveCard")
        self.assertEqual(shown_lines(card), ["[CRITICAL] Webshell", "Host: web01"])
        self.assertEqual(card["body"][0]["inlines"][0]["color"], "attention")

    def test_teams_resolved(self):
        body = make("teams_workflow").payload(Event("high", "Disk full", resolved=True))
        self.assertEqual(body["attachments"][0]["content"]["body"][0]["inlines"][0]["color"], "good")

    def test_teams_sends_the_card_and_title_text_together(self):
        # a flow made from Teams' template reads the card; one built on triggerBody()?['title'] / ['text'] reads
        # those. One shape alone left the other kind of flow posting a blank message (2026-11-15).
        for cfg in ({"url": "https://x.invalid"}, {"url": "https://x.invalid", "format": "title_text"},
                    {"url": "https://x.invalid", "format": "adaptive_card"}):
            with self.subTest(cfg=cfg):
                ch = CHANNEL_TYPES["teams_workflow"]("t", cfg)
                body = ch.payload(Event("high", "Disk full", "95%", host="web01", event_id="9"))
                # no "Event: 9": Zabbix's own number tells the reader nothing (2026-11-19)
                self.assertEqual((body["title"], body["text"]), ("[HIGH] Disk full", "95%\nHost: web01"))
                self.assertEqual(shown_lines(body["attachments"][0]["content"]),
                                 ["[HIGH] Disk full", "95%", "Host: web01"])
                self.assertNotIn("format", {p["name"] for p in ch.zabbix_parameters(lambda f: "{$X}")})

    @needs("node", "install Node.js (https://nodejs.org/, or mise use node@24)")
    def test_zabbix_sends_teams_what_kiz_core_sends(self):
        # Zabbix runs the JavaScript copy of payload(): both must send the same, both shapes included
        ch = CHANNEL_TYPES["teams_workflow"]("t", {"url": "https://x.invalid"})
        for ev, params in ((Event("high", "Disk full", "95%", host="web01", event_id="9"),
                            {"nseverity": "4", "subject": "Disk full", "message": "95%", "host": "web01",
                             "event_id": "9", "event_value": "1"}),
                           (Event("high", "Disk full", resolved=True), {"nseverity": "4", "subject": "Disk full",
                                                                         "event_value": "0"}),
                           # what the message template gives when a macro has no value (no item value, no
                           # description): no "*UNKNOWN*" line, no run of empty lines
                           (Event("high", "Disk full", "Value: 95 %\nStarted: 2026.11.19 09:12\n\nkiz の補足", host="web01"),
                            {"nseverity": "4", "subject": "Disk full", "host": "web01", "event_value": "1",
                             "message": "Value: 95 %\nStarted: 2026.11.19 09:12\nValue: *UNKNOWN*\n\n\nkiz の補足\n\n"})):
            with self.subTest(resolved=ev.resolved):
                js = ("var sent; function HttpRequest() {} HttpRequest.prototype.addHeader = function () {};"
                      "HttpRequest.prototype.post = function (u, b) { sent = b; return ''; };"
                      "HttpRequest.prototype.getStatus = function () { return 202; };"
                      "(function (value) {" + ch.full_zabbix_script() + "})(" + json.dumps(json.dumps(
                          {**params, "url": "https://x.invalid"})) + "); process.stdout.write(sent);")
                r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(json.loads(r.stdout), ch.payload(ev))

    def test_a_message_is_tidied_the_same_from_kiz_core(self):
        e = Event("high", "x", "Value: *UNKNOWN*\nValue: 95 %\n\n\nStarted: 1\n\nkiz の補足\n")
        self.assertEqual(e.message, "Value: 95 %\n\nStarted: 1\n\nkiz の補足")

    def test_teams_bad_format(self):
        with self.assertRaisesRegex(ValueError, "format"):
            CHANNEL_TYPES["teams_workflow"]("t", {"url": "https://x.invalid", "format": "fancy"})

    def test_pagerduty_trigger_and_resolve(self):
        pd = make("pagerduty")
        trig = pd.payload(Event("critical", "x", event_id="7"))
        self.assertEqual((trig["event_action"], trig["dedup_key"], trig["payload"]["severity"]),
                         ("trigger", "kiz-7", "critical"))
        res = pd.payload(Event("high", "x", event_id="7", resolved=True))
        self.assertEqual((res["event_action"], res["payload"]["severity"]), ("resolve", "error"))

    def test_pagerduty_without_event_id_has_no_dedup_key(self):
        self.assertNotIn("dedup_key", make("pagerduty").payload(Event("info", "x")))

    def test_slack_shows_outside_text_as_it_is_no_link_and_no_mention(self):
        # Slack reads <...> as links and mentions; a target chooses its file and disk names
        odd = "<https://evil.example|open the fix> <!channel> a & b"
        text = make("slack").payload(Event("high", odd, odd, host=odd))["text"]
        self.assertNotIn("<", text)
        self.assertEqual(text.count("&lt;https://evil.example|open the fix&gt; &lt;!channel&gt; a &amp; b"), 3)

    @needs("node", "install Node.js (https://nodejs.org/, or mise use node@24)")
    def test_zabbix_sends_slack_the_same_text_as_kiz_core(self):
        ch = CHANNEL_TYPES["slack"]("s", {"url": "https://x.invalid"})
        odd = "<https://evil.example|x> <!channel> a & b"
        params = {"nseverity": "4", "subject": odd, "message": odd, "host": odd, "event_id": "9", "event_value": "1",
                  "url": "https://x.invalid"}
        self.assertEqual(run_zabbix_webhook(ch.full_zabbix_script(), params), ch.payload(Event("high", odd, odd, host=odd)))

    def test_slack_text(self):
        self.assertIn("*[HIGH] Disk full*", make("slack").payload(Event("high", "Disk full"))["text"])


# Text a target can choose (a file name in a Wazuh alert, a host name, a Zabbix item value), with Markdown in it
ODD_TITLE = "**b** [x](https://example.invalid)"
ODD_MESSAGE = ("Value: /etc/[x](https://example.invalid) **b**\n<at>admin</at> _i_ `c`\n\n"
               "# h\n- li\n> q\nkiz の補足")
ODD_HOST = "<at>web</at> [h](https://example.invalid)"
ODD_PATH = "/var/www/[x](https://example.invalid) **b** <at>admin</at>.php"
TEAMS_CFG = ('[notify.channels.teams-sec]\ntype = "teams_workflow"\nurl = "https://x.invalid/t"\n'
             '[[notify.routes]]\nseverity = ["critical", "high"]\nto = ["teams-sec"]\n')


def shown_lines(card: dict) -> list[str]:
    """The non-empty lines a reader sees, whatever elements carry them."""
    texts = []
    for b in card["body"]:
        if b["type"] == "TextBlock":
            texts.append(b["text"])
        elif b["type"] == "RichTextBlock":
            texts.append("".join(r["text"] for r in b["inlines"]))
        elif b["type"] == "FactSet":
            texts += [f"{f['title']}: {f['value']}" for f in b["facts"]]
        else:
            raise AssertionError(f"unexpected element {b['type']}")
    return [line for t in texts for line in t.split("\n") if line]


def run_zabbix_webhook(script: str, params: dict) -> dict:
    """Run a webhook script as Zabbix does (value = the parameters as JSON) and return the JSON it posts."""
    js = ("var sent; function HttpRequest() {} HttpRequest.prototype.addHeader = function () {};"
          "HttpRequest.prototype.post = function (u, b) { sent = b; return ''; };"
          "HttpRequest.prototype.getStatus = function () { return 202; };"
          "(function (value) {" + script + "})(" + json.dumps(json.dumps(params)) + ");"
          "process.stdout.write(sent);")
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise AssertionError(r.stderr)
    return json.loads(r.stdout)


def posted_by_kiz_core(send) -> list[dict]:
    """What kiz-core posts (urllib's urlopen caught) while send(config) runs."""
    import tempfile
    import urllib.request
    from pathlib import Path
    from unittest import mock

    sent = []

    class Resp:
        status = 202

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(req, timeout=None):
        sent.append(json.loads(req.data))
        return Resp()

    with tempfile.TemporaryDirectory() as d:
        conf = Path(d, "kiz.toml")
        conf.write_text(TEAMS_CFG, encoding="utf-8")
        with mock.patch.object(urllib.request, "urlopen", urlopen), mock.patch("sys.stdout"):
            send(conf)
    return sent


def kiz_core_send(title: str, message: str, host: str, severity: str = "critical") -> dict:
    from kiz_core.__main__ import main

    rcs = []
    sent = posted_by_kiz_core(lambda conf: rcs.append(main(
        ["--config", str(conf), "send", "--severity", severity, "--title", title, "--message", message,
         "--host", host])))
    if rcs != [0] or len(sent) != 1:
        raise AssertionError(f"kiz-core send: {rcs}, {len(sent)} posts")
    return sent[0]


class TeamsCardPlainTextTest(unittest.TestCase):
    """Text from outside kiz must not change how a Teams card looks: Teams reads a TextBlock's text and a
    FactSet's facts as Markdown, so a file name like [x](https://...) became a link (security finding 8-7)."""

    def assert_card(self, body: dict, status: str, color: str, title: str, message: str, host: str):
        """Nothing Teams reads as Markdown, no links or mentions, and every line shown as it was sent."""
        from kiz_core.events import tidy

        self.assertEqual(body["type"], "message")
        self.assertEqual([a["contentType"] for a in body["attachments"]], ["application/vnd.microsoft.card.adaptive"])
        card = body["attachments"][0]["content"]
        self.assertEqual(set(card), {"$schema", "type", "version", "body"})   # no actions, no msteams (mentions)
        self.assertEqual((card["type"], card["version"]), ("AdaptiveCard", "1.4"))
        for b in card["body"]:
            self.assertEqual(b["type"], "RichTextBlock")   # not TextBlock / FactSet: Teams reads them as Markdown
            self.assertLessEqual(set(b), {"type", "inlines", "spacing"})
            for r in b["inlines"]:
                self.assertEqual(r["type"], "TextRun")
                self.assertLessEqual(set(r), {"type", "text", "weight", "size", "color"})   # no selectAction (a link)
                self.assertNotIn("\n", r["text"])
                self.assertNotIn("\r", r["text"])
        raw = re.split(r"\r\n|\r|\n", tidy(message))   # a line ends with CR LF or CR, too (Windows, old Mac)
        lines = [line for line in raw if line]
        self.assertEqual([[r["text"] for r in b["inlines"]] for b in card["body"]],
                         [[f"[{status}] {title}"], *[[line] for line in lines], *([["Host: ", host]] if host else [])])
        first = card["body"][0]["inlines"][0]
        self.assertEqual((first.get("weight"), first.get("size"), first.get("color")), ("Bolder", "Medium", color))
        # lines of a paragraph stay together; a paragraph after an empty line keeps its gap
        tight = [bool(line) and i > 0 and bool(raw[i - 1]) for i, line in enumerate(raw)]
        self.assertEqual([b.get("spacing") for b in card["body"][1:1 + len(lines)]],
                         ["None" if t else None for t, line in zip(tight, raw) if line])

    def test_kiz_core_sends_text_from_outside_as_plain_text(self):
        # the direct path, from its entry: kiz-core send
        body = kiz_core_send(ODD_TITLE, ODD_MESSAGE, ODD_HOST)
        self.assert_card(body, "CRITICAL", "attention", ODD_TITLE, ODD_MESSAGE, ODD_HOST)
        self.assertEqual([b.get("spacing") for b in body["attachments"][0]["content"]["body"]],
                         [None, None, "None", None, "None", "None", "None", None])
        self.assertEqual((body["title"], body["text"]), (f"[CRITICAL] {ODD_TITLE}", f"{ODD_MESSAGE}\nHost: {ODD_HOST}"))

    def test_a_finding_on_a_target_is_sent_as_plain_text(self):
        # a scan's new findings go on the direct path (ingest -> _notify_new): the asset and title come from the target
        from kiz_core import findings, router
        from kiz_core.config import load

        alerts = [{"level": "critical", "title": ODD_TITLE, "asset": ODD_HOST}]
        event = findings.alert_event(ODD_HOST, alerts)
        sent = posted_by_kiz_core(lambda conf: router.dispatch(load(conf), event))
        self.assertEqual(len(sent), 1)
        self.assert_card(sent[0], "CRITICAL", "attention", event.title, event.message, ODD_HOST)
        self.assertIn(f"・{ODD_TITLE}（1 か所: {ODD_HOST}）", shown_lines(sent[0]["attachments"][0]["content"]))

    def zabbix_after_update(self, existing: bool):
        """FakeZabbix after ./kiz update's bootstrap: on a new install, or over an install whose webhook script is
        an older kiz's (its actions and the notify user's media already there)."""
        from kiz_core.config import parse
        from kiz_core.zabbix import bootstrap
        from tests.test_bootstrap import ENV, PSK, RAW, SELF, FakeZabbix

        api, cfg = FakeZabbix(), parse(RAW, ENV)
        if existing:
            bootstrap.apply(api, cfg, "pw", agent_psk=PSK, self_psk=SELF)
            mid = next(i for i, m in api.mediatypes.items() if m["name"] == "KIZ: teams-sec")
            api.mediatypes[mid]["script"] = "return 'the script of an older kiz';"
        bootstrap.apply(api, cfg, "pw", agent_psk=PSK, self_psk=SELF)
        mid = next(i for i, m in api.mediatypes.items() if m["name"] == "KIZ: teams-sec")
        user = next(u for u in api.users.values() if u["username"] == bootstrap.NOTIFY_USER)
        self.assertIn(mid, {m["mediatypeid"] for m in user["medias"]})   # the notify user still sends to it
        return api, cfg, mid

    @needs("node", "install Node.js (https://nodejs.org/, or mise use node@24)")
    def test_zabbix_sends_a_wazuh_alert_as_plain_text_after_kiz_update(self):
        # the Zabbix path, from its entry: ./kiz update (bootstrap) puts the webhook script and the message templates
        # into Zabbix; wazuh-forward sends the alert's text (a file name a target chose) as the item value; Zabbix
        # fills the templates' macros and runs the script
        from kiz_core import wazuh

        alert = json.dumps({"rule": {"level": 12, "id": "550", "description": "Integrity checksum changed."},
                            "agent": {"name": "web01"}, "syscheck": {"path": ODD_PATH},
                            "timestamp": "2026-11-25T09:12:00.000+0900"})
        value = [i["value"] for i in wazuh.items_for([alert]) if i["key"] == "wazuh.alert"][0]
        for existing in (False, True):
            api, cfg, mid = self.zabbix_after_update(existing)
            mt = api.mediatypes[mid]
            trigger = next(t for t in api.triggers.values()
                           if "/wazuh.alert)" in t["expression"] and t["priority"] == 5)
            macros = {"{ITEM.VALUE1}": value, "{EVENT.DATE}": "2026.11.25", "{EVENT.TIME}": "09:12:00",
                      "{EVENT.DURATION}": "5m", "{TRIGGER.DESCRIPTION}": trigger.get("comments", ""),
                      "{EVENT.NAME}": trigger["description"], "{USER.FULLNAME}": ODD_HOST,
                      "{EVENT.UPDATE.ACTION}": "commented", "{EVENT.UPDATE.MESSAGE}": ODD_MESSAGE}
            for tpl in mt["message_templates"]:
                with self.subTest(existing=existing, recovery=tpl["recovery"]):
                    subject, message = tpl["subject"], tpl["message"]
                    for k, v in macros.items():
                        subject, message = subject.replace(k, v), message.replace(k, v)
                    filled = {"{ALERT.SUBJECT}": subject, "{ALERT.MESSAGE}": message, "{EVENT.NSEVERITY}": "5",
                              "{HOST.NAME}": wazuh.HOST, "{EVENT.ID}": "9",
                              "{EVENT.VALUE}": "0" if tpl["recovery"] == 1 else "1", **api.macros}
                    body = run_zabbix_webhook(mt["script"], {p["name"]: filled[p["value"]] for p in mt["parameters"]})
                    resolved = tpl["recovery"] == 1
                    self.assert_card(body, "RESOLVED" if resolved else "CRITICAL", "good" if resolved else "attention",
                                     subject, message, wazuh.HOST)
                    if tpl["recovery"] < 2:
                        self.assertIn(f"Value: {value}", shown_lines(body["attachments"][0]["content"]))
                        self.assertIn(ODD_PATH, value)
                    # the same card as kiz-core's for the same event: what Python made, and what it posted
                    event = Event("critical", subject, message, host=wazuh.HOST, event_id="9", resolved=resolved)
                    self.assertEqual(body, cfg.channels["teams-sec"].payload(event))
                    if not resolved:
                        self.assertEqual(body, kiz_core_send(subject, message, wazuh.HOST))

    @needs("node", "install Node.js (https://nodejs.org/, or mise use node@24)")
    def test_zabbix_and_kiz_core_make_the_same_plain_card_for_odd_text(self):
        ch = CHANNEL_TYPES["teams_workflow"]("t", {"url": "https://x.invalid"})
        cases = [("", ""), ("only the title", ""), (" \t ", "web01"), ("a\r\nb\rc\n\n\n\nd", "web01"), ("first\r\n\r\nsecond\r\r\nthird\r\n", "web01"),
                 ("1. one\n2) two\n* three\n+ four\n---\n|a|b|", "web01"),
                 ("<b>bold</b> &amp; &lt;at&gt; <a href=\"https://example.invalid\">x</a>", "<i>h</i>"),
                 ("quotes \" ' and \\*backslashes\\* \\\\ \\n", "a\\b"),
                 ("　全角の空白 と​ゼロ幅 改行に見えるもの", "web01"),
                 ("x" * 5000, "web01"), ("\n".join(f"line {i}" for i in range(60)), "web01")]
        for message, host in cases:
            for resolved in (False, True):
                with self.subTest(message=message[:40], host=host, resolved=resolved):
                    params = {"nseverity": "4", "subject": ODD_TITLE, "message": message, "host": host,
                              "event_id": "9", "event_value": "0" if resolved else "1", "url": "https://x.invalid"}
                    body = run_zabbix_webhook(ch.full_zabbix_script(), params)
                    self.assert_card(body, "RESOLVED" if resolved else "HIGH", "good" if resolved else "attention",
                                     ODD_TITLE, message, host)
                    event = Event("high", ODD_TITLE, message, host=host, event_id="9", resolved=resolved)
                    self.assertEqual(body, ch.payload(event))


class ZabbixScriptTest(unittest.TestCase):
    def test_secrets_are_macros_not_plain_values(self):
        for t in CHANNEL_TYPES:
            with self.subTest(t):
                ch = make(t)
                params = ch.zabbix_parameters(lambda f: macro_name(ch.name, f))
                values = {p["value"] for p in params}
                for field in ch.secret_fields:
                    self.assertNotIn(ch.cfg[field], values)
                    self.assertIn(macro_name("ch-1", field), values)

    def test_script_uses_declared_params(self):
        for t in CHANNEL_TYPES:
            with self.subTest(t):
                ch = make(t)
                script = ch.full_zabbix_script()
                self.assertIn("JSON.parse(value)", script)
                self.assertIn("return kizPost(", script)
                for field in ch.secret_fields:
                    self.assertIn(f"p.{field}", script)

    def test_macro_name(self):
        self.assertEqual(macro_name("teams-sec", "url"), "{$KIZ_TEAMS_SEC_URL}")


if __name__ == "__main__":
    unittest.main()

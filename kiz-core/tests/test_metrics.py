"""kiz server's own liveness, disk and memory through the new monitoring (docs/decisions.md 82. and 87.):
vmalert judges, Alertmanager posts to kiz-core (kiz_core/metrics.py), kiz-core sends the message to the channels and
keeps the cards the dashboard shows.

The payloads are of the shape prom/alertmanager v0.35.1 posted and answers (captured on 2026-12-13 with vmalert
v1.157.0: the research memo). The channels are the real ones (Teams), their HTTP call caught."""

import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from kiz_core import findings as store
from kiz_core import metrics, serve
from kiz_core.config import parse
from kiz_core.dashboard import server

from tests.test_channels import shown_lines
from tests.test_dashboard import FakeAPI

TEAMS = {"notify": {"channels": {"teams-sec": {"type": "teams_workflow", "url": "https://x.invalid/t"},
                                 "teams-ops": {"type": "teams_workflow", "url": "https://x.invalid/o"}},
                    "routes": [{"severity": ["critical", "high"], "to": ["teams-sec"]},
                               {"severity": ["high"], "to": ["teams-ops"]}]},
         "general": {"timezone": "Asia/Tokyo"}}

KIZ_SERVER = {"hostid": "10084", "host": "Zabbix server", "name": "kiz server", "hostgroups": [{"name": "KIZ/kiz"}]}


def alert(name, severity="high", status="firing", host="kiz-server", fp=None, starts="2026-12-13T04:10:15Z",
          ends="0001-01-01T00:00:00Z", **labels):
    ann = {k.removeprefix("a_"): v for k, v in labels.items() if k.startswith("a_")}
    lab = {k: v for k, v in labels.items() if not k.startswith("a_")}
    return {"status": status,
            "labels": {"alertgroup": "kiz-host", "alertname": name, "host_name": host, "severity": severity, **lab},
            "annotations": ann, "startsAt": starts, "endsAt": ends,
            "generatorURL": "http://db8445f905f8:8880/vmalert/alert?group_id=1&alert_id=2",
            "fingerprint": fp or f"{name}-{host}-{severity}-{lab.get('mountpoint', '')}"}


def disk(severity="high", value="95", threshold="90", mountpoint="/", **kw):
    return alert("KizDiskSpaceLow", severity, mountpoint=mountpoint, mode="rw", a_value=value,
                 a_threshold=threshold, **kw)


def payload(*alerts):
    first = alerts[0]["labels"]
    return {"receiver": "kiz-core", "status": "resolved" if all(a["status"] == "resolved" for a in alerts) else "firing",
            "alerts": list(alerts), "groupLabels": {"alertname": first["alertname"], "host_name": first["host_name"]},
            "commonLabels": first, "commonAnnotations": {}, "externalURL": "http://39386b38dcf0:9093", "version": "4",
            "groupKey": f'{{}}:{{alertname="{first["alertname"]}", host_name="{first["host_name"]}", '
                        f'mountpoint="{first.get("mountpoint", "")}"}}',
            "truncatedAlerts": 0, "notification_reason": "first notification"}


class Posts:
    """The channels' HTTP calls (urllib's urlopen caught): the messages kiz-core sent, by URL."""

    def __init__(self, test):
        self.sent, self.down = [], set()
        self.real = urllib.request.urlopen
        p = mock.patch.object(urllib.request, "urlopen", self.urlopen)
        p.start()
        test.addCleanup(p.stop)

    def urlopen(self, req, timeout=None):
        if isinstance(req, str) or not req.full_url.startswith("https://x.invalid/"):
            return self.real(req, timeout=timeout)   # kiz-core asking Alertmanager and the parts (the fakes here)
        if req.full_url in self.down:
            raise urllib.error.URLError("connection refused")
        self.sent.append((req.full_url, json.loads(req.data)))

        class Resp:
            status = 202

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        return Resp()

    def lines(self, url="https://x.invalid/t"):
        return [shown_lines(body["attachments"][0]["content"]) for u, body in self.sent if u == url]


class FakeAlertmanager:
    """Alertmanager's API (GET /api/v2/alerts) answering what it holds now."""

    def __init__(self, test):
        self.alerts, self.asked, self.up = [], [], True
        fake = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                fake.asked.append(self.path)
                if self.path in ("/-/healthy", "/health"):   # the parts' own health paths
                    self.send_response(200 if fake.up else 503)
                    self.end_headers()
                    return
                if not self.path.startswith("/api/v2/alerts"):
                    self.send_response(404)
                    self.end_headers()
                    return
                if not fake.up:
                    self.send_response(503)
                    self.end_headers()
                    return
                body = json.dumps([{**a, "status": {"state": "active", "silencedBy": [], "inhibitedBy": []},
                                    "receivers": [{"name": "kiz-core"}], "updatedAt": a["startsAt"]}
                                   for a in fake.alerts]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        test.addCleanup(self.httpd.server_close)
        test.addCleanup(self.httpd.shutdown)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.found = self.dir / "findings"
        self.told = self.dir / "metrics-told.json"
        self.config = parse(TEAMS, {})
        self.posts = Posts(self)
        self.am = FakeAlertmanager(self)

    def start(self, allowed=lambda ip: True):
        httpd = metrics.webhook_server(self.config, ("127.0.0.1", 0), allowed=allowed, told_path=self.told,
                                       findings_dir=self.found, alertmanager=self.am.url)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return httpd.server_address[1]

    def post(self, port, body, path="/alertmanager"):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        c.request("POST", path, body=data, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        return r.status

    def state(self, zabbix_hosts=(KIZ_SERVER,)):
        """The dashboard's /api/state, as a viewer reads it (Zabbix still holds the servers' cells)."""
        api = FakeAPI(list(zabbix_hosts), [], [])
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
        return json.loads(c.getresponse().read())

    def card(self, st, key):
        got = [g for g in st["groups"] if g["key"] == key]
        self.assertEqual(len(got), 1, [g["key"] for g in st["groups"]])
        return got[0]


class WebhookMessageTest(Base):
    """Alertmanager posts to kiz-core; the user reads the message in Teams."""

    def test_a_full_disk_is_told_once_with_what_and_where(self):
        port = self.start()
        self.assertEqual(self.post(port, payload(disk())), 200)
        sent = self.posts.lines()
        self.assertEqual(len(sent), 1, self.posts.sent)
        text = "\n".join(sent[0])
        self.assertIn("kiz server: ディスク / の空きが少ない", text)
        self.assertIn("使用率が 95%", text)
        self.assertIn("90%", text)
        self.assertIn("13:10", text)   # when it started, in kiz server's time zone (Asia/Tokyo)
        self.assertNotIn("RESOLVED", text.upper())
        self.assertEqual(len(self.posts.lines("https://x.invalid/o")), 1)   # every route that takes high

    def test_the_same_alert_posted_again_is_not_told_again(self):
        """Alertmanager posts the whole group again when another alert joins it, and after repeat_interval."""
        port = self.start()
        self.post(port, payload(disk()))
        self.post(port, payload(disk()))
        self.post(port, payload(disk(), disk(mountpoint="/var")))
        sent = self.posts.lines()
        self.assertEqual(len(sent), 2)
        self.assertIn("ディスク /var の空きが少ない", "\n".join(sent[1]))

    def test_kiz_core_started_again_does_not_tell_it_again(self):
        self.post(self.start(), payload(disk()))
        self.post(self.start(), payload(disk()))
        self.assertEqual(len(self.posts.lines()), 1)

    def test_a_part_s_recovery_says_what_comes_if_the_gateway_stopped_instead(self):
        """The CA's line is written by the gateway: it ends also when the gateway stops, and then the gateway's card
        comes, not the targets' "no values"."""
        port = self.start()
        self.post(port, payload(alert("KizCaDown")))
        self.post(port, payload(alert("KizCaDown", status="resolved", ends="2026-12-13T04:40:00Z")))
        text = "\n".join(self.posts.lines()[-1])
        self.assertIn("当てはまらなくなりました", text)
        self.assertIn("対象サーバの値の入り口（otlp-gateway）から、動いているという値が届いていない", text)
        self.assertNotIn("死活・負荷の値が届いていない", text)

    def test_its_recovery_is_told_to_the_channels_that_heard_it(self):
        port = self.start()
        self.post(port, payload(disk()))
        self.post(port, payload(disk(status="resolved", ends="2026-12-13T04:40:00Z")))
        sent = self.posts.lines()
        self.assertEqual(len(sent), 2)
        self.assertIn("RESOLVED", "\n".join(sent[1]).upper())
        self.assertIn("ディスク / の空きが少ない", "\n".join(sent[1]))
        # Alertmanager says an alert ended also when its values stopped coming: the words say no more than that
        self.assertNotIn("直りました", "\n".join(sent[1]))
        self.assertIn("値が届いていない", "\n".join(sent[1]))
        self.assertEqual(len(self.posts.lines("https://x.invalid/o")), 2)

    def test_a_recovery_of_an_alert_never_told_is_not_sent(self):
        """A warning (no route takes it) or one Alertmanager held back while a high one stood."""
        port = self.start()
        self.assertEqual(self.post(port, payload(disk(status="resolved"))), 200)
        self.assertEqual(self.posts.sent, [])

    def test_a_warning_goes_only_where_the_routes_send_warnings(self):
        port = self.start()
        self.assertEqual(self.post(port, payload(disk("warning", "85", "80"))), 200)
        self.assertEqual(self.posts.sent, [])

    def test_it_comes_again_after_it_was_resolved(self):
        port = self.start()
        self.post(port, payload(disk()))
        self.post(port, payload(disk(status="resolved")))
        self.post(port, payload(disk()))
        self.assertEqual(len(self.posts.lines()), 3)

    def test_a_channel_that_failed_gets_it_when_alertmanager_posts_again_and_only_it(self):
        port = self.start()
        self.posts.down.add("https://x.invalid/o")
        self.assertEqual(self.post(port, payload(disk())), 503)   # Alertmanager posts it again later
        self.posts.down.clear()
        self.assertEqual(self.post(port, payload(disk())), 200)
        self.assertEqual(len(self.posts.lines()), 1)
        self.assertEqual(len(self.posts.lines("https://x.invalid/o")), 1)

    def test_a_channel_that_failed_is_retried_alone_after_kiz_core_started_again(self):
        self.posts.down.add("https://x.invalid/o")
        self.assertEqual(self.post(self.start(), payload(disk())), 503)
        self.posts.down.clear()
        self.assertEqual(self.post(self.start(), payload(disk())), 200)   # a new kiz-core, the same file
        self.assertEqual(len(self.posts.lines()), 1)
        self.assertEqual(len(self.posts.lines("https://x.invalid/o")), 1)
        self.assertEqual(self.post(self.start(), payload(disk())), 200)
        self.assertEqual(len(self.posts.sent), 2)

    def test_a_recovery_that_failed_on_one_channel_is_retried_there_only_and_then_never_again(self):
        port = self.start()
        self.post(port, payload(disk()))
        self.posts.down.add("https://x.invalid/o")
        self.assertEqual(self.post(port, payload(disk(status="resolved"))), 503)
        self.posts.down.clear()
        self.assertEqual(self.post(self.start(), payload(disk(status="resolved"))), 200)
        self.assertEqual(len(self.posts.lines()), 2)
        self.assertEqual(len(self.posts.lines("https://x.invalid/o")), 2)
        self.assertEqual(self.post(self.start(), payload(disk(status="resolved"))), 200)
        self.assertEqual(len(self.posts.sent), 4)

    def test_a_recovery_before_a_failed_channel_heard_the_start_goes_only_where_the_start_went(self):
        port = self.start()
        self.posts.down.add("https://x.invalid/o")
        self.post(port, payload(disk()))
        self.posts.down.clear()
        self.assertEqual(self.post(port, payload(disk(status="resolved"))), 200)
        self.assertEqual(len(self.posts.lines()), 2)
        self.assertEqual(self.posts.lines("https://x.invalid/o"), [])

    def test_a_late_copy_of_an_old_recovery_does_not_end_the_alert_that_came_again(self):
        port = self.start()
        self.post(port, payload(disk()))
        self.post(port, payload(disk(status="resolved", ends="2026-12-13T04:40:00Z")))
        self.post(port, payload(disk(starts="2026-12-13T05:00:00Z")))
        self.post(port, payload(disk(status="resolved", ends="2026-12-13T04:40:00Z")))   # the old one, again
        self.assertEqual(len(self.posts.lines()), 3)
        self.post(port, payload(disk(status="resolved", starts="2026-12-13T05:00:00Z", ends="2026-12-13T05:30:00Z")))
        self.assertEqual(len(self.posts.lines()), 4)
        self.assertIn("RESOLVED", "\n".join(self.posts.lines()[3]).upper())

    def test_it_coming_again_after_an_end_never_posted_is_told_again(self):
        port = self.start()
        self.post(port, payload(disk()))
        self.post(port, payload(disk(starts="2026-12-14T01:00:00Z")))
        self.assertEqual(len(self.posts.lines()), 2)

    def test_a_recovery_goes_only_to_the_channels_still_set_up(self):
        port = self.start()
        self.post(port, payload(disk()))
        self.config = parse({**TEAMS, "notify": {**TEAMS["notify"], "channels": {
            "teams-sec": TEAMS["notify"]["channels"]["teams-sec"]},
            "routes": [{"severity": ["critical", "high"], "to": ["teams-sec"]}]}}, {})
        self.assertEqual(self.post(self.start(), payload(disk(status="resolved"))), 200)
        self.assertEqual(len(self.posts.lines()), 2)
        self.assertEqual(len(self.posts.lines("https://x.invalid/o")), 1)   # only the start, before it was removed
        self.assertEqual(self.post(self.start(), payload(disk(status="resolved"))), 200)
        self.assertEqual(len(self.posts.sent), 3)

    def test_a_told_file_that_cannot_be_read_is_started_over_and_written_again(self):
        for broken in ('{"a": ', "[1, 2]", '{"x": "y", "z": {"heard": "teams-sec"}}'):
            with self.subTest(broken=broken):
                self.posts.sent.clear()
                self.told.write_text(broken)
                self.assertEqual(self.post(self.start(), payload(disk(fp=f"fp-{len(broken)}"))), 200)
                self.assertEqual(len(self.posts.lines()), 1)
                self.assertIsInstance(json.loads(self.told.read_text()), dict)

    def test_one_post_with_a_start_and_an_end_tells_both(self):
        port = self.start()
        self.post(port, payload(disk(mountpoint="/var")))
        self.post(port, payload(disk(), disk(mountpoint="/var", status="resolved")))
        texts = ["\n".join(x) for x in self.posts.lines()]
        self.assertEqual(len(texts), 3)
        self.assertTrue(any("ディスク / の" in t and "RESOLVED" not in t for t in texts[1:]), texts)
        self.assertTrue(any("ディスク /var の" in t and "RESOLVED" in t for t in texts[1:]), texts)

    def test_memory_and_silence_are_told_in_their_words(self):
        port = self.start()
        self.post(port, payload(alert("KizMemoryHigh", a_value="96", a_threshold="90")))
        self.post(port, payload(alert("KizHostSilent", a_minutes="35")))
        memory, silent = ("\n".join(x) for x in self.posts.lines())
        self.assertIn("kiz server: メモリが足りない", memory)
        self.assertIn("使用率が 96%", memory)
        self.assertIn("kiz server: 死活・負荷の値が届いていない", silent)
        self.assertIn("35 分", silent)

    def test_an_alert_kiz_does_not_know_still_reaches_the_user(self):
        port = self.start()
        self.post(port, payload(alert("SomethingNew", a_summary="the new rule says so")))
        self.assertIn("the new rule says so", "\n".join(self.posts.lines()[0]))

    def test_only_alertmanager_may_post(self):
        port = self.start(allowed=lambda ip: False)
        self.assertEqual(self.post(port, payload(disk())), 403)
        self.assertEqual(self.posts.sent, [])

    def test_the_default_check_lets_in_only_alertmanagers_address(self):
        with mock.patch.object(socket, "gethostbyname_ex", return_value=("alertmanager", [], ["172.20.0.5"])):
            self.assertTrue(metrics.from_alertmanager("172.20.0.5"))
            self.assertFalse(metrics.from_alertmanager("172.20.0.9"))
        with mock.patch.object(socket, "gethostbyname_ex", side_effect=socket.gaierror("no such name")):
            self.assertFalse(metrics.from_alertmanager("172.20.0.5"))

    def test_what_is_not_alertmanagers_post_is_refused_and_tells_nothing(self):
        port = self.start()
        self.assertEqual(self.post(port, b"{not json"), 400)
        self.assertEqual(self.post(port, {"alerts": "x"}), 400)
        self.assertEqual(self.post(port, payload(disk()), path="/other"), 404)
        self.assertEqual(self.posts.sent, [])


class CardTest(Base):
    """What Alertmanager holds now becomes the cards of the dashboard."""

    def test_an_alert_with_labels_or_annotations_of_another_shape_makes_no_card_and_no_error(self):
        """Not what Alertmanager sends (found by ./dev fuzz, 2026-12-18: labels as a string raised AttributeError)."""
        for key, value in (("labels", "2026-12-13T04:10:15Z"), ("labels", ["x"]), ("annotations", "x"),
                           ("annotations", [1])):
            with self.subTest(key=key, value=value):
                a = disk()
                a[key] = value
                got = metrics.card(a)
                if key == "labels":
                    self.assertIsNone(got)
                else:
                    self.assertEqual(got["level"], "high")   # the labels say all a card needs

    def test_a_body_nested_too_deep_or_a_time_out_of_range_is_answered_not_raised(self):
        """The review of 2026-12-18: RecursionError from json.loads, OverflowError from a far time."""
        port = self.start()
        self.assertEqual(self.post(port, b"[" * 100000), 400)
        far = disk()
        far["startsAt"] = "9999-12-31T23:59:59Z"
        self.assertIn(self.post(port, payload(far)), (200, 503))
        self.assertEqual(metrics._local("9999-12-31T23:59:59Z", "Asia/Tokyo"), "")
        self.assertEqual(metrics._local("2026-12-13T04:10:15Z", "Asia/Tokyo"), "2026-12-13 13:10")

    def test_the_cards_follow_alertmanager(self):
        self.am.alerts = [disk(), alert("KizMemoryHigh", a_value="96", a_threshold="90"),
                          alert("KizHostSilent", a_minutes="35")]
        metrics.sync(self.am.url, self.found)
        self.assertIn("active=true", self.am.asked[0])
        self.assertIn("silenced=false", self.am.asked[0])
        self.assertIn("inhibited=false", self.am.asked[0])
        st = self.state()
        d = self.card(st, "disk|metrics|space|/")
        self.assertEqual(d["level"], "high")
        self.assertEqual(d["title"], "ディスク / の空きが少ない")
        self.assertEqual([h["name"] for h in d["hosts"]], ["kiz server"])
        self.assertEqual(d["by"], "metrics")
        self.assertEqual(d["kindLabel"], "ディスク")
        self.assertIn("95%", d["cause"])
        self.assertIn("消えます", d["verify"])
        cmds = [s["cmd"] for s in d["steps"]]
        self.assertIn("sudo du -xh / --max-depth=3 2>/dev/null | sort -h | tail -20", cmds)
        self.assertIn("docker image prune -a", cmds)   # kiz server's own disk
        self.assertTrue(any("95%" in e for e in d["evidence"]), d["evidence"])
        m = self.card(st, "resource|metrics|memory")
        self.assertEqual(m["kindLabel"], "負荷")
        self.assertIn("ps aux --sort=-%mem | head -15", [s["cmd"] for s in m["steps"]])
        s = self.card(st, "down|metrics|silent")
        self.assertEqual(s["kindLabel"], "停止")
        self.assertIn("./kiz status kiz-collector", [x["cmd"] for x in s["steps"]])
        self.assertIn("35 分", s["cause"])
        cell = next(c for g in st["map"] for c in g["hosts"] if c["name"] == "kiz server")
        self.assertEqual(cell["level"], "high")

    def test_the_targets_way_in_stopping_is_a_card_of_kiz_server_with_its_part_s_steps(self):
        """The gateway or the CA stopped: one card on kiz server, naming the part, with the commands that show why
        (the CA's own log says what to put right, e.g. its password)."""
        self.am.alerts = [alert("KizGatewayDown"), alert("KizCaDown")]
        metrics.sync(self.am.url, self.found)
        st = self.state()
        g = self.card(st, "down|metrics|part|otlp-gateway")
        c = self.card(st, "down|metrics|part|step-ca")
        # the cards say what kiz checked: the gateway's line did not come, the CA did not answer (not "stopped")
        self.assertEqual(g["title"], "対象サーバの値の入り口（otlp-gateway）から、動いているという値が届いていない")
        self.assertEqual(c["title"], "kiz の CA（step-ca）が答えていない")
        self.assertIn("VictoriaMetrics", g["cause"])   # the other reason the line does not come: it was not written
        for card, part, words in ((g, "otlp-gateway", "対象サーバの値の入り口"), (c, "step-ca", "kiz の CA")):
            self.assertEqual(card["level"], "high")
            self.assertEqual([h["name"] for h in card["hosts"]], ["kiz server"])
            self.assertIn(words, card["title"])
            self.assertEqual([x["cmd"] for x in card["steps"]],
                             [f"./kiz status {part}", f"./kiz logs --tail 100 {part}", f"./kiz restart {part}"])
            self.assertIn("kiz server", card["steps"][0]["text"] + card.get("where", "") + card["cause"])
        self.assertIn("値が届いていない", g["cause"])   # why the targets' silence is held back meanwhile

    def test_a_card_goes_when_alertmanager_no_longer_holds_its_alert(self):
        self.am.alerts = [disk()]
        metrics.sync(self.am.url, self.found)
        self.am.alerts = []
        metrics.sync(self.am.url, self.found)
        self.assertEqual([g for g in self.state()["groups"] if g.get("by") == "metrics"], [])

    def test_alertmanager_not_answering_keeps_the_cards_shown(self):
        self.am.alerts = [disk()]
        metrics.sync(self.am.url, self.found)
        self.am.up = False
        self.assertIsNone(metrics.sync(self.am.url, self.found))
        self.card(self.state(), "disk|metrics|space|/")
        self.assertIsNone(metrics.sync("http://127.0.0.1:9", self.found))   # nothing listens
        self.card(self.state(), "disk|metrics|space|/")

    def test_one_disk_on_two_servers_is_one_card_with_both(self):
        self.am.alerts = [disk(host="web-01"), disk("warning", "85", "80", host="web-02")]
        metrics.sync(self.am.url, self.found)
        d = self.card(self.state(), "disk|metrics|space|/")
        self.assertEqual(sorted(h["name"] for h in d["hosts"]), ["web-01", "web-02"])
        self.assertEqual(d["level"], "high")
        self.assertIn("sudo du -xh / --max-depth=3 2>/dev/null | sort -h | tail -20", [s["cmd"] for s in d["steps"]])

    def test_what_alertmanager_answers_that_is_not_its_list_keeps_the_cards_shown(self):
        self.am.alerts = [disk()]
        metrics.sync(self.am.url, self.found)
        for body in (b"{not json", b'{"alerts": []}', b'"x"'):
            with self.subTest(body=body):
                with mock.patch.object(metrics.urllib.request, "urlopen",
                                       mock.mock_open(read_data=body)):
                    self.assertIsNone(metrics.sync(self.am.url, self.found))
                self.card(self.state(), "disk|metrics|space|/")

    def test_a_channel_that_failed_does_not_keep_the_card_from_coming(self):
        port = self.start()
        self.posts.down.update({"https://x.invalid/t", "https://x.invalid/o"})
        self.am.alerts = [disk()]
        self.assertEqual(self.post(port, payload(disk())), 503)
        self.card(self.state(), "disk|metrics|space|/")

    def test_a_disk_alert_without_its_disk_does_not_point_at_the_root(self):
        a = disk()
        del a["labels"]["mountpoint"]
        self.am.alerts = [a]
        metrics.sync(self.am.url, self.found)
        d = next(g for g in self.state()["groups"] if g.get("by") == "metrics")
        self.assertNotIn(" / ", d["title"] + " ")
        self.assertFalse([s for s in d["steps"] if "du -xh /" in s["cmd"] or "find / " in s["cmd"]], d["steps"])

    def test_a_disk_name_that_is_no_path_is_not_named_at_all(self):
        # the target's Collector says it: -delete would be an option of the find on the card
        for name in ("-delete", "x\n/var", "/var\x1b[2K"):
            for alert_name in ("KizDiskSpaceLow", "KizDiskInodesLow"):
                with self.subTest(name=name, alert=alert_name):
                    self.am.alerts = [alert(alert_name, mountpoint=name, mode="rw", a_value="92", a_threshold="90")]
                    metrics.sync(self.am.url, self.found)
                    g = next(g for g in self.state()["groups"] if g.get("by") == "metrics")
                    self.assertIn("どのディスクかは届いていません", g["title"])
                    self.assertNotIn(name, json.dumps(g, ensure_ascii=False))
                    self.assertFalse([s for s in g["steps"] if "制御文字" in s["text"]])

    def test_another_server_gets_no_step_of_kiz_server(self):
        self.am.alerts = [disk(host="web-09"), alert("KizHostSilent", host="web-09", a_minutes="40")]
        metrics.sync(self.am.url, self.found)
        st = self.state()
        for key in ("disk|metrics|space|/", "down|metrics|silent"):
            g = self.card(st, key)
            self.assertEqual([h["name"] for h in g["hosts"]], ["web-09"])
            cmds = " ".join(s["cmd"] for s in g["steps"])
            self.assertNotIn("./kiz", cmds)
            self.assertNotIn("docker", cmds)

    def test_a_server_name_with_shell_characters_stays_one_argument_in_the_copied_command(self):
        """A name kiz did not give (Alertmanager's alerts are taken as they come) must not run as shell syntax when
        the user copies the card's step to a terminal."""
        self.am.alerts = [alert("KizHostSilent", host="web-09;touch /tmp/x", a_minutes="40")]
        metrics.sync(self.am.url, self.found)
        g = self.card(self.state(), "down|metrics|silent")
        self.assertIn("ssh -- 'web-09;touch /tmp/x' uptime", [s["cmd"] for s in g["steps"]])

    def test_a_level_kiz_does_not_show_makes_no_card(self):
        self.am.alerts = [disk("info"), disk("page")]
        metrics.sync(self.am.url, self.found)
        self.assertEqual([g for g in self.state()["groups"] if g.get("by") == "metrics"], [])

    def test_a_post_brings_the_card_at_once(self):
        """The card does not wait for the next round of kiz-core's loop."""
        port = self.start()
        self.am.alerts = [disk()]
        self.post(port, payload(disk()))
        self.card(self.state(), "disk|metrics|space|/")

    def test_inodes_have_their_own_card_and_steps(self):
        self.am.alerts = [alert("KizDiskInodesLow", mountpoint="/var", mode="rw", a_value="92", a_threshold="90")]
        metrics.sync(self.am.url, self.found)
        d = self.card(self.state(), "disk|metrics|inodes|/var")
        self.assertIn("inode", d["title"])
        self.assertTrue(any(s["cmd"].startswith("sudo find /var -xdev") for s in d["steps"]), d["steps"])


class ServeTest(Base):
    """kiz-core's long-running loop listens for Alertmanager and keeps the cards."""

    def test_serve_takes_alertmanagers_posts(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.am.alerts = [disk()]

        def stop(_):
            raise KeyboardInterrupt
        with mock.patch.object(metrics, "WEBHOOK_ADDRESS", ("127.0.0.1", port)), \
                mock.patch.object(metrics, "ALERTMANAGER_URL", self.am.url), \
                mock.patch.object(metrics, "TOLD", self.told), \
                mock.patch.object(metrics, "from_alertmanager", lambda ip: True), \
                mock.patch.object(store, "FINDINGS_DIR", self.found), \
                mock.patch.object(serve, "self_check", lambda url: []), \
                mock.patch.object(metrics, "self_check", lambda names=None: []), \
                mock.patch.object(serve, "sync_sca"), mock.patch.object(serve, "sync_agent_hosts"), \
                mock.patch.object(serve, "sync_agent_apps"):
            with mock.patch.object(serve.time, "sleep", stop), self.assertRaises(KeyboardInterrupt):
                serve.serve(self.config, "http://zabbix.invalid/x")   # one round: its sleep ends it
            # the loop's round made the cards
            self.card(self.state(), "disk|metrics|space|/")
            deadline = time.time() + 5
            while True:
                try:
                    self.assertEqual(self.post(port, payload(disk())), 200)
                    break
                except OSError:
                    if time.time() > deadline:
                        raise
                    time.sleep(0.05)
        self.assertEqual(len(self.posts.lines()), 1)


class PartsWatchdogTest(Base):
    """Each part is watched on its own: a second one that stops while the first is down is told too."""

    def test_a_second_part_that_stops_is_told_and_each_return_by_name(self):
        down = {"vmalert"}

        def check(name):
            return [f"{name}: down"] if name in down else []
        with mock.patch.object(metrics, "self_check", lambda names=None: [p for n in (names or metrics.PARTS)
                                                                          for p in check(n)]):
            dogs = serve.parts_watchdogs(self.config)
            for _ in range(2):
                for d in dogs:
                    d.tick()
            down.add("alertmanager")
            down.discard("vmalert")
            for _ in range(2):
                for d in dogs:
                    d.tick()
        texts = ["\n".join(x) for x in self.posts.lines()]
        self.assertEqual(len(texts), 3, texts)
        self.assertIn("vmalert", texts[0])
        self.assertNotIn("RESOLVED", texts[0].upper())
        self.assertTrue(any("vmalert" in t and "RESOLVED" in t.upper() for t in texts[1:]), texts)
        self.assertTrue(any("alertmanager" in t and "RESOLVED" not in t.upper() for t in texts[1:]), texts)


class WatchdogTest(Base):
    """VictoriaMetrics, vmalert and Alertmanager cannot say they stopped: kiz-core does, as it does for Zabbix."""

    def test_a_part_that_stays_down_is_told_once_by_name_and_its_return_too(self):
        real = dict(metrics.PARTS)
        self.assertEqual({k: v[1] for k, v in real.items()},
                         {"victoriametrics": "/health", "vmalert": "/health", "alertmanager": "/-/healthy"})
        parts = {"victoriametrics": self.am.url, "vmalert": "http://127.0.0.1:9", "alertmanager": self.am.url}
        with mock.patch.object(metrics, "PARTS", {k: (v, real[k][1]) for k, v in parts.items()}):
            wd = serve.Watchdog(self.config, metrics.self_check, failures=2,
                                title="kiz: 死活・負荷の監視が動いていません", event_id="kiz-metrics-watchdog")
            self.assertIsNone(wd.tick())
            wd.tick()
            text = "\n".join(self.posts.lines()[0])
            self.assertIn("kiz: 死活・負荷の監視が動いていません", text)
            self.assertIn("vmalert", text)
            self.assertNotIn("alertmanager", text)
            wd.tick()
            self.assertEqual(len(self.posts.lines()), 1)
        with mock.patch.object(metrics, "PARTS", {k: (self.am.url, real[k][1]) for k in parts}):
            wd.tick()
        self.assertIn("RESOLVED", "\n".join(self.posts.lines()[1]).upper())

    def test_a_part_told_down_is_told_back_after_kiz_core_starts_again(self):
        down = {"vmalert"}
        check = lambda names=None: [f"{n}: down" for n in (names or metrics.PARTS) if n in down]
        with mock.patch.object(metrics, "self_check", check), \
                mock.patch.object(serve, "self_check", lambda url: []):
            dogs = serve.watchdogs(self.config, "http://zabbix.invalid", self.dir)
            for _ in range(2):
                for d in dogs:
                    d.tick()
            down.clear()
            for d in serve.watchdogs(self.config, "http://zabbix.invalid", self.dir):   # kiz-core started again
                d.tick()
        texts = ["\n".join(x) for x in self.posts.lines()]
        self.assertEqual(len(texts), 2, texts)
        self.assertIn("kiz: vmalert が動いていません", texts[0])
        self.assertNotIn("RESOLVED", texts[0].upper())
        self.assertIn("vmalert", texts[1])
        self.assertIn("RESOLVED", texts[1].upper())
        self.assertIn("Reachable again.", texts[1])

    def test_the_zabbix_watchdog_keeps_its_words(self):
        wd = serve.Watchdog(self.config, lambda: ["Zabbix API: down"], failures=1)
        wd.tick()
        self.assertIn("kiz: Zabbix is not working", "\n".join(self.posts.lines()[0]))


if __name__ == "__main__":
    unittest.main()

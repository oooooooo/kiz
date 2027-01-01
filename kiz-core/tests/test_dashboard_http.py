"""What the dashboard's web server answers, over real HTTP: each address, the headers a browser protects the page by,
and the refusals (RFC 9457)."""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from kiz_core.dashboard import access, collect, server

STATIC = Path(server.__file__).parent / "static"
PROTECTED = {   # exact: a browser ignores a policy it cannot read
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data:; frame-ancestors 'none'"}


class DashboardHttpTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.none_found = Path(tmp.name)      # not this machine's results

    def serve(self, **env: str) -> None:
        """The dashboard with these settings of compose.yaml's (the others not set)"""
        ours = {k: v for k, v in os.environ.items() if not k.startswith("KIZ_")}
        with mock.patch.dict(os.environ, {**ours, **env}, clear=True):
            handler = server.handler_for(server.Source("http://zabbix.invalid/api_jsonrpc.php", findings_dir=self.none_found))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.httpd, self.port = httpd, httpd.server_address[1]

    def get(self, path: str, *hosts: str, **headers: str) -> tuple[int, dict[str, str], bytes]:
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(c.close)
        c.putrequest("GET", path, skip_host=True)
        for h in hosts or ("localhost",):
            c.putheader("Host", h)
        for k, v in headers.items():
            c.putheader(k.replace("_", "-"), v)
        c.endheaders()
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read()

    def test_each_address_answers_its_own_and_every_answer_tells_the_browser_to_protect_it(self):
        self.serve()
        with mock.patch.object(server.Source, "_api", lambda self: "api"), \
                mock.patch.object(collect, "state", return_value={}), mock.patch.object(collect, "packages", return_value={}), \
                mock.patch.object(collect, "trends", return_value={}):
            for path, status, ctype, body in (
                    ("/", 200, "text/html; charset=utf-8", None), ("/index.html", 200, "text/html; charset=utf-8", None),
                    ("/search.js", 200, "text/javascript; charset=utf-8", (STATIC / "search.js").read_bytes()),
                    ("/api/state", 200, "application/json; charset=utf-8", None),
                    ("/api/packages", 200, "application/json; charset=utf-8", None),
                    ("/api/trends", 200, "application/json; charset=utf-8", None),
                    ("/healthz", 200, "text/plain", b"ok"), ("/nothing-here", 404, "text/plain", b"not found")):
                with self.subTest(path=path):
                    got, headers, sent = self.get(path)
                    self.assertEqual((got, headers["Content-Type"]), (status, ctype))
                    self.assertEqual({k: headers.get(k) for k in PROTECTED}, PROTECTED)
                    self.assertEqual(headers["Content-Length"], str(len(sent)))
                    self.assertTrue(headers["Server"].startswith("kiz-dashboard "), headers["Server"])
                    if body is not None:
                        self.assertEqual(sent, body)
        self.assertEqual(self.get("/")[2], self.get("/index.html")[2])
        self.assertIn(b"<html", self.get("/")[2])

    def test_an_open_page_sees_a_new_version_by_the_build_and_the_same_one_keeps_it(self):
        # index.html reloads itself when X-Kiz-Build changes
        builds = []
        for rev in ("abc1234", "abc1234", "def5678"):
            self.serve(KIZ_SOURCE_REV=rev)
            builds.append(self.get("/")[1]["X-Kiz-Build"])
        self.assertRegex(builds[0], r"^[0-9a-f]{12}$")
        self.assertEqual((builds[0] == builds[1], builds[1] == builds[2]), (True, False))
        with mock.patch.object(collect, "state", return_value={}):
            self.assertEqual(self.get("/api/state")[1]["X-Kiz-Build"], builds[2])    # what an open page asks
        for name in ("index.html", "search.js"):
            (self.none_found / name).write_bytes((STATIC / name).read_bytes() + (b" " if name == "search.js" else b""))
        with mock.patch.object(server, "STATIC", self.none_found):                   # only search.js changed
            self.serve(KIZ_SOURCE_REV="def5678")
        self.assertNotEqual(self.get("/")[1]["X-Kiz-Build"], builds[2])

    def test_the_state_comes_as_plain_text_with_where_each_screen_opens(self):
        self.serve()
        with mock.patch.object(server.Source, "_api", lambda self: "api"), \
                mock.patch.object(collect, "state", return_value={"site": "サンプル"}):
            _, _, body = self.get("/api/state?lang=ja")
        self.assertIn("サンプル".encode(), body)
        self.assertEqual(json.loads(body)["links"], server.ports.links())

    def test_the_trends_are_of_the_days_the_page_asks_and_30_for_any_other(self):
        self.serve()
        with mock.patch.object(server.Source, "get", lambda self, key, ttl, make: {"key": key, "of": make("api")}), \
                mock.patch.object(collect, "trends", lambda api, days, sources: days):
            for asked, days in (("?days=7", 7), ("?days=30", 30), ("?days=90", 90), ("", 30), ("?days=8", 30),
                                ("?days=x", 30), ("?days=", 30), ("?other=7", 30)):
                with self.subTest(asked=asked):
                    self.assertEqual(json.loads(self.get("/api/trends" + asked)[2]), {"key": f"trends{days}", "of": days})

    def test_the_trends_are_worked_out_once_for_everyone_who_looks(self):
        self.serve()
        with mock.patch.object(server.Source, "_api", lambda self: "api"), \
                mock.patch.object(collect, "trends", return_value={"charts": []}) as trends:
            self.assertEqual([self.get("/api/trends")[2] for _ in range(2)], [b'{"charts": []}'] * 2)
        self.assertEqual(trends.call_count, 1)

    def test_a_request_that_is_not_http_gets_one_refusal_and_no_error_in_the_log(self):
        self.serve()
        errors = []
        self.httpd.handle_error = lambda request, address: errors.append(address)
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall(b"GET / HTTP/9.9\r\nHost: localhost\r\n\r\n")
            got = b"".join(iter(lambda: s.recv(4096), b""))
        self.assertIn(b" 505 ", got.splitlines()[0])
        self.assertEqual((got.count(b"HTTP/1."), errors), (1, []))

    def test_the_source_link_is_a_redirect_no_one_keeps(self):
        self.serve(KIZ_SOURCE_URL="https://github.com/someone/kiz-fork", KIZ_SOURCE_REV="abc1234")
        status, headers, body = self.get("/source")
        self.assertEqual((status, headers["Location"], headers["Content-Length"], headers["Cache-Control"], body),
                         (302, "https://github.com/someone/kiz-fork/tree/abc1234", "0", "no-store", b""))

    def problem(self, answer, status: int) -> dict:
        got, headers, body = answer
        self.assertEqual((got, headers["Content-Type"]), (status, "application/problem+json"))
        self.assertEqual({k: headers.get(k) for k in PROTECTED}, PROTECTED)
        said = json.loads(body)
        self.assertEqual((sorted(said), said["status"]), (["detail", "status", "title", "type"], status))
        self.assertIn(said["title"].encode(), body)                          # as text, not \\u escapes
        self.assertRegex(said["detail"], r"^server\.py:\d+: ")
        return said

    def test_another_name_is_refused_with_how_to_open_the_dashboard(self):
        self.serve()
        for hosts, status in ((("evil.example",), 421), (("localhost", "evil.example"), 400)):
            with self.subTest(hosts=hosts):
                said = self.problem(self.get("/", *hosts), status)
                self.assertEqual(said["type"], "https://github.com/oooooooo/kiz/blob/main/docs/code-review.md")
                self.assertEqual(said["title"], "このアドレスでは kiz のダッシュボードを開けません")
                self.assertRegex(said["detail"], re.escape(f": Host {list(hosts)!r} はこのダッシュボードの名前ではありません。"
                                 "SSH のトンネルを通して http://localhost:<ポート>/ で開くか、共有のアドレスで開いてください。") + "$")

    def refused_share(self, why: str, **headers: str) -> None:
        """the shared name answers 403, and only kiz-core's log says why"""
        with self.assertLogs("kiz_core.dashboard.server", "WARNING") as logs:
            said = self.problem(self.get("/", "kiz.example.com", **headers), 403)
        self.assertEqual(said["type"], "https://github.com/oooooooo/kiz/blob/main/README.md")
        self.assertEqual(said["title"], "共有のダッシュボードは Cloudflare Access でログインしてから開けます")
        self.assertRegex(said["detail"], r"^server\.py:\d+: この要求は Cloudflare Access を通っていません。"
                                         r"共有のアドレスを開き直してログインしてください。$")
        self.assertEqual([r.getMessage() for r in logs.records], [f"refused a request to the shared name: {why}"])

    def test_the_shared_name_without_its_settings_is_closed_and_the_log_says_what_to_do(self):
        with self.assertLogs("kiz_core.dashboard.server", "WARNING") as logs:
            self.serve(KIZ_SHARE_HOST="kiz.example.com")
        self.assertRegex(logs.records[0].getMessage(), r"^sharing is closed: (?!None).+ \(\./kiz share setup\)$")
        self.refused_share("sharing is not set up (KIZ_SHARE_TEAM, KIZ_SHARE_AUD)")
        self.assertEqual(self.get("/")[0], 200)                              # through the SSH tunnel, as before

    def test_the_shared_name_opens_only_with_the_token_cloudflare_access_adds(self):
        asked = []

        class Verifier:
            def __init__(self, team, aud, fetch):
                asked.append((team, aud, fetch))

            def verify(self, token):
                if token == "keys":
                    raise OSError("no route to host")
                if token != "good":
                    raise access.Refused(f"token {token!r}")
        with mock.patch.object(access, "Verifier", Verifier):
            self.serve(KIZ_SHARE_HOST="kiz.example.com", KIZ_SHARE_TEAM="team", KIZ_SHARE_AUD="aud")
        self.assertEqual(asked, [("team", "aud", access.fetch_json)])
        self.assertEqual(self.get("/", "kiz.example.com", Cf_Access_Jwt_Assertion="good")[0], 200)
        self.refused_share("token ''")
        self.refused_share("token 'bad'", Cf_Access_Jwt_Assertion="bad")
        self.refused_share("could not read Cloudflare Access's keys: OSError", Cf_Access_Jwt_Assertion="keys")


if __name__ == "__main__":
    unittest.main()

"""The OTLP gateway (kiz_core/otlp_gateway.py, docs/decisions.md 86.): the target servers' Collectors post their
values over TLS with their own certificate from kiz's CA, and the gateway passes them to VictoriaMetrics under the
certificate's name, whatever name the sender put in them. Tested from the Collector's side: a real TLS client with a
certificate chained like step-ca's (root, intermediate, leaf), a stand-in VictoriaMetrics that records what reached
it. Requests are written on the TLS socket itself, so a closed connection is seen as closed (http.client would open
a new one by itself)."""

import http.client
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from kiz_core import otlp_gateway as gw


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, timeout=60)


def make_root(d: Path, name: str):
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}.key", cwd=d)
    openssl("req", "-x509", "-new", "-key", f"{name}.key", "-subj", f"/CN={name}", "-days", "30",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-out", f"{name}.crt", cwd=d)


def sign(d: Path, ca: str, file: str, subject: str, ext: str, days: int = 7):
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{file}.key", cwd=d)
    openssl("req", "-new", "-key", f"{file}.key", "-subj", f"/CN={subject}", "-out", f"{file}.csr", cwd=d)
    (d / f"{file}.ext").write_text("subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n" + ext)
    openssl("x509", "-req", "-in", f"{file}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key", "-CAcreateserial",
            "-days", str(days), "-extfile", f"{file}.ext", "-out", f"{file}.crt", cwd=d)


def make_intermediate(d: Path, root: str, name: str):
    sign(d, root, name, name, "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")


def make_leaf(d: Path, ca: str, name: str, sans: list[str], usage: str = "clientAuth", file: str | None = None,
              days: int = 7):
    """A leaf as step-ca writes it: the leaf, then the intermediate, in <file>.chain (and the leaf alone in .crt)."""
    file = file or name
    sign(d, ca, file, name, "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
         f"extendedKeyUsage={usage}\n" + ("subjectAltName=" + ",".join(f"DNS:{s}" for s in sans) + "\n" if sans else ""),
         days)
    (d / f"{file}.chain").write_text((d / f"{file}.crt").read_text() + (d / f"{ca}.crt").read_text())


class FakeVM:
    """VictoriaMetrics' OTLP endpoint: records each post; answers `status`."""

    def __init__(self, status: int = 204):
        self.posts = []
        self.status = status
        self.headers = {}    # sent with each answer
        self.body = b""
        me = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                me.posts.append({"path": self.path, "body": self.rfile.read(n),
                                 "type": self.headers.get("Content-Type"),
                                 "encoding": self.headers.get("Content-Encoding")})
                self.send_response(me.status)
                for k, v in me.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(me.body)))
                self.end_headers()
                self.wfile.write(me.body)

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Clock:
    """The gateway's clock; `then`: the times its next calls return, one each (the request's start, after its body)."""

    def __init__(self):
        self.now = time.time()
        self.then = []

    def __call__(self):
        if self.then:
            self.now = self.then.pop(0)
        return self.now


def closed(sock) -> bool:
    """The gateway closed this connection (end of stream, or reset)."""
    try:
        sock.settimeout(5)
        return sock.recv(1) == b""
    except (ConnectionError, ssl.SSLError):
        return True


class GatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.d = Path(cls.tmp.name)
        make_root(d, "root")
        make_intermediate(d, "root", "inter")       # step-ca signs with its intermediate
        make_root(d, "other")
        make_leaf(d, "inter", "kiz-otlp", ["kiz-otlp"], usage="serverAuth")
        make_leaf(d, "inter", "app01", ["app01"])
        make_leaf(d, "inter", "app02", ["app02"])
        make_leaf(d, "inter", "app01", ["app01"], file="app01-renewed", days=8)
        make_leaf(d, "inter", "kiz-server", ["kiz-server"])
        make_leaf(d, "inter", "kiz-ca", ["kiz-ca"], usage="serverAuth", file="ca-tls")     # the CA's own TLS
        make_leaf(d, "other", "kiz-ca", ["kiz-ca"], usage="serverAuth", file="ca-stranger")
        make_leaf(d, "inter", "web", ["web"], usage="serverAuth", file="ca-misnamed")    # kiz's root, not the CA
        make_leaf(d, "inter", "KIZ-SERVER", ["KIZ-SERVER"], file="upper")
        make_leaf(d, "inter", "kiz-otlp", ["kiz-otlp"], file="gateway-name")
        make_leaf(d, "inter", "localhost", ["localhost"], file="localhost")   # the CA's own TLS name
        make_leaf(d, "inter", "app01", ["app01", "app02"], file="two")
        make_leaf(d, "inter", "app01", [], file="nosan")                       # a name in CN only
        make_leaf(d, "inter", "app01", ["app02"], file="cn-differs")           # the name is the SAN's
        make_leaf(d, "inter", "app01", ["app01"], usage="serverAuth", file="serveronly")
        make_leaf(d, "other", "app01", ["app01"], file="stranger")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.vm = FakeVM()
        self.addCleanup(self.vm.close)
        self.state = tempfile.TemporaryDirectory()
        self.addCleanup(self.state.cleanup)
        self.seen = Path(self.state.name) / "seen.json"
        self.clock = Clock()
        self.start()

    def start(self, max_age: float = 3600.0):
        d = self.d
        ctx = gw.tls_context(d / "kiz-otlp.chain", d / "kiz-otlp.key", d / "root.crt")
        self.httpd = gw.gateway_server(ctx, self.vm.url, self.seen, address=("127.0.0.1", 0), clock=self.clock,
                                       max_age=max_age)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.port = self.httpd.server_address[1]

    def tls(self, who: str | None = "app01", chain: bool = True):
        """A Collector's connection: trusts kiz's root only, names the gateway kiz-otlp, sends its certificate."""
        ctx = ssl.create_default_context(cafile=str(self.d / "root.crt"))
        if who:
            ctx.load_cert_chain(str(self.d / f"{who}.{'chain' if chain else 'crt'}"), str(self.d / f"{who}.key"))
        sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=10),
                               server_hostname="kiz-otlp")
        self.addCleanup(sock.close)
        return sock

    def send(self, sock, body=b"\x1f\x8bvalues", path="/v1/metrics", method="POST", headers=None, length=True):
        h = {"Host": "kiz-otlp:4318", "Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"}
        if length:
            h["Content-Length"] = str(len(body))
        h.update(headers or {})
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        sock.sendall(head.encode() + body)
        r = http.client.HTTPResponse(sock, method=method)
        r.begin()
        r.read()
        return r

    def post(self, who="app01", **kw):
        """One request on a connection of its own, closed after its answer (as one Collector's would be)."""
        sock = self.tls(who)
        try:
            return self.send(sock, **kw)
        finally:
            sock.close()
            time.sleep(0.05)   # the gateway sees it closed before the next one counts

    def refused_at_handshake(self, who, chain=True):
        try:
            sock = self.tls(who, chain)
            # TLS 1.3: the server's refusal arrives with the first read after the handshake
            self.send(sock)
        except (ssl.SSLError, ConnectionError, http.client.HTTPException):
            return True
        return False

    # -- what passes, and under which name --

    def test_the_values_reach_victoriametrics_under_the_certificate_s_name(self):
        r = self.post()
        self.assertEqual(r.status, 204)
        self.assertEqual(len(self.vm.posts), 1)
        p = self.vm.posts[0]
        # the name the sender put in its values is replaced (VictoriaMetrics: extra_label overrides it)
        self.assertEqual(p["path"], "/opentelemetry/v1/metrics?extra_label=host_name=app01")
        self.assertEqual((p["body"], p["type"], p["encoding"]), (b"\x1f\x8bvalues", "application/x-protobuf", "gzip"))

    def test_the_name_is_the_certificate_s_dns_name_not_its_common_name(self):
        self.assertEqual(self.post("cn-differs").status, 204)
        self.assertEqual(self.vm.posts[0]["path"], "/opentelemetry/v1/metrics?extra_label=host_name=app02")

    def test_headers_and_queries_of_the_sender_do_not_change_where_the_values_go(self):
        r = self.post(headers={"Host": "victoriametrics:8428", "X-Forwarded-For": "10.0.0.1",
                               "X-Forwarded-Host": "evil"})
        self.assertEqual(r.status, 204)
        self.assertEqual(self.vm.posts[0]["path"], "/opentelemetry/v1/metrics?extra_label=host_name=app01")

    # -- who is refused --

    def test_a_sender_without_a_certificate_is_refused_before_it_can_post(self):
        self.assertTrue(self.refused_at_handshake(None))
        self.assertEqual(self.vm.posts, [])
        self.assertEqual(gw.read_seen(self.seen), {})

    def test_a_certificate_from_another_ca_is_refused(self):
        self.assertTrue(self.refused_at_handshake("stranger"))
        self.assertEqual(self.vm.posts, [])

    def test_a_certificate_sent_without_its_intermediate_is_refused(self):
        self.assertTrue(self.refused_at_handshake("app01", chain=False))
        self.assertEqual(self.vm.posts, [])

    def test_a_certificate_for_servers_only_is_refused(self):
        """step-ca's certificates are for both ends; one made for a server only is not a Collector's."""
        self.assertTrue(self.refused_at_handshake("serveronly"))
        self.assertEqual(self.vm.posts, [])

    def test_kiz_s_own_names_are_refused_in_any_case(self):
        """kiz server's values come from kiz-collector inside kiz server; a target named so would pass as it."""
        for who in ("kiz-server", "upper", "gateway-name", "localhost"):
            with self.subTest(who=who):
                self.assertEqual(self.post(who).status, 403)
        self.assertEqual(self.vm.posts, [])
        self.assertEqual(gw.read_seen(self.seen), {})

    def test_a_certificate_with_two_names_or_none_is_refused(self):
        for who in ("two", "nosan"):
            with self.subTest(who=who):
                self.assertEqual(self.post(who).status, 403)
        self.assertEqual(self.vm.posts, [])

    def test_nothing_but_posting_metrics_reaches_victoriametrics(self):
        """VictoriaMetrics' other paths delete and import: a target's certificate opens none of them."""
        for method, path in (("POST", "/api/v1/admin/tsdb/delete_series?match[]=up"),
                             # ("//v1/metrics" is read as /v1/metrics by http.server: the same fixed place)
                             ("POST", "/v1/metrics?extra_label=host_name=other"),
                             ("POST", "/v1/metrics/"), ("POST", "/v1/%6detrics"),
                             ("POST", "http://victoriametrics:8428/v1/metrics"), ("POST", "/v1/logs"),
                             ("GET", "/v1/metrics"), ("PUT", "/v1/metrics"), ("DELETE", "/v1/metrics")):
            with self.subTest(method=method, path=path):
                self.assertEqual(self.post(method=method, path=path).status, 404)
        self.assertEqual(self.vm.posts, [])

    def test_a_request_without_an_http_version_is_closed_without_an_error(self):
        """A request line without HTTP/1.x (HTTP/0.9's form) gives http.server no headers to ask: found by
        ./dev fuzz on 2026-12-18 (fuzz/crashes/otlp_gateway/), it raised AttributeError in the handler."""
        # (http.server itself refuses an HTTP/0.9 line other than GET)
        for line in (b"GET /1\r\nConte\n\r\nabc", b"GET /v1/metrics\r\n\r\n"):
            with self.subTest(line=line):
                sock = self.tls()
                with self.assertNoLogs("kiz_core.otlp_gateway", level="ERROR"):
                    sock.sendall(line)
                    sock.settimeout(5)
                    got = b""
                    try:
                        while chunk := sock.recv(4096):
                            got += chunk
                    except (ssl.SSLError, ConnectionError):
                        pass
                    time.sleep(0.2)   # the handler's end, logged after the connection closed
                self.assertNotIn(b"200", got)
        self.assertEqual(self.vm.posts, [])

    # -- the body --

    def test_a_body_too_large_is_refused_before_it_is_read(self):
        sock = self.tls()
        sock.sendall(f"POST /v1/metrics HTTP/1.1\r\nHost: kiz-otlp\r\nContent-Type: application/x-protobuf\r\n"
                     f"Content-Length: {gw.MAX_BODY + 1}\r\n\r\n".encode())   # the body never comes
        r = http.client.HTTPResponse(sock, method="POST")
        r.begin()
        self.assertEqual(r.status, 413)
        self.assertTrue(closed(sock))
        self.assertEqual(self.vm.posts, [])

    def test_a_body_without_its_length_is_refused(self):
        """Chunked bodies, or none: the gateway reads only a body whose size it was told first."""
        r = self.post(body=b"1\r\na\r\n0\r\n\r\n", length=False, headers={"Transfer-Encoding": "chunked"})
        self.assertEqual(r.status, 411)
        self.assertEqual(self.post(body=b"", length=False).status, 411)
        self.assertEqual(self.vm.posts, [])
        self.assertEqual(self.post().status, 204)   # and the next sender is taken

    def test_a_length_with_other_characters_around_its_digits_is_refused(self):
        """str.strip() takes more than spaces (\\x1c-\\x1f, \\x85...): found by ./dev fuzz, 2026-12-18, the length
        "2\\x1d" passed the check and failed int() in the handler."""
        # bytes as they go on the wire: http.server reads a header's bytes as latin-1 (\\x85 one byte)
        for length in (b"2\x1d", b"2\x85", b"\x0c2", b"2\xa0"):
            with self.subTest(length=length):
                sock = self.tls()
                with self.assertNoLogs("kiz_core.otlp_gateway", level="ERROR"):
                    sock.sendall(b"POST /v1/metrics HTTP/1.1\r\nHost: kiz-otlp\r\nContent-Length: " + length
                                 + b"\r\n\r\nab")
                    r = http.client.HTTPResponse(sock, method="POST")
                    r.begin()
                    self.assertEqual(r.status, 400)
                    time.sleep(0.1)
        self.assertEqual(self.vm.posts, [])
        self.assertEqual(self.post(headers={"Content-Length": " 2\t"}, length=False, body=b"ab").status, 204)

    def test_a_certificate_name_with_a_last_newline_is_kizs_no_name(self):
        # re's $ matches before a last newline (Hypothesis, 2026-12-18)
        self.assertEqual(gw.host_of({"subjectAltName": (("DNS", "app01"),)}), "app01")
        self.assertIsNone(gw.host_of({"subjectAltName": (("DNS", "app01\n"),)}))

    def test_a_request_with_two_lengths_or_any_transfer_encoding_is_refused(self):
        """Two ways to tell a body's end: the gateway and VictoriaMetrics could read different bodies."""
        r = self.post(headers={"Content-Length": "4"}, length=False, body=b"abcd")
        self.assertEqual(r.status, 204)   # the control: one length
        sock = self.tls()
        sock.sendall(b"POST /v1/metrics HTTP/1.1\r\nHost: kiz-otlp\r\nContent-Length: 4\r\nContent-Length: 2\r\n\r\nabcd")
        r = http.client.HTTPResponse(sock, method="POST")
        r.begin()
        self.assertEqual(r.status, 400)
        self.assertTrue(closed(sock))
        for te in ("gzip, chunked", "identity", "chunked"):
            with self.subTest(te=te):
                self.assertEqual(self.post(headers={"Transfer-Encoding": te}).status, 411)
        self.assertEqual(len(self.vm.posts), 1)

    def test_a_length_that_is_not_a_plain_number_is_refused(self):
        # an Arabic-Indic 3, more digits than Python turns into a number (4300), too many digits, signs
        for length in ("\u0663", "9" * 5000, "1" * 40, "-1", "+4", " 4x"):
            with self.subTest(length=length):
                sock = self.tls()
                sock.sendall(("POST /v1/metrics HTTP/1.1\r\nHost: kiz-otlp\r\nContent-Length: " + length +
                              "\r\n\r\nabcd").encode())
                r = http.client.HTTPResponse(sock, method="POST")
                r.begin()
                self.assertIn(r.status, (400, 413))
                self.assertTrue(closed(sock))
                sock.close()
        self.assertEqual(self.vm.posts, [])

    def test_a_body_cut_short_is_not_passed_on(self):
        sock = self.tls()
        sock.sendall(b"POST /v1/metrics HTTP/1.1\r\nHost: kiz-otlp\r\nContent-Length: 100\r\n\r\nonly-part")
        sock.shutdown(socket.SHUT_WR)
        time.sleep(1)
        self.assertEqual(self.vm.posts, [])

    def test_a_certificate_that_ends_while_its_body_is_read_does_not_pass(self):
        cert = ssl._ssl._test_decode_cert(str(self.d / "app01.crt"))   # noqa: SLF001
        end = ssl.cert_time_to_seconds(cert["notAfter"])
        # the gateway reads its clock when the connection opens, when the request starts, and when its body is read
        self.clock.then = [end - 2, end - 1, end + 1]
        self.assertEqual(self.post().status, 401)
        self.assertEqual(self.vm.posts, [])

    def test_a_peer_that_sends_a_request_slowly_is_cut(self):
        """A certificate's holder sending a byte at a time would hold its connection open: each request has a time."""
        self.httpd.request_seconds = 2
        sock = self.tls()
        start = time.monotonic()
        try:
            for ch in b"POST /v1/metrics HTTP/1.1\r\nHost: kiz-otlp\r\n":
                sock.sendall(bytes([ch]))
                time.sleep(0.2)
                if time.monotonic() - start > 6:
                    break
        except (ConnectionError, ssl.SSLError, OSError):
            pass
        self.assertTrue(closed(sock))
        self.assertLess(time.monotonic() - start, 6)

    def test_one_server_holds_a_few_connections_at_most(self):
        """One server's certificate cannot take all the connections the gateway takes at once."""
        held = [self.tls("app01") for _ in range(gw.PER_HOST)]
        for sock in held:
            self.assertEqual(self.send(sock).status, 204)
        extra = self.tls("app01")
        with self.assertRaises((ConnectionError, ssl.SSLError, http.client.HTTPException, OSError)):
            self.send(extra)
        self.assertEqual(self.post("app02").status, 204)   # another server is still taken
        held[0].close()
        time.sleep(0.5)
        self.assertEqual(self.post("app01").status, 204)   # and app01 again once one closed

    # -- VictoriaMetrics' answer --

    def test_when_victoriametrics_is_down_the_collector_is_told_to_send_again(self):
        self.post()
        before = gw.read_seen(self.seen)
        self.vm.close()
        self.clock.now += 120
        r = self.post()
        self.assertEqual(r.status, 503)   # the Collector keeps them and retries on 503
        self.assertEqual(gw.read_seen(self.seen), before)

    def test_victoriametrics_refusing_the_values_is_passed_on(self):
        self.vm.status = 400
        self.assertEqual(self.post().status, 400)
        self.assertEqual(gw.read_seen(self.seen), {})

    def test_victoriametrics_s_reason_and_when_to_send_again_reach_the_collector(self):
        """The Collector waits as long as Retry-After says, and logs the reason it is given (OTLP/HTTP)."""
        self.vm.status, self.vm.headers = 429, {"Retry-After": "7", "Content-Type": "text/plain"}
        self.vm.body = b"too many values from this server"
        sock = self.tls()
        head = ("POST /v1/metrics HTTP/1.1\r\nHost: kiz-otlp:4318\r\nContent-Type: application/x-protobuf\r\n"
                "Content-Length: 3\r\n\r\nabc")
        sock.sendall(head.encode())
        r = http.client.HTTPResponse(sock, method="POST")
        r.begin()
        self.assertEqual((r.status, r.getheader("Retry-After"), r.read()), (429, "7", b"too many values from this server"))
        self.vm.status, self.vm.headers, self.vm.body = 400, {}, b"x" * (200 * 1024)
        sock = self.tls()
        r = self.send(sock)
        self.assertEqual(r.status, 400)
        self.assertEqual(int(r.getheader("Content-Length")), gw.MAX_REASON)   # a long reason is cut
        self.assertEqual(r.getheader("Content-Type"), "text/plain; charset=utf-8")
        self.vm.status, self.vm.body = 204, b""
        self.assertEqual(self.send(sock).status, 204)   # the connection stays in step
    # -- what kiz-core reads --

    def test_it_notes_when_each_server_last_sent_and_until_when_its_certificate_holds(self):
        self.post("app01")
        self.clock.now += 5
        self.post("app02")
        seen = gw.read_seen(self.seen)
        self.assertEqual(sorted(seen), ["app01", "app02"])
        for name in ("app01", "app02"):
            cert = ssl._ssl._test_decode_cert(str(self.d / f"{name}.crt"))   # noqa: SLF001 — the test reads the file
            self.assertEqual(seen[name]["notAfter"], ssl.cert_time_to_seconds(cert["notAfter"]))
            self.assertEqual(seen[name]["serial"], cert["serialNumber"])
        self.assertAlmostEqual(seen["app02"]["lastSeen"], self.clock.now, delta=1)
        # a gateway started again on the same file keeps both and adds to them
        self.httpd.shutdown()
        self.httpd.server_close()
        self.start()
        self.clock.now += 120
        self.post("app01")
        seen2 = json.loads(self.seen.read_text())
        self.assertEqual(sorted(seen2), ["app01", "app02"])
        self.assertEqual(seen2["app02"], seen["app02"])
        self.assertAlmostEqual(seen2["app01"]["lastSeen"], self.clock.now, delta=1)

    def test_it_notes_which_machines_sent_under_each_name(self):
        """The target's line sends a hash of its machine-id (X-Kiz-Machine): a second machine with the same name
        (a copy of the server, or one that took the name's key first) shows as a second entry, each with when it last
        sent, at most 4 (the one heard from longest ago goes)."""
        m1, m2 = "0123456789abcdef", "fedcba9876543210"
        self.post("app01", headers={"X-Kiz-Machine": m1})
        self.assertEqual(gw.read_seen(self.seen)["app01"]["machines"], {m1: self.clock.now})
        self.clock.now += 5
        self.post("app01", headers={"X-Kiz-Machine": m2})   # a new machine is written at once, not a minute later
        self.assertEqual(gw.read_seen(self.seen)["app01"]["machines"], {m1: self.clock.now - 5, m2: self.clock.now})
        for i in range(4):
            self.clock.now += 1
            self.post("app01", headers={"X-Kiz-Machine": f"{i:016x}"})
        self.assertEqual(sorted(gw.read_seen(self.seen)["app01"]["machines"]), sorted(f"{i:016x}" for i in range(4)))

    def test_a_machine_value_that_is_not_one_is_kept_as_one_that_did_not_say_and_the_values_still_pass(self):
        for bad in ("x" * 16, "0123", "0123456789ABCDEF", "0123456789abcdef0", "../../etc"):
            r = self.post("app02", headers={"X-Kiz-Machine": bad})
            self.assertEqual(r.status, 204, bad)
        self.post("app02")   # no header at all
        self.assertEqual(list(gw.read_seen(self.seen)["app02"]["machines"]), ["unknown"])
        self.assertEqual(len(self.vm.posts), 6)

    def test_a_sender_that_leaves_the_machine_out_still_counts_as_a_second_machine(self):
        """Whoever used app01's key first sends without X-Kiz-Machine: ./kiz scan app01 must still hear of 2 machines
        (./kiz core otel-hosts), not of the real one only."""
        self.post("app01", headers={"X-Kiz-Machine": "0123456789abcdef"})
        self.clock.now += 5
        self.post("app01")
        lines = gw.hosts_lines(self.seen, self.clock.now).splitlines()
        self.assertIn("otel-machines\tapp01\t2", lines)

    def test_an_older_certificate_s_late_post_does_not_replace_the_renewed_one_s_record(self):
        self.post("app01-renewed")
        renewed = gw.read_seen(self.seen)["app01"]
        self.clock.now += 120
        self.post("app01")   # a post on the old certificate, finishing after the renewal
        now = gw.read_seen(self.seen)["app01"]
        self.assertEqual((now["serial"], now["notAfter"]), (renewed["serial"], renewed["notAfter"]))
        self.assertAlmostEqual(now["lastSeen"], self.clock.now, delta=1)

    def test_a_record_file_that_cannot_be_read_is_kept_aside_and_a_new_one_begun(self):
        """A half-written or damaged file is not silently emptied: it stays next to the new one, and the log says
        so (what it held is not known, which is not the same as nothing)."""
        self.httpd.shutdown()
        self.httpd.server_close()
        self.seen.write_text('{"app09": {"lastSeen": 1')
        with self.assertLogs("kiz_core.otlp_gateway", "WARNING") as logs:
            self.start()
        self.assertIn("could not read", "\n".join(logs.output))
        self.assertEqual(self.post().status, 204)
        self.assertEqual(sorted(gw.read_seen(self.seen)), ["app01"])
        kept = list(self.seen.parent.glob("seen.json.bad*"))
        self.assertEqual([k.read_text() for k in kept], ['{"app09": {"lastSeen": 1'])

    def test_any_unreadable_record_file_is_kept_aside_each_time(self):
        for bad in (b"\xff\xfe not text", b"[1, 2]", b"null"):
            with self.subTest(bad=bad):
                self.httpd.shutdown()
                self.httpd.server_close()
                self.seen.write_bytes(bad)
                self.start()
                self.clock.now += 120
                self.assertEqual(self.post().status, 204)
                self.assertEqual(sorted(gw.read_seen(self.seen)), ["app01"])
        kept = sorted(k.read_bytes() for k in self.seen.parent.glob("seen.json.bad*"))
        self.assertEqual(kept, sorted([b"\xff\xfe not text", b"[1, 2]", b"null"]))   # none written over

    def test_a_record_file_that_cannot_be_opened_is_left_as_it_is(self):
        """Not readable (its mode, not its content): what it holds is not known, so it is not written over."""
        self.httpd.shutdown()
        self.httpd.server_close()
        self.seen.write_text('{"app09": {"lastSeen": 1.0}}')
        self.seen.chmod(0)
        self.addCleanup(self.seen.chmod, 0o600)
        with self.assertLogs("kiz_core.otlp_gateway", "WARNING"):
            self.start()
        self.assertEqual(self.post().status, 204)   # the values still pass
        self.seen.chmod(0o600)
        self.assertEqual(self.seen.read_text(), '{"app09": {"lastSeen": 1.0}}')

    def test_no_record_file_yet_starts_quietly(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        with self.assertNoLogs("kiz_core.otlp_gateway", "WARNING"):
            self.start()
        self.assertEqual(list(self.seen.parent.iterdir()), [])

    def test_a_server_s_record_of_another_shape_is_replaced_not_a_failed_post(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        other = {"lastSeen": 1.0, "notAfter": 2.0, "serial": "9"}
        self.seen.write_text(json.dumps({"app01": [1, 2], "app02": {"lastSeen": "x", "notAfter": None},
                                         "web-07": other}))
        self.start()
        self.assertEqual(self.post("app01").status, 204)
        self.assertEqual(self.post("app02").status, 204)
        seen = gw.read_seen(self.seen)
        for name in ("app01", "app02"):
            cert = ssl._ssl._test_decode_cert(str(self.d / f"{name}.crt"))   # noqa: SLF001
            self.assertEqual(seen[name], {"lastSeen": self.clock.now, "serial": cert["serialNumber"],
                                          "notAfter": ssl.cert_time_to_seconds(cert["notAfter"]),
                                          "machines": {"unknown": self.clock.now}}, name)
        self.assertEqual(seen["web-07"], other)   # the others stay as they were

    def test_a_record_that_could_not_be_written_is_written_with_the_next_post(self):
        """The file is written at most once a minute per server; a write that failed (a full disk) does not count."""
        (self.seen.parent / "seen.json.new").mkdir()   # the write fails
        self.assertEqual(self.post().status, 204)
        self.assertFalse(self.seen.exists())
        (self.seen.parent / "seen.json.new").rmdir()
        self.clock.now += 5
        self.assertEqual(self.post().status, 204)
        self.assertEqual(sorted(gw.read_seen(self.seen)), ["app01"])
        # once written, the next posts of the minute are not (the file is written once a minute per server)
        first = self.seen.read_text()
        self.clock.now += 5
        self.assertEqual(self.post().status, 204)
        self.assertEqual(self.seen.read_text(), first)

    # -- telling that it and the CA run (vmalert alerts when the lines stop: compose/vmalert/rules.yml) --

    def ca_server(self, who="ca-tls", answer=b'{"status":"ok"}', code=200):
        d = self.d
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(d / f"{who}.chain"), str(d / f"{who}.key"))

        class H(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(code if self.path == "/health" else 404)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *a):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return f"https://127.0.0.1:{httpd.server_address[1]}"

    def test_the_ca_answers_only_when_it_is_kiz_s_and_says_ok(self):
        root = self.d / "root.crt"
        self.assertTrue(gw.ca_answers(self.ca_server(), root))
        self.assertFalse(gw.ca_answers(self.ca_server("ca-stranger"), root))           # not kiz's CA
        self.assertFalse(gw.ca_answers(self.ca_server(answer=b'{"status":"no"}'), root))
        self.assertFalse(gw.ca_answers(self.ca_server(code=500), root))
        self.assertFalse(gw.ca_answers(self.ca_server("ca-misnamed"), root))           # not named kiz-ca
        self.assertFalse(gw.ca_answers(self.ca_server(answer=b"ok"), root))             # not its JSON
        hang = socket.socket()
        hang.bind(("127.0.0.1", 0))
        hang.listen(1)
        self.addCleanup(hang.close)
        start = time.monotonic()
        self.assertFalse(gw.ca_answers(f"https://127.0.0.1:{hang.getsockname()[1]}", root, timeout=1))
        self.assertLess(time.monotonic() - start, 5)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        free = s.getsockname()[1]
        s.close()
        self.assertFalse(gw.ca_answers(f"https://127.0.0.1:{free}", root))             # nothing listens

    def test_it_writes_that_it_and_the_ca_run_each_minute_and_stops_when_it_stops(self):
        alive = [True]
        ca = [True]
        stop = threading.Event()
        t = threading.Thread(target=gw.heartbeat, args=(lambda: alive[0], lambda: ca[0], self.vm.url, 0.05, stop),
                             daemon=True)
        t.start()
        self.addCleanup(stop.set)
        time.sleep(0.4)
        beats = [p for p in self.vm.posts if p["path"] == "/api/v1/import/prometheus"]
        self.assertGreaterEqual(len(beats), 2)
        self.assertEqual(beats[-1]["body"].decode().split("\n"), ["kiz_otlp_gateway_up 1", "kiz_ca_up 1", ""])
        ca[0] = False
        time.sleep(0.3)
        beats = [p for p in self.vm.posts if p["path"] == "/api/v1/import/prometheus"]
        self.assertIn("kiz_ca_up 0", beats[-1]["body"].decode())
        alive[0] = False   # its listener stopped: no line, so the rule sees nothing come
        time.sleep(0.2)
        n = len(self.vm.posts)
        time.sleep(0.3)
        self.assertEqual(len(self.vm.posts), n)
        stop.set()
        t.join(5)
        self.assertFalse(t.is_alive())

    def test_the_heartbeat_goes_on_after_victoriametrics_refused_it(self):
        stop = threading.Event()
        self.vm.status = 503
        t = threading.Thread(target=gw.heartbeat, args=(lambda: True, lambda: True, self.vm.url, 0.05, stop),
                             daemon=True)
        t.start()
        self.addCleanup(stop.set)
        time.sleep(0.3)
        self.vm.status = 204
        n = len(self.vm.posts)
        time.sleep(0.3)
        self.assertGreater(len(self.vm.posts), n)

    def test_the_service_writes_the_heartbeat(self):
        """serve(), as compose runs it (python -m kiz_core otlp-gateway): its listener and the heartbeat."""
        d, state = self.d, Path(self.state.name)
        tls = state / "tls"
        tls.mkdir()
        for src, dst in (("kiz-otlp.chain", "crt"), ("kiz-otlp.key", "key"), ("root.crt", "root_ca.crt")):
            (tls / dst).write_bytes((d / src).read_bytes())
        ca = self.ca_server()
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        from unittest import mock
        with mock.patch.multiple(gw, TLS_DIR=tls, SEEN=state / "seen2.json", VM_URL=self.vm.url, CA_URL=ca,
                                 LISTEN=("127.0.0.1", port), BEAT_EVERY=0.1):
            threading.Thread(target=gw.serve, daemon=True).start()
            for _ in range(50):
                beats = [p for p in self.vm.posts if p["path"] == "/api/v1/import/prometheus"]
                if beats:
                    break
                time.sleep(0.1)
        self.assertTrue(beats)
        self.assertEqual(beats[-1]["body"].decode().split("\n"), ["kiz_otlp_gateway_up 1", "kiz_ca_up 1", ""])

    def test_victoriametrics_down_does_not_stop_the_heartbeat(self):
        stop = threading.Event()
        self.vm.close()
        t = threading.Thread(target=gw.heartbeat, args=(lambda: True, lambda: True, self.vm.url, 0.05, stop),
                             daemon=True)
        t.start()
        self.addCleanup(stop.set)
        time.sleep(0.3)
        self.assertTrue(t.is_alive())

    # -- long connections --

    def test_a_certificate_that_expired_on_an_open_connection_stops_sending(self):
        """TLS checks the certificate once, when the connection opens: the Collector keeps one open for hours."""
        self.httpd.max_age = 10 ** 9
        sock = self.tls()
        self.assertEqual(self.send(sock).status, 204)
        cert = ssl._ssl._test_decode_cert(str(self.d / "app01.crt"))   # noqa: SLF001
        self.clock.now = ssl.cert_time_to_seconds(cert["notAfter"])
        before = gw.read_seen(self.seen)
        self.assertEqual(self.send(sock).status, 401)
        self.assertTrue(closed(sock))
        self.assertEqual(len(self.vm.posts), 1)
        self.assertEqual(gw.read_seen(self.seen), before)

    def test_an_old_connection_is_closed_so_a_renewed_certificate_is_used(self):
        """The Collector reads its renewed certificate only for a new connection (tried: 2026-12-13)."""
        sock = self.tls()
        self.assertEqual(self.send(sock).status, 204)
        self.clock.now += 3599
        r = self.send(sock)
        self.assertEqual((r.status, r.getheader("Connection")), (204, None))   # not yet
        self.clock.now += 2
        r = self.send(sock)
        self.assertEqual(r.status, 204)                     # this one still goes through
        self.assertEqual(r.getheader("Connection"), "close")
        self.assertTrue(closed(sock))
        self.assertEqual(len(self.vm.posts), 3)
        self.assertEqual(self.post().status, 204)           # a new connection is taken

    def test_peers_that_never_finish_their_handshake_do_not_hold_up_the_others(self):
        idle = [socket.create_connection(("127.0.0.1", self.port), timeout=10) for _ in range(5)]
        for s in idle:
            self.addCleanup(s.close)
        start = time.monotonic()
        self.assertEqual(self.post().status, 204)
        self.assertLess(time.monotonic() - start, 5)


if __name__ == "__main__":
    unittest.main()

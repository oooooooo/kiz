"""The shared dashboard (Cloudflare Tunnel + Access) also checks, itself, that a request came through Access.

If the Access application were missing or wrong, the tunnel alone would publish the dashboard to anyone.
So requests to the shared name must carry Access's signed token (Cf-Access-Jwt-Assertion, RS256), for this
team and this application (aud), not expired. Local names (the SSH tunnel) need no token.
"""
import base64
import hashlib
import json
import re
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from kiz_core.dashboard import access, server

TEAM, AUD = "kizteam", "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
ISS = f"https://{TEAM}.cloudflareaccess.com"
DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def rsa_key():
    """(n, e, d) of a fresh 2048-bit RSA key, made with openssl (the standard library cannot)."""
    with tempfile.TemporaryDirectory() as d:
        pem = Path(d) / "k.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(pem)],
                       check=True, capture_output=True)
        text = subprocess.run(["openssl", "pkey", "-in", str(pem), "-text", "-noout"], check=True,
                              capture_output=True, text=True).stdout

    def field(name):
        block = re.search(rf"^{name}:\n((?:\s+[0-9a-f:]+\n)+)", text, re.M).group(1)
        return int(re.sub(r"[\s:]", "", block), 16)
    return field("modulus"), int(re.search(r"publicExponent: (\d+)", text).group(1)), field("privateExponent")


KEY = rsa_key()
OTHER_KEY = rsa_key()


def jwt(claims: dict, key=KEY, kid="k1", alg="RS256") -> str:
    n, _, d = key
    head = b64(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode())
    body = b64(json.dumps(claims).encode())
    k = (n.bit_length() + 7) // 8
    t = DIGEST_INFO + hashlib.sha256(f"{head}.{body}".encode()).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")
    return f"{head}.{body}.{b64(sig)}"


def jwks(key=KEY, kid="k1"):
    n, e, _ = key
    return {"keys": [{"kid": kid, "kty": "RSA", "alg": "RS256",
                      "n": b64(n.to_bytes((n.bit_length() + 7) // 8, "big")),
                      "e": b64(e.to_bytes((e.bit_length() + 7) // 8, "big"))}]}


def claims(**over):
    now = int(time.time())
    return {"iss": ISS, "aud": [AUD], "email": "alice@example.com", "iat": now, "nbf": now, "exp": now + 600, **over}


class VerifyTest(unittest.TestCase):
    def check(self, token, keys=None):
        return access.Verifier(TEAM, AUD, fetch=lambda url: keys or jwks()).verify(token)

    def test_a_token_from_access_for_this_application_passes(self):
        self.assertEqual(self.check(jwt(claims()))["email"], "alice@example.com")

    def test_anything_else_is_refused(self):
        now = int(time.time())
        bad = {
            "signed by another key": jwt(claims(), key=OTHER_KEY),
            "another application": jwt(claims(aud=["0" * 64])),
            "another team": jwt(claims(iss="https://evil.cloudflareaccess.com")),
            "expired": jwt(claims(exp=now - 120)),
            "not yet valid": jwt(claims(nbf=now + 3600)),
            "no expiry": jwt({k: v for k, v in claims().items() if k != "exp"}),
            "alg none": jwt(claims(), alg="none"),
            "HS256": jwt(claims(), alg="HS256"),
            "unknown kid": jwt(claims(), kid="k9"),
            "tampered body": (lambda t: t.split(".")[0] + "." + b64(json.dumps(claims(email="mallory@example.com")).encode())
                              + "." + t.split(".")[2])(jwt(claims())),
            "garbage": "not.a.jwt",
            "empty": "",
        }
        for why, token in bad.items():
            with self.assertRaises(access.Refused, msg=why):
                self.check(token)

    def test_keys_are_fetched_from_the_teams_address_and_cached(self):
        urls = []

        def fetch(url):
            urls.append(url)
            return jwks()
        v = access.Verifier(TEAM, AUD, fetch=fetch)
        v.verify(jwt(claims()))
        v.verify(jwt(claims()))
        self.assertEqual(urls, [f"{ISS}/cdn-cgi/access/certs"])

    def test_a_new_signing_key_is_picked_up_but_not_fetched_for_every_request(self):
        # Access rotates its keys; an unknown kid refetches, at most once a minute (no request flood)
        served = [jwks(KEY, "k1")]
        urls = []

        def fetch(url):
            urls.append(url)
            return served[0]
        v = access.Verifier(TEAM, AUD, fetch=fetch)
        v.verify(jwt(claims()))
        served[0] = jwks(OTHER_KEY, "k2")
        with mock.patch.object(access.time, "monotonic", return_value=time.monotonic() + 120):
            self.assertTrue(v.verify(jwt(claims(), key=OTHER_KEY, kid="k2")))
        for _ in range(5):
            with self.assertRaises(access.Refused):
                v.verify(jwt(claims(), kid="k7"))
        self.assertLessEqual(len(urls), 3)

    def test_a_failing_key_fetch_is_not_retried_for_every_request(self):
        # an unreachable key server must not make every request wait for a new fetch (holding the lock)
        calls = []

        def fetch(url):
            calls.append(url)
            raise OSError("timed out")
        v = access.Verifier(TEAM, AUD, fetch=fetch)
        for kid in ("k1", "k2", "k3", "k4"):
            with self.assertRaises((OSError, access.Refused)):
                v.verify(jwt(claims(), kid=kid))
        self.assertEqual(len(calls), 1)

    def test_a_bad_team_name_is_refused_before_any_request(self):
        for team in ("evil.com/x", "a b", "", "x.cloudflareaccess.com"):
            with self.assertRaises(ValueError, msg=team):
                access.Verifier(team, AUD, fetch=lambda url: self.fail("fetched"))


class DashboardTest(unittest.TestCase):
    def serve(self, **env):
        with mock.patch.dict("os.environ", env), \
                mock.patch.object(access, "fetch_json", lambda url: jwks()):
            handler = server.handler_for(server.Source("http://zabbix.invalid/api_jsonrpc.php"))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return httpd.server_address[1]

    def get(self, port, path, host, token=None):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Host": host})
        if token is not None:
            req.add_header("Cf-Access-Jwt-Assertion", token)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    SHARE = {"KIZ_SHARE_HOST": "kiz.example.com", "KIZ_SHARE_TEAM": TEAM, "KIZ_SHARE_AUD": AUD}

    def test_the_shared_name_needs_a_token_from_access(self):
        port = self.serve(**self.SHARE)
        self.assertEqual(self.get(port, "/", "kiz.example.com", jwt(claims()))[0], 200)
        status, body = self.get(port, "/", "kiz.example.com")
        self.assertEqual(status, 403)
        self.assertIn("Cloudflare Access", json.loads(body)["title"])
        self.assertEqual(self.get(port, "/api/state", "kiz.example.com", jwt(claims(), key=OTHER_KEY))[0], 403)

    def test_the_local_names_need_no_token(self):
        port = self.serve(**self.SHARE)
        self.assertEqual(self.get(port, "/", "localhost:5490")[0], 200)

    def test_sharing_without_the_team_or_the_application_is_closed_not_open(self):
        port = self.serve(KIZ_SHARE_HOST="kiz.example.com")
        self.assertEqual(self.get(port, "/", "kiz.example.com", jwt(claims()))[0], 403)
        self.assertEqual(self.get(port, "/", "localhost")[0], 200)

    def test_health_answers_without_a_token(self):
        port = self.serve(**self.SHARE)
        self.assertEqual(self.get(port, "/healthz", "kiz.example.com"), (200, "ok"))


if __name__ == "__main__":
    unittest.main()

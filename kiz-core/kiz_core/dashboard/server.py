"""Read-only dashboard: one HTML page + its JSON endpoints, stdlib only.

GET /             the page (static/index.html)
GET /search.js    its pure logic (static/search.js; unit tests: node --test kiz-core/tests/js/*.test.cjs)
GET /api/state    problems grouped by kind + host map         (cached 30 s)
GET /api/trends?days=7|30|90                                   (cached 10 min)
GET /api/packages  the OS packages of each server, for search    (cached 1 min; read only when searching)
GET /source       redirect to the source of the running version (AGPL-3.0 section 13)

Binds inside the container; compose publishes it on 127.0.0.1 only. Listening on 127.0.0.1 does not stop
DNS rebinding (a web page re-points its own name to 127.0.0.1), so only requests whose Host is one of this
dashboard's names are answered: local names, the compose service name, and KIZ_SHARE_HOST when sharing.
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import json
import logging
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ..zabbix.api import ZabbixAPI, ZabbixError
from ..zabbix.dashuser import TOKEN_PATH
from . import access, collect
from .. import findings as findings_store
from .. import i18n, ports

log = logging.getLogger(__name__)
STATIC = Path(__file__).with_name("static")
STATE_TTL, TREND_TTL, PACKAGES_TTL = 30, 600, 60
DEFAULT_SOURCE = "https://github.com/oooooooo/kiz"
# mark-github from Primer Octicons (MIT, Copyright (c) GitHub Inc.), for the footer's source link
GITHUB_ICON = ('<svg viewBox="0 0 16 16" width="14" height="14" fill="currentColor" aria-hidden="true"><path d="M6.766 11.328c-2.063-.25-3.516-1.734-3.516-3.656 0-.781.281-1.625.75-2.188-.203-.515-.172-1.609.063-2.062.625-.078 1.468.25 1.968.703.594-.187 1.219-.281 1.985-.281.765 0 1.39.094 1.953.265.484-.437 1.344-.765 1.969-.687.218.422.25 1.515.046 2.047.5.593.766 1.39.766 2.203 0 1.922-1.453 3.375-3.547 3.64.531.344.89 1.094.89 1.954v1.625c0 .468.391.734.86.547C13.781 14.359 16 11.53 16 8.03 16 3.61 12.406 0 7.984 0 3.563 0 0 3.61 0 8.031a7.88 7.88 0 0 0 5.172 7.422c.422.156.828-.125.828-.547v-1.25c-.219.094-.5.156-.75.156-1.031 0-1.64-.562-2.078-1.609-.172-.422-.36-.672-.719-.719-.187-.015-.25-.093-.25-.187 0-.188.313-.328.625-.328.453 0 .844.281 1.25.86.313.452.64.655 1.031.655s.641-.14 1-.5c.266-.265.47-.5.657-.656"/></svg>')


def source_link(base: str, rev: str) -> str:
    """Where the source of the running version is (AGPL-3.0 section 13).

    base: KIZ_SOURCE_URL (a fork sets its own); rev: the commit baked in by `./kiz build`.
    On GitHub the link points at that commit; elsewhere at base, which the operator keeps current.
    """
    base = base.strip().rstrip("/")
    if not re.fullmatch(r"https?://[^\s\"'<>]+", base):
        base = DEFAULT_SOURCE
    if re.fullmatch(r"[0-9a-f]{7,40}", rev.strip()) and re.match(r"https://github\.com/[^/]+/[^/]+$", base):
        return f"{base}/tree/{rev.strip()}"
    return base


# Not the compose service name: a request the tunnel rewrote to it would skip the Cloudflare Access check
LOCAL_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})


def host_name(header: str | None) -> str:
    """The name in a Host header, lower case, without the port and a trailing dot; "" when absent or malformed."""
    h = (header or "").strip().lower()
    m = re.fullmatch(r"\[([0-9a-f:.]+)\](?::\d+)?|([a-z0-9._-]+)(?::\d+)?", h)
    if not m:
        return ""
    if m.group(1):   # [::1], [0:0:0:0:0:0:0:1]: one spelling per address
        try:
            return str(ipaddress.ip_address(m.group(1)))
        except ValueError:
            return ""
    return m.group(2).rstrip(".")


def allowed_names(share_host: str) -> frozenset[str]:
    share = host_name(share_host)
    return LOCAL_NAMES | {share} if share else LOCAL_NAMES


def footer_html(source_url: str, rev: str) -> str:
    """The bottom-right footer, like Mastodon's: "kiz <commit> · <source>". Both values are validated."""
    rev = rev.strip()
    version = f"kiz {rev[:7]} " if re.fullmatch(r"[0-9a-f]{7,40}", rev) else "kiz "
    if source_url.startswith("https://github.com/"):
        link = f'<a href="/source" aria-label="ソース（GitHub）" title="ソース（GitHub）">{GITHUB_ICON}</a>'
    else:
        link = '<a href="/source">ソース</a>'
    return f"{version}・ {link}"


class Source:
    def __init__(self, zabbix_url: str, token_path: Path = TOKEN_PATH,
                 findings_dir: Path = findings_store.FINDINGS_DIR):
        self.url, self.token_path, self.findings_dir = zabbix_url, token_path, findings_dir
        self.lock = threading.Lock()
        self.cache: dict[str, tuple[float, dict]] = {}

    def _api(self) -> ZabbixAPI:
        try:
            token = self.token_path.read_text().strip()
        except OSError as e:
            raise ZabbixError(f"dashboard token not found ({self.token_path}); run: ./kiz update") from e
        api = ZabbixAPI(self.url, timeout=30)
        api.token = token
        return api

    def findings(self) -> list[dict]:
        """The results kiz-core stored."""
        return findings_store.load_all(self.findings_dir)

    def local(self, key: str, ttl: int, fn) -> dict:
        """fn() cached like get(), for what is read from kiz server's own files (no Zabbix)."""
        with self.lock:
            hit = self.cache.get(key)
            if hit and time.time() - hit[0] < ttl:
                return hit[1]
        try:
            data = fn()
        except (OSError, ValueError) as e:   # an answer that says so (the page shows it), not a dropped connection
            log.warning("%s: %s", key, e)
            return {"error": f"{type(e).__name__}", "generated": int(time.time())}   # not cached: tried again
        with self.lock:
            self.cache[key] = (time.time(), data)
        return data

    def get(self, key: str, ttl: int, fn) -> dict:
        with self.lock:
            hit = self.cache.get(key)
            if hit and time.time() - hit[0] < ttl:
                return hit[1]
        try:
            data = fn(self._api())
        except ZabbixError as e:
            log.warning("%s: %s", key, e)
            data = {"error": str(e), "generated": int(time.time())}
        with self.lock:
            self.cache[key] = (time.time(), data)
        return data


def handler_for(source: Source):
    source_rev = os.environ.get("KIZ_SOURCE_REV", "")
    source_url = source_link(os.environ.get("KIZ_SOURCE_URL", ""), source_rev)
    page = (STATIC / "index.html").read_bytes().replace(b"__KIZ_FOOTER__", footer_html(source_url, source_rev).encode())
    search_js = (STATIC / "search.js").read_bytes()   # pure logic, also unit-tested with node --test
    site_lang, site_tz = i18n.site()   # kiz.toml's, from ./kiz (a change recreates the container)
    build = hashlib.sha256(page + search_js).hexdigest()[:12]   # an open page reloads itself when this changes
    share_host = host_name(os.environ.get("KIZ_SHARE_HOST", ""))
    names = allowed_names(os.environ.get("KIZ_SHARE_HOST", ""))
    # Requests to the shared name must have come through Cloudflare Access (dashboard/access.py). Without
    # the team and the application, the shared name is closed rather than open.
    verifier = None
    if share_host:
        try:
            verifier = access.Verifier(os.environ.get("KIZ_SHARE_TEAM", ""), os.environ.get("KIZ_SHARE_AUD", ""),
                                       fetch=access.fetch_json)
        except ValueError as e:
            log.warning("sharing is closed: %s (./kiz share setup)", e)

    class Handler(BaseHTTPRequestHandler):
        server_version = "kiz-dashboard"

        def log_message(self, fmt, *args):  # quiet access log
            log.debug(fmt, *args)

        def parse_request(self):
            # a request line without HTTP/1.x (HTTP/0.9's form) comes with no headers to ask: closed unanswered
            # (the review of 2026-12-18; ./dev fuzz found the same in the targets' gateway)
            if not super().parse_request():
                return False
            if self.request_version == "HTTP/0.9":
                self.close_connection = True
                return False
            return True

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Kiz-Build", build)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                             "img-src 'self' data:; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, data: dict) -> None:
            self._send(200, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def _wrong_host(self, code: int) -> None:
            """421 (or 400 for two Host headers) as an RFC 9457 problem.
            A rebinding page can read this body, so it carries no data and none of the names this dashboard answers to."""
            where = f"{Path(__file__).name}:{inspect.currentframe().f_lineno}"
            hosts = self.headers.get_all("Host") or []
            problem = {
                "type": "https://github.com/oooooooo/kiz/blob/main/docs/code-review.md",
                "title": "このアドレスでは kiz のダッシュボードを開けません",
                "status": code,
                "detail": f"{where}: Host {hosts!r} はこのダッシュボードの名前ではありません。"
                          "SSH のトンネルを通して http://localhost:<ポート>/ で開くか、共有のアドレスで開いてください。",
            }
            self._send(code, json.dumps(problem, ensure_ascii=False).encode(), "application/problem+json")

        def _not_through_access(self, reason: str) -> None:
            """403 as an RFC 9457 problem: the shared name is opened only through Cloudflare Access."""
            log.warning("refused a request to the shared name: %s", reason)
            where = f"{Path(__file__).name}:{inspect.currentframe().f_lineno}"
            problem = {
                "type": "https://github.com/oooooooo/kiz/blob/main/README.md",
                "title": "共有のダッシュボードは Cloudflare Access でログインしてから開けます",
                "status": 403,
                "detail": f"{where}: この要求は Cloudflare Access を通っていません。共有のアドレスを開き直してログインしてください。",
            }
            self._send(403, json.dumps(problem, ensure_ascii=False).encode(), "application/problem+json")

        def do_GET(self):  # noqa: N802
            hosts = self.headers.get_all("Host") or []
            if len(hosts) > 1:   # which one a proxy would use is not known (RFC 9112 section 3.2)
                return self._wrong_host(400)
            name = host_name(hosts[0] if hosts else None)
            if name not in names:
                return self._wrong_host(421)
            u = urlparse(self.path)
            if share_host and name == share_host and u.path != "/healthz":
                if verifier is None:
                    return self._not_through_access("sharing is not set up (KIZ_SHARE_TEAM, KIZ_SHARE_AUD)")
                try:
                    verifier.verify(self.headers.get("Cf-Access-Jwt-Assertion", ""))
                except access.Refused as e:
                    return self._not_through_access(str(e))
                except (OSError, ValueError) as e:   # Access's keys could not be fetched: closed, and said why
                    return self._not_through_access(f"could not read Cloudflare Access's keys: {type(e).__name__}")
            if u.path in ("/", "/index.html"):
                return self._send(200, page, "text/html; charset=utf-8")
            if u.path == "/search.js":
                return self._send(200, search_js, "text/javascript; charset=utf-8")
            if u.path == "/api/state":
                # one cached state for every language (Zabbix is asked once), in the viewer's language; where each
                # screen opens, with the ports set in .env (the footer links Zabbix)
                lang = i18n.choose(parse_qs(u.query).get("lang", [""])[0], site_lang)
                state = source.get("state", STATE_TTL, lambda api: collect.state(api, source.findings()))
                return self._json({**i18n.localize(state, lang, site_tz), "links": ports.links()})
            if u.path == "/api/packages":
                return self._json(source.local("packages", PACKAGES_TTL, lambda: collect.packages(source.findings())))
            if u.path == "/api/trends":
                try:
                    days = int(parse_qs(u.query).get("days", ["30"])[0])
                except ValueError:
                    days = 30
                days = days if days in (7, 30, 90) else 30
                return self._json(source.get(f"trends{days}", TREND_TTL,
                                             lambda api: collect.trends(api, days, source.findings())))
            if u.path == "/source":
                self.send_response(302)
                self.send_header("Location", source_url)
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return None
            if u.path == "/healthz":
                return self._send(200, b"ok", "text/plain")
            self._send(404, b"not found", "text/plain")

    return Handler


# 0.0.0.0: inside the container; compose publishes the port on 127.0.0.1 only
def run(zabbix_url: str, host: str = "0.0.0.0", port: int | None = None) -> None:   # nosec B104
    port = port or int(os.environ.get("KIZ_DASHBOARD_PORT_INTERNAL", "8090"))
    httpd = ThreadingHTTPServer((host, port), handler_for(Source(zabbix_url)))
    log.info("dashboard on %s:%s", host, port)
    httpd.serve_forever()

"""The target servers' way in for their values (docs/decisions.md 82. and 86.): each target's Collector posts OTLP
over TLS with its own certificate from kiz's CA (compose/step-ca/), and this gateway hands the values to
VictoriaMetrics under the name in that certificate. The name a sender puts in its values is not believed:
VictoriaMetrics' extra_label replaces it (tried 2026-12-13: a Collector sending host.name=liar is stored as app01).

* Only POST /v1/metrics, and only with a certificate kiz's root signed for one name that is not one of kiz's own.
* TLS checks a certificate once, when a connection opens, and the Collector keeps one open for hours: each request
  checks that the certificate still holds, and a connection older than max_age is closed after its answer, so a
  renewed certificate is used (the Collector reads it only for a new connection, tried 2026-12-13).
* For each server, when it last sent and until when its certificate holds go to seen.json: kiz-core reads them to
  tell which servers stopped sending or stopped renewing.

Why not Caddy (as for the Wazuh screen): Caddy gives no placeholder for the client certificate's end date, which
decision 86. needs; Python's ssl gives it (getpeercert).
"""

from __future__ import annotations

import http.client
import json
import logging
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

log = logging.getLogger(__name__)

LISTEN = ("0.0.0.0", 4318)   # nosec B104 — published on KIZ_OTLP_LISTEN only (compose.yaml), certificates checked
VM_URL = os.environ.get("KIZ_VICTORIAMETRICS_URL", "http://victoriametrics:8428")
TLS_DIR = Path("/kiz-ca/kiz-otlp-tls")       # written by compose/step-ca/start.sh, in the CA's volume
SEEN = Path("/var/lib/kiz-otlp/seen.json")   # read by kiz-core
PATH = "/v1/metrics"                          # the Collector's otlp_http exporter posts here
RESERVED = ("kiz-server", "kiz-otlp", "kiz-ca", "localhost")   # kiz server's values, the gateway's and the CA's names
MAX_BODY = 8 * 1024 * 1024
MAX_AGE = 3600.0          # seconds a connection is kept
HANDSHAKE_SECONDS = 10    # a peer that does not finish the handshake in time is dropped
REQUEST_SECONDS = 90      # each request, from the wait for it to its answer (the Collector posts about once a minute)
MAX_PEERS = 256           # connections handled at once; more are closed at once
PER_HOST = 4             # connections one server may hold at once
SEEN_EVERY = 60.0         # seconds between writes of a server's record (its certificate changing writes at once)
MAX_REASON = 4096        # bytes of VictoriaMetrics' reason passed on to the Collector
MACHINES = 4             # the machines kept per name (X-Kiz-Machine: a hash of each one's machine-id), with when each sent
MACHINE_DAY = 86400.0    # ./kiz scan says two machines under one name when both sent within this
MACHINE = re.compile(r"[0-9a-f]{16}")
UNKNOWN = "unknown"   # the machine of a sender without a valid X-Kiz-Machine
CA_URL = "https://kiz-ca:9000"   # step-ca by its name on the kiz-ca network (compose.yaml)
BEAT_EVERY = 60.0         # seconds between the lines that say the gateway and the CA run (compose/vmalert/rules.yml)
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")   # the names ./kiz agent-key gives (scripts/agent-key.sh)


def tls_context(cert: Path, key: Path, root: Path) -> ssl.SSLContext:
    """The gateway's side: its own certificate (kiz-otlp), and only peers with a certificate from kiz's root."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert), str(key))
    ctx.load_verify_locations(cafile=str(root))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_alpn_protocols(["http/1.1"])   # the Collector asks for h2 first; http.server speaks HTTP/1.1
    return ctx


def host_of(cert: dict | None) -> str | None:
    """The one DNS name of a peer's certificate, when kiz could have given it; else None."""
    if not cert:
        return None
    names = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    if len(names) != 1 or names[0].lower() in RESERVED or not NAME.fullmatch(names[0]):   # match: "x\n" too
        return None
    return names[0]


def read_seen(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


SILENT_AFTER = 30 * 60   # a Collector sends each minute: a server quiet this long is said by ./kiz scan


def hosts_lines(path: Path, now: float, ca_port: str = "9000", otlp_port: str = "4318") -> str:
    """./kiz core otel-hosts: each server's Collector as ./kiz scan <target> asks about it (scripts/scan-host.sh).
    Raises OSError or ValueError when seen.json is there but cannot be read: not known is not "none sent"."""
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        data = {}   # no target has sent yet
    if not isinstance(data, dict):
        raise ValueError(f"{path} holds no records")
    out = []
    if (ca_port, otlp_port) != ("9000", "4318"):
        out.append(f"otel-ports\t{ca_port}\t{otlp_port}")
    for host in sorted(data):
        rec = data[host]
        if not isinstance(rec, dict) or not all(isinstance(rec.get(k), (int, float)) for k in ("lastSeen", "notAfter")):
            continue
        if rec["notAfter"] <= now:
            state = "expired"
        elif now - rec["lastSeen"] > SILENT_AFTER:
            state = f"silent:{int((now - rec['lastSeen']) // 60)}"
        else:
            state = "ok"
        out.append(f"otel\t{host}\t{state}")
        machines = rec.get("machines")
        if isinstance(machines, dict):
            recent = [t for t in machines.values() if isinstance(t, (int, float)) and now - t <= MACHINE_DAY]
            if len(recent) > 1:
                out.append(f"otel-machines\t{host}\t{len(recent)}")
    out.append("otel-hosts: complete")
    return "\n".join(out) + "\n"


def _load_seen(path: Path) -> dict | None:
    """The records kept before; a file that cannot be read is put aside, not emptied over (what it held is not
    known, which is not the same as nothing), and the log says where."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {}
    except OSError as e:   # not readable (not a damaged file): left where it is, and not written over
        log.warning("could not read %s (%s): the servers' last posts are not known, and the file is not written "
                    "until the gateway starts again", path, e)
        return None
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except ValueError:
        pass
    aside = path.with_name(f"{path.name}.bad-{time.strftime('%Y%m%dT%H%M%S')}-{os.urandom(4).hex()}")   # never one over another
    try:
        os.replace(path, aside)
        log.warning("could not read %s: kept it as %s; the servers' last posts are not known until they post "
                    "again", path, aside)
    except OSError as e:
        log.warning("could not read %s, nor keep it aside (%s): it is written over at the next post", path, e)
    return {}


class Seen:
    """Each server's last post and certificate, in one file written whole (a reader never sees half of it)."""

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        data = _load_seen(path)
        self.frozen = data is None   # a file that could not be read stays as it is
        self.data = data or {}
        self.written: dict[str, float] = {}

    def note(self, host: str, cert: dict, now: float, machine: str | None = None) -> None:
        entry = {"lastSeen": now, "notAfter": ssl.cert_time_to_seconds(cert["notAfter"]),
                 "serial": cert.get("serialNumber", "")}
        with self.lock:
            old = self.data.get(host)
            if not isinstance(old, dict):   # a record of another shape (a hand edit): replaced
                old = {}
            # which machines sent under this name, and when each last did (the target's line sends a hash of its
            # machine-id): a second one is a copy of the server, or a machine that used the name's key first
            raw = old.get("machines")
            machines = {m: t for m, t in raw.items() if isinstance(m, str) and (MACHINE.fullmatch(m) or m == UNKNOWN)
                        and isinstance(t, (int, float))} if isinstance(raw, dict) else {}
            # a sender that does not say which machine it is, or says it wrongly, is one more machine: leaving the
            # header out must not hide a second sender under the name
            if machine is None or not MACHINE.fullmatch(machine):
                machine = UNKNOWN
            new_machine = machine not in machines
            machines[machine] = max(now, machines.get(machine, 0))
            while len(machines) > MACHINES:   # the one heard from longest ago goes
                del machines[min(machines, key=machines.get)]
            entry["machines"] = machines
            # a post on the old certificate that ends after one on the renewed certificate keeps the renewed one
            if isinstance(old.get("notAfter"), (int, float)) and old["notAfter"] > entry["notAfter"]:
                entry.update(notAfter=old["notAfter"], serial=old.get("serial", ""))
            if isinstance(old.get("lastSeen"), (int, float)):
                entry["lastSeen"] = max(entry["lastSeen"], old["lastSeen"])
            self.data[host] = entry
            if self.frozen or (old.get("serial") == entry["serial"] and not new_machine
                               and now - self.written.get(host, 0) < SEEN_EVERY):
                return
            tmp = self.path.with_name(self.path.name + ".new")
            try:
                tmp.write_text(json.dumps(self.data, sort_keys=True))
                os.replace(tmp, self.path)
            except OSError as e:
                log.warning("could not write %s: %s", self.path, e)
                return
            self.written[host] = now   # a write that failed (a full disk) is tried again at the next post


class Gateway(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address, context: ssl.SSLContext, vm_url: str, seen: Seen, clock, max_age: float):
        self.context = context
        self.vm_url = vm_url.rstrip("/")
        self.seen = seen
        self.clock = clock
        self.max_age = max_age
        self.request_seconds = REQUEST_SECONDS
        self.peers = threading.BoundedSemaphore(MAX_PEERS)
        self.per_host: dict[str, int] = {}
        self.per_host_lock = threading.Lock()
        super().__init__(address, Handler)

    def handle_error(self, request, client_address):
        # a peer gone, or a connection the gateway cut (REQUEST_SECONDS): one line, not a traceback
        e = sys.exc_info()[1]
        if isinstance(e, (OSError, ssl.SSLError)):
            log.info("a connection from %s ended: %s", client_address[0], e)
        else:
            log.exception("a request from %s failed", client_address[0])

    def _take(self, host: str) -> bool:
        with self.per_host_lock:
            if self.per_host.get(host, 0) >= PER_HOST:
                return False
            self.per_host[host] = self.per_host.get(host, 0) + 1
            return True

    def _give_back(self, host: str) -> None:
        with self.per_host_lock:
            self.per_host[host] -= 1
            if not self.per_host[host]:
                del self.per_host[host]

    def process_request(self, request, client_address):
        # every connection in its own thread, but no more than MAX_PEERS at once
        if not self.peers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.peers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            # the handshake here, not in accept(): a peer that never finishes it holds up its own thread only
            request.settimeout(HANDSHAKE_SECONDS)
            try:
                tls = self.context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError) as e:
                log.info("refused a connection from %s: %s", client_address[0], e)
                self.shutdown_request(request)
                return
            # one server's certificate holds PER_HOST connections at most (a name kiz gives no server: one bucket)
            host = host_of(tls.getpeercert()) or "?"
            if not self._take(host):
                log.warning("refused a connection from %s (%s): it already holds %d", host, client_address[0],
                            PER_HOST)
                self.shutdown_request(tls)
                return
            try:
                tls.settimeout(self.request_seconds)
                super().process_request_thread(tls, client_address)
            finally:
                self._give_back(host)
        finally:
            self.peers.release()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Gateway

    def setup(self):
        super().setup()
        self.opened = self.server.clock()

    def handle_one_request(self):
        # each request has REQUEST_SECONDS, from the wait for it to its answer: a socket timeout alone lets a
        # peer that sends a byte now and then hold its connection for ever
        timer = threading.Timer(self.server.request_seconds, self._cut)
        timer.daemon = True
        timer.start()
        try:
            super().handle_one_request()
        finally:
            timer.cancel()

    def parse_request(self):
        # a request line without HTTP/1.x (HTTP/0.9's form) comes with no headers to ask: closed unanswered
        # (found by ./dev fuzz, 2026-12-18). The Collector speaks HTTP/1.1.
        if not super().parse_request():
            return False
        if self.request_version == "HTTP/0.9":
            self.close_connection = True
            return False
        return True

    def _cut(self):
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _answer(self, code: int, close: bool = False, reason: bytes = b"", retry_after: str | None = None) -> None:
        self.send_response(code)
        if retry_after:
            self.send_header("Retry-After", retry_after)
        if reason:
            self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(reason)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if reason:
            self.wfile.write(reason)

    def _length(self) -> int | None:
        """The body's length when the request says it one way only (one Content-Length, digits, no
        Transfer-Encoding at all); else None. Two ways could make the gateway and VictoriaMetrics read different
        bodies."""
        if self.headers.get_all("Transfer-Encoding"):
            return None
        lengths = self.headers.get_all("Content-Length") or []
        # ASCII digits only, and few of them: int() takes other scripts' digits and fails past 4300 of them
        # around them only HTTP's spaces and tabs: str.strip() takes more (\x1c-\x1f, \x85...), and int() then
        # failed (./dev fuzz, 2026-12-18)
        if len(lengths) != 1:
            return None
        value = lengths[0].strip(" \t")
        if not re.fullmatch(r"[0-9]{1,12}", value):
            return None
        return int(value)

    def _discard_body(self) -> bool:
        """Read and drop a body the answer does not need, so the connection stays in step; False if it cannot."""
        n = self._length()
        if n is None and not self.headers.get_all("Transfer-Encoding") and not self.headers.get_all("Content-Length"):
            return True   # no body
        if n is None or n > MAX_BODY:
            return False
        return len(self.rfile.read(n)) == n

    def _refuse(self, code: int) -> None:
        self._answer(code, close=not self._discard_body())

    def do_GET(self):  # noqa: N802
        self._refuse(404)

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET   # noqa: N815

    def do_POST(self):  # noqa: N802
        cert = self.connection.getpeercert()
        now = self.server.clock()
        if self.path != PATH:
            return self._refuse(404)
        host = host_of(cert)
        if host is None:
            log.warning("a post from %s with a certificate kiz gives to no server (%s): refused",
                        self.client_address[0], cert.get("subjectAltName") if cert else None)
            return self._refuse(403)
        if now >= ssl.cert_time_to_seconds(cert["notAfter"]):
            log.warning("a post from %s with its certificate expired on an open connection: refused", host)
            return self._answer(401, close=True)
        if self.headers.get_all("Transfer-Encoding") or not self.headers.get_all("Content-Length"):
            return self._answer(411, close=True)
        n = self._length()
        if n is None:
            return self._answer(400, close=True)
        if n > MAX_BODY:
            return self._answer(413, close=True)
        body = self.rfile.read(n)
        if len(body) != n:   # the peer stopped sending: nothing half is passed on
            self.close_connection = True
            return None
        now = self.server.clock()
        if now >= ssl.cert_time_to_seconds(cert["notAfter"]):   # it ended while the body was read
            return self._answer(401, close=True)
        old = now - self.opened >= self.server.max_age
        headers = {"Content-Type": self.headers.get("Content-Type") or "application/x-protobuf"}
        if self.headers.get("Content-Encoding"):
            headers["Content-Encoding"] = self.headers["Content-Encoding"]
        req = urllib.request.Request(   # nosec B310 — kiz's own VictoriaMetrics (http, its internal network)
            f"{self.server.vm_url}/opentelemetry/v1/metrics?extra_label=host_name={host}", data=body,
            headers=headers, method="POST")
        reason, retry_after = b"", None
        try:
            with urllib.request.urlopen(req, timeout=30) as r:   # nosec B310
                code = r.status
        except urllib.error.HTTPError as e:
            # why, and when to send again: the Collector logs the one and waits the other (OTLP/HTTP)
            code, retry_after = e.code, e.headers.get("Retry-After")
            try:
                reason = e.read(MAX_REASON)
            except OSError:
                reason = b""
            e.close()
        except OSError as e:
            log.warning("VictoriaMetrics did not take the values of %s: %s", host, e)
            return self._answer(503, close=old)
        if 200 <= code < 300:
            self.server.seen.note(host, cert, now, self.headers.get("X-Kiz-Machine"))
            return self._answer(code, close=old)
        return self._answer(code, close=old, reason=reason, retry_after=retry_after)

    def log_message(self, fmt, *args):
        log.debug("otlp-gateway: " + fmt, *args)


def ca_answers(url: str, root: Path, timeout: float = 10) -> bool:
    """Whether kiz's CA answers its health check: its TLS certificate from kiz's root and named kiz-ca, and "ok"."""
    host, _, port = url.removeprefix("https://").partition(":")
    try:
        ctx = ssl.create_default_context(cafile=str(root))
        with socket.create_connection((host, int(port or 443)), timeout=timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname="kiz-ca") as tls:
            tls.sendall(b"GET /health HTTP/1.1\r\nHost: kiz-ca\r\nConnection: close\r\n\r\n")
            r = http.client.HTTPResponse(tls)
            r.begin()
            body = r.read(4096)
            return r.status == 200 and json.loads(body).get("status") == "ok"
    except (OSError, ssl.SSLError, ValueError, AttributeError, http.client.HTTPException):
        return False


def heartbeat(alive, ca_ok, vm_url: str, every: float, stop: threading.Event) -> None:
    """Each `every` seconds, while the gateway's listener runs: a line that says so, and one that says whether the
    CA answers, to VictoriaMetrics. vmalert says a part stopped when its line stops or says 0
    (compose/vmalert/rules.yml). The lines carry no host_name: a target's series of the same name always has one."""
    url = f"{vm_url.rstrip('/')}/api/v1/import/prometheus"
    while not stop.wait(every):
        if not alive():
            continue
        body = f"kiz_otlp_gateway_up 1\nkiz_ca_up {1 if ca_ok() else 0}\n".encode()
        req = urllib.request.Request(url, data=body, method="POST")   # nosec B310 — kiz's own VictoriaMetrics
        try:
            with urllib.request.urlopen(req, timeout=10):   # nosec B310
                pass
        except (OSError, ValueError) as e:
            log.warning("could not tell VictoriaMetrics that the gateway runs: %s", e)


def gateway_server(context, vm_url: str, seen_path: Path, address=None, clock=None,
                   max_age: float = MAX_AGE) -> Gateway:
    return Gateway(address or LISTEN, context, vm_url, Seen(seen_path), clock or time.time, max_age)


def serve() -> int:
    """compose service otlp-gateway. Its certificate is read again when start.sh replaced it (a new connection
    gets the new one)."""
    files = (TLS_DIR / "crt", TLS_DIR / "key", TLS_DIR / "root_ca.crt")
    for _ in range(120):   # step-ca writes them when it starts
        if all(f.exists() for f in files):
            break
        time.sleep(1)
    httpd = gateway_server(tls_context(*files), VM_URL, SEEN)
    stamp = [f.stat().st_mtime for f in files]

    def reload():
        nonlocal stamp
        while True:
            time.sleep(600)
            try:
                now = [f.stat().st_mtime for f in files]
                if now != stamp:
                    httpd.context = tls_context(*files)
                    stamp = now
                    log.info("read the gateway's certificate again")
            except (OSError, ssl.SSLError) as e:
                log.warning("could not read the gateway's certificate again: %s", e)

    threading.Thread(target=reload, name="otlp-gateway-certs", daemon=True).start()
    serving = threading.Thread(target=httpd.serve_forever, name="otlp-gateway", daemon=True)
    serving.start()
    log.info("taking the target servers' values on :%d", LISTEN[1])
    root = TLS_DIR / "root_ca.crt"
    threading.Thread(target=heartbeat, name="otlp-gateway-heartbeat", daemon=True,
                     args=(serving.is_alive, lambda: ca_answers(CA_URL, root), VM_URL, BEAT_EVERY,
                           threading.Event())).start()
    serving.join()
    log.error("the gateway's listener stopped: the service ends (compose starts it again)")
    return 1

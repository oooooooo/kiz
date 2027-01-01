"""The targets' value gateway (kiz_core.otlp_gateway.Handler): any bytes a target with a kiz certificate sends on
its connection get an answer or a closed connection, never an exception. VictoriaMetrics is out of reach here
(a closed port): a well-formed post is answered 503."""

import atexit
import shutil
import tempfile
from pathlib import Path

from kiz_core import otlp_gateway

from fuzz.fakesock import Conn

# certificates as the TLS layer hands them over (kiz's CA checked them already); the first byte picks one, the rest
# is the request: valid, expired on the open connection, of a name kiz gives no server, or of two names
CERTS = [{"subjectAltName": (("DNS", "app01"),), "notAfter": "Jan  1 00:00:00 2099 GMT"},
         {"subjectAltName": (("DNS", "app01"),), "notAfter": "Jan  1 00:00:00 2020 GMT"},
         {"subjectAltName": (("DNS", "kiz-ca"),), "notAfter": "Jan  1 00:00:00 2099 GMT"},
         {"subjectAltName": (("DNS", "a1"), ("DNS", "a2")), "notAfter": "Jan  1 00:00:00 2099 GMT"}]


class Server:
    """What Handler reads of its Gateway."""
    request_seconds = 90
    max_age = 3600
    vm_url = "http://127.0.0.1:9"   # discard port: nothing listens, urlopen fails at once
    clock = staticmethod(lambda: 1_800_000_000.0)

    def __init__(self):
        tmp = Path(tempfile.mkdtemp(prefix="kiz-fuzz-"))
        atexit.register(shutil.rmtree, tmp, ignore_errors=True)
        self.seen = otlp_gateway.Seen(tmp / "seen.json")


SERVER = Server()


class Handler(otlp_gateway.Handler):
    # what is not fuzzed here: the timer per request and the TLS, per-server limits of Gateway.process_request_thread
    # (tests/test_otlp_gateway.py has them)
    def handle_one_request(self):   # no timer thread per request: the fuzzer runs millions of them
        super(otlp_gateway.Handler, self).handle_one_request()


def one(data: bytes) -> None:
    cert = CERTS[data[0] % len(CERTS)] if data else CERTS[0]
    Handler(Conn(data[1:], cert), ("192.0.2.1", 40000), SERVER)

"""Alertmanager's posts to kiz-core (kiz_core.metrics.webhook_server): any body gets 200, 400 or 503, never an
exception; the alerts in it become cards (kiz_core.metrics.card). No channel is set up, so nothing is sent."""

import json
import atexit
import shutil
import tempfile
from pathlib import Path

from kiz_core import config, metrics

from fuzz.fakesock import Conn

TMP = Path(tempfile.mkdtemp(prefix="kiz-fuzz-"))
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
# the channel and route kiz must have; no event is of that category, so nothing is ever sent
CONFIG = config.parse({"notify": {"channels": {"x": {"type": "webhook", "url": "https://kiz-fuzz.invalid/x"}}, "routes": [{"category": ["kiz-fuzz-never"], "to": ["x"]}]},
                       "general": {"timezone": "Asia/Tokyo"}}, env={})
SERVER = metrics.webhook_server(CONFIG, address=("127.0.0.1", 0), allowed=lambda ip: True, told_path=TMP / "told.json",
                                findings_dir=TMP, alertmanager="http://127.0.0.1:9")
SERVER.server_close()   # only its handler class is used: the fuzzer's bytes come through Conn


def one(data: bytes) -> None:
    head = b"POST /alertmanager HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(data)
    SERVER.RequestHandlerClass(Conn(head + data), ("10.0.0.2", 40000), SERVER)
    # the same bytes as one alert, straight to the card maker (the post above may stop earlier, at the JSON)
    try:
        alert = json.loads(data)
    except (ValueError, RecursionError):
        return
    if isinstance(alert, dict):
        metrics.card(alert)

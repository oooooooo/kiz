"""The new monitoring's link to kiz-core (docs/decisions.md 82. and 87.): vmalert judges the values the Collectors
send (compose/vmalert/rules.yml), Alertmanager groups, holds back and posts what it says here.

* webhook_server(): Alertmanager's posts (POST /alertmanager) become messages on the channels: each alert once when
  it starts and once when it ends, to the channels that heard it start. A channel that failed is sent it again when
  Alertmanager posts again (answered 503, Alertmanager tries again). Only Alertmanager's address may post.
* sync(): what Alertmanager holds now (not held back, not silenced) becomes the cards of findings source
  "kiz-metrics", so the dashboard shows them as it shows the scans' (dashboard/collect.py). Run after each post and
  in each round of kiz-core's loop; when Alertmanager does not answer, the cards shown before stay.
* self_check(): VictoriaMetrics, vmalert and Alertmanager cannot say they stopped: kiz-core's watchdog does.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import shlex
import socket
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zoneinfo import ZoneInfo

from . import findings as store
from . import router
from .config import Config
from .dashboard import runbook
from .events import SEVERITIES, Event
from .sources import DF, printable, step

log = logging.getLogger(__name__)

SOURCE = "kiz-metrics"
GROUP = "kiz"                     # the ledger's row of kiz server (dashboard/collect.py SELF_GROUP)
BY = "metrics"
WEBHOOK_ADDRESS = ("0.0.0.0", 8091)   # nosec B104 — kiz-core's own network with Alertmanager; peers are checked
WEBHOOK_PATH = "/alertmanager"
ALERTMANAGER_URL = os.environ.get("KIZ_ALERTMANAGER_URL", "http://alertmanager:9093")
ALERTMANAGER_HOST = "alertmanager"
TOLD = Path("/var/lib/kiz/metrics-told.json")
MAX_BODY = 4 * 1024 * 1024
# name -> (base URL, health path): what the watchdog asks
PARTS = {
    "victoriametrics": (os.environ.get("KIZ_VICTORIAMETRICS_URL", "http://victoriametrics:8428"), "/health"),
    "vmalert": (os.environ.get("KIZ_VMALERT_URL", "http://vmalert:8880"), "/health"),
    "alertmanager": (ALERTMANAGER_URL, "/-/healthy"),
}
# the servers by the name their Collector sends (host.name): kiz server's own as the ledger names it
ASSET_OF = {"kiz-server": "kiz server"}
SELF_COLLECTOR = "kiz-collector"   # kiz server's own Collector (compose.yaml)
LEVELS = ("warning", "high", "critical")
# kiz's parts for the targets that vmalert watches (compose/vmalert/rules.yml kiz-parts): alert -> (compose service,
# what), the card's title, and its cause (what kiz checked, and what it means)
GATEWAY_DOWN = "対象サーバの値の入り口（otlp-gateway）から、動いているという値が届いていない"
PART_ALERTS = {
    "KizGatewayDown": ("otlp-gateway", GATEWAY_DOWN,
                       "入り口が 1 分ごとに VictoriaMetrics に書く「動いている」の値が、10 分ほど届いていません。"
                       "入り口が止まったか、VictoriaMetrics に書けていません（ディスクが一杯に近いと、"
                       "VictoriaMetrics は書き込みを断ります）。入り口が止まっていれば、対象サーバの死活・負荷の値も"
                       "届いていません（台ごとの「値が届いていない」は、これが続くあいだ知らせません）。"),
    "KizCaDown": ("step-ca", "kiz の CA（step-ca）が答えていない",
                  "入り口が 1 分ごとに CA に聞く「動いているか」（https://kiz-ca:9000/health）に、10 分ほど答えが"
                  "ありません。そのあいだ、対象サーバは証明書を取り直せず、新しい台も足せません（証明書が切れるまでは"
                  "値は届きます）。"),
}
TIMEZONE = os.environ.get("KIZ_TIMEZONE") or "UTC"   # the words' times; kiz.toml's when kiz-core's loop starts


def _map(alert: dict, key: str) -> dict:
    """alert[key] when it is a mapping, else {}: labels or annotations of another shape say nothing (./dev fuzz,
    2026-12-18)."""
    v = alert.get(key)
    return v if isinstance(v, dict) else {}


def from_alertmanager(ip: str) -> bool:
    """Whether a post comes from Alertmanager: the addresses its name has on kiz-core's networks."""
    try:
        return ip in socket.gethostbyname_ex(ALERTMANAGER_HOST)[2]
    except OSError:
        return False


def _num(text) -> str:
    return str(text or "").strip() or "?"


def _local(stamp: str, tz: str) -> str:
    """Alertmanager's time (RFC 3339, UTC) in kiz server's time zone; '' when there is none."""
    s = str(stamp or "")
    if not s or s.startswith("0001-"):
        return ""
    try:
        when = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return ""
    try:
        return when.astimezone(ZoneInfo(tz)).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, ValueError):   # past year 9999 in kiz server's time zone (the review, 2026-12-18)
        return ""


def _words(alert: dict) -> dict:
    """What an alert says, in the user's words: kind, card key and title, and why (with its value)."""
    lab, ann = _map(alert, "labels"), _map(alert, "annotations")
    name = str(lab.get("alertname") or "")
    host = str(lab.get("host_name") or "")
    asset = ASSET_OF.get(host, host or "?")
    mp = str(lab.get("mountpoint") or "")
    value, threshold = _num(ann.get("value")), _num(ann.get("threshold"))
    if name in ("KizDiskSpaceLow", "KizDiskInodesLow") and not (mp.startswith("/") and printable(mp)):
        # the rules always say which disk: without it, no command may point at one (not at / either). A name that is no
        # path comes from a server that does not run kiz's Collector as it is
        what = "空き" if name == "KizDiskSpaceLow" else "inode（ファイルの数）"
        return {"kind": "disk", "key": f"metrics|{name}|?", "title": f"ディスクの{what}が少ない（どのディスクかは届いていません）",
                "cause": f"{asset} のディスクの{what}の使用率が {value}% です（{threshold}% を超えたので知らせました）。",
                "evidence": f"{asset}: 使用率 {value}%（{threshold}% 超）", "desc": "nodisk"}
    if name == "KizDiskSpaceLow":
        return {"kind": "disk", "key": f"metrics|space|{mp}", "title": f"ディスク {mp} の空きが少ない",
                "cause": f"{asset} のディスク {mp} の使用率が {value}% です（{threshold}% を超えたので知らせました）。",
                "evidence": f"{asset}: {mp} の使用率 {value}%（{threshold}% 超）", "desc": f"FS [{mp}]: Space is low"}
    if name == "KizDiskInodesLow":
        return {"kind": "disk", "key": f"metrics|inodes|{mp}", "title": f"ディスク {mp} の inode（ファイルの数）が少ない",
                "cause": f"{asset} のディスク {mp} の inode の使用率が {value}% です（{threshold}% を超えたので知らせました。"
                         "inode はファイル 1 つにつき 1 つ使います）。",
                "evidence": f"{asset}: {mp} の inode の使用率 {value}%（{threshold}% 超）",
                "desc": f"FS [{mp}]: inodes are low"}
    if name == "KizMemoryHigh":
        return {"kind": "resource", "key": "metrics|memory", "title": "メモリが足りない",
                "cause": f"{asset} のメモリの使用率が {value}% です（すぐに使える量 MemAvailable を除いた割合。"
                         f"{threshold}% を超えたので知らせました）。",
                "evidence": f"{asset}: メモリの使用率 {value}%（{threshold}% 超）", "desc": "memory"}
    if name in PART_ALERTS:
        part, title, why = PART_ALERTS[name]
        return {"kind": "down", "key": f"metrics|part|{part}", "title": title, "cause": f"{asset}: {why}",
                "evidence": f"{asset}: {title}", "desc": "part", "part": part}
    if name == "KizHostSilent":
        minutes = _num(ann.get("minutes"))
        return {"kind": "down", "key": "metrics|silent", "title": "死活・負荷の値が届いていない",
                "cause": f"{asset} から、死活・負荷の値が {minutes} 分届いていません（30 分届かないと知らせます）。",
                "evidence": f"{asset}: 最後の値から {minutes} 分", "desc": "silent"}
    summary = str(ann.get("summary") or ann.get("description") or name or "?")
    return {"kind": "other", "key": f"metrics|{name}", "title": summary,
            "cause": f"{asset}: {summary}", "evidence": f"{asset}: {summary}", "desc": summary}


def _silent_steps(asset: str, self_host: bool) -> dict:
    if self_host:
        return {"next": "値を送る部品（kiz-collector）を確かめて起動し直す",
                "steps": [{"text": "状態を確かめます（Exited なら終了コードを見ます）。", "cmd": f"./kiz status {SELF_COLLECTOR}"},
                          {"text": "止まる直前のログを見ます。", "cmd": f"./kiz logs --tail 100 {SELF_COLLECTOR}"},
                          {"text": "起動し直します。", "cmd": f"./kiz start {SELF_COLLECTOR}"}],
                "verify": "値がまた届くと、数分でこの項目が消えます。",
                "where": "kiz server （kiz のフォルダで ./kiz を実行）"}
    return {"next": "サーバが動いているかを確かめる",
            "steps": [{"text": "サーバが動いているか（SSH できるか）を確かめます。", "cmd": f"ssh -- {shlex.quote(asset)} uptime"}],
            "verify": "値がまた届くと、数分でこの項目が消えます。", "where": asset}


def _part_steps(part: str) -> dict:
    return {"next": f"{part} の状態とログを確かめて起動し直す",
            "steps": [{"text": "状態を確かめます（Exited や Restarting なら、止まった理由がログにあります）。",
                       "cmd": f"./kiz status {part}"},
                      {"text": "ログを見ます（止まった理由、答えなかった理由、書けなかった理由が出ます）。",
                       "cmd": f"./kiz logs --tail 100 {part}"},
                      {"text": "ログのとおりに直したら、起動し直します。", "cmd": f"./kiz restart {part}"}],
            "verify": "動き出すと、5 分ほどでこの項目が消えます。",
            "where": "kiz server （kiz のフォルダで ./kiz を実行）"}


def _nodisk_steps(asset: str) -> dict:
    return {"next": "どのディスクかを確かめる",
            "steps": [step("ディスクごとの使用率を確かめます。", "df -h; df -i", DF)],
            "verify": "使用率が警告の値を下回ると、この項目は自動で消えます。", "where": asset}


def card(alert: dict) -> dict | None:
    """The finding an alert is (None for a level kiz does not show)."""
    lab = _map(alert, "labels")
    level = str(lab.get("severity") or "")
    if level not in LEVELS:
        return None
    w = _words(alert)
    host = str(lab.get("host_name") or "")
    asset = ASSET_OF.get(host, host or "?")
    self_host = host in ASSET_OF
    if w["desc"] == "part":
        guide = _part_steps(w["part"])
    elif w["desc"] == "silent":
        guide = _silent_steps(asset, self_host)
    elif w["desc"] == "nodisk":
        guide = _nodisk_steps(asset)
    else:
        guide = runbook.guidance(w["kind"], w["desc"], asset, self_host)
    since = _local(alert.get("startsAt"), TIMEZONE)
    ident = hashlib.sha256(json.dumps([SOURCE, asset, w["key"], level], ensure_ascii=False).encode()).hexdigest()[:16]
    return {"id": ident, "kind": w["kind"], "level": level, "asset": asset, "assetGroup": GROUP, "key": w["key"],
            "title": w["title"], "where": guide.get("where") or asset, "next": guide["next"], "cause": w["cause"],
            "evidence": [w["evidence"] + (f"（{since} から）" if since else "")],
            "steps": guide["steps"], "verify": guide["verify"], "by": BY, "sw": [], "scope": ""}


def _result(alerts: list[dict]) -> dict:
    cards = [c for c in (card(a) for a in alerts) if c]
    assets = {}
    for c in cards:
        assets.setdefault(c["asset"], {"name": c["asset"], "group": GROUP if c["asset"] in ASSET_OF.values()
                                       else "", "info": {}})
    return {"source": SOURCE, "group": GROUP,
            "collected": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "findings": cards, "inventory": [], "assets": list(assets.values())}


def sync(url: str | None = None, findings_dir: Path | None = None) -> dict | None:
    """What Alertmanager holds now, as the cards; None (the cards shown before stay) when it does not answer."""
    url = url or ALERTMANAGER_URL
    q = "active=true&silenced=false&inhibited=false&unprocessed=false"
    try:
        with urllib.request.urlopen(f"{url}/api/v2/alerts?{q}", timeout=10) as r:   # nosec B310 — kiz's own URL
            alerts = json.loads(r.read())
    except (OSError, ValueError) as e:
        log.warning("Alertmanager did not answer (%s: %s); the cards shown before are kept", type(e).__name__, e)
        return None
    if not isinstance(alerts, list):
        log.warning("Alertmanager answered something else than a list; the cards shown before are kept")
        return None
    result = _result([a for a in alerts if isinstance(a, dict)])
    directory = findings_dir or store.FINDINGS_DIR
    with store._locked(SOURCE, directory):
        store.save(result, directory)
    return result


def _event(alert: dict, resolved: bool) -> Event:
    lab = _map(alert, "labels")
    w = _words(alert)
    host = str(lab.get("host_name") or "")
    asset = ASSET_OF.get(host, host or "?")
    tz = TIMEZONE
    start, end = _local(alert.get("startsAt"), tz), _local(alert.get("endsAt"), tz)
    # Alertmanager ends an alert also when its values stop coming: say no more than that
    name = str(lab.get("alertname") or "")
    if resolved and name in PART_ALERTS:
        # the CA's line is the gateway's: it ends also when the gateway stops
        lines = [f"知らせの条件に当てはまらなくなりました（入り口が止まったときも当てはまらなくなります。そのときは、"
                 f"10 分ほどで「{GATEWAY_DOWN}」を知らせます）。"]
    elif resolved:
        lines = ["知らせの条件に当てはまらなくなりました（値が届いていないときも当てはまらなくなります。そのときは、"
                 "30 分後に「死活・負荷の値が届いていない」を知らせます）。"]
    else:
        lines = [w["cause"]]
    if start:
        lines.append(f"開始: {start}（{tz}）")
    if resolved and end:
        lines.append(f"終了: {end}（{tz}）")
    level = str(lab.get("severity") or "")
    return Event(severity=level if level in SEVERITIES else "high", category="metrics", source=SOURCE,
                 title=f"{asset}: {w['title']}", message="\n".join(lines), host=asset,
                 event_id=str(alert.get("fingerprint") or ""), resolved=resolved)


class Told:
    """Which channels heard each alert start (by Alertmanager's fingerprint), kept over kiz-core's restarts."""

    def __init__(self, path: Path):
        self.path, self.lock = Path(path), threading.Lock()

    def load(self) -> dict:
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False))
        os.replace(tmp, self.path)


def _deliver(config: Config, event: Event, to: list[str]) -> list[str]:
    """The channels of `to` that took it."""
    to = [c for c in to if c in config.channels]
    if not to:
        return []
    return [ch for ch, r in router.dispatch(config, event, only=to).items() if r == "ok"]


def take(config: Config, alerts: list[dict], told: Told) -> bool:
    """Tell what changed; False when a channel did not take what it should (Alertmanager posts it again)."""
    complete = True
    with told.lock:
        data = told.load()
        for a in alerts:
            fp = str(a.get("fingerprint") or "")
            if not fp:
                continue
            had = data.get(fp) if isinstance(data.get(fp), dict) else {}
            heard = had.get("heard") if isinstance(had.get("heard"), list) else []
            heard = [c for c in heard if isinstance(c, str)]
            if a.get("status") != "resolved" and had.get("at") and a.get("startsAt") and had["at"] != a["startsAt"]:
                had, heard = {}, []   # it came again, and its end was missed: a new time, told again
            if a.get("status") == "resolved":
                if not heard:
                    data.pop(fp, None)
                    continue
                if had.get("at") and a.get("startsAt") and had["at"] != a["startsAt"]:
                    continue   # the end of an earlier time it came (posted late): this one still stands
                ended = [c for c in had.get("ended", []) if isinstance(c, str)]
                # a channel removed from kiz.toml since is not waited for
                ended += _deliver(config, _event(a, True), [c for c in heard if c not in ended])
                if [c for c in heard if c in config.channels and c not in ended]:
                    data[fp] = {**had, "ended": ended}
                    complete = False
                else:
                    data.pop(fp, None)
                continue
            event = _event(a, False)
            if _map(a, "labels").get("severity") not in LEVELS:
                continue
            due = [c for c in router.targets(config, event) if c not in heard]
            if not due:
                continue
            got = _deliver(config, event, due)
            if got:
                data[fp] = {"heard": heard + got, "at": a.get("startsAt")}
            if len(got) < len(due):
                complete = False
        told.save(data)
    return complete


def webhook_server(config: Config, address=None, allowed=None, told_path: Path | None = None,
                   findings_dir: Path | None = None, alertmanager: str | None = None) -> ThreadingHTTPServer:
    global TIMEZONE
    TIMEZONE = config.timezone
    allowed = allowed or from_alertmanager
    told = Told(told_path or TOLD)

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, code: int) -> None:
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):  # noqa: N802
            if not allowed(self.client_address[0]):
                log.warning("a post to the alerts' address from %s, not Alertmanager: refused", self.client_address[0])
                return self._answer(403)
            if self.path.split("?")[0] != WEBHOOK_PATH:
                return self._answer(404)
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0 or n > MAX_BODY:
                    raise ValueError("size")
                body = json.loads(self.rfile.read(n))
                alerts = body.get("alerts") if isinstance(body, dict) else None
                if not isinstance(alerts, list) or not all(isinstance(a, dict) for a in alerts):
                    raise ValueError("no alerts")
            except (ValueError, TypeError, RecursionError) as e:   # RecursionError: nested too deep (the review)
                log.warning("a post to the alerts' address that is not Alertmanager's: %s", type(e).__name__)
                return self._answer(400)
            ok = take(config, alerts, told)
            try:
                sync(alertmanager, findings_dir)
            except Exception as e:   # noqa: BLE001 — the message went out; the loop makes the cards again
                log.warning("the cards were not made after a post: %s: %s", type(e).__name__, e)
            return self._answer(200 if ok else 503)

        def log_message(self, fmt, *args):
            log.debug("alerts' address: " + fmt, *args)

    return ThreadingHTTPServer(address or WEBHOOK_ADDRESS, Handler)


def start(config: Config) -> ThreadingHTTPServer:
    """The listener for Alertmanager, in a thread of kiz-core's loop."""
    httpd = webhook_server(config, WEBHOOK_ADDRESS, told_path=TOLD, alertmanager=ALERTMANAGER_URL)
    threading.Thread(target=httpd.serve_forever, name="alertmanager-webhook", daemon=True).start()
    return httpd


def self_check(names=None) -> list[str]:
    problems = []
    for name, (url, path) in PARTS.items():
        if names is not None and name not in names:
            continue
        try:
            with urllib.request.urlopen(f"{url}{path}", timeout=10) as r:   # nosec B310 — kiz's own parts
                if not 200 <= r.status < 300:
                    problems.append(f"{name}: HTTP {r.status}")
        except (OSError, ValueError) as e:
            problems.append(f"{name}: {type(e).__name__}: {e}")
    return problems

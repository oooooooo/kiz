"""Cards for the target servers' Collectors (docs/decisions.md 86.), from what kiz noted of them:

- a server given a token (./kiz agent-key --copy otel <name> notes it here: note_token) whose values never came
  half an hour later: the line was not run to its end there, or what it sends does not arrive;
- a certificate with fewer than 4 days left: the server renews it each hour from 5 days left, so a day of failed
  renewals; or one that ended (the gateway refuses that server now);
- a server silent for more than 30 days: vmalert's KizHostSilent looks back 30 days only, and stops saying it.

The gateway's record (seen.json, kiz_core/otlp_gateway.py) is read-only here, and may go (the gateway puts a damaged
one aside and starts a new one): kiz-core keeps its own view of each server (otel-view.json), updated from each valid
row, so a server missing from seen.json now is still the one it was. kiz-core makes the cards every 5 minutes
(serve.py) and sends the new High ones once (findings.publish), as the monitoring's messages (category metrics)."""

from __future__ import annotations

import dataclasses
import datetime as dt
import fcntl
import math
import hashlib
import json
import os
import re
import shlex
import logging
import time
from pathlib import Path

log = logging.getLogger("kiz.otel_cards")

SOURCE = "kiz-otel"          # findings/kiz-otel.json
GROUP = "サーバ"
STATE_DIR = Path(os.environ.get("KIZ_STATE_DIR", "/var/lib/kiz"))
TOKENS = STATE_DIR / "otel-tokens.json"
VIEW = STATE_DIR / "otel-view.json"   # kiz-core's own view of each server, from seen.json
SEEN = Path("/var/lib/kiz-otlp/seen.json")

NEVER_AFTER = 30 * 60        # a token lasts 15 minutes; the line sends within a minute of its end
RENEW_DAYS = 4               # the server renews from 5 days left, each hour
SILENT_DAYS = 30             # how far vmalert looks back (compose/vmalert/rules.yml, KizHostSilent)
DAY = 86400
SILENT_FOR_RENEWAL = 30 * 60   # vmalert says a server silent this long; the renewal card is for one that sends

# the names kiz gives a token for (scripts/agent-key.sh, compose/step-ca/token.sh)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,127}")
KIZ_NAMES = {"kiz-server", "kiz-otlp", "kiz-ca", "localhost"}


def name_ok(name: str) -> bool:
    return (isinstance(name, str) and bool(NAME.fullmatch(name)) and name.lower() not in KIZ_NAMES
            and not re.fullmatch(r"[0-9.]+", name))


def note_token(name: str, path: Path | None = None, now: float | None = None) -> None:
    """./kiz agent-key --print otel <name> on kiz server: <name> was given a token now. Raises ValueError for a name
    kiz gives no token, OSError when it cannot be written (the token is then not handed out)."""
    if not name_ok(name):
        raise ValueError(f"kiz gives no token to a server named {name!r}")
    path = path or TOKENS
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path.with_name(path.name + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = _read(path)
        if data is None:   # what it holds is not known: not written over (the others' tokens would be lost)
            raise OSError(f"{path} cannot be read; it is left as it is: move it aside if it is damaged")
        now = time.time() if now is None else now
        # the first token of a server that has not sent yet counts: a new token does not start its half hour again
        first = _num(data.get(name))
        data[name] = first if first is not None and first <= now else now
        tmp = path.with_name(path.name + ".new")
        tmp.write_text(json.dumps(data, sort_keys=True))
        os.replace(tmp, path)


def _read(path: Path) -> dict | None:
    """{} when there is no file yet, None when it cannot be read"""
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _num(v) -> float | None:
    """a time kiz wrote (seconds since 1970): a finite number in a range a date can show, else None"""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, int):   # an int too big for a float raises in math.isfinite
        return float(v) if 0 < v < 10 ** 11 else None
    return v if math.isfinite(v) and 0 < v < 1e11 else None


def view(seen: dict | None, old: dict) -> dict:
    """kiz-core's view of each server: the last post and the newest certificate end it ever saw. seen None (could not
    be read) or a server missing from it now: what was seen before stays. A row of another shape changes nothing."""
    out = {}
    for host, rec in list(old.items()) + list((seen or {}).items()):
        if not name_ok(host) or not isinstance(rec, dict):
            continue
        last, end = _num(rec.get("lastSeen")), _num(rec.get("notAfter"))
        if last is None or end is None:
            continue
        prev = out.get(host) or {}
        if last >= prev.get("lastSeen", 0):
            out[host] = {"lastSeen": last, "notAfter": end}
    return out


def _when(t: float, tz: dt.tzinfo | None) -> str:
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).astimezone(tz).strftime("%Y-%m-%d %H:%M")


def _id(*parts) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def _card(asset: str, what: str, kind: str, title: str, cause: str, evidence: str, nxt: str, steps: list[dict],
          verify: str, where: str) -> dict:
    return {"id": _id(SOURCE, asset, what), "kind": kind, "level": "high", "asset": asset, "assetGroup": GROUP,
            "key": f"otel|{what}", "title": title, "where": where, "next": nxt, "cause": cause,
            "evidence": [evidence], "steps": steps, "verify": verify}


def findings(seen: dict, tokens: dict, now: float, tz: dt.tzinfo | None = None) -> list[dict]:
    out = []
    for asset, given in sorted(tokens.items()):
        given = _num(given)
        if not name_ok(asset) or given is None or asset in seen or now - given < NEVER_AFTER:
            continue
        out.append(_card(
            asset, "never", "down", "Collector の値が一度も届いていない",
            f"{asset} に Collector の合図を {_when(given, tz)} に出しましたが、kiz server に値が一度も届いていません"
            "（対象サーバで 1 行が最後まで終わっていないか、送った値が kiz server に届いていません）。",
            f"{asset}: 合図 {_when(given, tz)}、値 0 件",
            "対象サーバで 1 行を最後まで実行する",
            [{"text": "PC の kiz のフォルダで、その台の状態と、対象サーバで実行する 1 行を出します。",
              "cmd": f"./kiz scan {shlex.quote(asset)}"}],
            "値が届くと、次の見回り（5〜10 分ごと）でこの項目が消えます。", "PC（kiz のフォルダ）"))
    for asset, rec in sorted(seen.items()):
        last, end = _num(rec.get("lastSeen")), _num(rec.get("notAfter"))
        if last is not None and now - last > SILENT_DAYS * DAY:
            out.append(_card(
                asset, "silent", "down", "30 日を超えて値が届いていない",
                f"{asset} の Collector の値は {_when(last, tz)} を最後に届いていません（30 日を超えると、"
                "「値が届かない」の知らせは出なくなるため、このカードで知らせます）。",
                f"{asset}: 最後の値 {_when(last, tz)}",
                "サーバが動いているかを確かめる",
                [{"text": "サーバが動いているか（SSH できるか）を確かめます。",
                  "cmd": f"ssh -- {shlex.quote(asset)} uptime"},
                 {"text": "動いていれば、PC の kiz のフォルダで、対象サーバで実行し直す 1 行を出します。",
                  "cmd": f"./kiz scan {shlex.quote(asset)}"}],
                "値がまた届くと、次の見回り（5〜10 分ごと）でこの項目が消えます。", "PC（kiz のフォルダ）"))
            continue
        if end is None or end - now >= RENEW_DAYS * DAY:
            continue
        # a server that does not send now is said by vmalert (KizHostSilent, held back while the gateway is down):
        # its renewal is not what to look at first, and the server may be off
        if end > now and now - last > SILENT_FOR_RENEWAL:
            continue
        if end <= now:
            # it sent until near its end (the gateway refuses it since): a server silent long before, while the
            # gateway was down, may have renewed meanwhile, and kiz-core knows only the end it saw
            if last < end - DAY:
                continue
            out.append(_card(
                asset, "ended", "other", "Collector の証明書が切れた",
                f"{asset} の証明書は {_when(end, tz)} に切れました。kiz server はこの台の値を受け取りません"
                "（対象サーバは残りが 5 日を切ると 1 時間ごとに取り直しますが、取り直せていませんでした）。",
                f"{asset}: 証明書の期限 {_when(end, tz)}（切れた）",
                "対象サーバで 1 行を実行し直して、証明書を受け取り直す",
                [{"text": "PC の kiz のフォルダで、対象サーバで実行し直す 1 行と、合図の出し方を出します。",
                  "cmd": f"./kiz scan {shlex.quote(asset)}"}],
                "値がまた届くと、次の見回り（5〜10 分ごと）でこの項目が消えます。", "PC（kiz のフォルダ）"))
            continue
        days = (end - now) / DAY
        out.append(_card(
            asset, "renewal", "other", "Collector の証明書を取り直せていない",
            f"{asset} の証明書は {_when(end, tz)} に切れます（残り {days:.1f} 日）。対象サーバは残りが 5 日を切ると"
            "1 時間ごとに取り直しますが、1 日を超えて取り直せていません。切れると、この台の値は届かなくなります。",
            f"{asset}: 証明書の期限 {_when(end, tz)}（残り {days:.1f} 日）",
            "対象サーバで、取り直しが失敗した理由を見る",
            [{"text": "取り直しの記録を見ます（理由が出ます）。",
              "cmd": "sudo journalctl -u kiz-otel-renew.service -u kiz-otel-hosts.service --since -2d --no-pager | tail -30"},
             {"text": "取り直しのタイマーが動いているかを確かめます（active でなければ動かします）。",
              "cmd": "systemctl is-enabled --quiet kiz-otel-renew.timer && systemctl is-active --quiet kiz-otel-renew.timer"
                     " || sudo systemctl enable --now kiz-otel-renew.timer"}],
            "取り直すと、次の見回り（5〜10 分ごと）でこの項目が消えます。", asset))
    return out


def sync(seen: Path | None = None, enrolled: Path | None = None, findings_dir: Path | None = None, notify=None,
         tz: dt.tzinfo | None = None, now: float | None = None, unsent_path: Path | None = None) -> dict | None:
    """kiz-core, every 5 minutes: store the cards and send the new High ones once per channel. A record that cannot
    be read keeps the cards shown before. The result when it changed, else None."""
    from . import findings as store
    from .findings.publish import publish
    tokens = _read(enrolled or TOKENS)
    if tokens is None:   # which servers were given a token is not known: those cards stay, the others are made
        log.warning("could not read %s: the cards of servers whose values never came stay as they were",
                    enrolled or TOKENS)
    view_path = (enrolled or TOKENS).with_name(VIEW.name)
    seen_now = _read(seen or SEEN)
    if seen_now is None:
        log.warning("could not read %s: the Collectors' cards use what kiz-core saw before", seen or SEEN)
    old_view = _read(view_path) or {}
    servers = view(seen_now, old_view)
    if servers != old_view:
        try:
            tmp = view_path.with_name(view_path.name + ".new")
            tmp.write_text(json.dumps(servers, sort_keys=True))
            os.replace(tmp, view_path)
        except OSError as e:   # the cards are still made from what was read now
            log.warning("could not write %s (%s): kiz-core's view of the servers is kept in memory this round",
                        view_path, e)
    now = time.time() if now is None else now
    directory = findings_dir or store.FINDINGS_DIR
    result = {"source": SOURCE, "group": GROUP,
              "collected": dt.datetime.fromtimestamp(now, dt.timezone.utc).astimezone(tz).isoformat(timespec="seconds"),
              "findings": findings(servers, tokens or {}, now, tz), "inventory": [], "assets": []}
    if tokens is None:
        old = store.previous(SOURCE, directory) or {}
        result["findings"] += [f for f in old.get("findings") or []
                               if f.get("key") == "otel|never" and f.get("asset") not in servers]
    unsent_path = unsent_path or STATE_DIR / "kiz-otel-unsent.json"

    def as_monitoring(event, only=None):   # routed as the monitoring's own alerts are (metrics.py)
        return notify(dataclasses.replace(event, category="metrics"), only) if notify else None
    return result if publish(result, directory, as_monitoring if notify else None, unsent_path, "Collector",
                             "the Collectors' cards") else None

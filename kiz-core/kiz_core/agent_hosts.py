"""What each server's kiz agent says of the server itself (its host line, scripts/kiz-agent's kiz_host_line), as
findings of the source "kiz-agent": a card when the OS asks for a restart, and the ledger's facts (how long it has
run, its kernel, its running containers). Nothing of it comes over SSH (AGENTS.md: kiz does not SSH).

wazuh-forward keeps the newest host line of each server in <spool>/<agent id>/host.json (wazuh.Spool); kiz-core
(sync, every 5 minutes) reads those, stores the findings and notifies a new restart card once (findings.publish).

The server may be taken over: what it sent is read as text of kiz's own forms only (base64 of a bounded size,
names of packages, numbers), and the dashboard puts it in with textContent."""
from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import json
import logging
import os
import re
import unicodedata
from pathlib import Path

from .sca import ASSET_OF
from . import sources, wazuh
from .sources import step

log = logging.getLogger(__name__)

SOURCE = "kiz-agent"            # findings/kiz-agent.json
GROUP = "サーバ"
HOST_FILE = "host.json"
HOST_FILE_BYTES = 64 * 1024     # a line is at most 32 KB (decisions 11.), and its record a little more
_AGENT_ID = re.compile(r"[0-9]{3,8}")
_KERNEL = re.compile(r"[A-Za-z0-9._+~-]{1,100}")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9.+-]{0,99}")
# why the kiz agent could not say whether a restart is needed (the ledger's words)
UNKNOWN = {"no-needs-restarting": "needs-restarting がありません（yum-utils か dnf-utils が入っていません）",
           "needs-restarting-failed": "needs-restarting -r が失敗しました",
           "unknown-os": "Debian 系でも RHEL 系でもない OS です"}


def _id(*parts) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode(), usedforsecurity=False).hexdigest()[:12]   # an id, not a secret


def read(root: Path | None = None) -> dict[str, dict | None] | None:
    """{agent id: {"at", "name", "data"}} of every host.json under root (wazuh.Spool's); None for one that is there
    but cannot be read now (a link, too big, not of the record's form): its cards shown before stay. None when root
    cannot be listed (all the cards shown before stay). An agent without the file sent no host line yet."""
    root = wazuh.SPOOL if root is None else root
    try:
        names = os.listdir(root)
    except OSError as e:
        log.warning("kiz agents' host lines: cannot list %s (%s); the cards shown before are kept", root, e)
        return None
    out: dict[str, dict] = {}
    for aid in sorted(names):
        if not _AGENT_ID.fullmatch(aid):
            continue
        out[aid] = None
        try:
            fd = os.open(Path(root) / aid / HOST_FILE, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as f:
                raw = f.read(HOST_FILE_BYTES + 1)
            if len(raw) > HOST_FILE_BYTES:
                continue
            rec = json.loads(raw.decode("utf-8", errors="replace"))
            at, name, data = float(rec["at"]), rec["name"], rec["data"]
            # the server as Wazuh checked it (its agent's name): kiz's own form only, never what the line says
            if (isinstance(name, str) and wazuh._AGENT_NAME.fullmatch(name) and isinstance(data, dict)
                    and data.get("type") == "host"):
                out[aid] = {"at": at, "name": name, "data": data}
        except FileNotFoundError:
            del out[aid]
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            continue
    return out


def kernel_of(line: dict | None) -> str:
    """the kernel a host line says the server runs (uname -r), "" when it says none of that shape"""
    kernel = _text((line or {}).get("kernel64"), 100)
    return kernel if kernel and _KERNEL.fullmatch(kernel) else ""


def _text(b64, most: int) -> str | None:
    """Text the server sent as base64, at most `most` characters; None when it is not base64 of that size, not
    UTF-8, or holds a control, format or private character (a newline, an escape, a right-to-left override, a
    zero width): such text would change how a Teams card or a terminal shows what is around it."""
    if not isinstance(b64, str) or len(b64) > (most * 4 + 8):
        return None
    try:
        text = base64.b64decode(b64, validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    if not text or len(text) > most or any(unicodedata.category(c)[0] == "C" or c == "\ufffd" for c in text):
        return None
    return text


def _int(v) -> int | None:
    v = str(v) if isinstance(v, (str, int)) and not isinstance(v, bool) else ""
    return int(v) if re.fullmatch(r"[0-9]{1,10}", v) else None


def findings(hosts: dict[str, dict | None] | None, tz: dt.tzinfo | None = None, previous: dict | None = None) -> dict:
    """The host lines as a findings result: one restart card per server that needs one (the dashboard groups them
    by key), and each server's facts. Two agents of one name (a server registered again): the newest line.
    previous (the result stored before) keeps what is not known now: a server whose file cannot be read keeps its
    cards and facts, and a restart card stays while the newest line cannot say whether a restart is needed."""
    old = previous or {}
    unread = {aid for aid, rec in (hosts or {}).items() if rec is None}
    newest: dict[str, dict] = {}
    for aid, rec in sorted((hosts or {}).items()):
        if rec is None:
            continue
        asset = ASSET_OF.get(rec["name"], rec["name"])
        if asset not in newest or rec["at"] > newest[asset]["at"]:
            newest[asset] = {**rec, "id": aid}
    out, assets, latest = [], [], 0.0
    for asset in sorted(newest):
        rec = newest[asset]
        d, latest = rec["data"], max(latest, rec["at"])
        said = dt.datetime.fromtimestamp(rec["at"], dt.timezone.utc).astimezone(tz).strftime("%Y-%m-%d %H:%M")
        up = _int(d.get("uptime"))
        kernel = kernel_of(d)
        pkgs = [p for p in d.get("pkgs") if isinstance(p, str) and _PACKAGE.fullmatch(p)][:20] \
            if isinstance(d.get("pkgs"), list) else []
        reboot, why = d.get("reboot"), d.get("why") if isinstance(d.get("why"), str) else ""
        days = "" if up is None else "1 日未満" if up < 86400 else f"{up // 86400} 日"
        if reboot == "yes":
            reboot_text = "あり" + (f"（{', '.join(pkgs)}）" if pkgs else "")
        elif reboot == "no":
            reboot_text = "なし"
        else:
            reboot_text = f"分かりません（{UNKNOWN.get(why, '理由は不明です')}）"
        containers = []
        if d.get("docker") == "ok":
            for c in d.get("containers") if isinstance(d.get("containers"), list) else []:
                if not isinstance(c, dict):
                    continue
                name, image = _text(c.get("n64"), 200), _text(c.get("i64"), 300)
                if name and image:
                    containers.append(f"{name}（{image}）")
            if str(d.get("more")) == "true":
                containers.append("ほかにもあります（kiz agent の 1 行に入りきりませんでした）")
        elif d.get("docker") == "unreadable":
            containers = ["読めませんでした（Docker が応答しませんでした）"]
        elif d.get("docker") != "none":   # no Docker there: no containers. Anything else is not known
            containers = ["読めませんでした（kiz agent の答えの形が違いました）"]
        # when this server's own line came: the dashboard takes the newer facts of a server by it
        when_said = dt.datetime.fromtimestamp(rec["at"], dt.timezone.utc).astimezone(tz).isoformat(timespec="seconds")
        assets.append({"name": asset, "group": GROUP, "collected": when_said, "agent": rec["id"], "info": {
            "稼働": days, "カーネル": kernel, "再起動待ち": reboot_text, "コンテナ": containers,
            "kiz agent の報告": said}})
        evidence_when = f"kiz agent の報告：{said}"
        # each card says when its own server reported: the source's own time is the newest of all servers'
        checked = when_said
        if reboot == "yes":
            debian = why == "reboot-required"
            out.append({
                "id": _id(SOURCE, asset, "reboot"), "kind": "reboot", "level": "high", "asset": asset, "agent": rec["id"], "checked": checked,
                "assetGroup": GROUP, "key": "reboot|required", "title": "再起動待ち（OS が再起動を求めています）",
                "where": f"{asset}（OS）", "next": "メンテナンス時間に再起動", "by": "kiz_agent",
                "causeMany": "{n} 台で、更新したパッケージを使い始めるために、OS が再起動を求めています。",
                "cause": f"{asset} の OS が、更新したパッケージを使い始めるために再起動を求めています"
                         + (f"（{', '.join(pkgs)}）。" if pkgs else "。") + (f"稼働 {days}。" if days else ""),
                "evidence": (["/var/run/reboot-required: あり"] + ([f"再起動を求めるパッケージ: {', '.join(pkgs)}"] if pkgs else [])
                             if debian else ["needs-restarting -r: 再起動が必要"])
                            + ([f"動いているカーネル: {kernel}"] if kernel else []) + [evidence_when],
                "steps": sources.REBOOT_STEPS,
                "verify": "再起動のあと、kiz agent の次の報告（1 日 1 回と、Wazuh のエージェントの起動のとき）でこの項目が消えれば完了です。",
                "sw": [], "scope": "", "cvss": None,
            })
        elif reboot not in ("yes", "no") and (kept := next((f for f in old.get("findings") or [] if f.get("asset") == asset
                            and f.get("key") == "reboot|required"), None)) is not None:
            # it needed a restart, and the newest line cannot say: still shown, with why it was not seen again
            note = f"最新の報告では確かめられませんでした（{reboot_text.removeprefix('分かりません（').removesuffix('）')}）"
            out.append({**kept, "agent": rec["id"],   # "checked" stays: when the restart was last seen
                        "evidence": [e for e in kept.get("evidence") or [] if not e.startswith("最新の報告では")] + [note]})
        elif reboot == "unknown" and why == "no-needs-restarting":
            out.append({
                "id": _id(SOURCE, asset, "reboot-unknown"), "kind": "reboot", "level": "warning", "asset": asset, "checked": checked,
                "agent": rec["id"],
                "assetGroup": GROUP, "key": "reboot|unknown", "title": "再起動が要るか確かめられません",
                "where": f"{asset}（OS）", "next": "needs-restarting を入れる", "by": "kiz_agent",
                "causeMany": "{n} 台で、needs-restarting が無いため、kiz agent が再起動の要否を確かめられません。",
                "cause": f"{asset} に needs-restarting が無いため、kiz agent が再起動の要否を確かめられません。",
                "evidence": ["needs-restarting: ありません", evidence_when],
                "steps": [step(f"{asset} で、needs-restarting を入れます。", "sudo yum install -y yum-utils", sources.NEEDS_RESTARTING)],
                "verify": "kiz agent の次の報告で、台帳の「再起動待ち」が「なし」か「あり」になれば完了です。",
                "sw": [], "scope": "", "cvss": None,
            })
    # a server whose file cannot be read now: what was shown of it stays (its asset is not one of the newest)
    shown = {a["name"] for a in assets}
    assets += [a for a in old.get("assets") or [] if a.get("agent") in unread and a.get("name") not in shown]
    out += [f for f in old.get("findings") or [] if f.get("agent") in unread and f.get("asset") not in shown]
    when = dt.datetime.fromtimestamp(latest, dt.timezone.utc).astimezone(tz) if latest else dt.datetime.now(tz)
    return {"source": SOURCE, "group": GROUP, "collected": when.isoformat(timespec="seconds"),
            "findings": out, "inventory": [], "assets": assets}


def sync(root: Path | None = None, findings_dir: Path | None = None, notify=None, tz: dt.tzinfo | None = None,
         unsent_path: Path | None = None) -> dict | None:
    """kiz-core: store the findings and notify the new High ones (once per channel). A spool that cannot be read
    keeps the cards shown before. The result when it changed, else None."""
    from . import findings as store
    from .findings.publish import publish
    hosts = read(root)
    if hosts is None:
        return None
    directory = findings_dir or store.FINDINGS_DIR
    unsent_path = unsent_path or Path(os.environ.get("KIZ_STATE_DIR", "/var/lib/kiz")) / "kiz-agent-unsent.json"
    result = findings(hosts, tz, store.previous(SOURCE, directory))
    return result if publish(result, directory, notify, unsent_path, "kiz agent", "kiz agent") else None

"""OS configuration checks (Wazuh's CIS benchmark scans, "SCA") as cards on the dashboard: chosen items only.

Wazuh checks every agent against a CIS benchmark; on a plain Ubuntu about 120 of 280 items fail. Showing
them all would bury what matters, so kiz picks the few that lead straight to a break-in and can be fixed
with one command (CHECKS), and shows each as one card of kind "config" across servers.

Wazuh writes a check's result to alerts.json when the agent first scans, then only when it changes. So:
  - wazuh-forward feeds every line it reads to State, which keeps the last result per server and item
    (/var/lib/kiz/sca-state.json); at its first start it reads the archived days too (backfill)
  - kiz-core (sync, every 5 minutes) turns that state into findings, stores them like a scan's and
    notifies new High items; it is the container that holds the notification channels
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import logging
import os
import re
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .sources import COMPLIANCE, KIZ, UBUNTU_SSH, WAZUH, benchmark, step

log = logging.getLogger(__name__)

STATE = Path(os.environ.get("KIZ_STATE_DIR", "/var/lib/kiz")) / "sca-state.json"
SOURCE = "wazuh-sca"            # findings/wazuh-sca.json
GROUP = "サーバ"
# Wazuh agent name -> the asset name kiz uses for that server (the same as ./kiz scan kiz-server uses)
ASSET_OF = {"kiz-server": "kiz server"}
MANAGER_AGENT = "000"           # the Wazuh manager's own container: not a server kiz watches



def _family(policy: str) -> str:
    """The OS family a benchmark's name tells: its SSH service and its /etc/shadow are that family's."""
    if re.search(r"(?i)ubuntu|debian", policy):
        return "debian"
    return "rhel" if re.search(r"(?i)red hat|amazon linux|centos|rocky|alma|oracle", policy) else "other"


def _row(key: str, policy: str) -> str:
    """What keeps servers fixed by other commands out of one row ("" where the steps are the Debian family's)."""
    family = _family(policy)
    same = family == "debian" or (key == "empty-passwords" and family == "rhel")
    return "" if same else f"|{family}"


_OTHER_OS = step("この OS の手順は kiz にありません。Wazuh の検査の定義から、この OS のこの項目の直し方（remediation）を見て直します。",
                 "", WAZUH)


def _ssh_no(option: str, policy: str) -> tuple:
    """Set an sshd option to "no" as the benchmark says: by hand, on the first line (sshd keeps the first value it
    reads), and nothing else left that allows it: a Match block's line wins for who it matches, and Wazuh fails
    PermitEmptyPasswords while a "yes" is in the file. Published scripts (ComplianceAsCode) write only a drop-in, and
    Wazuh's check wants PermitRootLogin in sshd_config itself: the card would stay."""
    look = step(f"{option} が書いてある場所を確かめます（何も出なければ、どこにも書いてありません）。",
                f"sudo grep -RinE '^[[:space:]]*{option}[[:space:]=]' /etc/ssh", KIZ)
    family = _family(policy)
    if family == "other":
        return look, _OTHER_OS
    return (look,
            step(f"/etc/ssh/sshd_config をエディタで開き、1 行目に {option} no と書いて保存します。前の手順で出た no 以外の行は、"
                 "Match の中の行も、行の頭に # を付けて止めます（ほかのファイルの行は、そのファイルを開いて止めます）。",
                 "sudoedit /etc/ssh/sshd_config", benchmark(policy)),
            step("設定に誤りがないことを確かめ、SSH サーバに反映します（誤りがあれば、反映せずに止まります）。",
                 f"sudo sshd -t && sudo systemctl restart {'ssh' if family == 'debian' else 'sshd'}.service",
                 UBUNTU_SSH if family == "debian" else KIZ))


def _root_login(policy: str) -> tuple:
    return (step("root 以外の利用者で、別の端末から SSH に入れて sudo が使えることを、先に確かめます（止めた後に入れなくならないように）。",
                 "sudo -v"), *_ssh_no("PermitRootLogin", policy))


def _shadow(policy: str) -> tuple:
    look = step("今の権限を確かめます。", "stat -c '%a %U:%G' /etc/shadow", KIZ)
    family = _family(policy)
    if family == "debian":
        return look, step("持ち主と権限を、Wazuh の検査が求める 640 root:shadow にします。",   # its remediation leaves 600, which Debian's fails
                          "sudo chown root:shadow /etc/shadow && sudo chmod 640 /etc/shadow", benchmark(policy))
    if family == "rhel":
        return look, step("持ち主と権限を、RHEL と Amazon Linux の決まり（000 root:root）にします。",
                          "sudo chown root:root /etc/shadow && sudo chmod 0000 /etc/shadow", benchmark(policy))
    return look, _OTHER_OS


def _empty_passwords(policy: str) -> tuple:
    look = step("どの利用者かを確かめます。", "sudo awk -F: '($2 == \"\") {print $1}' /etc/shadow", KIZ)
    if _family(policy) == "other":
        return look, _OTHER_OS
    return look, step("その利用者のパスワードのログインを止めます（使う人がいるなら、先にパスワードを決めてもらいます）。",
                      "sudo awk -F: '($2 == \"\") {print $1}' /etc/shadow | xargs -r -n1 sudo passwd -l", COMPLIANCE)


@dataclass(frozen=True)
class Check:
    key: str
    title_re: str               # Wazuh's titles differ by OS (and so do its numbers): match by meaning
    level: str
    title: str
    next: str
    cause: str
    steps: Callable[[str], tuple]   # the benchmark's name (it names the OS) -> the steps
    verify: str


CHECKS = (
    Check("ssh-root-login", r"(?i)\b(ssh root login|sshd? permitrootlogin) is disabled", "high",
          "SSH で root がログインできる", "SSH の root のログインを止める",
          "SSH の設定が、root の直接のログインを許しています。パスワードや鍵が漏れると、そのままサーバの全権を取られます。",
          _root_login,
          "sudo sshd -T -C user=root,host=localhost,addr=127.0.0.1 | grep -i permitrootlogin が no を返せば直っています。次の検査（12 時間以内）でこの項目が消えます。"),
    Check("ssh-empty-passwords", r"(?i)\bpermitemptypasswords is disabled", "high",
          "SSH で空のパスワードのログインを許している", "SSH の空のパスワードのログインを止める",
          "SSH の設定が、パスワードが空の利用者のログインを許しています。そのような利用者がいると、誰でもパスワードなしで入れます。",
          lambda policy: _ssh_no("PermitEmptyPasswords", policy),
          "sudo sshd -T -C user=root,host=localhost,addr=127.0.0.1 | grep -i permitemptypasswords が no を返せば直っています。次の検査（12 時間以内）でこの項目が消えます。"),
    Check("shadow-permissions", r"(?i)^ensure permissions on /etc/shadow are configured", "high",
          "パスワードのファイル（/etc/shadow）の権限が緩い", "/etc/shadow を root だけのものにする",
          "全利用者のパスワードのハッシュがある /etc/shadow を、root 以外も読み書きできます。読めれば、パスワードを手元で総当たりできます。",
          _shadow,
          "stat -c '%a %U:%G' /etc/shadow が 640 root:shadow（Debian と Ubuntu）か 0 root:root を返せば直っています。"
          "次の検査（12 時間以内）でこの項目が消えます。"),
    Check("empty-passwords", r"(?i)/etc/shadow password fields are not empty", "high",
          "パスワードが空の利用者がいる", "パスワードが空の利用者を締め出す",
          "パスワードが空の利用者がいます。SSH やコンソールから、パスワードなしで入れるおそれがあります。",
          _empty_passwords,
          "最初のコマンドが何も出さなければ直っています。次の検査（12 時間以内）でこの項目が消えます。"),
)


def match(title: str) -> Check | None:
    return next((c for c in CHECKS if re.search(c.title_re, title or "")), None)


def _clock(ts: str) -> float:
    try:
        return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (TypeError, ValueError):
        return 0.0


class StateError(Exception):
    """The state file exists but cannot be read: keep what is shown, do not take it for "nothing failed"."""


def _str(v) -> str:
    return v if isinstance(v, str) else ""


class State:
    """{"agents": {agent id: {"name", "checks": {key: {"result", "clock", "policy", "cis", "title"}}}},
        "read_until": clock of the newest line read}: the last result of each chosen item per agent.
    The agent id, not its name, is the identity: two agents may share a name, and an agent may be renamed."""

    def __init__(self, data: dict | None = None):
        self.data = data if data is not None else {"agents": {}, "read_until": 0.0}

    @classmethod
    def load(cls, path: Path = STATE) -> State:
        """An absent file is an empty state; a file that cannot be read raises StateError."""
        try:
            text = Path(path).read_text()
        except FileNotFoundError:
            return cls()
        except OSError as e:
            raise StateError(f"{path}: {e}") from None
        try:
            data = json.loads(text)
        except ValueError as e:
            raise StateError(f"{path}: {e}") from None
        if not isinstance(data, dict) or not isinstance(data.get("agents"), dict):
            raise StateError(f"{path}: not a state file")
        data.setdefault("read_until", 0.0)
        return cls(data)

    def save(self, path: Path = STATE) -> None:
        path = Path(path)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, ensure_ascii=False))
        os.replace(tmp, path)

    def _apply(self, line: str) -> bool:
        a = json.loads(line)
        s, agent = a["data"]["sca"], a["agent"]
        c = s["check"]
        if not (isinstance(s, dict) and isinstance(c, dict) and isinstance(agent, dict)) or s.get("type") != "check":
            return False
        aid, name = _str(agent.get("id")), _str(agent.get("name"))
        if not aid or aid == MANAGER_AGENT:
            return False
        clock = _clock(a.get("timestamp"))
        self.data["read_until"] = max(self.data.get("read_until") or 0.0, clock)
        chk = match(_str(c.get("title")))
        if not chk:
            return False
        entry = self.data["agents"].setdefault(aid, {"name": name, "checks": {}})
        old = entry["checks"].get(chk.key)
        if old and old.get("clock", 0) > clock:
            return False                                  # an older result read later (archives) never wins
        if clock >= max((r.get("clock", 0) for r in entry["checks"].values()), default=0) and name:
            entry["name"] = name                          # the newest name (an agent may be renamed)
        compliance = c.get("compliance") if isinstance(c.get("compliance"), dict) else {}
        new = {"result": _str(c.get("result")), "clock": clock, "policy": _str(s.get("policy")).rstrip("."),
               "cis": str(compliance.get("cis", "")), "title": _str(c.get("title"))}
        if old == new:
            return False
        entry["checks"][chk.key] = new
        return True

    def feed(self, lines) -> bool:
        """Apply alert lines; True when anything shown could change. A broken record is skipped on its own."""
        changed = False
        for line in lines:
            if '"sca"' not in line:                       # cheap filter: most lines are other alerts
                continue
            try:
                changed = self._apply(line) or changed
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):   # nested deeper than Python goes
                continue
        return changed

    def backfill(self, alerts_dir: Path, since: float = 0.0) -> None:
        """Read the archived days (oldest first) from the day of `since` on, then alerts.json: what Wazuh wrote
        before kiz was there (since=0), or while the forwarder was stopped (since = the last line read)."""
        months = {m: i + 1 for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}
        first = dt.datetime.fromtimestamp(since, dt.timezone.utc).date() - dt.timedelta(days=1) if since else None
        days = {}
        # the compressed days, and the days not compressed yet (a restart soon after midnight): one file each,
        # the plain one when both are there. Today's is alerts.json itself, read below; reading it twice
        # changes nothing
        for p in Path(alerts_dir).glob("*/*/ossec-alerts-*.json*"):
            m = re.fullmatch(r"ossec-alerts-(\d{2})(?:-\d+)?\.json(\.gz)?", p.name)
            if not (m and p.parent.parent.name.isdigit() and p.parent.name in months):
                continue
            try:
                day = dt.date(int(p.parent.parent.name), months[p.parent.name], int(m.group(1)))
            except ValueError:
                continue
            name = str(p).removesuffix(".gz")
            if (first is None or day >= first) and (name not in days or not m.group(2)):
                days[name] = (day, str(p))
        unread = None
        for day, p in sorted(days.values()):
            try:
                with (gzip.open(p, "rt", encoding="utf-8", errors="replace") if p.endswith(".gz")
                      else open(p, encoding="utf-8", errors="replace")) as f:
                    self.feed(f)
            except (OSError, EOFError, zlib.error) as e:
                log.warning("skipped %s: %s (read again at the next start)", p, e)
                unread = unread or day
        # the next start reads from here again: read_until moves on with every new line, past this day
        if unread:
            self.data["retry_from"] = dt.datetime.combine(unread, dt.time(), dt.timezone.utc).timestamp()
        else:
            self.data.pop("retry_from", None)
        try:
            with open(Path(alerts_dir) / "alerts.json", encoding="utf-8", errors="replace") as f:
                self.feed(f)
        except OSError:
            pass


def _id(*parts) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode(), usedforsecurity=False).hexdigest()[:12]   # an id, not a secret


def findings(data: dict, tz: dt.tzinfo | None = None) -> dict:
    """The state as a findings result (one finding per server and failed item; the dashboard groups them by key).
    tz: the configured time zone (the container's clock is UTC, and the dashboard shows times as written)."""
    def local(clock: float) -> dt.datetime:
        return dt.datetime.fromtimestamp(clock or 0, dt.timezone.utc).astimezone(tz)
    out, assets = [], {}
    latest = 0.0
    agents = (data or {}).get("agents") or {}
    for aid in sorted(agents):
        entry = agents[aid] or {}
        asset = ASSET_OF.get(entry.get("name"), entry.get("name") or f"agent {aid}")
        for chk in CHECKS:
            r = (entry.get("checks") or {}).get(chk.key)
            if not r or r.get("result") != "failed":
                continue
            latest = max(latest, r.get("clock") or 0)
            policy = r.get("policy") or ""
            cis = f" {r['cis']}" if r.get("cis") else ""
            assets[asset] = {"name": asset, "group": GROUP, "info": {}}
            out.append({
                "id": _id("sca", aid, chk.key), "kind": "config", "level": chk.level, "asset": asset,
                "assetGroup": GROUP,
                # one card per way to fix it: a card's commands are pasted as one block
                "key": f"config|sca|{chk.key}{_row(chk.key, policy)}", "title": chk.title,
                "where": f"{asset}（OS の設定）", "next": chk.next, "cause": chk.cause,
                "evidence": [f"基準：{r.get('policy') or 'CIS'}{cis}「{r.get('title', '')}」に不合格",
                             f"検査：{local(r.get('clock')).strftime('%Y-%m-%d %H:%M')}"],
                "steps": list(chk.steps(policy)), "verify": chk.verify,
                "sw": [], "scope": "", "cvss": None,
            })
    when = local(latest) if latest else dt.datetime.now(tz)   # when Wazuh last checked a shown item
    return {"source": SOURCE, "group": GROUP, "collected": when.isoformat(timespec="seconds"),
            "findings": out, "inventory": [], "assets": list(assets.values())}


def sync(state_path: Path = STATE, findings_dir: Path | None = None, notify=None, tz: dt.tzinfo | None = None,
         unsent_path: Path | None = None) -> dict | None:
    """kiz-core: store the findings and notify the new High ones (once per channel). Nothing to do before the
    forwarder ran; a state file that cannot be read keeps the cards shown before. A channel that failed gets
    the alerts again at the next sync, while the items still fail (only kiz-core writes `unsent_path`; the
    forwarder writes the state file)."""
    from . import findings as store
    from .findings.publish import publish
    if not Path(state_path).exists():
        return None
    try:
        state = State.load(state_path)
    except StateError as e:
        log.warning("OS configuration checks: %s; the cards shown before are kept", e)
        return None
    directory = findings_dir or store.FINDINGS_DIR
    unsent_path = unsent_path or Path(state_path).with_name("sca-unsent.json")
    result = findings(state.data, tz)
    changed = publish(result, directory, notify, unsent_path, "OS の設定", "OS configuration")
    return result if changed else None

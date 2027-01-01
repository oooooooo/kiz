"""The apps each server's kiz agent found, as findings of the source "kiz-agent-apps": the vulnerabilities Trivy finds in
their lock files and the end of life of their Ruby, Rails and Node.js (the same judgement as a scan's,
findings/build.py), and each app in the ledger. Nothing of it comes over SSH (AGENTS.md: kiz does not SSH).

kiz-core (sync, every 5 minutes) takes each server's newest whole run (agent_files.latest) and writes its lock and
version files to the volume the container kiz-agent-scan reads (in/<agent id>/<run>/<app id>/...). That container runs
Trivy on each run once (compose/kiz-agent-scan/scan.sh) and writes its report to a volume of its own
(out/<agent id>/<run>.json, or <run>.failed), which kiz-core only reads: a scanner taken over through a hostile lock
file can say wrong things of the servers, but not put links where kiz-core writes or deletes.

What could not be checked is not "no problem": a server without a whole run, a run not scanned yet or whose scan
failed, an app the kiz agent could not read, keep the cards shown before, and the ledger says why."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import unicodedata
from pathlib import Path, PurePosixPath

from . import agent_files, agent_hosts, agent_os, wazuh
from .sca import ASSET_OF
from .scan_status import KIZ_AGENT_VERSION

# the kiz agents whose app files are of the form kiz-core scans (3: the apps only; 4: and the OS list)
APPS_AGENTS = ("3", KIZ_AGENT_VERSION)

log = logging.getLogger(__name__)

SOURCE = "kiz-agent-apps"            # findings/kiz-agent-apps.json
GROUP = "サーバ"
SCAN_DIR = Path(os.environ.get("KIZ_AGENT_SCAN_DIR", "/var/lib/kiz-agent-scan"))
REPORT_BYTES = 64 * 1024 * 1024      # Trivy's report of one run (a run's files are at most agent_files.RUN_BYTES)
FACT = "kiz agent のアプリの検査"
PATH_MAX = 4096
_RUN = re.compile(r"[0-9a-f]{16}")
_AGENT_ID = re.compile(r"[0-9]{3,8}")
# a server's state of its apps, as the ledger says it ("{said}": when its kiz agent's run came)
SAID = {
    "scanned": "{n} 件のアプリを検査しました（kiz agent の報告：{said}）",
    "scanning": "kiz server で脆弱性の検査を待っています（数分かかります）。前の結果を出しています",
    "scan_failed": "kiz server で脆弱性の検査に失敗しました（1 時間ごとに検査し直します）。前の結果を出しています",
    "not_written": "kiz server のディスクに検査の材料を書けませんでした。前の結果を出しています",
    "none": "kiz agent からアプリの報告がまだありません",
    "old_agent": "kiz agent が古い版のため、アプリを検査していません。前の結果を出しています",
}


def _id(*parts) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode(), usedforsecurity=False).hexdigest()[:12]   # an id, not a secret


def _shown(text: str) -> bool:
    """Whether a name the server sent can be put on a card, in a notification and a terminal as it is: no control,
    format, private or surrogate character (a newline, an escape, a right-to-left override), and not too long."""
    return bool(text) and len(text) <= PATH_MAX and not any(
        unicodedata.category(c)[0] == "C" or c == "�" for c in text)


def _real_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _remove(path: Path) -> None:
    """A file, a link or a folder kiz-core wrote, without following a link"""
    try:
        if _real_dir(path):
            shutil.rmtree(path)
        else:
            path.unlink()
    except FileNotFoundError:
        pass


def _written(scan_dir: Path, aid: str, result: dict) -> bool:
    """The run's lock and version files under in/<aid>/<run> (agent_files.write: a folder of its own first), and no
    other run of that server there. False when kiz-core could not write them (a full disk)."""
    base = scan_dir / "in"
    try:
        for p in (base, base / aid):
            if not _real_dir(p):
                _remove(p)
                p.mkdir()
        run_dir = base / aid / result["run"]
        if not _real_dir(run_dir):
            agent_files.write(result, run_dir)
        for p in (base / aid).iterdir():
            if p.name != result["run"]:
                _remove(p)
        return True
    except OSError as e:
        log.warning("the kiz agent's apps of agent %s: cannot write them for the scan: %s", aid, e)
        return False


def _read_report(scan_dir: Path, aid: str, run: str) -> tuple[str, dict | None]:
    """("scanned", Trivy's report) | ("scanning", None) | ("scan_failed", None). The scanner's volume is read without
    following a link at any step: what it holds is the scanner's word, not a path kiz-core trusts."""
    fds = []
    try:
        fds.append(os.open(scan_dir / "out", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        fds.append(os.open(aid, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
        try:
            fd = os.open(f"{run}.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fds[-1])
        except FileNotFoundError:
            try:
                os.stat(f"{run}.failed", dir_fd=fds[-1], follow_symlinks=False)
                return "scan_failed", None
            except FileNotFoundError:
                return "scanning", None
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return "scan_failed", None
            raw = f.read(REPORT_BYTES + 1)
    except FileNotFoundError:
        return "scanning", None
    except OSError as e:
        log.warning("the kiz agent's apps of agent %s: cannot read the scan's report: %s", aid, e)
        return "scan_failed", None
    finally:
        for fd in fds:
            os.close(fd)
    try:
        report = json.loads(raw) if len(raw) <= REPORT_BYTES else None
    except (ValueError, RecursionError):
        report = None
    # Trivy's JSON (schema 2); no Results: it found no lock file it reads
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2 or not isinstance(report.get("Results", []), list):
        return "scan_failed", None
    return "scanned", report


class NotTrivys(ValueError):
    """A report whose values are not of Trivy's types: the scan is said failed, the cards before stay."""


_PKG = re.compile(r"[A-Za-z0-9@_][A-Za-z0-9._/@+~:-]{0,213}")   # npm's @scope/name, Go's module paths, Maven's g:a
_FIELDS = ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity", "Title")


def _by_app(report: dict, apps: dict[str, dict]) -> tuple[dict[str, dict[str, dict]], dict[str, set[str]]]:
    """Trivy's report of a run, split per app and folder in it ({app path: {folder in the app ("" for the app's own):
    a report whose Targets are file names}}), and the lock files Trivy read, per app (it lists a clean one too). A
    sub-project's lock file is fixed in its own folder. A Target that is not one of the app's lock files is left
    out (the scanner names only what kiz-core wrote); a package whose name could read as an option or more than a
    name in the copyable command is too. NotTrivys for values of other types."""
    of_id = {agent_files.app_id(p): p for p in apps}
    out: dict[str, dict[str, dict]] = {p: {} for p in apps}
    read: dict[str, set[str]] = {p: set() for p in apps}
    for res in report.get("Results") or []:
        if not isinstance(res, dict) or not isinstance(res.get("Target"), str):
            continue
        top, _, rest = res["Target"].partition("/")
        path = of_id.get(top)
        if path is None or rest not in apps[path]["files"]:
            continue
        found = res.get("Vulnerabilities") or []
        if not isinstance(found, list) or not isinstance(res.get("Type", ""), str) or any(
                not isinstance(v, dict) or any(not isinstance(v.get(k, ""), str) for k in _FIELDS) for v in found):
            raise NotTrivys(res["Target"])
        vulns = [v for v in found if _PKG.fullmatch(v.get("PkgName", "")) and v.get("VulnerabilityID")]
        folder, _, name = rest.rpartition("/")
        out[path].setdefault(folder, {"Results": []})["Results"].append({**res, "Target": name, "Vulnerabilities": vulns})
        read[path].add(rest)
    return out, read


def _names_shown(path: str, app: dict) -> bool:
    return _shown(path) and path.startswith("/") and all(
        _shown(n) for n in (*app["files"], *app["images"], *app["big"], *app["unreadable"]))


def _app_entry(path: str, app: dict, adir: Path, db, today, checked: str) -> dict:
    from .findings.build import _profile_with_eol
    refs = list(dict.fromkeys(r for i in app["images"].values() for r in i["refs"]))
    docker = {"files": sorted(app["images"]), "images": refs} if app["images"] else None
    return {"name": PurePosixPath(path).name or path, "dir": path, "url": "", "docker": docker, "secrets": None,
            "checked": checked, **_profile_with_eol(adir, db, today)}


def _file_of(card: dict, path: str) -> str:
    """The lock or version file a card or an inventory row is of, as a path in the app ("" when it names none)"""
    if isinstance(card.get("file"), str):
        return card["file"]
    where = str(card.get("where", ""))
    return where[len(path) + 1:].removesuffix(where[where.rfind("（"):] if where.endswith("）") else "") \
        if where.startswith(path + "/") else ""


def _cards(aid: str, asset: str, result: dict, report: dict, run_dir: Path, db, today, old: list[dict],
           old_inv: list[dict], old_apps: list[dict], checked: str) -> tuple[list, list, list, list]:
    """(findings, inventory, the ledger's apps, notes) of a scanned run. A card from before stays while its file was
    not checked again: Trivy gave no result for it (vulnerabilities), the kiz agent did not read it (end of life),
    or it is not known to be gone (the app was not read whole). Of the apps a run did not list while it did not
    finish looking, or could not name one, everything stays. NotTrivys for a report of other types."""
    from .findings.build import app_eol, vuln_findings
    found, inventory, entries, hidden, partly = [], [], [], 0, 0
    reports, trivy_read = _by_app(report, result["apps"])
    for path, app in sorted(result["apps"].items()):
        if not _names_shown(path, app):
            hidden += 1
            continue
        adir = run_dir / agent_files.app_id(path)
        label = PurePosixPath(path).name or path
        new, inv_new = [], []
        if app["status"] != "bad":
            for folder, rep in sorted(reports[path].items()):
                base = f"{path}/{folder}" if folder else path
                new += [{**f, "file": _file_of(f, path)} for f in vuln_findings(rep, asset, GROUP, base, label)]
            for f, inv in app_eol(adir, label, path, asset, GROUP, db, today):
                if f:
                    new.append({**f, "file": _file_of(f, path)})
                if inv:
                    inv_new.append({**inv, "agent": aid, "file": _file_of(inv, path)})
            entries.append(_app_entry(path, app, adir, db, today, checked))
        new = [{**f, "id": _id(SOURCE, f["id"]), "agent": aid, "appDir": path, "by": "kiz_agent", "checked": checked}
               for f in new]
        read = set(app["files"])
        whole = app["status"] == "ok"

        def stays(row) -> bool:
            if app["status"] == "bad":
                return True
            file = _file_of(row, path)
            checked_again = trivy_read[path] if row.get("kind", "vuln") == "vuln" and "product" not in row else read
            return file not in checked_again and (not whole or file in read)
        ids = {f["id"] for f in new}
        kept = [f for f in old if f.get("appDir") == path and f["id"] not in ids and stays(f)]
        new += kept
        inv_new += [i for i in old_inv if str(i.get("where", "")).startswith(path + "/") and stays(i)]
        if app["status"] == "bad":
            entries += [a for a in old_apps if a.get("dir") == path]
        if not whole:
            partly += 1
        found += new
        inventory += inv_new
    done = result["done"]
    looked_all = done["status"] == "ok" and not done["not_checked"] and not result.get("bad")
    if not looked_all:
        seen = set(result["apps"])
        found += [f for f in old if f.get("appDir") not in seen]
        inventory += [i for i in old_inv if not any(str(i.get("where", "")).startswith(p + "/") for p in seen)]
        entries += [a for a in old_apps if a.get("dir") not in seen]
    notes = []
    if partly:
        notes.append(f"kiz agent が読み切れなかったアプリ {partly} 件は、前の結果も出しています")
    if not looked_all:
        notes.append("kiz agent がアプリを探し終えられなかったため、見つからなかったアプリは前の結果を出しています")
    if hidden:
        notes.append(f"表示できない名前のアプリ {hidden} 件は検査していません")
    if result.get("bad"):
        notes.append(f"kiz agent の形でない行のアプリ {result['bad']} 件は検査していません")
    return found, inventory, entries, notes


def newest_states(states: dict[str, dict | None]) -> tuple[dict[str, tuple[str, dict]], set[str]]:
    """({asset: (agent id, state)} of the agent with the newest host line per server name, {agent ids whose file
    cannot be read now})"""
    newest: dict[str, tuple[str, dict]] = {}
    unread = set()
    for aid, st in sorted(states.items()):
        if st is None:
            unread.add(aid)
            continue
        asset = ASSET_OF.get(st["name"], st["name"])
        if asset not in newest or st["at"] > newest[asset][1]["at"]:
            newest[asset] = (aid, st)
    return newest, unread


def findings(states: dict[str, dict | None], db, tz: dt.tzinfo | None = None, previous: dict | None = None,
             today: dt.date | None = None) -> dict:
    """The servers' apps as a findings result. states: {agent id: None (its kiz agent's file cannot be read now:
    what was shown stays) | {"name", "at" (its host line), "latest" (agent_files.latest), "scan" (scanned, scanning,
    scan_failed, not_written, old_agent), "report", "run_dir"}}. Two agents of one name (a server registered again):
    the one whose host line is newer."""
    old = previous or {}
    newest, unread = newest_states(states)
    out, assets, inventory, latest = [], [], [], 0.0
    for asset, (aid, st) in sorted(newest.items()):
        old_f = [f for f in old.get("findings") or [] if f.get("agent") == aid]
        old_inv = [i for i in old.get("inventory") or [] if i.get("agent") == aid]
        old_a = next((a for a in old.get("assets") or [] if a.get("agent") == aid), None)
        old_apps = [a for a in ((old_a or {}).get("info") or {}).get("アプリ") or [] if isinstance(a, dict)]
        result, pending = st["latest"]["result"], st["latest"]["pending"]
        state = st["scan"] if result else "none"
        if state == "scanned":
            at = float(result["at"])
            latest = max(latest, at)
            when = dt.datetime.fromtimestamp(at, dt.timezone.utc).astimezone(tz)
            checked = when.isoformat(timespec="seconds")
            try:
                found, inv, entries, notes = _cards(aid, asset, result, st["report"], st["run_dir"], db, today,
                                                    old_f, old_inv, old_apps, checked)
            except (NotTrivys, OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError) as e:
                # one server's report or files: the others go on, and this one keeps what it showed
                log.warning("the kiz agent's apps of agent %s: not shown: %s: %s", aid, type(e).__name__, e)
                state = "scan_failed"
        if state == "scanned":
            out += found
            inventory += inv
            text = "。".join([SAID["scanned"].format(n=len(entries), said=when.strftime("%Y-%m-%d %H:%M")), *notes])
            info = {"アプリ": entries}
            collected = checked
        if state != "scanned":
            out += old_f
            inventory += old_inv
            text = SAID[state]
            info = {"アプリ": old_apps} if old_apps else {}
            collected = (old_a or {}).get("collected") or ""
        if pending:   # a newer run than the one shown: not whole yet, never whole, or not readable
            said = agent_files.PENDING_SAID[pending]
            text = said if state in ("none", "old_agent") else f"{text}。{said}"
            state = pending
        info[FACT] = text
        assets.append({"name": asset, "group": GROUP, "collected": collected, "agent": aid, "appsState": state,
                       "info": info})
    # a server whose kiz agent's file cannot be read now: what was shown of it stays
    shown = {a["name"] for a in assets}
    assets += [a for a in old.get("assets") or [] if a.get("agent") in unread and a.get("name") not in shown]
    out += [f for f in old.get("findings") or [] if f.get("agent") in unread and f.get("asset") not in shown]
    inventory += [i for i in old.get("inventory") or [] if i.get("agent") in unread and i.get("asset") not in shown]
    when = dt.datetime.fromtimestamp(latest, dt.timezone.utc).astimezone(tz) if latest else dt.datetime.now(tz)
    return {"source": SOURCE, "group": GROUP, "collected": when.isoformat(timespec="seconds"),
            "findings": out, "inventory": inventory, "assets": assets}


def states(root: Path, scan_dir: Path, now: float) -> dict[str, dict | None] | None:
    """Each server's newest whole run, written for the scan, and the scan's report of it (findings' states). None
    when the spool cannot be listed. Runs of servers no longer in the spool are removed from the scan's volume."""
    hosts = agent_hosts.read(root)
    if hosts is None:
        return None
    out: dict[str, dict | None] = {}
    for aid, rec in hosts.items():
        if rec is None:
            out[aid] = None
            continue
        latest = agent_files.latest(Path(root) / aid, now)
        st = {"name": rec["name"], "at": rec["at"], "latest": latest, "scan": "none", "report": None, "run_dir": None,
              "os": "no_report", "os_report": None, "os_release": "", "kernel": ""}
        result = latest["result"]
        if result and result["done"]["agent"] not in APPS_AGENTS:
            st["scan"] = st["os"] = "old_agent"   # its files are of a form before this one (./kiz scan asks for its line again)
        elif result:
            st["run_dir"] = scan_dir / "in" / aid / result["run"]
            st["kernel"] = agent_hosts.kernel_of(result.get("host"))
            os_list = result.get("os")
            listed = bool(os_list) and os_list["status"] == "ok"
            if os_list is None:
                st["os"] = "old_agent"            # version 3: no OS list
            elif not listed:
                st["os"] = os_list["status"]
            else:
                st["os_release"] = os_list["files"].get("etc/os-release", b"").decode("utf-8", "replace")
            if not _written(scan_dir, aid, result):
                st["scan"] = "not_written"
                if listed:
                    st["os"] = "not_written"
            else:
                st["scan"], st["report"] = _read_report(scan_dir, aid, result["run"])
                if listed:
                    st["os"], st["os_report"] = _read_report(scan_dir, aid, result["run"] + ".os")
            for app in result["apps"].values():   # on disk now: their names are enough (100 servers, 64 MB each)
                app["files"] = dict.fromkeys(app["files"], b"")
            if os_list:
                os_list["files"] = dict.fromkeys(os_list["files"], b"")
        out[aid] = st
    try:
        for p in (scan_dir / "in").iterdir() if _real_dir(scan_dir / "in") else ():
            if p.name not in hosts:
                _remove(p)
    except OSError as e:
        log.warning("the kiz agents' apps: cannot clean %s: %s", scan_dir / "in", e)
    return out


def sync(root: Path | None = None, scan_dir: Path | None = None, findings_dir: Path | None = None, notify=None,
         tz: dt.tzinfo | None = None, unsent_path: Path | None = None, db=None, now: float | None = None) -> dict | None:
    """kiz-core: write each server's newest whole run for the scan, store the cards of the scanned ones and notify
    the new High and Critical ones (once per channel). The result when it changed, else None."""
    import time

    from . import findings as store
    from .findings.eol import EolDB
    from .findings.publish import publish
    root = wazuh.SPOOL if root is None else Path(root)
    scan_dir = SCAN_DIR if scan_dir is None else Path(scan_dir)
    got = states(root, scan_dir, time.time() if now is None else now)
    if got is None:
        return None
    directory = findings_dir or store.FINDINGS_DIR
    unsent_path = unsent_path or Path(os.environ.get("KIZ_STATE_DIR", "/var/lib/kiz")) / "kiz-agent-apps-unsent.json"
    today = dt.datetime.fromtimestamp(time.time() if now is None else now, tz or dt.timezone.utc).date()
    db = db or EolDB()
    result = findings(got, db, tz, store.previous(SOURCE, directory), today)
    changed = publish(result, directory, notify, unsent_path, "kiz agent", "kiz agent apps")
    # the OS packages (docs/decisions.md 78.): what a PC's scan of the server told already is not told again
    os_result = agent_os.findings(got, db, tz, store.previous(agent_os.SOURCE, directory), today)
    publish(os_result, directory, notify, unsent_path.with_name(f"{agent_os.SOURCE}-unsent.json"), "kiz agent",
            "kiz agent OS", os_cards=True)
    return result if changed else None

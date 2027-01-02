"""Vulnerability / EoL / reboot findings from scans, stored for the dashboard."""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import json
import os
import re
from pathlib import Path
from typing import NamedTuple

FINDINGS_DIR = Path(os.environ.get("KIZ_STATE_DIR", "/var/lib/kiz")) / "findings"


def _path(source: str, directory: Path) -> Path:
    return directory / (re.sub(r"[^A-Za-z0-9_.-]", "_", source) + ".json")


def previous(source: str, directory: Path = FINDINGS_DIR) -> dict | None:
    try:
        return json.loads(_path(source, directory).read_text())
    except (OSError, ValueError):
        return None


class StoredResultUnreadable(Exception):
    """The stored result of a source is there but cannot be read: not "nothing stored"."""


def _stored(source: str, directory: Path) -> dict | None:
    """The stored result; None only when there is none. Saving a merge over an unreadable one would drop every
    app and region the new scan did not read, so that stops here."""
    return _stored_at(_path(source, directory))


def _stored_at(path: Path) -> dict | None:
    """_stored, by the source's result file"""
    try:
        result = json.loads(path.read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise StoredResultUnreadable(f"{path}: {type(e).__name__}: {e}") from e
    if not isinstance(result, dict):
        raise StoredResultUnreadable(f"{path}: not a result (a JSON {type(result).__name__})")
    return result


RANK = {"warning": 1, "high": 2, "critical": 3}
# the kernel's cards of a server (build.kernel_findings): kept while its running kernel cannot be judged
KERNEL_KEYS = ("vuln|kernel", "vuln|kernel|reboot", "vuln|kernel|newer")


def alertable(f: dict) -> bool:
    """High and Critical cards are told; warnings are not."""
    return RANK.get(f.get("level"), 0) >= 2


def _is_os_card(f: dict) -> bool:
    return _os_item(f, f.get("asset"))


class _Before:
    """The cards a scan is compared with, by id (one id can cover several places): the highest level and the CVEs.
    Cards stored without a CVE list (by the kiz before 2026-12) say nothing of their CVEs, so none is told as new."""

    def __init__(self, cards):
        self.rank: dict[str, int] = {}
        self.cves: dict[str, set[str]] = {}
        # a server's kernel cards together: a CVE moves between them when the fix is installed (to the restart card)
        self.kernel_rank: dict[str, int] = {}
        self.kernel_cves: dict[str, set[str]] = {}
        for f in cards:
            rank, cves = RANK.get(f.get("level"), 0), f.get("cves")
            self._add(self.rank, self.cves, f.get("id"), rank, cves)
            if f.get("key") in KERNEL_KEYS:
                self._add(self.kernel_rank, self.kernel_cves, f.get("asset"), rank, cves)

    @staticmethod
    def _add(ranks: dict, cves_of: dict, key, rank: int, cves) -> None:
        ranks[key] = max(ranks.get(key, 0), rank)
        if isinstance(cves, list):
            cves_of[key] = cves_of.get(key, set()) | set(cves)

    def _had(self, f: dict) -> set[str] | None:
        """the CVEs the card had, with (a kernel card) those of the server's kernel cards; None when no list says"""
        lists = [self.cves.get(f.get("id"))]
        if f.get("key") in KERNEL_KEYS:
            lists.append(self.kernel_cves.get(f.get("asset")))
        lists = [x for x in lists if x is not None]
        return set().union(*lists) if lists else None

    def is_new(self, f: dict) -> bool:
        """not there before, or of a higher level than before. A kernel card whose level rose with CVEs moved from
        the server's other kernel cards (the fix installed, the restart awaited) is compared with those cards too."""
        if not alertable(f):
            return False
        rank, fid = RANK[f["level"]], f.get("id")
        if fid not in self.rank:
            return True
        if rank <= self.rank[fid]:
            return False
        own, kernel = self.cves.get(fid), self.kernel_cves.get(f.get("asset"), set())
        moved = own is not None and f.get("key") in KERNEL_KEYS and (set(f.get("cves") or []) - own) & kernel
        return not moved or rank > self.kernel_rank.get(f.get("asset"), 0)

    def new_cves(self, f: dict) -> list[str]:
        """the CVEs of a card there before that it did not have then"""
        had = self._had(f)
        if f.get("id") not in self.rank or had is None or not isinstance(f.get("cves"), list):
            return []
        return sorted(set(f["cves"]) - had)


def to_tell(old: dict | None, new: dict, os_before: list[dict] | None = None, os_after: set[int] | None = None
            ) -> tuple[list[dict], dict[str, list[str]]]:
    """What to tell of a scan: the High and Critical cards that are new, rose a level or gained CVEs, and
    {card id: the CVEs it gained} of those not new. old: the source's result before. os_before: the OS cards the user
    saw before (os_look), in place of old's: of a PC's scan and the kiz agent's look, the newer one is what is shown.
    os_after: the places in new's findings of the OS cards shown once it is stored (os_look): an older look is not told."""
    before = _Before([f for f in (old or {}).get("findings", [])
                      if isinstance(f, dict) and (os_before is None or not _is_os_card(f))] + list(os_before or []))
    alerts: list[dict] = []
    added: dict[str, list[str]] = {}
    told_new = set()
    for place, f in enumerate(new.get("findings", [])):
        if not shown_after(place, f, os_after):
            continue
        if before.is_new(f):
            alerts.append(f)
            told_new.add(f.get("id"))
        elif alertable(f) and (came := before.new_cves(f)):
            alerts.append(f)
            added[f["id"]] = sorted(set(added.get(f["id"], [])) | set(came))   # one id, several places
    # an id new or risen at one place is told so, whole, though it gained CVEs at another
    return alerts, {fid: cves for fid, cves in added.items() if fid not in told_new}


def shown_after(place: int, f: dict, os_after: set[int] | None) -> bool:
    """Whether a card of a result is shown once the result is stored: os_after (os_look) holds the places of the OS
    cards the dashboard shows; any other card is shown."""
    return os_after is None or not _is_os_card(f) or place in os_after


def new_alerts(old: dict | None, new: dict, os_before: list[dict] | None = None, os_after: set[int] | None = None) -> list[dict]:
    """the cards to_tell tells"""
    return to_tell(old, new, os_before, os_after)[0]


def alert_event(source: str, alerts: list[dict], added: dict[str, list[str]] | None = None):
    """One message of a scan: the new cards by title (and where), then the cards that gained CVEs (added: {id: CVEs}),
    each with the first three CVEs that came."""
    from ..events import Event
    added = added or {}
    worst = "critical" if any(f["level"] == "critical" for f in alerts) else "high"
    groups: dict[str, list] = {}
    # by what its line says: one id at several places, or one image at several places (an id each) that gained the
    # same CVEs, is one line; cards of one title that gained other CVEs (rack in two apps) keep a line each
    grown: dict[tuple[str, str, tuple[str, ...]], None] = {}
    for f in alerts:
        if f.get("id") in added:
            grown[(f["title"], f["asset"], tuple(sorted(added[f["id"]])))] = None
        else:
            groups.setdefault(f["title"], []).append(f["asset"])
    lines = [f"・{t}（{len(a)} か所: {', '.join(a[:3])}{' ほか' if len(a) > 3 else ''}）" for t, a in list(groups.items())[:10]]
    if len(groups) > 10:
        lines.append(f"・ほか {len(groups) - 10} 種類")
    for title, asset, came in list(grown)[:10]:
        lines.append(f"・{title}（{asset}）: {', '.join(came[:3])}{f' ほか {len(came) - 3} 件' if len(came) > 3 else ''}")
    if len(grown) > 10:
        lines.append(f"・ほか {len(grown) - 10} 件")
    from ..ports import url
    lines.append(f"原因とやることはダッシュボード（{url('dashboard')}）で確認できます。")
    parts = ([f"新しい対応 {len(groups)} 種類"] if groups else []) + ([f"CVE が増えた対応 {len(grown)} 種類"] if grown else [])
    title = "、".join(parts)
    return Event(severity=worst, category="scan", title=f"{source}: {title}", message="\n".join(lines), host=source)


# --------------------------------------------------------------------------- a scan replaces what it looked at
def _under(path: str, folders) -> bool:
    """path is one of folders or inside one ("/" holds every path; "/srv/a" does not hold "/srv/ab")."""
    return any(path == f or path.startswith(f.rstrip("/") + "/") for f in folders)


# How far scripts/scan-host.sh looks for apps under a folder: lock files at most 6 levels down (an app folder at
# most 5), never inside these folders. Keep both in step with its find command.
APP_DEPTH = 5
NOT_LOOKED_INTO = {"node_modules", "vendor", ".git", ".venv", "venv", "site-packages", "target", ".cache", "dist",
                   "build", "__pycache__"}


def in_reach(app: str, root: str) -> bool:
    """A scan of root found app, if it is there: app is root, or a folder below it within APP_DEPTH levels and
    not inside a folder the scan does not look into."""
    if app == root:
        return True
    # find prunes a starting point with such a name too: a scan of /srv/build reads nothing below it
    if not _under(app, [root]) or root.rstrip("/").rsplit("/", 1)[-1] in NOT_LOOKED_INTO:
        return False
    parts = app[len(root.rstrip("/")) + 1:].split("/")
    return len(parts) <= APP_DEPTH and not NOT_LOOKED_INTO.intersection(parts)


def _refresh_eol(item: dict, today) -> dict:
    """A kept EoL item was judged at its last scan: judge it again for today, so the half-year line still alerts."""
    from .eol import level_for
    if not item.get("end"):
        return item
    level, days = level_for(item["end"], today)
    item = {**item, "days": days}
    if "product" in item:                                  # an inventory row
        item["level"] = level or "ok"
    elif level:                                            # a finding: its end only comes closer
        item["level"] = level
    return item


def _file_of(item: dict) -> str:
    """The file an app item was read from ("/srv/a/conf/k.yml:3" -> /srv/a/conf/k.yml; "" for a lock file card)."""
    where = str(item.get("where") or "")
    if not where.startswith("/"):
        return ""
    # only the ends: "（versions）" and ":line"; a folder name may hold a ":" too
    return re.sub(r":\d+$", "", re.sub(r"（[^（）]*）$", "", where))


def _one_per_id(items: list[dict]) -> list[dict]:
    """The first item of each id (the new scan's come first): an app and its sub-project can both have held one."""
    seen: set = set()
    return [i for i in items if not (i.get("id") in seen or seen.add(i.get("id")))] if items else items


def apps_of(result: dict | None) -> list[dict]:
    return (((result or {}).get("assets") or [{}])[0].get("info") or {}).get("アプリ") or []


def _due_eol(result: dict, kept_rows: list[dict]) -> None:
    """Kept EoL rows whose end came within the year since their scan: the card that scan would make today
    (it gave none then). A card kept already, or made by this scan, stays as it is."""
    from .build import eol_card
    have = {f.get("id") for f in result["findings"]}
    for row in kept_rows:
        if row.get("level") in ("warning", "high", "critical") and "card" in row:
            card = {**eol_card(row), "checked": row.get("checked")}
            if card["id"] not in have:
                have.add(card["id"])
                result["findings"].append(card)


def merge_host(previous: dict | None, new: dict, today=None) -> dict:
    """new (one host scan) with the apps it did not look at taken from previous.

    new["scan"] says what was looked at: roots (the folders scanned), unread (folders under them nobody could
    open, or --skip), unread_secrets (folders the secret scan alone did not read), secrets (whether the apps' code was searched for secrets), unscanned_images and
    unscanned_config (Docker checks that could not run). Host items (no "app") always come from new."""
    scan = new.pop("scan", None) or {}
    roots, unread = scan.get("roots") or [], scan.get("unread") or []
    unread_secrets = scan.get("unread_secrets") or []
    no_images, no_config = set(scan.get("unscanned_images") or []), set(scan.get("unscanned_config") or [])
    kernel_unknown = bool(scan.get("kernel_unknown"))   # the running kernel's packages were not in the list
    secrets = bool(scan.get("secrets"))
    at = new.get("collected")
    for f in new["findings"]:
        if "app" in f:
            f["checked"] = at
    for i in new["inventory"]:
        if "app" in i:
            i["checked"] = at
    present = {a["dir"] for a in apps_of(new)}

    def looked(app: str) -> bool:
        return any(in_reach(app, r) for r in roots) and not _under(app, unread)

    def keep(f: dict) -> bool:
        app = f.get("app")
        if app is None:                                    # the host's: a running container's image not scanned
            return f.get("image") in no_images or (kernel_unknown and f.get("key") in KERNEL_KEYS)
        if not looked(app):
            return True
        if app not in present:                             # read, and gone
            return False
        return ((f.get("kind") == "secret" and not secrets) or f.get("image") in no_images
                or (f.get("kind") == "config" and app in no_config)
                or (bool(_file_of(f)) and _under(_file_of(f), unread))   # a folder of the app nobody read
                # a folder the app's own secret scan skipped (not one of an outer app: this app read its files)
                or (f.get("kind") == "secret" and bool(_file_of(f))
                    and any(_under(_file_of(f), [u]) and _under(u, [app]) for u in unread_secrets)))

    old = previous or {}

    def kept(item: dict) -> dict:                          # judged again for today, still saying when it was read
        item = _refresh_eol(item, today)
        return {**item, "checked": item.get("checked") or old.get("collected")}

    new["findings"] = _one_per_id(new["findings"] + [kept(f) for f in old.get("findings") or [] if keep(f)])
    rows = [kept(i) for i in old.get("inventory") or [] if i.get("app") is not None and not looked(i["app"])]
    new["inventory"] += rows
    _due_eol(new, rows)
    before = {a.get("dir"): a for a in apps_of(old)}
    apps = []
    for a in apps_of(new):
        a = {**a, "checked": at}
        if not secrets and a.get("dir") in before:
            a["secrets"] = before[a["dir"]].get("secrets")
        apps.append(a)
    apps += [{**a, "checked": a.get("checked") or old.get("collected")} for a in apps_of(old)
             if not looked(str(a.get("dir", "")))]
    if new.get("assets"):
        new["assets"][0].setdefault("info", {})["アプリ"] = sorted(apps, key=lambda a: str(a.get("dir", "")))
        _keep_packages(new["assets"][0], (old.get("assets") or [{}])[0], old.get("collected"))
        before = (old.get("assets") or [{}])[0]
        if kernel_unknown and isinstance(before, dict) and before.get("kernelAt"):   # the kept kernel cards' judgement
            new["assets"][0]["kernelAt"] = before["kernelAt"]
    return new


def _keep_packages(one: dict, before: dict, at) -> None:
    """A scan that read no OS package list keeps the last one, saying since when (not "none installed")."""
    if "packages" in one or not isinstance(before, dict) or not isinstance(before.get("packages"), list):
        return
    one["packages"] = before["packages"]
    since = before.get("packagesAt") or at
    one["packagesAt"] = since
    note = f"今回は読めませんでした。{str(since or '')[:10] or '前'} の一覧で検索します"
    cut = before.get("packagesCut")
    if isinstance(cut, str) and cut:
        one["packagesCut"] = cut
        note += "。" + packages_cut_note(cut)
    one.setdefault("info", {})["パッケージ"] = note


def packages_cut_note(last: str) -> str:
    """What a search of a package list cut at build.PACKAGES_MAX cannot find."""
    return f"パッケージが多いため、名前の順で「{last}」より後ろのものは検索できません"


def merge_aws(previous: dict | None, new: dict, today=None) -> dict:
    """new (one AWS account scan) with the regions it did not scan taken from previous. new["scan"]: regions
    (scanned), cost (whether Cost Explorer answered: if not, the stored trends stay)."""
    scan = new.pop("scan", None) or {}
    regions = set(scan.get("regions") or [])
    old = previous or {}

    def other(item: dict) -> bool:
        return item.get("region") not in regions

    checked = {r: at for r, at in (old.get("regions") or {}).items() if r not in regions}

    def kept(item: dict) -> dict:                          # judged again for today, saying when its region was read
        return {**_refresh_eol(item, today),
                "checked": item.get("checked") or checked.get(item.get("region")) or old.get("collected")}

    for f in new["findings"]:
        f["checked"] = new.get("collected")
    new["findings"] += [kept(f) for f in old.get("findings") or [] if other(f)]
    rows = [kept(i) for i in old.get("inventory") or [] if other(i)]
    new["inventory"] += rows
    _due_eol(new, rows)
    new["assets"] += [a for a in old.get("assets") or [] if other(a)]
    new["regions"] = {**checked, **{r: new.get("collected") for r in regions}}
    if not scan.get("cost"):
        new["trends"] = old.get("trends") or []
    return new


def remove_folder(result: dict, folder: str) -> tuple[dict, list[str]]:
    """./kiz remove <host> <folder>: the result without the apps under folder; and those apps' folders."""
    gone = sorted(a["dir"] for a in apps_of(result) if _under(str(a.get("dir", "")), [folder]))
    result = {**result,
              "findings": [f for f in result.get("findings") or [] if not _under(str(f.get("app", "")), [folder])
                           or "app" not in f],
              "inventory": [i for i in result.get("inventory") or [] if "app" not in i
                            or not _under(str(i["app"]), [folder])]}
    if result.get("assets"):
        info = {**(result["assets"][0].get("info") or {})}
        info["アプリ"] = [a for a in apps_of(result) if a.get("dir") not in gone]
        result["assets"] = [{**result["assets"][0], "info": info}] + result["assets"][1:]
    return result, gone


def remove_secrets(result: dict, folder: str) -> tuple[dict, list[str]]:
    """./kiz remove <host> <folder> --secrets: the result without the secret values found in the apps under folder
    (fixed by the user; a target's secrets cannot be checked again yet); the apps they were in."""
    gone = sorted({str(f["app"]) for f in result.get("findings") or []
                   if f.get("kind") == "secret" and "app" in f and _under(str(f["app"]), [folder])})
    result = {**result, "findings": [f for f in result.get("findings") or [] if not (
        f.get("kind") == "secret" and "app" in f and _under(str(f["app"]), [folder]))]}
    if result.get("assets") and gone:
        # the ledger's key icon and count of those apps (a scan that does not look again would keep them)
        info = {**(result["assets"][0].get("info") or {})}
        info["アプリ"] = [{**a, "secrets": None} if a.get("dir") in gone else a for a in apps_of(result)]
        result["assets"] = [{**result["assets"][0], "info": info}] + result["assets"][1:]
    return result, gone


def remove_region(result: dict, region: str) -> tuple[dict, list[str]]:
    """./kiz remove --aws <profile> <region>: the result without that region; [region] if it had any.
    "all": every region (the regions there were)."""
    if region == "all":
        every = sorted({str(x.get("region")) for k in ("findings", "inventory", "assets") for x in result.get(k) or []
                        if x.get("region")} | set(result.get("regions") or {}))
        return {**result, "findings": [], "inventory": [], "assets": [], "regions": {}, "trends": []}, every
    had = any(x.get("region") == region for k in ("findings", "inventory", "assets") for x in result.get(k) or [])
    had = had or region in (result.get("regions") or {})
    result = {**result, **{k: [x for x in result.get(k) or [] if x.get("region") != region]
                           for k in ("findings", "inventory", "assets")},
              "regions": {r: at for r, at in (result.get("regions") or {}).items() if r != region}}
    return result, [region] if had else []


def save(result: dict, directory: Path = FINDINGS_DIR) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = _path(result["source"], directory)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(result, ensure_ascii=False))
    os.replace(tmp, path)
    return path


@contextlib.contextmanager
def _flock(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _locked(source: str, directory: Path):
    """One read-change-save of a source at a time: two PCs scanning one host at once would each start from the
    same stored result and the later save would drop the other's apps. Every ingest runs in the one kiz-core
    container, so a lock file there is enough."""
    return _locked_file(_path(source, directory))


def _locked_file(result_file: Path):
    """_locked, by the source's result file"""
    return _flock(result_file.with_suffix(".lock"))


def os_cards_locked(directory: Path):
    """One comparison of a server's OS cards with what the dashboard shows (os_look), up to saving them, at a time: a
    PC's scan and the kiz agent's look are two sources (two _locked), and each told the card the other had not
    saved yet. Taken before a source's own lock; its name has "#", which _path never leaves in a source's"""
    return _flock(directory / "#os-cards.lock")


def store(result: dict, merge, notify=None, today=None, directory: Path | None = None) -> tuple[Path, dict, dict]:
    """Merge a new scan with the stored result (merge_host / merge_aws), say what is new and save: notify(old, merged),
    from the same stored result, readies the alert and gives what sends it once the result is saved (or None): a
    result that cannot be saved is not told (the next scan finds it new again), and stopped while sending, the cards
    it owes are stored for kiz-core's round to send again (publish.retry_scans). (path, what the send answered, the
    merged result)."""
    directory = directory or FINDINGS_DIR
    with _locked(result["source"], directory):
        old = _stored(result["source"], directory)
        _settle_scan(result["source"], directory)
        result = merge(old, result, today)
        send = notify(old, result) if notify else None
        path = save(result, directory)
        return path, send() if send else {}, result


def forget(source: str, remove, what: str, directory: Path | None = None) -> list[str] | None:
    """./kiz remove: drop a folder (remove_folder) or a region (remove_region) from a stored result. The folders
    or regions removed; None when nothing is stored for the source. Everything ("/" or "all") of a result that
    cannot be read: the file is put aside (<name>.broken-<time>), so the next scan starts over."""
    directory = directory or FINDINGS_DIR
    with _locked(source, directory):
        try:
            old = _stored(source, directory)
        except StoredResultUnreadable:
            # not for the secret values only: that would drop every other result while saying it dropped those
            if what not in ("/", "all") or remove is remove_secrets:
                raise
            put_aside(_path(source, directory))
            return ["(unreadable)"]
        if old is None:
            return None
        result, gone = remove(old, what)
        if gone:
            _settle_scan(source, directory)
            save(result, directory)
        return gone


def put_aside(path: Path) -> Path:
    """Move a file kiz cannot read to <name>.broken-<time> (kept for a look), so what comes next starts over. Where it
    went; OSError: it could not be moved."""
    import time
    aside = path.with_name(f"{path.name}.broken-{time.strftime('%Y%m%d%H%M%S')}")
    os.replace(path, aside)
    return aside


def _settle_scan(source: str, directory: Path) -> None:
    """before a scan's result file is changed: what a scan staged before saving it comes to (publish.settle)"""
    from . import publish
    publish.settle(publish.scan_unsent_path(source, directory), f"{source} scan", _path(source, directory))


AGENT_OS = "kiz-agent-os"   # agent_os.SOURCE (not imported: agent_os imports findings)
# kiz-core's own sources, the SOURCE of each module that stores one (tests/test_scan_status.py compares them): not a PC
# scan, and no target of ./kiz scan
OWN_SOURCES = {AGENT_OS, "kiz-agent-apps", "kiz-agent", "wazuh-sca", "kiz-metrics", "kiz-otel"}


def load_all(directory: Path = FINDINGS_DIR, newest: bool = True, unread: list[Path] | None = None) -> list[dict]:
    """Every stored result; of a server's two looks at its OS packages, the newer one only (newest_os), unless
    newest is False (what is stored, as it is). unread: gets the files that could not be read."""
    out = []
    for p in sorted(directory.glob("*.json")) if directory.exists() else []:
        try:
            out.append(json.loads(p.read_text()))
        except (OSError, ValueError):
            if unread is not None:
                unread.append(p)
            continue
    return newest_os(out) if newest else out


def _os_item(item: dict, name: str) -> bool:
    """One of a server's OS cards or rows: its packages' vulnerabilities, or its OS's end of life."""
    if item.get("asset") != name or item.get("app") or item.get("image"):
        return False
    return item.get("kind") == "vuln" or (item.get("kind") == "eol" and item.get("where") == f"{name}（OS）")


def _os_row(row: dict, name: str) -> bool:
    """A row of the 期限 tab of a server's OS (eol_finding's: no "kind")."""
    return row.get("asset") == name and not row.get("app") and row.get("where") == f"{name}（OS）"


def _time(text) -> dt.datetime | None:
    try:
        t = dt.datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def newest_os(sources: list[dict]) -> list[dict]:
    """Of a PC's SSH scan of a server (the source of its name) and its kiz agent's look (kiz-agent-os), the OS cards,
    rows and packages of the newer one (docs/decisions.md 78.); the PC scan's other cards (apps, images) stay."""
    agent = next((s for s in sources if isinstance(s, dict) and s.get("source") == AGENT_OS), None)
    if agent is None:
        return sources
    for a in agent.get("assets") or []:
        if not isinstance(a, dict):
            continue
        name, seen = a.get("name"), _time(a.get("osAt"))
        if seen is None:
            continue                                       # never scanned: the PC's look is all there is
        for pc in sources:
            if not isinstance(pc, dict) or pc.get("source") in OWN_SOURCES or not any(
                    isinstance(x, dict) and x.get("name") == name for x in pc.get("assets") or []):
                continue
            host = next(x for x in pc.get("assets") or [] if isinstance(x, dict) and x.get("name") == name)
            # a scan that could not read the package list kept the one before (packagesAt): no newer look at the OS
            pc_at = _time(pc.get("collected")) if "packages" in host and "packagesAt" not in host else None
            if pc_at is not None and pc_at > seen:
                drop, keep_from = agent, None
            else:
                drop, keep_from = pc, agent
            # the kernel's cards: of the look that judged the kernel last (one that could not judge it kept its earlier
            # cards and their kernelAt, or has none); looks stored without kernelAt follow the OS cards
            pc_k, agent_k = _time(host.get("kernelAt")), _time(a.get("kernelAt"))
            if pc_k is None and agent_k is None:
                kernel_from = pc if keep_from is None else agent
            else:
                kernel_from = pc if agent_k is None or (pc_k is not None and pc_k > agent_k) else agent
            for src in (pc, agent):
                if src is not kernel_from:
                    src["findings"] = [f for f in src.get("findings") or []
                                       if not (_os_item(f, name) and f.get("key") in KERNEL_KEYS)]
            drop["findings"] = [f for f in drop.get("findings") or []
                                if not _os_item(f, name) or f.get("key") in KERNEL_KEYS]
            drop["inventory"] = [i for i in drop.get("inventory") or [] if not _os_row(i, name)]
            for x in drop.get("assets") or []:
                if isinstance(x, dict) and x.get("name") == name:
                    for k in ("packages", "packagesAt", "packagesCut"):
                        x.pop(k, None)
            if keep_from is None:
                break
    return sources


def os_shown(sources: list[dict]) -> list[dict]:
    """The servers' OS cards the dashboard shows of the stored results: of a PC's scan and the kiz agent's look at a
    server, the newer one's (newest_os). The sources are not changed."""
    return _os_cards(newest_os([_for_newest_os(src) for src in sources]))


def _for_newest_os(src):
    """a copy of a result newest_os may change: it sets its lists and takes keys out of its assets, nothing deeper"""
    if not isinstance(src, dict):
        return src
    return {**src, "assets": [dict(a) if isinstance(a, dict) else a for a in src.get("assets") or []]}


def _os_cards(sources: list[dict]) -> list[dict]:
    """the OS cards of the results, as they are"""
    return [f for src in sources if isinstance(src, dict)
            for f in src.get("findings") or [] if isinstance(f, dict) and _is_os_card(f)]


class OsView(NamedTuple):
    """What the dashboard shows of the servers' OS cards, before and once a result is stored (os_look)."""
    before: list[dict]   # the OS cards the user saw before (to_tell's os_before)
    places: set[int]     # the places in the result's findings of its OS cards shown once it is stored (os_after)
    shown: list[dict]    # every OS card shown once it is stored, of any source (publish.still_there)
    complete: bool       # every stored result was read: a card not in shown is shown nowhere


def os_look(directory: Path, result: dict, before: bool = True) -> OsView:
    """The OS cards the dashboard shows before (not without before: OsView.before is empty) and once result is stored,
    from the stored results as read (_read_stored). By place, not id: a PC's scan and the kiz agent's look give the same
    card the same id, and the one shown is the newer look's. The cards it gives are the stored ones: not to change."""
    unread: list[Path] = []
    stored = _read_stored(directory, unread)
    mine = {**_for_newest_os(result), "findings": [{**f, "_place": place} if isinstance(f, dict) else f
                                                   for place, f in enumerate(result.get("findings") or [])]}
    others = [_for_newest_os(s) for s in stored if not (isinstance(s, dict) and s.get("source") == result.get("source"))]
    after = newest_os(others + [mine])   # drops from mine the OS cards of the look not shown
    return OsView(os_shown(stored) if before else [],
                  {f["_place"] for f in mine.get("findings") or [] if isinstance(f, dict) and "_place" in f},
                  [{k: v for k, v in f.items() if k != "_place"} if "_place" in f else f for f in _os_cards(after)],
                  not [p for p in unread if p != _path(str(result.get("source")), directory)])


# while kiz-core's round runs (reading_once): the stored results as last read, by file: (its stat then, what it held)
_READ: dict[str, tuple[tuple, object]] | None = None


@contextlib.contextmanager
def reading_once():
    """Within it, os_look reads a stored result again only when its file changed: one round of kiz-core compares each
    server's OS cards with every other look, and reading every result for each would cost a round about (targets)²
    reads. Kept for the round only: 100 servers' results with their packages are tens of MB."""
    global _READ
    _READ = {}
    try:
        yield
    finally:
        _READ = None


def _a_result(data):
    """data, if it is a result kiz stores (a source and a list of findings); ValueError: not one, so the look it held
    is unknown (unread), not one without cards"""
    if not (isinstance(data, dict) and isinstance(data.get("source"), str) and isinstance(data.get("findings"), list)):
        raise ValueError("not a result kiz stores")
    return data


def _read_stored(directory: Path, unread: list[Path]) -> list:
    """Every stored result, as load_all(newest=False) gives them (within reading_once: read again only when its file
    changed). unread: gets the files that could not be read."""
    out = []
    for p in sorted(directory.glob("*.json")) if directory.exists() else []:
        try:
            if _READ is None:
                out.append(_a_result(json.loads(p.read_text())))
                continue
            st = p.stat()
            key = (st.st_ino, st.st_mtime_ns, st.st_size)
            if _READ.get(str(p), (None,))[0] != key:
                _READ[str(p)] = (key, _a_result(json.loads(p.read_text())))
            out.append(_READ[str(p)][1])
        except (OSError, ValueError):
            if _READ is not None:
                _READ.pop(str(p), None)
            unread.append(p)
    return out

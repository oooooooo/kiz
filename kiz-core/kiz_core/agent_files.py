"""The kiz agent's app files, put back together from its lines as wazuh-forward keeps them (wazuh.Spool:
<agent id>/<day>.jsonl), and written where the scan reads them.

A run is used once its done line says it read the apps, it has a files line for each app it says it checked, and
every lock file those list is whole: all its parts, of the hash the agent gave, gzip that unpacks to at most
FILE_BYTES. A Docker file comes as its image references only (docs/decisions.md 74.). Not whole WAIT seconds after its
last line, the run before it stays and the server is said not checked (docs/decisions.md 11.). An app with a line that
is not what the agent sends is "bad": none of it is used. Wazuh's JSON decoder sends numbers and booleans as strings,
at every level: both are read."""
from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import json
import os
import re
import time
import shutil
import zlib
from pathlib import Path, PurePosixPath

WAIT = 2 * 3600                  # a run not whole this long after its last line is not waited for any more
FILE_BYTES = 5 * 1024 * 1024     # one file, unpacked (the kiz agent sends none bigger)
RUN_BYTES = 64 * 1024 * 1024     # one run's files, unpacked
RUN_LINES = 2000                 # the kiz agent sends at most this many file lines in a run
MAX_FILES = 2000                 # nor more files for an app
RUN_LIST_BYTES = 4 * 1024 * 1024   # one run's files and os lines (200 apps of 2,000 files in all: under 1 MB)
LOOK_SECONDS = 10                # nor any more once a look took this long: kiz-core looks at every server in one round
READ_AGAIN = 10                  # the spool is read again for at most this many runs in one look (it keeps 8 days)
DEPTH = 6                        # the kiz agent looks this many levels down an app
READ = ("ok", "find_incomplete", "out_of_time", "no_save")   # the done line's statuses of a run that read the apps
# an app's statuses (scripts/kiz-agent, kiz_app_files); those it sends without a list of files
STATUSES = {"ok", "big", "unreadable", "odd_output", "too_big", "timeout", "moved", "no_access", "failed", "over_limit"}
NO_FILES = {"odd_output", "too_big", "timeout", "moved", "no_access", "failed", "over_limit"}
LOCKS = {"Gemfile.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.mod", "go.sum", "poetry.lock",
         "Pipfile.lock", "uv.lock", "composer.lock", "Cargo.lock", ".ruby-version", ".node-version", ".nvmrc",
         ".python-version", ".tool-versions"}
LOCK_PATTERNS = ("requirements*.txt",)
DOCKER = ("dockerfile*", "*.dockerfile", "containerfile*", "docker-compose*.yml", "docker-compose*.yaml",
          "compose*.yml", "compose*.yaml")
# Docker's reference grammar, as the kiz agent checks it (scripts/kiz-agent, KIZ_REF_RE)
REF = re.compile(r"([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*(:[0-9]+)?/)?"
                 r"[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)*"
                 r"(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[0-9a-f]{64})?")
# the OS package list (docs/decisions.md 78.): its own "app", of these files only, from kiz agents of OS_SINCE on
OS = "os"
OS_NAMES = ("var/lib/dpkg/status", "etc/os-release")          # always
OS_MORE = ("etc/lsb-release", "etc/debian_version")           # when the server has them (Trivy tells the OS by them)
OS_STATUSES = {"ok", "none", "unsupported", "unreadable", "failed", "too_big", "over_limit"}
OS_SINCE = "4"
# the ledgers' words for latest()'s "pending" (a newer run than the one shown), the same for apps and OS: "unreadable"
# is kiz server's trouble with its spool, not the kiz agent's with a file
PENDING_SAID = {
    "waiting": "新しい報告の行がそろうのを待っています（最初の行から 2 時間まで）",
    "not_whole": "新しい報告の行が 2 時間たってもそろいませんでした。前の結果を出しています",
    "unreadable": "kiz server が kiz agent の報告の一部を読めませんでした。前の結果を出しています",
}
_RUN = re.compile(r"[0-9a-f]{16}")
_SHA = re.compile(r"[0-9a-f]{64}")
_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}\.jsonl")


class Bad(Exception):
    """An app's lines are not what a kiz agent sends (args[1]: the app's path, when it is known)."""


def _int(v, top: int) -> int:
    """A count the agent sent (a number, or a string of one: Wazuh's decoder), at most top; Bad otherwise."""
    if isinstance(v, int) and not isinstance(v, bool) and v >= 0:   # -1 from a target's JSON (Hypothesis, 2026-12-18)
        n = v
    elif isinstance(v, str) and re.fullmatch(r"0|[1-9][0-9]{0,15}", v):
        n = int(v)
    else:
        raise Bad("not a count")
    if n > top:
        raise Bad("too big")
    return n


def _true(v) -> bool:
    return v is True or v == "true"


def _b64(v) -> bytes:
    if not isinstance(v, str) or not v or len(v) % 4 or not _B64.fullmatch(v):
        raise Bad("not base64")
    try:
        out = base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError) as e:
        raise Bad("not base64") from e
    if base64.b64encode(out).decode() != v:   # "QR==" reads as "A" too: only as the agent writes it (the review)
        raise Bad("not base64")
    return out


def _name(n64) -> str:
    return _b64(n64).decode("utf-8", "surrogateescape")


def kind_of(name: str) -> str | None:
    """"lock" or "docker" for a path under the app (relative, at most DEPTH levels, no . or ..) of a name the kiz
    agent takes; None otherwise."""
    if not name or name.startswith("/") or "\n" in name or "\0" in name:
        return None
    parts = name.split("/")
    if len(parts) > DEPTH or any(p in ("", ".", "..") for p in parts):
        return None
    base = parts[-1]
    if base in LOCKS or any(fnmatch.fnmatchcase(base, p) for p in LOCK_PATTERNS):
        return "lock"
    if any(fnmatch.fnmatchcase(base.lower(), p) for p in DOCKER):
        return "docker"
    return None


def app_id(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def _records(agent_dir: Path, seen: dict, run: str = ""):
    """(order, receipt time, data) of each kept line (only those that hold `run`). What cannot be read of a day is
    left out and said in seen ("unreadable"); a folder that cannot be listed raises OSError."""
    days = sorted(n for n in os.listdir(agent_dir) if _DAY.fullmatch(n))
    order = 0
    for day in days:
        try:
            with open(agent_dir / day, encoding="utf-8", errors="surrogateescape") as f:
                for line in f:                                # a day may hold 160 MB: never all of it at once
                    order += 1
                    if run not in line:                       # before it is parsed: that is most of the time
                        continue
                    try:
                        rec = json.loads(line)
                    except (ValueError, RecursionError):   # RecursionError: nested too deep (the review, 2026-12-18)
                        continue
                    if isinstance(rec, dict) and isinstance(rec.get("data"), dict) and "dropped" not in rec:
                        at = rec.get("at")
                        yield order, (at if isinstance(at, (int, float)) and not isinstance(at, bool) else 0.0), rec["data"]
        except OSError:
            seen["unreadable"] = True


def _plain(d: dict, keys: tuple[str, ...]) -> dict:
    """These of a line's values, without lists and objects (they can hold a hundred times the line's size)."""
    return {k: d[k] for k in keys if isinstance(d.get(k), (str, int, float))}


def _app_of(line: dict) -> set[str]:
    """The app id a files line names, or none."""
    return {line["app"]} if isinstance(line.get("app"), str) and _RUN.fullmatch(line["app"]) else set()


def _runs(agent_dir: Path, seen: dict) -> dict[str, dict]:
    """What the spool says of each run, small: the lines themselves (8 days of them) are not kept (_lines reads one
    run's). "apps": the app ids its files lines name."""
    runs: dict[str, dict] = {}
    for order, at, d in _records(agent_dir, seen):
        run = d.get("run")
        if not isinstance(run, str) or not _RUN.fullmatch(run):
            continue
        kind = d.get("type")
        if kind == "done" and "skipped" in d:
            continue                                          # once an hour: a start that ran nothing
        # ordered and timed by its first line: a line sent again (a new alert id) makes no run newer, nor waited for
        r = runs.setdefault(run, {"done": None, "apps": set(), "os": False, "first": at, "order": order})
        if kind == "done":
            if r["done"] is None:
                r["done"] = {"at": at, "order": order,
                             "data": _plain(d, ("status", "checked", "not_checked", "agent"))}
        elif kind == "files":
            r["apps"] |= _app_of(d)
        elif kind == "os":
            r["os"] = True
    return runs


def _lines(agent_dir: Path, seen: dict, run: str) -> dict | None:
    """One run's own lines, the same line sent again taken once: {"files", "file", "os": [line], "host": the server as
    this run saw it (the kernel it ran): host.json holds only the newest run's line}. None when they are more than a
    kiz agent sends, or its done line is no longer there (a day dropped since it was seen)."""
    out = {"files": [], "file": [], "os": [], "host": None}
    had, lists, ended = set(), 0, False
    for _, _, d in _records(agent_dir, seen, run):
        kind = d.get("type")
        if d.get("run") != run or not isinstance(kind, str):
            continue
        ended = ended or kind == "done"
        if kind not in out:
            continue
        if kind == "host":
            out["host"] = out["host"] or d
            continue
        if kind == "file":
            d = _plain(d, ("app", "n64", "gz64", "sha", "part", "of"))
        text = json.dumps(d)
        once = hashlib.sha256(text.encode()).digest()
        if once in had:
            continue
        had.add(once)
        out[kind].append(d)
        lists += len(text) if kind != "file" else 0
        if lists > RUN_LIST_BYTES or len(out["file"]) > RUN_LINES:
            return None
    return out if ended else None


def _listed(apps: int, os_list: bool, checked: int, agent: str) -> bool:
    """Whether a run lists as many apps as it says it checked, and the OS when its kiz agent sends that list."""
    return apps == checked and (os_list or not re.fullmatch(r"[0-9]{1,3}", agent) or int(agent) < int(OS_SINCE))


def _heads(heads: list[dict]) -> tuple[str, str, list]:
    """(path, status, items) of an app's files lines, the same line twice taken once; Bad for any other."""
    by_part: dict[int, dict] = {}
    of = None
    for h in heads:
        n, o = _int(h.get("part"), RUN_LINES), _int(h.get("of"), RUN_LINES)
        if of is not None and o != of:
            raise Bad("parts that disagree")
        of = o
        if n in by_part and by_part[n] != h:
            raise Bad("a part twice")
        by_part[n] = h
    if not of or sorted(by_part) != list(range(1, of + 1)):
        raise Bad("parts missing")   # a files line is sent before the done line: missing at the end is lost
    path = _name(by_part[1].get("app64"))
    status = by_part[1].get("status")
    if not isinstance(status, str) or status not in STATUSES:
        raise Bad("a status the agent does not send", path)
    if any(h.get("app64") != by_part[1].get("app64") or h.get("status") != status for h in by_part.values()):
        raise Bad("parts of two apps", path)
    items = []
    for h in sorted(by_part.values(), key=lambda h: _int(h["part"], RUN_LINES)):
        if not isinstance(h.get("files"), list):
            raise Bad("no files list", path)
        items += h["files"]
    if len(items) > MAX_FILES:
        raise Bad("too many files", path)
    if status in NO_FILES and items:
        raise Bad("files where the agent sends none", path)
    return path, status, items


def _app(path: str, status: str, items: list, parts: dict, budget: int, os_list: bool = False) -> tuple[dict, int]:
    """(the app's result, the bytes of its files); Bad for a line that is not the agent's, None parts when one is
    still to come (raised as LookupError)."""
    out = {"status": status, "files": {}, "images": {}, "big": {}, "unreadable": []}
    named, size = [], 0
    for item in items:   # every name first: one that is not the agent's makes the app bad, whatever is still to come
        if not isinstance(item, dict):
            raise Bad("an item not an object")
        name = _name(item.get("n64"))
        kind = ("lock" if name in OS_NAMES + OS_MORE else None) if os_list else kind_of(name)
        if kind is None or name in (n for n, _, _ in named):
            raise Bad("a name kiz does not take")
        named.append((name, kind, item))
    names = {n for n, _, _ in named}
    if any(n.rsplit("/", k)[0] in names for n in names for k in range(1, n.count("/") + 1)):
        raise Bad("a file that would be a folder of another")
    for name, kind, item in named:
        if _true(item.get("unreadable")):
            out["unreadable"].append(name)
        elif kind == "docker":
            refs, un = item.get("images"), _int(item.get("unresolved"), 10 ** 7)
            if not isinstance(refs, list) or len(refs) > 50 or any(
                    not isinstance(r, str) or len(r) > 255 or not REF.fullmatch(r) for r in refs):
                raise Bad("not image references")
            out["images"][name] = {"refs": list(refs), "unresolved": un}
        elif _true(item.get("big")):
            out["big"][name] = _int(item.get("size"), 2 ** 53)
        else:
            sha, count = item.get("sha"), _int(item.get("of"), RUN_LINES)
            if not isinstance(sha, str) or not _SHA.fullmatch(sha) or not count:
                raise Bad("no hash")
            got = parts.get(item["n64"], {})
            if sorted(got) != list(range(1, count + 1)):
                if any(p > count for p in got):
                    raise Bad("a part past the end")
                raise LookupError(name)                       # a part still to come
            if any(g["sha"] != sha or g["of"] != count for g in got.values()):
                raise Bad("parts of another file")
            whole = "".join(got[i]["gz64"] for i in range(1, count + 1))
            if not _B64.fullmatch(whole) or hashlib.sha256(whole.encode()).hexdigest() != sha:
                raise Bad("not the hash")
            cap = min(FILE_BYTES, budget - size)               # what the run has room for: no more is unpacked
            if cap < 0:
                raise Bad("more than the run's size")
            z = zlib.decompressobj(16 + zlib.MAX_WBITS)       # gzip, one member, nothing after it
            try:
                data = z.decompress(_b64(whole), cap + 1)
            except zlib.error as e:
                raise Bad("not gzip") from e
            if len(data) > cap or z.unconsumed_tail or not z.eof or z.unused_data:
                raise Bad("not one gzip of at most 5 MB, within the run's size")
            out["files"][name] = data
            size += len(data)
    return out, size


def _os(heads: list[dict], parts: dict, budget: int) -> tuple[dict, int]:
    """(the OS list: {"status", "files": {name: bytes}}, its bytes); "bad" for lines that are not the agent's,
    LookupError while a part is still to come."""
    bad = {"status": "bad", "files": {}}
    if any(h != heads[0] for h in heads) or "" in parts:      # the same line again is taken once; two others: bad
        return bad, 0
    status, items = heads[0].get("status"), heads[0].get("files")
    if not isinstance(status, str) or status not in OS_STATUSES or not isinstance(items, list):
        return bad, 0
    if status != "ok":
        return ({"status": status, "files": {}}, 0) if not items else (bad, 0)
    try:
        names = [_name(i.get("n64")) if isinstance(i, dict) else None for i in items]
        if (not set(OS_NAMES) <= set(names) or not set(names) <= set(OS_NAMES + OS_MORE) or len(set(names)) != len(names)
                or set(parts) - {i["n64"] for i in items}
                or any(k in i for i in items for k in ("big", "unreadable", "images", "size"))):
            return bad, 0
        got, size = _app("/", "ok", items, parts, budget, os_list=True)
    except Bad:
        return bad, 0
    if sorted(got["files"]) != sorted(names):                 # every file listed, whole: no part of a list
        return bad, 0
    return {"status": "ok", "files": got["files"]}, size


def _parts(lines: list[dict]) -> dict[str, dict[str, dict[int, dict]]]:
    """{app id: {n64: {part: {gz64, sha, of}}}}; an app with one part twice, of another content, is in "bad"."""
    out: dict[str, dict[str, dict[int, dict]]] = {}
    bad: set[str] = set()
    for f in lines:
        app, n64, gz, sha = f.get("app"), f.get("n64"), f.get("gz64"), f.get("sha")
        if not isinstance(app, str) or not isinstance(n64, str) or not isinstance(gz, str) or not isinstance(sha, str):
            if isinstance(app, str):
                bad.add(app)
            continue
        try:
            p, of = _int(f.get("part"), RUN_LINES), _int(f.get("of"), RUN_LINES)
        except Bad:
            bad.add(app)
            continue
        mine = out.setdefault(app, {}).setdefault(n64, {})
        new = {"gz64": gz, "sha": sha, "of": of}
        if p in mine and mine[p] != new:
            bad.add(app)
        mine[p] = new
    for app in bad:
        out[app] = {"": {}}   # no name: Bad when read
    return out


def _put_together(run: dict) -> tuple[dict, bool]:
    """({"apps", "bad"}, whole)"""
    heads: dict[str, list[dict]] = {}
    for h in run["files"]:
        if h.get("app") == OS:
            continue                                          # not an app
        heads.setdefault(h["app"] if isinstance(h.get("app"), str) else "", []).append(h)
    parts = _parts(run["file"])
    apps, unnamed, budget, whole = {}, 0, RUN_BYTES, True
    for aid, hs in sorted(heads.items()):
        bad = {"status": "bad", "files": {}, "images": {}, "big": {}, "unreadable": []}
        try:
            path, status, items = _heads(hs)
        except Bad as e:
            if e.args[0] == "parts missing":
                whole = False
            elif len(e.args) > 1 and aid == app_id(e.args[1]):
                apps[e.args[1]] = bad
            else:
                unnamed += 1
            continue
        if aid != app_id(path):
            unnamed += 1                                      # not its path's: which app it is, is not known
            continue
        try:
            if "" in parts.get(aid, {}):
                raise Bad("a part twice")
            result, size = _app(path, status, items, parts.get(aid, {}), budget)
        except LookupError:
            whole = False
            continue
        except Bad:
            apps[path] = bad
            continue
        budget -= size
        apps[path] = result
    os_list = None
    if run["os"]:
        try:
            os_list, size = _os(run["os"], parts.get(OS, {}), budget)
        except LookupError:
            whole = False
    return {"apps": apps, "bad": unnamed, "os": os_list}, whole


def latest(agent_dir: Path, now: float) -> dict:
    """{"result": the newest whole run ({"run", "at", "done": {status, checked, not_checked, agent (its version)},
    "apps": {app path:
    {"status", "files": {name: bytes}, "images": {name: {"refs", "unresolved"}}, "big": {name: size},
    "unreadable": [name]}}, "bad": apps whose lines named no path or not theirs, "host": the run's host line or
    None}) or None, "pending": None |
    "waiting" (a newer run not whole yet) | "not_whole" (a newer run not whole after WAIT) | "unreadable" (a day of
    the spool kiz-core cannot read: what is in it is not known)}"""
    agent_dir, seen, began = Path(agent_dir), {}, time.monotonic()
    try:
        runs = _runs(agent_dir, seen)
    except FileNotFoundError:
        return {"result": None, "pending": None}               # no line of this server kept yet
    except OSError:
        return {"result": None, "pending": "unreadable"}
    pending = "unreadable" if seen else None
    read = 0
    for run, r in sorted(runs.items(), key=lambda kv: kv[1]["done"]["order"] if kv[1]["done"] else kv[1]["order"],
                         reverse=True):
        done = r["done"]["data"] if r["done"] else None
        if done is not None and done.get("status") not in READ:
            continue                                          # it read no app: the result before stays
        whole, got, checked, not_checked, agent = False, None, None, None, ""
        if done is not None:
            try:
                checked = _int(done.get("checked"), 10 ** 6)
                not_checked = _int(done.get("not_checked"), 10 ** 6)
            except Bad:
                checked = None
            agent = done.get("agent") if isinstance(done.get("agent"), str) else ""
        if checked is not None and _listed(len(r["apps"]), r["os"], checked, agent):
            if read == READ_AGAIN or read and time.monotonic() - began > LOOK_SECONDS:   # a server broken into: kiz-core has the others to serve
                return {"result": None, "pending": pending}
            read += 1
            again, full = {}, None
            try:
                full = _lines(agent_dir, again, run)
            except OSError:
                again = {"unreadable": True}
            if again != seen:                                 # the spool changed between the two reads: said, not guessed
                return {"result": None, "pending": "unreadable"}
            if full is not None:
                got, whole = _put_together(full)
                # asked again: a day may be dropped (or a line come) between the two reads
                whole = whole and _listed(len(set().union(*map(_app_of, full["files"]))),
                                          got["os"] is not None, checked, agent)
        if whole:
            return {"result": {"run": run, "at": r["done"]["at"], "first": r["first"], "host": full["host"], "done": {
                "status": done["status"], "checked": checked, "not_checked": not_checked, "agent": agent}, **got},
                "pending": pending}
        if pending is None:
            pending = "waiting" if now - r["first"] < WAIT else "not_whole"
    return {"result": None, "pending": pending}


def write(result: dict, dest: Path) -> dict[str, Path]:
    """Each app's lock files under dest/<app id>/ (their paths in the app), replacing everything there before. Written
    in a folder of its own first: a write that fails leaves the files before. dest must not be a link."""
    dest = Path(dest)
    if dest.is_symlink():
        raise OSError(f"{dest} is a link: kiz-core writes into its own folder only")
    new = dest.with_name(dest.name + ".new")
    old = dest.with_name(dest.name + ".old")
    if not dest.exists() and old.is_dir() and not old.is_symlink():
        old.rename(dest)                                      # a switch that failed half way: the files before
    for p in (new, old):
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.exists():
            shutil.rmtree(p)
    new.mkdir(parents=True)
    made = {}
    try:
        os_list = result.get("os") or {}
        for name, data in (os_list.get("files") or {}).items() if os_list.get("status") == "ok" else ():
            if name not in OS_NAMES + OS_MORE:
                continue
            f = new.joinpath(OS, *PurePosixPath(name).parts)
            f.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "wb") as out:
                out.write(data)
        for path, app in result["apps"].items():
            top = new / app_id(path)
            top.mkdir()
            for name, data in app["files"].items():
                if kind_of(name) != "lock":
                    continue
                f = top.joinpath(*PurePosixPath(name).parts)
                f.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
                with os.fdopen(fd, "wb") as out:
                    out.write(data)
            made[path] = dest / app_id(path)
    except BaseException:
        shutil.rmtree(new, ignore_errors=True)
        raise
    had = dest.exists()
    if had:
        dest.rename(old)
    try:
        new.rename(dest)
    except OSError:
        if had:
            old.rename(dest)
        shutil.rmtree(new, ignore_errors=True)
        raise
    shutil.rmtree(old, ignore_errors=True)
    return made

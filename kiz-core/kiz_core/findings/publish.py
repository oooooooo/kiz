"""Store the findings of a source kiz-core builds by itself (the OS configuration checks, the kiz agents' host lines)
and notify its new High ones once per channel. A channel that failed gets the alerts again at the next publish,
while the items are still there; the list of what each channel still owes is kept in a file (`unsent_path`), and
in memory while that file cannot be written (a full disk). A PC's scan (ingest-host, ingest-aws) keeps what its
alert owes the same way (scan_unsent_path), and kiz-core's round sends it again (retry_scans).

The list: {channel: [item, ...]} ("*<level>-<n>": one alert owed to every channel of its route, written while the
channels could not be told, at the level it was routed by; "" the same, by the kiz before 2026-12-27, all of them one
alert), and, written by a scan before its result is
saved, {"#staged": {"before": the result file's stamp then, "owed": {channel: [item, ...]}}}: those items are owed
only once the result was saved (the file's stamp changed), so a scan stopped or failing either side of saving its
result neither loses its alert nor tells a result that was never stored."""
from __future__ import annotations

import dataclasses
import json
import logging
import time
from pathlib import Path
from typing import NamedTuple

log = logging.getLogger(__name__)

# kiz-core's round sends again what the scans' alerts owe for at most this long, and leaves the rest for the next
# round (every 5 minutes): the watchdogs and the heartbeat run in the same loop
ROUND_SECONDS = 60
# a channel whose send failed after this long (it timed out, it is down) is not tried again in the round; one that
# refused one alert at once (its content) still gets the others
SLOW_FAILURE_SECONDS = 5
STAGED = "#staged"   # not a channel's name: kiz.toml's names are lowercase letters, digits and "-" (config.py)


def _every(key: str) -> bool:
    """a key of one alert owed to every channel of its route ("*<level>-<n>", or the kiz before's "")"""
    return key == "" or key.startswith("*")


def _routed_at(key: str) -> str | None:
    """the level an alert owed to every channel was routed by when it was written (None: the kiz before's "")"""
    level = key[1:].partition("-")[0]
    return level if level in ("critical", "high") else None

# the retry list that could not be written (a full disk), by its file, with the file as it was then (_stamp): newer
# than the file while kiz-core runs, unless another process (a scan's ingest) has written the file since
_LIVE: dict[str, tuple[dict[str, list[str]], tuple | None]] = {}
_RESUME: list[str] = []   # the scan's list kiz-core's round ran out of time at: the next round starts there


def _stamp(path: Path, strict: bool = False) -> tuple | None:
    """the file as it is now (None: none), to tell whether another process has written it since. strict (a result,
    for a staged part): None only when there is none; a file that cannot be looked at says nothing (Unsettled)."""
    try:
        st = Path(path).stat()
    except FileNotFoundError:
        return None
    except OSError as e:
        if strict:
            raise Unsettled(f"{path}: {e}") from e
        return None
    return st.st_ino, st.st_mtime_ns, st.st_size


class Unsettled(Exception):
    """A result must not be changed now: the list holds alerts staged before it was saved, and whether they are owed
    cannot be told (its file cannot be looked at) or written down; once the result changes, that cannot be told."""


class UnsentUnreadable(Exception):
    """The list of what each channel still owes is there but cannot be read now (a disk error, its mode): not "none",
    so it is not written over."""


def _names(owes, where: str) -> dict[str, list[str]]:
    if not isinstance(owes, dict) or not all(
            isinstance(items, list) and all(isinstance(i, str) for i in items) for items in owes.values()):
        raise ValueError(f"{where} is not lists of names by channel")
    return owes


def _checked(data) -> tuple[dict[str, list[str]], dict | None]:
    """(what each channel owes, the staged part or None) of a list as read; ValueError: not one kiz writes"""
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    if STAGED not in data:
        return _names(data, "the list"), None
    staged = data.pop(STAGED)
    before = staged.get("before") if isinstance(staged, dict) else None
    if not (isinstance(staged, dict) and set(staged) == {"before", "owed"} and (before is None or (
            isinstance(before, list) and len(before) == 3 and all(type(n) is int for n in before)))):
        raise ValueError(f"{STAGED} is not what a scan writes")
    return _names(data, "the list"), {"before": before, "owed": _names(staged["owed"], STAGED)}


def _load_unsent(path: Path, what: str) -> tuple[dict[str, list[str]], dict | None]:
    path = Path(path)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {}, None
    except OSError as e:
        raise UnsentUnreadable(f"{path}: {e}") from e
    try:
        return _checked(json.loads(raw.decode()))
    except ValueError as e:       # not UTF-8, not JSON, or not a list kiz writes: never readable again
        # put aside, as findings.forget does a result, so what is owed from now on is kept
        from . import put_aside
        try:
            aside = put_aside(path)
        except OSError as moved:
            raise UnsentUnreadable(f"{path}: {e}; it could not be put aside: {moved}") from moved
        log.warning("%s alerts that failed to send are not sent again: %s could not be read (%s), so it was put "
                    "aside as %s", what, path, e, aside)
        return {}, None


def _save_unsent(path: Path, unsent: dict[str, list[str]], staged: dict | None = None) -> None:
    path = Path(path)
    if not unsent and not staged:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({**unsent, **({STAGED: staged} if staged else {})}))
    tmp.replace(path)


def _join(*lists: dict[str, list[str]]) -> dict[str, list[str]]:
    """the lists of what each channel owes, as one"""
    out: dict[str, list[str]] = {}
    for owes in lists:
        for ch, items in owes.items():
            out[ch] = list(dict.fromkeys(out.get(ch, []) + items))
    return {ch: items for ch, items in out.items() if items}


def channels(notify, event) -> list[str | None]:
    """The channels an alert goes to, each sent to on its own (router.Notifier.targets): a channel that got it is
    written as such before the next is tried. [None]: notify cannot say, so one send goes to every channel of the
    route."""
    targets = getattr(notify, "targets", None)
    return list(targets(event)) if targets else [None]


def _notify(notify, event, what: str, only=None) -> dict:
    """{channel: "ok" | error}; a notify that raised failed everywhere ("" = every channel of the route)."""
    try:
        res = notify(event, only) if only is not None else notify(event)
    except Exception as e:   # noqa: BLE001 — the findings are stored even when a channel fails
        log.warning("could not send the %s alert: %s", what, type(e).__name__)
        return {ch: "error" for ch in (only or [""])}
    return res if isinstance(res, dict) else {}


# an item of the retry list: a card's id, or a card's id and the CVEs it gained ("<id> CVE-1,CVE-2"); a list of
# the kiz before 2026-12 has ids only, which stand for the whole card
def _item(fid: str, cves: list[str] | None) -> str:
    return f"{fid} {','.join(cves)}" if cves else fid


def _parse(item: str) -> tuple[str, list[str] | None]:
    fid, _, cves = item.partition(" ")
    return fid, (cves.split(",") if cves else None)


def publish(result: dict, directory: Path, notify, unsent_path: Path, label: str, what: str,
            os_cards: bool = False) -> bool:
    """Store result when it changed, and notify its new High items and the CVEs its cards gained (label: the alert's
    name of the source, as findings.alert_event takes it; what: the source in English, for the log). os_cards: the
    result holds servers' OS cards, compared with what the dashboard shows of them from any source (findings.os_look).
    True when it changed."""
    import contextlib

    from . import os_cards_locked
    with os_cards_locked(directory) if os_cards else contextlib.nullcontext():
        return _publish(result, directory, notify, unsent_path, label, what, os_cards)


def _publish(result: dict, directory: Path, notify, unsent_path: Path, label: str, what: str, os_cards: bool) -> bool:
    from . import _path, os_look, previous, save, to_tell
    old = previous(result["source"], directory)
    changed = old is None or old.get("findings") != result["findings"] or old.get("assets") != result["assets"]
    result_file = _path(result["source"], directory)
    owes = settle(unsent_path, what, result_file)
    view = os_look(directory, result) if os_cards and (changed or owes) else None
    alerts, added = to_tell(old, result, view and view.before, view and view.places) if changed else ([], {})
    # staged before the result is saved: owed once it is (stopped after saving, the next look finds nothing new, and
    # this is what sends the alert); one that could not be saved is not, and the next look tells it again
    ready = stage(unsent_path, owes, alerts, added, notify, label, what, result_file) if notify else None
    if changed:
        save(result, directory)
    if ready is not None:
        send(unsent_path, ready, alerts, added, still_there(result, view), notify, label, what,
             sure=view.complete if view else True)
    return changed


def owed(unsent_path: Path, what: str, result_file: Path | None = None) -> dict[str, list[str]]:
    """What each channel still owes ({channel: items}; "" = every channel of the route): the list kiz-core could not
    write is newer than the file, which may still owe what a channel got since. What a scan staged is owed once its
    result (result_file) was saved: the file is not as it was before. UnsentUnreadable: the list cannot be read now."""
    live = str(unsent_path)
    if live in _LIVE:
        kept, stamp = _LIVE[live]
        if stamp == _stamp(unsent_path):
            return kept
        # written since by another process, from the file as it was: what it has goes again (told once more, maybe)
        del _LIVE[live]
    return _resolved(unsent_path, what, result_file)[0]


def _resolved(unsent_path: Path, what: str, result_file: Path | None) -> tuple[dict[str, list[str]], bool]:
    """(what each channel owes, whether the file has a staged part): staged items are owed once their result was
    saved (result_file is not as it was before)"""
    owes, staged = _load_unsent(unsent_path, what)
    if staged is None:
        return owes, False
    stamp = _stamp(result_file, strict=True) if result_file is not None else None
    if result_file is not None and staged["before"] == (list(stamp) if stamp else None):
        log.info("%s alerts readied before saving are not sent: the result was not saved, the next look tells it",
                 what)
        return owes, True
    return _join(owes, staged["owed"]), True


def settle(unsent_path: Path, what: str, result_file: Path) -> dict[str, list[str]] | None:
    """Before result_file is changed (saved, ./kiz remove): write what a staged part of the list comes to, while
    the file's stamp still tells whether its result was saved. What each channel owes; None: the list cannot be read
    now (left as it is: a staged part in it, if any, may be told once more). Unsettled: a staged part cannot be
    judged or written; the result must not change."""
    if str(unsent_path) in _LIVE:
        return owed_if_readable(unsent_path, what, result_file)
    try:
        owes, had = _resolved(unsent_path, what, result_file)
    except UnsentUnreadable as e:
        _say_unreadable(what, unsent_path, e)
        return None
    if had:
        try:
            _save_unsent(unsent_path, owes)
        except OSError as e:
            raise Unsettled(f"{unsent_path}: {e}") from e
    return owes


def owed_if_readable(unsent_path: Path, what: str, result_file: Path | None = None) -> dict[str, list[str]] | None:
    """owed, or None while the list cannot be read (UnsentUnreadable): it is kept as it is, not written over; new
    alerts still go out, but what a channel misses of them now is not kept."""
    try:
        return owed(unsent_path, what, result_file)
    except UnsentUnreadable as e:
        _say_unreadable(what, unsent_path, e)
        return None


def _say_unreadable(what: str, unsent_path: Path, e: Exception) -> None:
    log.warning("%s alerts are sent, but %s cannot be read now (%s): what a channel missed before is sent again "
                "once it can, and what a channel misses now is not", what, unsent_path, e)


class Ready(NamedTuple):
    """What send starts from (stage)."""
    unsent: dict[str, list[str]] | None   # what each channel owed before; None: the list cannot be read
    written: list[str]                     # the keys the new alerts were written as owed under (none: not written)
    to: list[str | None]                   # the channels the new alerts go to (channels)


def stage(unsent_path: Path, unsent: dict[str, list[str]] | None, alerts: list[dict], added: dict[str, list[str]],
          notify, label: str, what: str, result_file: Path) -> Ready:
    """Write the new alerts as owed to each channel they go to (channels; "" for every channel of the route, when
    notify is None or cannot say) before they go out: stopped before, the next look sees nothing new, and this list
    is what sends them. Each channel that got them is dropped as it does (send). result_file: the result about to be
    saved, whose stamp the staged items keep (owed). Nothing is written over a list that cannot be read (unsent
    None)."""
    from . import alert_event
    to = channels(notify, alert_event(label, alerts, added)) if alerts else []
    if not alerts or unsent is None:
        return Ready(unsent, [], to)
    # one key for this alert when its channels cannot be told: routed later as this alert, at its level now (a card
    # fixed since must not move the rest to other channels), not with others' cards
    level = alert_event(label, alerts, added).severity
    keys = [ch or f"*{level}-{time.time_ns():x}" for ch in to]
    new = {ch: [_item(f["id"], added.get(f["id"])) for f in alerts] for ch in keys}
    stamp = _stamp(result_file, strict=True)   # Unsettled: it could not be told later whether it was saved
    try:
        _save_unsent(unsent_path, unsent, {"before": list(stamp) if stamp else None, "owed": new})
        return Ready(unsent, keys, to)
    except OSError as e:
        log.warning("new %s alerts are sent now, but not again if kiz-core stops before: %s: %s",
                    what, unsent_path, e)
        return Ready(unsent, [], to)


def still_there(result: dict, view=None) -> dict[str, dict]:
    """The cards a channel that missed them gets again: the High and Critical ones of result shown once it is stored
    (not hidden by a newer look of the OS: view, findings.os_look), by id. With view: also the OS cards another
    source's newer look shows (the same card, by id, hidden here); a card fixed by the newer look is in none."""
    from . import alertable, shown_after
    still: dict[str, dict] = {}
    for place, f in enumerate(result["findings"]):
        if alertable(f) and shown_after(place, f, view.places if view else None):
            # one id, several places: the CVEs of every place, so a retry names what any of them has
            cves = set(still.get(f["id"], {}).get("cves") or []) | set(f.get("cves") or [])
            still[f["id"]] = {**f, "cves": sorted(cves)} if cves else f
    for f in view.shown if view else []:
        if alertable(f):
            still.setdefault(f["id"], f)
    return still


def send(unsent_path: Path, ready: Ready, alerts: list[dict], added: dict[str, list[str]], still: dict[str, dict],
         notify, label: str, what: str, failed: set[str] | None = None, sure: bool = True) -> dict:
    """Send the new alerts (label: the alert's name of the source, as findings.alert_event takes it; what: the source
    in English, for the log), then what each channel still owes of the cards still there (still_there), one channel
    at a time, writing what is left after each: stopped on the way, a channel that got it does not get it again.
    ready: stage's. failed: the channels that failed this round, not tried again in it (kept owed). sure: False when
    a stored result could not be read (findings.OsView.complete), so a card not in still may still be shown: what is
    owed of it is kept. What the new alerts' send answered ({channel: "ok" | error})."""
    from . import alert_event
    keep, unsent = ready.unsent is not None, ready.unsent or {}
    # built apart from the list being sent: a channel a retry fails on may still have its own entry to come,
    # and that entry's success must not drop what the channel still owes
    owed_now: dict[str, list[str]] = {}
    new = [_item(f["id"], added.get(f["id"])) for f in alerts]
    left = _join(unsent, {ch: new for ch in ready.written})   # what the file says, of what is not tried yet

    def owe(name: str, items: list[str]) -> None:
        owed_now[name] = list(dict.fromkeys(owed_now.get(name, []) + items))

    def tried(key: str, items: list[str]) -> None:
        """key's items were sent (or are not due): the file keeps what failed and what is not tried yet"""
        left[key] = [i for i in left.get(key, []) if i not in items]
        if keep:
            try:
                _save_unsent(unsent_path, _join(owed_now, left))
            except OSError:
                pass            # said once all is sent, by the last write

    def to(ch: str | None, event, sent: list[dict], came: dict[str, list[str]]) -> dict:
        items = [_item(f["id"], came.get(f["id"])) for f in sent]
        if failed is not None and ch in failed:
            owe(ch, items)
            return {}
        began = time.monotonic()
        res = _notify(notify, event, what, None if ch is None else [ch])
        slow = time.monotonic() - began >= SLOW_FAILURE_SECONDS
        for name, r in res.items():
            if r != "ok":                            # a channel no longer configured is not in res
                owe(name, items)
                if failed is not None and slow:
                    failed.add(name)
        return res

    # the new alerts first. They are routed by severity: only the channels they were sent to (got them, or now
    # owe them) have this scan's word on its cards; another channel's earlier failures go again whole
    fresh = {f["id"] for f in alerts}
    answered: dict = {}
    if alerts:
        event = alert_event(label, alerts, added)
        for ch, key in zip(ready.to, ready.written or [ch or "" for ch in ready.to]):
            answered.update(to(ch, event, alerts, added))
            tried(key, new)
    targeted = set(answered)
    # then the earlier failures, one send to each channel. An alert owed to every channel ("*<n>", ""; written
    # before a send that did not finish, or by a scan that could not read kiz.toml) goes as that alert went: routed
    # by all its cards (its highest level), to each channel of that route with what the channel owes itself; not
    # while kiz.toml cannot be read (keep_unknown): the kiz.toml kiz-core started with may route it elsewhere
    jobs: dict[str, list[str]] = {}
    alerts_owed = [key for key in unsent if _every(key)]
    if getattr(notify, "keep_unknown", False):
        for key in alerts_owed:
            owe(key, unsent[key])
        alerts_owed = []
    for key in alerts_owed:
        if not sure:                       # a card not in still may still be shown
            owe(key, [i for i in unsent[key] if _parse(i)[0] not in still])
        # routed by all its cards still there: what this scan's alert told is left out below, for the channels it
        # went to only
        due, came = _due(unsent[key], still, set(), {})
        event = alert_event(label, due, came) if due else None
        if event is not None and _routed_at(key):
            event = dataclasses.replace(event, severity=_routed_at(key))
        each = channels(notify, event) if event is not None else []
        if each == [None]:                 # notify cannot say: one send to every channel of the route
            jobs[key] = unsent[key]
            continue
        for ch in each:
            jobs[ch] = jobs.get(ch, []) + unsent[key]
        left = _join(left, {ch: unsent[key] for ch in each})
        tried(key, unsent[key])
    for ch, items in unsent.items():
        if not _every(ch):
            jobs[ch] = jobs.get(ch, []) + items
    # what the file says from here on: owed_now (tried and failed) with left (not tried yet)
    for ch, items in jobs.items():
        told = (fresh, added) if _every(ch) or ch in targeted else (set(), {})
        due, came = _due(items, still, *told)
        if due:
            to(None if _every(ch) else ch, alert_event(label, due, came), due, came)
        if not sure:
            owe(ch, [i for i in items if _parse(i)[0] not in still])
        tried(ch, items)
    if not keep:
        if owed_now:
            log.warning("%s cannot be read: %s alerts the channels %s missed now are not sent again",
                        unsent_path, what, ", ".join(sorted(owed_now)))
        return answered
    live = str(unsent_path)
    try:
        _save_unsent(unsent_path, owed_now)
        _LIVE.pop(live, None)
    except OSError as e:
        # kept here until it can be written: the next looks send only what each channel still owes. The
        # file keeps what was written before sending, so a restart meanwhile sends it to every channel again
        _LIVE[live] = (owed_now, _stamp(unsent_path))
        if not owed_now:
            log.warning("could not update %s (%s): a restart may send %s alerts in it again",
                        unsent_path, e, what)
        else:
            log.warning("could not write %s (%s): the channels that missed %s alerts get them "
                        "again while this process runs (kiz-core; an ingest stops now); after that, %s",
                        unsent_path, e, what, "the new ones are lost" if alerts and not ready.written
                        else "they go to every channel they were owed by again")
    return answered


def _due(items: list[str], still: dict[str, dict], fresh: set[str], added: dict[str, list[str]]
         ) -> tuple[list[dict], dict[str, list[str]]]:
    """What a channel still owes of its retry list, for the cards still there: (cards, {id: CVEs that came}). A card
    owed whole goes again whole unless this scan's alert to the channel tells it new; CVEs owed go again but for those
    that alert names (fresh, added: the cards and CVEs of this scan's alert to the channel; none when it went
    elsewhere)."""
    whole: dict[str, None] = {}
    cves: dict[str, set[str]] = {}
    for fid, came in map(_parse, dict.fromkeys(items)):
        if came is None:
            whole[fid] = None
        else:
            cves.setdefault(fid, set()).update(came)
    due, out = [], {}
    told_cves: set[str] = set()
    sent_whole: set[str] = set()   # cards going whole: a CVE moved to one is in it, not a line of its own
    for fid in dict.fromkeys([*whole, *cves]):
        if fid not in still:
            continue
        told_new_now = fid in fresh and fid not in added   # its line says the card is new: what it has
        if fid in whole:
            if not told_new_now:
                due.append(still[fid])
                sent_whole.add(fid)
            continue
        if told_new_now:
            continue
        # not the CVEs fixed since (no card has them), nor those this scan's alert names; a kernel CVE may have moved
        # to the server's other kernel card (the fix installed, the restart awaited: findings.to_tell)
        for holder in _holders(fid, still):
            if holder["id"] in sent_whole:
                continue
            left = sorted(cves[fid] & set(holder.get("cves") or []) - set(added.get(holder["id"], [])) - told_cves)
            if left:
                if holder["id"] not in out:
                    due.append(holder)
                out[holder["id"]] = sorted(set(out.get(holder["id"], [])) | set(left))
                told_cves.update(left)
        told_cves.clear()
    return due, out


def _holders(fid: str, still: dict[str, dict]) -> list[dict]:
    """the card fid, then (a kernel card) the same server's other kernel cards still there"""
    from . import KERNEL_KEYS
    card = still[fid]
    if card.get("key") not in KERNEL_KEYS:
        return [card]
    return [card] + [f for f in still.values() if f is not card and f.get("key") in KERNEL_KEYS
                     and f.get("asset") == card.get("asset")]


def scan_unsent_dir(directory: Path) -> Path:
    """Where what the PC scans' alerts still owe is kept, by source: beside the findings folder (directory), not in
    it (findings.load_all reads every file there as a result)."""
    return directory.parent / "scan-unsent"


def scan_unsent_path(source: str, directory: Path) -> Path:
    """What a PC scan's alerts still owe: named as the source's result is (findings._path)."""
    from . import _path
    return scan_unsent_dir(directory) / _path(source, directory).name


def retry_scans(directory: Path, notifier, seconds: float = ROUND_SECONDS) -> None:
    """kiz-core's round: send again what the PC scans' alerts still owe, to the channels that missed them, for the
    cards still shown: the scan's own, or the same card of a newer look at the server's OS (the kiz agent's). A result
    or a list that cannot be read keeps what it owes for the next round; one no longer stored (./kiz remove) owes
    nothing. notifier(): the channels as kiz.toml has them now, asked once a list is read: a channel a scan owed
    just before is in the kiz.toml it read. A channel that fails is not tried again in the round, and no source is
    started after `seconds`: one channel that is down must not hold the round (and the watchdogs after it) for one
    wait per scanned target."""
    folder = scan_unsent_dir(directory)
    files = sorted(p.name for p in folder.glob("*.json")) if folder.is_dir() else []
    # from where the last round ran out of time: a slow first target must not keep the others waiting every round
    first = next((i for i, name in enumerate(files) if _RESUME and name >= _RESUME[0]), 0)
    files = files[first:] + files[:first]
    _RESUME[:] = files[1:2]   # the next round starts one further: one target's slow failure keeps no other waiting
    from . import reading_once
    with reading_once():
        _retry_each(directory, folder, files, notifier, seconds)


def _retry_each(directory: Path, folder: Path, files: list[str], notifier, seconds: float) -> None:
    start, failed = time.monotonic(), set()
    for done, name in enumerate(files):
        if (took := time.monotonic() - start) >= seconds:
            _RESUME[:] = [name]
            log.warning("the alerts %d scanned targets still owe are sent at the next round: this one took %d "
                        "seconds", len(files) - done, took)
            return
        try:
            _retry_scan(directory, folder / name, directory / name, notifier, failed)
        except Exception as e:   # noqa: BLE001 — one source's broken result must not stop the others'
            log.warning("the alerts %s still owes are sent at a later round: %s: %s",
                        directory / name, type(e).__name__, e)


def _retry_scan(directory: Path, path: Path, result_file: Path, notifier, failed: set[str]) -> None:
    from . import _locked_file, _stored_at, os_cards_locked, os_look
    # the order an ingest of a server takes them in: its OS cards are compared, then its result is changed
    with os_cards_locked(directory), _locked_file(result_file):
        result = _stored_at(result_file)
        if result is not None and not (isinstance(result.get("source"), str) and isinstance(result.get("findings"), list)
                                       and all(isinstance(f, dict) for f in result["findings"])):
            raise ValueError("not a result kiz stores (its source and findings)")
        label = result["source"] if result is not None else result_file.stem
        what = f"{label} scan"
        unsent = owed(path, what, result_file)       # UnsentUnreadable: kept, for a later round
        if not unsent and str(path) not in _LIVE:   # one kept in memory goes on: its file may be stale
            return
        view = os_look(directory, result, before=False) if result is not None else None
        still = still_there(result, view) if result is not None else {}
        send(path, Ready(unsent, [], []), [], {}, still, notifier(), label, what, failed,
             view.complete if view else True)

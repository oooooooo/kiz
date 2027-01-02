"""Forward Wazuh alerts to Zabbix (the `wazuh-forward` service).

Wazuh writes one JSON object per alert to /var/ossec/logs/alerts/alerts.json. This reads
the new complete lines (remembering its position across restarts and following the daily
rotation), keeps alerts at or above a level, and sends each as two trapper values to the
Zabbix host "KIZ Wazuh alerts" with the Zabbix sender protocol (standard library only).
Zabbix triggers (zabbix/wazuhmon.py) turn them into problems the dashboard shows.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import logging
import os
import re
import signal
import socket
import struct
import sys
import time
import zlib
from pathlib import Path

log = logging.getLogger(__name__)

HOST = "KIZ Wazuh alerts"                    # Zabbix host (technical name)
ALERTS = Path(os.environ.get("KIZ_WAZUH_ALERTS", "/wazuh-logs/alerts/alerts.json"))
STATE = Path(os.environ.get("KIZ_WAZUH_STATE", "/var/lib/kiz/wazuh-forward.json"))
MIN_LEVEL = int(os.environ.get("KIZ_WAZUH_MIN_LEVEL", "7"))
INTERVAL = 10.0                              # seconds between reads
# Rule groups that are not signs of intrusion: SCA = configuration checks (CIS benchmarks), a failed
# check comes as a level-7 alert per item on every agent's first scan.
NOT_INTRUSION = {"sca", "kiz_agent"}   # kiz_agent: the kiz agent's lines, kept in the spool (Spool)
# The agent's df check (rule 531) is dropped only for kiz server's own agent (named by
# scripts/install-host-agent.sh): there the Linux template watches every disk and leaves out the read-only
# ones that are always 100% (WSL2). A target may have only the Wazuh agent, so its alert is kept.
SELF_AGENT = "kiz-server"
SELF_WATCHED_ELSEWHERE = {"low_diskspace"}
ALERT_KEYS = ("wazuh.alert.level", "wazuh.alert")
# Passwords guessed over SSH go to items of their own: a server open to the internet sends them all day, and their open
# problem would stand in for every other alert of the level (no message, out of the card's lines).
GUESS_KEYS = ("wazuh.guess.level", "wazuh.guess")
QUEUED_KEYS = {*ALERT_KEYS, *GUESS_KEYS}   # kept and sent again when Zabbix refuses them
GUESS_LEVELS = (10, 11)                    # lowest, highest: the High ones: a guessing rule raised to 12 stays Critical
SSH_RULES = {"5703", "5705", "5712", "5719", "5720", "5763"}   # only sshd's lines fire these
# sudo or su failing again and again fires these too: someone already on the server, which is no noise
LOGIN_RULES = {"2502", "5551", "40111"}
SSH_PROGRAMS = {"sshd", "sshd-session"}    # the second since OpenSSH 9.8
CROWDSEC_RULE = "100520"                   # compose/wazuh-manager/kiz_rules.xml
CROWDSEC_SSH = {"crowdsecurity/ssh-bf", "crowdsecurity/ssh-bf_user-enum",
                "crowdsecurity/ssh-slow-bf", "crowdsecurity/ssh-slow-bf_user-enum"}
# Seconds before each try again of alert values Zabbix refused (it refuses new items' values for about a minute after
# `./kiz update`). Five tries end 15 minutes after the first: a value goes with its alert's own time, and later than
# the triggers' 30 minutes (zabbix/wazuhmon.py WINDOW) it would only be history, never a problem.
RETRY_AFTER = (60, 120, 240, 480)
KEEP_VALUES = 5000                 # alert values waiting for Zabbix, at most (the oldest go first)
# The heartbeat stays stopped this long after alerts were not sent: nodata(kiz.forward.alive,30m) is checked on a
# timer, so a gap of just 30 minutes may never show the problem
LOST_SHOWN = 1800 + 300


def _field(alert: dict, part: str, key: str) -> str | None:
    """alert[part][key] when it is a string or a number, written as text; None for any other shape."""
    v = alert.get(part)
    v = v.get(key) if isinstance(v, dict) else None
    return str(v) if isinstance(v, (str, int, float)) and not isinstance(v, bool) and v != "" else None


def _guesses_ssh(alert: dict, level: int) -> bool:
    """Wazuh or CrowdSec says that logins over SSH fail again and again."""
    if not GUESS_LEVELS[0] <= level <= GUESS_LEVELS[1]:
        return False
    rule = _field(alert, "rule", "id")
    return (rule in SSH_RULES
            or (rule in LOGIN_RULES and _field(alert, "predecoder", "program_name") in SSH_PROGRAMS)
            or (rule == CROWDSEC_RULE and _field(alert, "data", "scenario") in CROWDSEC_SSH))


def parse(line: str) -> dict | None:
    """One alerts.json line -> {level, text, clock, guess (passwords guessed over SSH)}; None for anything that is not an intrusion alert."""
    try:
        a = json.loads(line)
        rule = a["rule"]
        raw = rule["level"]
        if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
            return None
        level = int(raw)   # inf: OverflowError, nan: ValueError (the review, 2026-12-18)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):   # RecursionError: deeply nested JSON
        return None
    if not isinstance(a, dict) or not isinstance(rule, dict):
        return None
    # a field of another shape than Wazuh writes loses only itself: the alert is still told (./dev fuzz, 2026-12-18)
    raw_groups = rule.get("groups")
    groups = {g for g in raw_groups if isinstance(g, str)} if isinstance(raw_groups, list) else set()
    agent = _field(a, "agent", "name") or "?"
    if NOT_INTRUSION & groups or (agent == SELF_AGENT and SELF_WATCHED_ELSEWHERE & groups):
        return None
    src = _field(a, "data", "srcip")
    changed = _field(a, "syscheck", "path")   # file monitoring: which file (never its content)
    rid, desc = rule.get("id", "?"), rule.get("description", "")
    text = (f"L{level} {agent} rule {rid if isinstance(rid, (str, int)) else '?'}: "
            f"{desc if isinstance(desc, str) else ''}" + (f" {changed}" if changed else "")
            + (f" (from {src})" if src else ""))
    try:
        clock = int(dt.datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp())
    except (KeyError, ValueError, TypeError):
        clock = int(time.time())
    return {"level": level, "text": text[:1000], "clock": clock, "guess": _guesses_ssh(a, level)}


def items_for(lines: list[str], min_level: int = MIN_LEVEL) -> list[dict]:
    """Alerts at or above min_level -> trapper values (level first, so triggers see both together)."""
    out = []
    for line in lines:
        a = parse(line)
        if a and a["level"] >= min_level:
            level_key, text_key = GUESS_KEYS if a["guess"] else ALERT_KEYS
            out.append({"host": HOST, "key": level_key, "value": str(a["level"]), "clock": a["clock"]})
            out.append({"host": HOST, "key": text_key, "value": a["text"], "clock": a["clock"]})
    return out


_MONTHS = {m: i + 1 for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                             "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"))}
_DAY_FILE = re.compile(r"ossec-alerts-(\d{2})(?:-(\d+))?\.json(\.gz)?")


def _day_key(rel: str) -> tuple[dt.date, int] | None:
    """'2026/Nov/ossec-alerts-14.json[.gz]' (or -2: a second file of the day) -> (date, n); None otherwise."""
    parts = rel.split("/")
    m = _DAY_FILE.fullmatch(parts[-1]) if len(parts) == 3 else None
    if not (m and parts[0].isdigit() and parts[1] in _MONTHS):
        return None
    try:
        return dt.date(int(parts[0]), _MONTHS[parts[1]], int(m.group(1))), int(m.group(2) or 0)
    except ValueError:
        return None


class Tail:
    """New complete lines of a file; the position (inode, offset, and the day's file that holds that inode) is
    kept in a small JSON file."""

    def __init__(self, path: Path, state: Path):
        self.path, self.state = Path(path), Path(state)
        try:
            s = json.loads(self.state.read_text())
            self.inode, self.offset = int(s["inode"]), int(s["offset"])
            self.day = str(s.get("day") or "")
            # older states have no day: it was saved on the day of the file's own time (the day names are
            # the manager's local dates, as here)
            self.saved_on = None if self.day else dt.date.fromtimestamp(self.state.stat().st_mtime)
        except (OSError, ValueError, KeyError):
            # first start: begin at the end, do not replay the history
            st = self._stat()
            self.inode, self.offset = (st.st_ino, st.st_size) if st else (0, 0)
            self.day, self.saved_on = self._day_of(self.inode), None
            try:
                self._save()
            except OSError as e:   # a full disk: forward anyway (the next saves are tried, and said: Heartbeat)
                log.warning("the read position could not be saved: %s", e.strerror or e)

    def _stat(self):
        try:
            return self.path.stat()
        except OSError:
            return None

    def _save(self) -> None:
        tmp = self.state.with_suffix(".tmp")
        tmp.write_text(json.dumps({"inode": self.inode, "offset": self.offset, "day": self.day}))
        tmp.replace(self.state)

    def save(self) -> None:
        """Keep the position read so far (read(save=False) leaves that to the caller)."""
        self._save()

    def _days(self) -> list[tuple[tuple[dt.date, int], str, Path]]:
        """The day files, oldest first: (key, '2026/Nov/ossec-alerts-14.json', the file as it is now: the
        plain one, or the .gz once Wazuh compressed it)."""
        found: dict[str, Path] = {}
        for p in self.path.parent.glob("*/*/ossec-alerts-*.json*"):
            rel = p.relative_to(self.path.parent).as_posix()
            name = rel.removesuffix(".gz")
            if _day_key(rel) and (name not in found or not rel.endswith(".gz")):   # both: the plain one
                found[name] = p
        return sorted(((_day_key(n), n, p) for n, p in found.items()), key=lambda d: d[0])

    def _day_of(self, inode: int) -> str:
        """The day's file holding this inode (Wazuh's alerts.json is a hard link to
        alerts/<year>/<Mon>/ossec-alerts-<day>.json; at midnight the link moves on, and the old day is
        compressed later); "" when none does."""
        for _, name, p in reversed(self._days()):
            try:
                if p.suffix == ".json" and p.stat().st_ino == inode:
                    return name
            except OSError:
                continue
        return ""

    def _catch_up(self, new_inode: int) -> list[str]:
        """After a rotation: the rest of the day read before, from the position read, then every day after it
        up to the one alerts.json is now (more than one when the forwarder was stopped over two midnights).
        Each day that cannot be read is named in the log."""
        days = self._days()
        old = self._day_of(self.inode) or self.day or \
            next((n for k, n, _ in days if self.saved_on and k[0] == self.saved_on), "")
        if not old:
            log.warning("alerts written before the rotation were not read: the day's file was compressed "
                        "before it was read")
            return []
        old_key, new = _day_key(old), self._day_of(new_inode)
        new_key = _day_key(new) if new else None
        lines: list[str] = []
        if old not in {n for _, n, _ in days}:
            log.warning("alerts written before the rotation were not read: %s is gone", old)
        for key, name, p in days:
            if key < old_key:
                continue
            if new_key is not None and key >= new_key:
                break
            try:
                lines += self._lines(p, self.offset if name == old else 0)[0]
            except (OSError, EOFError, zlib.error) as e:
                log.warning("alerts of %s were not read: %s", name, e)
        # a day with no file at all (Wazuh writes one every day): said, so a gap is not taken for a quiet day
        if new_key is not None:
            have = {k[0] for k, _, _ in days}
            d = old_key[0] + dt.timedelta(days=1)
            while d < new_key[0]:
                if d not in have:
                    log.warning("alerts of %s were not read: no file for that day",
                                f"{d.year}/{list(_MONTHS)[d.month - 1]}/ossec-alerts-{d.day:02d}.json")
                d += dt.timedelta(days=1)
        return lines

    @staticmethod
    def _lines(path: Path, offset: int, size: int | None = None) -> tuple[list[str], int]:
        """Complete lines of path (a .gz is read inside the archive) from offset up to size (None: to its end);
        the offset after the last complete line."""
        with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as f:
            return Tail._read(f, offset, size)

    @staticmethod
    def _read(f, offset: int, size: int | None) -> tuple[list[str], int]:
        f.seek(offset)
        data = f.read() if size is None else f.read(size - offset)
        end = data.rfind(b"\n")
        if end < 0:
            return [], offset                                      # a line is still being written
        return [x.decode("utf-8", "replace") for x in data[:end].split(b"\n") if x.strip()], offset + end + 1

    def read(self, save: bool = True) -> list[str]:
        # opened once, then its size and inode from that handle: looked up by name and opened after, a
        # midnight in between read the new day's bytes as a position in the old day's file
        try:
            f = self.path.open("rb")
        except OSError:
            return []
        with f:
            return self._read_open(f, save)

    def _read_open(self, f, save: bool) -> list[str]:
        st = os.fstat(f.fileno())
        lines: list[str] = []
        before = (self.inode, self.offset)
        if st.st_ino != self.inode:                                # rotated: finish the days before first
            lines = self._catch_up(st.st_ino) if self.inode else []
            self.inode, self.offset, self.day, self.saved_on = st.st_ino, 0, self._day_of(st.st_ino), None
        elif st.st_size < self.offset:                             # truncated
            self.offset = 0
        if st.st_size > self.offset:
            new, self.offset = self._read(f, self.offset, st.st_size)
            lines += new
        if save and (self.inode, self.offset) != before:
            self._save()
        return lines


ANSWER_MAX = 1 << 20   # Zabbix answers in about 100 bytes: more is not Zabbix, and is not read into memory


def send(server: str, port: int, data: list[dict], timeout: float) -> dict:
    """Zabbix sender protocol: 'ZBXD\\x01' + 8-byte little-endian length + JSON. An answer cut short, slower than
    timeout in all, or that cannot be read counts every value as refused ("unread" says why): Zabbix may have taken
    them, so they go again, but only as often as refused ones (something else on the port would otherwise get them
    every round for ever)."""
    body = json.dumps({"request": "sender data", "data": data}).encode()
    deadline = time.monotonic() + timeout

    def recv(n: int) -> bytes:   # the whole answer has the deadline, not each piece of it
        s.settimeout(max(deadline - time.monotonic(), 0.001))
        return s.recv(n)
    with socket.create_connection((server, port), timeout=timeout) as s:
        s.sendall(b"ZBXD\x01" + struct.pack("<Q", len(body)) + body)
        head = b""
        while len(head) < 13:
            chunk = recv(13 - len(head))
            if not chunk:
                raise OSError("Zabbix closed the connection")
            head += chunk
        if head[:5] != b"ZBXD\x01":   # 0x03 (compressed) and 0x05 (large) lay out the lengths otherwise
            return {"processed": 0, "failed": len(data), "unread": f"its header has flags {head[4]:#x}"
                    if head[:4] == b"ZBXD" else "it does not start as Zabbix's answers do"}
        size = struct.unpack("<Q", head[5:13])[0]
        if size > ANSWER_MAX:
            return {"processed": 0, "failed": len(data), "unread": f"it said its answer is {size} bytes"}
        reply = b""
        try:
            while len(reply) < size:
                chunk = recv(min(size - len(reply), 65536))
                if not chunk:
                    return {"processed": 0, "failed": len(data), "unread": "it closed the connection in the middle"}
                reply += chunk
        except TimeoutError:
            return {"processed": 0, "failed": len(data), "unread": f"its answer took more than {timeout:g} s"}
    try:
        answer = json.loads(reply or b"{}")
        nums = dict(p.strip().split(": ", 1) for p in answer.get("info", "").split(";") if ": " in p)
        processed, failed = int(nums.get("processed", 0)), int(nums.get("failed", 0))
    except (ValueError, AttributeError, RecursionError) as e:   # RecursionError: JSON nested deeper than Python goes
        return {"processed": 0, "failed": len(data), "unread": str(e)[:200]}
    if answer.get("response") != "success" or processed + failed < len(data):
        # what Zabbix did not say it took counts as refused: it goes again, never dropped unsaid
        failed = len(data) - processed
    return {"processed": processed, "failed": failed}


def sca_state(alerts_dir: Path, state_path: Path):
    """The OS configuration checks kiz shows (sca.py). Wazuh wrote every check at an agent's first scan and
    then only changes, so the first start reads every archived day; a restart reads the days since the last
    line read (they may have been rotated into the archive while the forwarder was stopped); a state file
    that cannot be read is rebuilt the same way as a first start. Reading a line twice changes nothing."""
    from . import sca
    try:
        st = sca.State.load(state_path)
        since = st.data.get("read_until") or 0.0
        if since and st.data.get("retry_from"):              # a day the last start could not read
            since = min(since, st.data["retry_from"])
    except sca.StateError as e:
        log.warning("OS configuration checks: %s; reading every archived day again", e)
        st, since = sca.State(), 0.0
    st.backfill(alerts_dir, since=since)
    try:
        st.save(state_path)
    except OSError as e:   # a full disk must not stop the forwarding: read_batch tries again and says so
        log.warning("OS configuration checks: the state could not be saved: %s", e.strerror or e)
    log.info("OS configuration checks: %s servers", len(st.data["agents"]))
    return st


SPOOL = Path(os.environ.get("KIZ_AGENT_SPOOL", "/var/lib/kiz-agent-spool"))
SPOOL_GROUP = "kiz_agent"          # compose/wazuh-manager/kiz_rules.xml: lines from the kiz agent's command wodle
SPOOL_DAY_LINES = 5000             # per agent and day of kiz server, the done lines not counted (decisions 19.)
SPOOL_DAY_DONE = 48                # the done lines' own limit (19.: "a separate limit"): one an hour at most, twice
SPOOL_LINE_BYTES = 32 * 1024       # one line (decisions 11.)
SPOOL_WAIT_SECONDS = 3600         # lines that cannot be written wait this long at most (the read position waits too)
SPOOL_WAIT_BYTES = 64 * 1024 * 1024   # and this much memory at most, all servers together
SPOOL_DAYS = 8                     # a full send every 7 days at most (decisions 11.), and one day more
_AGENT_ID = re.compile(r"[0-9]{3,8}")
_AGENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,127}")
_SPOOL_DAY = re.compile(r"(\d{4}-\d{2}-\d{2})\.")


class Spool:
    """The kiz agent's lines, per agent and day: <root>/<agent id>/<YYYY-MM-DD>.jsonl, one record per line
    {"alert", "at", "name", "data"}. The agent is the one Wazuh authenticated (the alert's agent), never what the
    line says. The day is kiz server's (UTC). A line read again (the read position could not be saved, then a
    restart) is dropped by its alert id, today's and yesterday's.

    Files are opened under the root's descriptor without following links: the folders hold names only kiz makes."""

    def __init__(self, root: Path = SPOOL, now=time.time):
        self.root, self.now = root, now
        self.counts: dict[tuple[str, str], list[int]] = {}   # (agent, day) -> [other lines, done lines]
        self.ids: dict[tuple[str, str], set[str]] = {}       # (agent, day) -> the alert ids kept
        # agent -> what could not be written yet: {"name", "why", "retry", "days": {day: [record lines]}, "last"}.
        # Written once its folder works (tried every minute, with or without new lines); bounded by the day's limits.
        # While anything waits, the read position is not saved (read_batch): a restart reads those lines again.
        self.waiting: dict[str, dict] = {}
        self.lost: list[dict] = []
        self.day: str | None = None  # kiz server's day the "OK" values were last sent for (a new day clears kiz's problems)   # notices of lines given up, handed out once (send_pending keeps them until sent)
        # (agent, day, reason) said to Zabbix while this runs. Not on disk: Zabbix may not have taken it before a
        # restart (the values wait in memory), so a restart says it again rather than never
        self.said: set[tuple[str, str, str]] = set()

    @property
    def error(self) -> str | None:
        """Why some kiz agent lines are not kept now (Heartbeat withholds kiz.forward.alive and says it)."""
        if not self.waiting:
            return None
        waiting = sorted(self.waiting.values(), key=lambda w: w["name"])
        more = f"; and {len(waiting) - 5} more servers" if len(waiting) > 5 else ""   # a short reason (Heartbeat)
        return "kiz server could not keep the kiz agent's lines of " + "; ".join(
            f'{w["name"]} ({w["why"]})' for w in waiting[:5]) + more

    def _dir(self, agent_id: str, create: bool) -> int | None:
        try:
            root = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        except OSError as e:
            log.warning("kiz agent spool: cannot open %s (%s): the kiz agent's lines are not kept", self.root, e)
            return None
        try:
            if create:
                try:
                    os.mkdir(agent_id, 0o750, dir_fd=root)
                except FileExistsError:
                    pass
            return os.open(agent_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        except OSError as e:
            log.warning("kiz agent spool: cannot use the folder of agent %s (%s): its lines are not kept", agent_id, e)
            return None
        finally:
            os.close(root)

    @staticmethod
    def _is_done(rec: dict) -> bool:
        return "dropped" not in rec and isinstance(rec.get("data"), dict) and rec["data"].get("type") == "done"

    @classmethod
    def _count(cls, d: int, name: str) -> tuple[list[int], set[str]]:
        """[other lines, done lines] and the alert ids in a day's file, by the same rule as feed()."""
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=d)
        except FileNotFoundError:
            return [0, 0], set()
        n, ids = [0, 0], set()
        with os.fdopen(fd, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                    ids.add(str(rec["alert"]))
                except (ValueError, KeyError, TypeError, RecursionError):
                    rec = {}
                n[1 if isinstance(rec, dict) and cls._is_done(rec) else 0] += 1
        return n, ids

    def _load(self, agent_id: str, day: str) -> bool:
        """Today's counts and ids, and yesterday's ids (a reread across midnight). False: the folder cannot be used."""
        if (agent_id, day) in self.counts:
            return True
        d = self._dir(agent_id, create=True)
        if d is None:
            return False
        try:
            yday = (dt.date.fromisoformat(day) - dt.timedelta(days=1)).isoformat()
            for k, f in (((agent_id, yday), f"{yday}.jsonl"), ((agent_id, day), f"{day}.jsonl")):
                if k[1] == yday and k in self.ids:
                    continue   # read when it was today: up to 160 MB, not again at midnight
                try:
                    n, ids = self._count(d, f)
                except OSError as e:
                    log.warning("kiz agent spool: cannot read agent %s's %s (%s)", agent_id, f, e)
                    n, ids = [0, 0], set()
                self.ids.setdefault(k, set()).update(ids)
                if k[1] == day:
                    self.counts[k] = n
        finally:
            os.close(d)
        return True

    def _write(self, agent_id: str, w: dict) -> None:
        """Write what waits for agent_id (w: "days" {day: [record lines]}, "last"); what was written leaves w, so a
        failure halfway keeps only the rest. Raises OSError."""
        d = self._dir(agent_id, create=True)
        if d is None:
            raise OSError("its folder could not be opened")
        try:
            for day in sorted(w["days"]):
                fd = os.open(f"{day}.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640, dir_fd=d)
                try:
                    size = os.fstat(fd).st_size
                    data = "".join(w["days"][day]).encode()
                    try:
                        while data:
                            data = data[os.write(fd, data):]
                    except OSError:
                        os.ftruncate(fd, size)   # a full disk stops write() halfway: no half line for the next to glue to
                        raise
                finally:
                    os.close(fd)
                del w["days"][day]
            if w.get("last") is not None:   # ./kiz scan reads this, not the days (scan_status.kiz_agent_reports)
                if w["last"]["status"] is None:
                    w["last"]["status"] = self._last_status(d)
                self._replace(d, "last.json", w["last"])
                w["last"] = None
            if w.get("host") is not None:   # kiz-core reads this every 5 minutes, not the days (agent_hosts)
                self._replace(d, "host.json", w["host"])
                w["host"] = None
        finally:
            os.close(d)

    @staticmethod
    def _replace(d: int, name: str, record: dict) -> None:
        """Write name in the agent's folder d as a whole: a new file, moved over the old one (a link is replaced,
        never written through). Raises OSError."""
        tmp = f"{name}.{os.getpid()}"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640, dir_fd=d)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(record, f)
            os.replace(tmp, name, src_dir_fd=d, dst_dir_fd=d)
        except OSError:
            try:
                os.unlink(tmp, dir_fd=d)
            except OSError:
                pass
            raise

    def feed(self, lines: list[str]) -> list[dict]:
        """Keep the kiz agent's lines; returns the Zabbix values for an agent over a limit (once a day each while this
        runs; each value carries its "_said" key for unsay). Never raises for the spool: a full disk must not stop
        the forwarding of every Wazuh alert. Lines not kept are said by `error`."""
        now = self.now()
        day = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y-%m-%d")
        yday = (dt.date.fromisoformat(day) - dt.timedelta(days=1)).isoformat()
        cleared = []
        if self.day != day:
            # the day's limits start again: kiz's problems clear (zabbix/wazuhmon.py: the last value is "OK"). Zabbix
            # computes a period again only on a new value, so this value is what clears them; a start sends it too
            self.day = day
            cleared = [{"host": HOST, "key": k, "value": "OK", "clock": int(now), "_keep": True}
                       for k in ("kiz.agent.limit", "kiz.agent.lost")]
        said: list[tuple[tuple[str, str, str], str, str]] = []
        # lines that came while an agent's folder could not be opened: fed again once it is time to try
        again = []
        for w in self.waiting.values():
            if w.get("unloaded") and w["retry"] <= now:
                w["n"] -= len(w["unloaded"])   # counted again as they come back through
                again += w.pop("unloaded")
        # each line with the time kiz server received it: a line that waited keeps its own time (and day)
        for line, at in again + [(x, now) for x in lines]:
            day = dt.datetime.fromtimestamp(at, dt.timezone.utc).strftime("%Y-%m-%d")
            yday = (dt.date.fromisoformat(day) - dt.timedelta(days=1)).isoformat()
            try:
                a = json.loads(line)
                if SPOOL_GROUP not in (a["rule"].get("groups") or []):
                    continue
                agent_id, name = str(a["agent"]["id"]), str(a["agent"]["name"])
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                continue
            if not (_AGENT_ID.fullmatch(agent_id) and _AGENT_NAME.fullmatch(name)):
                log.warning("kiz agent spool: an agent kiz cannot name a folder after: its line is not kept")
                continue
            w = self.waiting.get(agent_id)
            if (w is not None and "unloaded" in w and w["retry"] > now) or not self._load(agent_id, day):
                # counts unknown: the line waits uncounted (the day's limits apply once the folder opens), tried again
                # a minute later, not for every line
                w = self._wait(agent_id, name, now)
                if "unloaded" not in w or w["retry"] <= now:
                    w["why"], w["retry"] = "its folder could not be opened", now + 60
                w.setdefault("unloaded", []).append((line, at))
                w["n"] += 1
                continue
            key = (agent_id, day)
            alert_id = str(a.get("id", ""))
            if alert_id and (alert_id in self.ids[key] or alert_id in self.ids.get((agent_id, yday), ())):
                # read again after a restart: kept already. A host line's own file may not have been written (a full
                # disk, then the restart): it is written now, unless a newer line is there
                data = a.get("data") if isinstance(a.get("data"), dict) else {}
                if data.get("type") == "host" and self._host_made(agent_id) < self._made(a):
                    self._wait(agent_id, name, now)["host"] = {"at": at, "name": name, "made": self._made(a), "data": data}
                continue
            data = a.get("data") if isinstance(a.get("data"), dict) else {}
            rec = {"alert": alert_id, "at": at, "name": name}
            if len(json.dumps(data, separators=(",", ":")).encode()) > SPOOL_LINE_BYTES:
                rec["dropped"] = "too long"
                said.append(((agent_id, day, "long"), name, f"a line over {SPOOL_LINE_BYTES // 1024} KB (kept as dropped)"))
            else:
                rec["data"] = data
            done = self._is_done(rec)
            i, limit = (1, SPOOL_DAY_DONE) if done else (0, SPOOL_DAY_LINES)
            if self.counts[key][i] >= limit:
                what = "done lines" if done else "lines"
                said.append(((agent_id, day, what), name, f"more than {limit} {what} today (the rest of today's are not kept)"))
                continue
            self.counts[key][i] += 1
            if alert_id:
                self.ids[key].add(alert_id)
            w = self._wait(agent_id, name, now)
            r = json.dumps(rec, separators=(",", ":")) + "\n"
            w["days"].setdefault(day, []).append(r)
            w["n"] += 1
            if done:   # which kiz agent: one from before the secret scan (the stub) is told to run its line again
                agent = data.get("agent")
                ok = isinstance(agent, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,16}", agent)
                # and whether it could look (no Betterleaks...); a skipped run says nothing of it: None keeps the last
                status = data.get("status") if "skipped" not in data else None
                if status is not None and not (isinstance(status, str) and re.fullmatch(r"[a-z_]{1,24}", status)):
                    status = ""
                skip = data.get("skip")   # which list of files to skip it uses (16 hex of its sha256)
                skip = skip if isinstance(skip, str) and re.fullmatch(r"[0-9a-f]{16}", skip) else ""
                if status is None and w.get("last") is not None:   # a run read with this one, not yet on disk
                    status = w["last"]["status"]
                w["last"] = {"at": at, "name": name, "agent": agent if ok else "", "status": status, "skip": skip}
            elif "dropped" not in rec and data.get("type") == "host":   # the server's own line: the newest is shown
                w["host"] = {"at": at, "name": name, "made": self._made(a), "data": data}
        self._flush(now)
        self._give_up(now, day, said)
        items = []
        for k, name, reason in said:
            if k not in self.said:
                self.said.add(k)
                items.append({"host": HOST, "key": "kiz.agent.limit", "clock": int(now), "_said": k,
                              "value": f"KIZ: the kiz agent of {name}: {reason}"[:1000]})
        items = cleared + items + self.lost
        self.lost = []
        return items

    @staticmethod
    def _made(alert: dict) -> float:
        """When Wazuh made the alert (its timestamp), as a time; 0 when it cannot be read. Not when wazuh-forward read
        it: a line read again after a restart is read later, not made later."""
        try:
            return dt.datetime.strptime(str(alert.get("timestamp")), "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
        except ValueError:
            return 0.0

    def _host_made(self, agent_id: str) -> float:
        """When Wazuh made the line in the agent's host.json; 0 when there is none to read."""
        d = self._dir(agent_id, create=False)
        if d is None:
            return 0.0
        try:
            fd = os.open("host.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=d)
            with os.fdopen(fd, encoding="utf-8", errors="replace") as f:
                return float(json.loads(f.read(SPOOL_LINE_BYTES * 2)).get("made", 0))
        except (OSError, ValueError, AttributeError, TypeError, RecursionError):
            return 0.0
        finally:
            os.close(d)

    @staticmethod
    def _last_status(d: int) -> str:
        """The status in the agent folder's last.json (opened through the folder, not through a link): "" when
        there is none to read."""
        try:
            fd = os.open("last.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=d)
            with os.fdopen(fd, encoding="utf-8", errors="replace") as f:
                status = json.loads(f.read(4096)).get("status", "")
        except (OSError, ValueError, AttributeError, RecursionError):
            return ""
        return status if isinstance(status, str) else ""

    def _wait(self, agent_id: str, name: str, now: float) -> dict:
        return self.waiting.setdefault(agent_id, {"name": name, "why": "", "retry": now, "since": now, "days": {},
                                                  "last": None, "host": None, "n": 0})

    def _give_up(self, now: float, day: str, said: list) -> None:
        """Lines that waited too long, or too much of them: not kept, said at once (Critical, kiz.agent.lost), and the
        read position may move on (memory and the reread after a restart stay bounded)."""
        if not self.waiting:
            return
        size = sum(len(r) for w in self.waiting.values()
                   for r in [*(x for x, _ in w.get("unloaded", [])), *(x for v in w["days"].values() for x in v)])
        # each server after its own hour; every server only when the memory limit is passed
        expired = sorted(a for a, w in self.waiting.items() if size > SPOOL_WAIT_BYTES or now - w["since"] >= SPOOL_WAIT_SECONDS)
        for agent_id in expired:
            w = self.waiting.pop(agent_id)
            if w["n"] or w.get("last") is not None or w.get("host") is not None:
                log.warning("kiz agent spool: gave up %s lines of agent %s (%s)", w["n"], agent_id, w["why"])
                for d, recs in w["days"].items():   # not kept: they no longer count toward the day's limits
                    key = (agent_id, d)
                    for r in recs:
                        rec = json.loads(r)
                        self.ids.get(key, set()).discard(rec["alert"])
                        if key in self.counts:
                            self.counts[key][1 if self._is_done(rec) else 0] -= 1
                self.lost.append({"host": HOST, "key": "kiz.agent.lost", "clock": int(now), "_keep": True,
                                  "value": f"KIZ: the kiz agent of {w['name']}: kiz server could not keep {w['n']} of its "
                                           f"lines ({w['why']}); they are not kept"[:1000]})

    def _flush(self, now: float) -> None:
        """Write what waits, for each agent whose time to try has come; a failure is tried again a minute later."""
        for agent_id, w in list(self.waiting.items()):
            if w["retry"] > now or w.get("unloaded"):
                continue
            try:
                self._write(agent_id, w)
                del self.waiting[agent_id]
            except OSError as e:
                n = sum(len(v) for v in w["days"].values())
                log.warning("kiz agent spool: could not keep %s lines of agent %s (%s)", n, agent_id, e)
                w["why"], w["retry"] = e.strerror or str(e), now + 60

    def unsay(self, keys) -> None:
        """These values did not reach Zabbix: say them again at the agent's next line over the limit."""
        self.said.difference_update(keys)

    def prune(self) -> None:
        """Remove the days older than SPOOL_DAYS (a link is removed as a link, never followed)."""
        cutoff = (dt.datetime.fromtimestamp(self.now(), dt.timezone.utc).date()
                  - dt.timedelta(days=SPOOL_DAYS)).isoformat()
        try:
            agents = [n for n in os.listdir(self.root) if _AGENT_ID.fullmatch(n)]
        except OSError as e:
            log.warning("kiz agent spool: cannot list %s (%s)", self.root, e)
            return
        for agent_id in agents:
            try:
                root = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    d = os.open(agent_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
                finally:
                    os.close(root)
            except OSError:
                continue   # a link or not a folder: not kiz's
            try:
                for n in os.listdir(d):
                    m = _SPOOL_DAY.match(n)
                    if m and m[1] < cutoff:
                        os.unlink(n, dir_fd=d)
            except OSError as e:
                log.warning("kiz agent spool: could not remove agent %s's old days (%s)", agent_id, e)
            finally:
                os.close(d)
        self.counts = {k: v for k, v in self.counts.items() if k[1] >= cutoff}
        yday = (dt.datetime.fromtimestamp(self.now(), dt.timezone.utc).date() - dt.timedelta(days=1)).isoformat()
        self.ids = {k: v for k, v in self.ids.items() if k[1] >= yday}
        self.said = {k for k in self.said if k[1] >= cutoff}


class Heartbeat:
    """kiz.forward.alive at most once a minute while every save works (the read position, the OS configuration
    checks, the kiz agents' lines) and no alert Zabbix refused waits: a forwarder that stopped, hangs, cannot save or
    cannot send shows as one problem in Zabbix (zabbix/wazuhmon.py). The reason goes as kiz.forward.error: the same
    one once an hour, a changed one once a minute, and again after the heartbeat came back (the dashboard shows a
    reason only when it is newer than the last heartbeat)."""

    def __init__(self, now=time.time):
        self.now, self.alive_at, self.error_at, self.error = now, -1e9, -1e9, None

    def items(self, error: str | None) -> list[dict]:
        t = self.now()
        if error:
            if t - self.error_at < (3600 if error == self.error else 60):
                return []
            self.error_at, self.error = t, error
            return [{"host": HOST, "key": "kiz.forward.error", "value": error[:1000], "clock": int(t)}]
        if t - self.alive_at < 60:
            return []
        self.alive_at, self.error = t, None
        return [{"host": HOST, "key": "kiz.forward.alive", "value": "1", "clock": int(t)}]


def read_batch(tail: Tail, checks, state_path: Path, spool: Spool | None = None,
               now=None) -> tuple[list[str], list[dict], str | None]:
    """New lines, the Zabbix values the spool adds, and why something could not be saved (None: all saved).

    The OS configuration checks and the kiz agent's lines are saved before the read position moves on, so a crash in
    between reads the lines again instead of losing them. A save that fails (a full disk) never stops the forwarding:
    the position stays in memory; a restart reads again from the last saved one (the spool drops what it has)."""
    errors = []
    lines = tail.read(save=False)
    extra = spool.feed(lines) if spool else []   # every round: what waits is written once it can be
    if spool and spool.error:
        errors.append(spool.error)
    changed = checks.feed(lines)
    if lines:
        # how far the log was read, also when no configuration check came (they come only on a change):
        # a restart then rereads only the days since, not months of archives
        checks.data["read_until"] = max(checks.data.get("read_until") or 0.0, (now or time.time)())
    saved = not (spool and spool.error)   # lines the spool could not keep: read again after a restart
    if changed or lines or getattr(checks, "kiz_unsaved", False):
        try:
            checks.save(state_path)
            checks.kiz_unsaved = False
        except OSError as e:
            checks.kiz_unsaved, saved = True, False   # tried again next round, even without new lines
            errors.append(f"the OS configuration checks: {e.strerror or e}")
    try:
        if saved:   # else the saved position stays: a restart reads these lines again
            tail.save()
    except OSError as e:
        errors.append(f"the read position of Wazuh's alerts: {e.strerror or e}")
    return lines, extra, ("kiz server could not save " + "; ".join(errors)) if errors else None


def _alert_count(alerts: list[dict]) -> tuple[int, int, int]:
    """(how many alerts, the first one's clock, the last one's) of alert values."""
    clocks = [it["clock"] for it in alerts if it["key"] in (ALERT_KEYS[1], GUESS_KEYS[1])]
    return len(clocks), min(clocks, default=0), max(clocks, default=0)


def _alert_span(n: int, first: int, last: int) -> str:
    """'3 Wazuh alerts of 2027-01-14 23:50 to 2027-01-15 00:10 UTC': how many, and when, to look them up in Wazuh."""
    a, b = (dt.datetime.fromtimestamp(c, dt.timezone.utc).strftime("%Y-%m-%d %H:%M") for c in (first, last))
    # in UTC: the dashboard says them in kiz server's time zone (i18n.reason)
    return f"{n} Wazuh alert{'' if n == 1 else 's'} of {a if a == b else f'{a} to {b}'} UTC"


def describe(alerts: list[dict]) -> str:
    return _alert_span(*_alert_count(alerts))


# what kiz says of alerts it will not send, per way they were lost
NOT_SENT = {
    # Zabbix says how many values of a request it refused, not which: some of them may have reached it
    "given up": "Zabbix refused up to {span} {tries} times; they were not sent (Wazuh's own screen still has them)",
    "dropped": "{span} were not sent: more than {keep} values waited for Zabbix (Wazuh's own screen still has them)",
}


def _is_notice(it: dict) -> bool:
    return "_said" in it or bool(it.get("_keep"))


def _batches(items: list[dict]) -> list[list[dict]]:
    return [items[i:i + 250] for i in range(0, len(items), 250)]


def send_pending(pending: list[dict], spool, send=None, now=time.time, lost: list | None = None,
                 done: set | None = None) -> list[dict]:
    """Send the values; what is left for the next round. lost gets the alerts that will not be sent (_lost); done
    gets the id() of each value Zabbix took, as each request is answered (a stop in between names only the rest).

    Zabbix says only how many values of a request failed, so each kind goes in requests of its own: kiz's notices
    (a server over the kiz agent's limit is said again, Spool.unsay; a notice of lost lines, _keep, goes again every
    round), the heartbeat (not sent again: a new one comes), and the alerts. A request of alerts Zabbix refused part
    of goes again whole after RETRY_AFTER (the accepted ones twice: the triggers take the max), until its fifth try;
    alerts that came since go in requests of their own, with tries of their own. Notices have no cap: Spool makes
    them per server and day."""
    if not pending:
        return []
    t = now()
    notices = [it for it in pending if _is_notice(it)]
    alerts = [it for it in pending if not _is_notice(it) and it["key"] in QUEUED_KEYS]
    beats = [it for it in pending if not _is_notice(it) and it["key"] not in QUEUED_KEYS]
    due = [it for it in alerts if it.get("_next", 0) <= t]
    kept = [it for it in alerts if it.get("_next", 0) > t]
    batches = [("notice", b) for b in _batches(notices)] + [("beat", b) for b in _batches(beats)]
    for tries in sorted({it.get("_tries", 0) for it in due}):
        batches += [("alert", b) for b in _batches([it for it in due if it.get("_tries", 0) == tries])]
    given_up: list[dict] = []
    for n, (kind, batch) in enumerate(batches):
        try:
            res = send([{k: v for k, v in it.items() if not k.startswith("_")} for it in batch])
        except OSError as e:
            # a new heartbeat comes; the reason does not (Heartbeat says one again only when it changes)
            left = [it for k, b in batches[n:] for it in b if k != "beat" or it["key"] == "kiz.forward.error"]
            log.warning("Zabbix not reachable (%s); %s values kept for retry", e, len(left))
            kept += left
            break
        if not res["failed"]:
            if done is not None:
                done.update(id(it) for it in batch)
            continue
        if kind == "alert":
            tries = batch[0].get("_tries", 0) + 1
            if tries > len(RETRY_AFTER):
                given_up += batch
                continue
            log.warning("%s %s of %s Wazuh alert values (try %s); they go again in %s s",
                        _refused(res), res["failed"], len(batch), tries, RETRY_AFTER[tries - 1])
            # an answer that could not be read is not said to be a refusal (waiting_reason)
            kept += [{**it, "_tries": tries, "_next": t + RETRY_AFTER[tries - 1], "_unread": bool(res.get("unread"))}
                     for it in batch]
        else:
            log.warning("%s %s values (is bootstrap applied? `./kiz update`)", _refused(res), res["failed"])
            spool.unsay([it["_said"] for it in batch if "_said" in it])
            # which value failed is not said: a notice of lost lines goes again (the only trace of them)
            kept += [it for it in batch if it.get("_keep")]
    if given_up:
        _lost(lost, t, "given up", given_up)
    # the card shows the last reason only: older ones kept while Zabbix is away would pile up
    reasons = [it for it in kept if it["key"] == "kiz.forward.error"]
    kept = [it for it in kept if it["key"] != "kiz.forward.error"] + reasons[-1:]
    waiting = sorted((it for it in kept if it["key"] in QUEUED_KEYS), key=lambda it: it["clock"])   # pairs stay together
    if len(waiting) > KEEP_VALUES:
        dropped = waiting[:len(waiting) - KEEP_VALUES]
        _lost(lost, t, "dropped", dropped)
        kept = [it for it in kept if it["key"] not in QUEUED_KEYS] + waiting[len(dropped):]
    return kept


def _not_sent(how: str, span: str) -> str:
    return NOT_SENT[how].format(span=span, tries=len(RETRY_AFTER) + 1, keep=KEEP_VALUES)


def _refused(res: dict) -> str:
    return f"Zabbix's answer could not be read ({res['unread']}); counted as refused:" if res.get("unread") \
        else "Zabbix refused"


def _lost(lost: list | None, t: float, how: str, alerts: list[dict]) -> None:
    count = _alert_count(alerts)
    log.warning("%s", _not_sent(how, _alert_span(*count)))
    if lost is not None:
        lost.append((t, how, *count))


def waiting_reason(pending: list[dict], lost: list, now: float) -> str | None:
    """Why the heartbeat stops: alerts Zabbix refused wait to go again, or some were not sent in the last LOST_SHOWN
    seconds (so the problem "not all forwarded" shows, zabbix/wazuhmon.py FORWARD)."""
    reasons = []
    for how in NOT_SENT:   # one sentence each, with the total: a long outage drops some every round
        mine = [x for x in lost if x[1] == how and now - x[0] < LOST_SHOWN]
        if mine:
            reasons.append(_not_sent(how, _alert_span(sum(x[2] for x in mine), min(x[3] for x in mine),
                                                      max(x[4] for x in mine))))
    unread = [it for it in pending if it.get("_tries") and it.get("_unread")]
    if unread:
        reasons.insert(0, f"Zabbix's answer for {describe(unread)} could not be read; they go again")
    again = [it for it in pending if it.get("_tries") and not it.get("_unread")]
    if again:
        reasons.insert(0, f"Zabbix refused {describe(again)}; they go again")
    return "; ".join(reasons) or None


def forward_reason(saved: str | None, waiting: str | None) -> str | None:
    """The heartbeat's reason: the alerts first (the card's steps point at their time; Heartbeat cuts at 1000
    characters), then what could not be saved."""
    return "; ".join(r for r in (waiting, saved) if r) or None


def run(server: str = "zabbix-server", port: int = 10051, rounds: int | None = None, now=time.time,
        sleep=time.sleep, send_timeout: float = 10.0) -> None:
    """Loop forever (or for rounds): read new alerts, send them; values are kept in memory until Zabbix accepts them.
    send_timeout: seconds for Zabbix's whole answer."""
    from . import sca
    tail = Tail(ALERTS, STATE)
    checks = sca_state(ALERTS.parent, sca.STATE)
    spool = Spool(SPOOL, now=now)
    heartbeat = Heartbeat(now=now)
    pruned = 0.0
    pending: list[dict] = []
    lost: list[tuple] = []   # (time, how, alerts, first clock, last clock): _lost
    done: set[int] = set()   # values Zabbix took this round
    if rounds is None:   # docker stop: PID 1 ignores SIGTERM without a handler, and the waiting alerts are named below
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    log.info("forwarding Wazuh alerts (level >= %s) from %s to %s:%s", MIN_LEVEL, ALERTS, server, port)
    try:
        while rounds is None or rounds > 0:
            rounds = None if rounds is None else rounds - 1
            lines, extra, error = read_batch(tail, checks, sca.STATE, spool, now=now)
            pending += items_for(lines) + extra
            if now() - pruned > 3600:
                spool.prune()
                pruned = now()
            done.clear()
            pending = send_pending(pending, spool, lambda batch: send(server, port, batch, send_timeout), now=now,
                                   lost=lost, done=done)
            done.clear()
            # after this round's sending, which can refuse or drop alerts; the heartbeat goes in the next round
            lost = [x for x in lost if now() - x[0] < LOST_SHOWN]   # waiting_reason looks only at these
            pending += heartbeat.items(forward_reason(error, waiting_reason(pending, lost, now())))
            sleep(INTERVAL)
    finally:
        waiting = [it for it in pending if it["key"] in QUEUED_KEYS and id(it) not in done]
        if waiting:   # in memory only: the read position has moved on (TODO.md: "sent" once Zabbix took them)
            log.warning("%s were not sent, or Zabbix had not answered yet: wazuh-forward stopped while they waited "
                        "for Zabbix", describe(waiting))

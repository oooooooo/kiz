"""Delete Wazuh's daily alert files after a year (docs/decisions.md, 13.).

Wazuh compresses each day's alerts into /var/ossec/logs/alerts/<year>/<Mon>/ossec-alerts-<DD>.* and
never deletes them, so kiz server's disk would fill up. The search copy in the Wazuh indexer is kept
90 days by an ISM policy (scripts/update-wazuh-retention.sh); these files keep a year for looking back.

The date comes from the path, not from the file's time. Only files named the way Wazuh names them are
deleted; today's alerts.json / alerts.log are never touched. Every folder is opened without following
links and files are deleted through that open folder, so a folder swapped for a link while this runs
cannot redirect the deletion (to today's files, say).
"""
from __future__ import annotations

import logging
import os
import re
import time
from datetime import date, timedelta
from pathlib import Path

log = logging.getLogger("kiz.wazuh-retention")

ROOT = Path(os.environ.get("KIZ_WAZUH_LOGS", "/wazuh-logs"))
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}
# alerts/<y>/<Mon>/ossec-alerts-DD[-NNN].(json|log)[.gz|.sum], archives/<y>/<Mon>/ossec-archive-DD…
# (-NNN: Wazuh splits a busy day by size)
FILE = re.compile(r"ossec-(?:alerts|archive)-(\d{2})(?:-\d{3,})?\.(?:json|log)(?:\.gz|\.sum)?")
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def keep_days_from(value: str) -> int:
    """KIZ_WAZUH_KEEP_DAYS: a whole number of days, at least 1."""
    if not re.fullmatch(r"[0-9]+", value or "") or int(value) < 1:
        raise ValueError(f"KIZ_WAZUH_KEEP_DAYS must be a whole number of days (1 or more), not {value!r}")
    return int(value)


def _subdirs(fd: int) -> list[str]:
    """Names of the real folders in an open folder (links are skipped)."""
    with os.scandir(fd) as it:
        return [e.name for e in it if e.is_dir(follow_symlinks=False)]


def _rmdir_if_empty(name: str, parent_fd: int) -> None:
    try:
        os.rmdir(name, dir_fd=parent_fd)
    except OSError:
        pass                                # not empty (or already gone): keep it


def prune(root: Path, keep_days: int, today: date) -> list[Path]:
    """Delete the daily files dated more than keep_days before today. Returns what was deleted.

    Raises OSError when the logs cannot be read (not mounted, no permission): that is not "nothing to delete".
    """
    oldest_kept = today - timedelta(days=keep_days)
    deleted: list[Path] = []
    root_fd = os.open(root, DIR)
    try:
        for kind in ("alerts", "archives"):
            try:
                kind_fd = os.open(kind, DIR, dir_fd=root_fd)
            except FileNotFoundError:
                if kind == "alerts":        # Wazuh always has it: the wrong folder is mounted
                    raise
                continue                    # archives exist only when Wazuh keeps archives
            try:
                for year in _subdirs(kind_fd):
                    if not re.fullmatch(r"\d{4}", year):
                        continue
                    year_fd = os.open(year, DIR, dir_fd=kind_fd)
                    try:
                        for mon in _subdirs(year_fd):
                            month = MONTHS.get(mon)
                            if not month:
                                continue
                            month_fd = os.open(mon, DIR, dir_fd=year_fd)
                            try:
                                with os.scandir(month_fd) as it:
                                    names = [e.name for e in it if not e.is_dir(follow_symlinks=False)]
                                for name in names:
                                    m = FILE.fullmatch(name)
                                    if not m:
                                        continue
                                    try:
                                        day = date(int(year), month, int(m.group(1)))
                                    except ValueError:  # not a real date (ossec-alerts-99): not Wazuh's
                                        continue
                                    if day < oldest_kept:
                                        os.unlink(name, dir_fd=month_fd)   # a link goes itself, never its target
                                        deleted.append(root / kind / year / mon / name)
                            finally:
                                os.close(month_fd)
                            _rmdir_if_empty(mon, year_fd)
                    finally:
                        os.close(year_fd)
                    _rmdir_if_empty(year, kind_fd)
            finally:
                os.close(kind_fd)
    finally:
        os.close(root_fd)
    return deleted


def run(interval: int = 86400) -> None:
    """Prune once a day, for as long as the container runs."""
    keep = keep_days_from(os.environ.get("KIZ_WAZUH_KEEP_DAYS", "365"))
    log.info("keeping Wazuh's daily alert files for %d days in %s", keep, ROOT)
    while True:
        wait = interval
        try:
            gone = prune(ROOT, keep, date.today())
            if gone:
                log.info("deleted %d Wazuh alert files older than %d days", len(gone), keep)
        except OSError as e:
            # logged, not hidden, and tried again within the hour. If it keeps failing, the files stay
            # and kiz server's disk monitoring is what notices (docs/decisions.md, 13.).
            log.error("could not delete old Wazuh alert files in %s: %s", ROOT, e)
            wait = min(interval, 3600)
        time.sleep(wait)

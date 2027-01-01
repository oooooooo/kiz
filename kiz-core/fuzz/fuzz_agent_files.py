"""kiz-core puts a target's app files back together from its kiz agent's lines (kiz_core.agent_files.latest):
the lines come from the target, through Wazuh and wazuh-forward's spool. Any spool day: a result or a pending
state, never an exception."""

import atexit
import shutil
import tempfile
from pathlib import Path

from kiz_core import agent_files

DIR = Path(tempfile.mkdtemp(prefix="kiz-fuzz-"))
atexit.register(shutil.rmtree, DIR, ignore_errors=True)
DAY = DIR / "2026-11-27.jsonl"
NOW = 1_795_000_000.0   # 2026-11-17: before the day's runs end, so "waiting" stays reachable


def one(data: bytes) -> None:
    DAY.write_bytes(data)
    agent_files.latest(DIR, NOW)

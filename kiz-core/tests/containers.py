"""The containers and networks the tests start carry the run that started them (a label), so a stopped run's are
removed: by the run itself (tests.parallel), or by the next one when it was killed. Left running, 17 of them held
every inotify instance of the PC, and no test's systemd started (2027-01-01)."""

import hashlib
import os
import subprocess
from pathlib import Path

LABEL = "kiz.test-run"
MACHINE_ID = Path("/etc/machine-id")


def started(pid: int) -> str:
    """When the process started (clock ticks since boot; with the number, no two processes have both), or "" when it
    does not run or this is not Linux."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return ""
    fields = stat.rpartition(")")[2].split()   # after the name, which may hold spaces
    return "" if fields[0] in "ZX" else fields[19]


def machine_id() -> str:
    """This machine's (a hash: the id itself is not to be handed out, man machine-id), or "" where it has none: one
    Docker may serve several machines, and a process number says nothing on another."""
    try:
        text = MACHINE_ID.read_text().strip()
    except OSError:
        return ""
    # empty or "uninitialized" in an image not started yet: the same on every machine
    return hashlib.sha256(text.encode()).hexdigest()[:12] if len(text) == 32 else ""


def this_process() -> str:
    return f"{machine_id()}:{os.getpid()}:{started(os.getpid())}"


def owner() -> str:
    """The run this process belongs to: the tests.parallel that started it, else itself (one test run by hand)."""
    return os.environ.get("KIZ_TEST_OWNER") or this_process()


def labelled(args) -> list[str]:
    """docker's arguments, with the run's label where they make a container or a network."""
    args = list(args)
    for makes in (["run"], ["network", "create"]):
        n = len(makes)
        if args[:n] == makes:
            return [*makes, "--label", f"{LABEL}={owner()}", *args[n:]]
    return args


def _docker(*args: str) -> str:
    try:
        return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.TimeoutExpired):   # no Docker, or it does not answer: nothing can be removed
        return ""


def remove(gone) -> None:
    """Remove the containers, then the networks, of the runs gone() is true for."""
    for listed, rm in ((["ps", "-a"], ["rm", "-f", "-v"]), (["network", "ls"], ["network", "rm"])):
        out = _docker(*listed, "--filter", f"label={LABEL}", "--format", f'{{{{.ID}}}} {{{{.Label "{LABEL}"}}}}')
        ids = [name for name, _, run in (line.partition(" ") for line in out.splitlines()) if gone(run)]
        if ids:
            _docker(*rm, *ids)


def _ended(run: str) -> bool:
    """Whether the run was on this machine and no longer is (when it cannot be told: no)."""
    parts = run.split(":")
    if len(parts) != 3 or not all(parts) or parts[0] != machine_id() or not parts[1].isdecimal():
        return False
    return started(int(parts[1])) != parts[2]


def remove_abandoned() -> None:
    """Remove what runs that no longer run left."""
    remove(_ended)

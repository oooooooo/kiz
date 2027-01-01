"""How much memory ./dev's heavy commands (tests.parallel, ./dev mutate) may still take on this machine."""

from pathlib import Path

MB = 1024 * 1024


def free_mb(root: str | Path = "/") -> int | None:
    """The least of the machine's MemAvailable and what each memory limit above this process leaves (cgroup v2: at a
    limit the kernel stops a program of the group, however much the machine has free), or None where neither can be
    read (macOS)."""
    root = Path(root)
    left = [_available(root), *_under_limits(root)]
    known = [n for n in left if n is not None]
    return max(min(known), 0) if known else None


def _available(root: Path) -> int | None:
    try:
        for line in (root / "proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) // 1024
    except OSError:
        pass
    return None


def _under_limits(root: Path):
    """What each group of this process with a limit has left; its file cache counts as free (the kernel takes that
    back first)."""
    top = root / "sys/fs/cgroup"
    try:
        groups = (root / "proc/self/cgroup").read_text().splitlines()
    except OSError:
        return
    path = next((g[3:] for g in groups if g.startswith("0::")), None)   # cgroup v2's line
    if path is None:
        return
    group = top / path.lstrip("/")
    while group.is_relative_to(top):   # the top too: in a container it is the one with the limit
        try:
            limit = (group / "memory.max").read_text().strip()
            if limit != "max":
                stat = dict(line.split() for line in (group / "memory.stat").read_text().splitlines())
                cache = int(stat["inactive_file"]) + int(stat["active_file"])
                yield (int(limit) - int((group / "memory.current").read_text()) + cache) // MB
        except (OSError, KeyError, ValueError):   # no memory controller here, or the group is gone
            pass
        group = group.parent

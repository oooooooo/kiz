"""Run kiz-core's unit tests with one process per test class (or per test, where a class asks), several at once
(./dev test).

    cd kiz-core && python3 -m tests.parallel

The tests start ./kiz and ./dev as real shells, one after another in one process that took 7 minutes. Each class
runs alone in its own `python -m unittest` (its setUpClass and its stand-ins as before), at most KIZ_TEST_JOBS
(default: the CPUs) at a time. Only the output of a class that did not pass is shown.

    python3 -m tests.parallel --store-durations   (also writes each run's seconds to tests/durations.json)

The longest first, by tests/durations.json (one that is not there counts as the average): the run ends with the
short ones, not with one that started last (pytest-split's least_duration does the same).

A class that starts containers that stay (docker run -d, docker compose up: in its own source, in a top-level function
or class of its module it uses, or in a class it inherits from) runs with no more than KIZ_TEST_CONTAINERS (default 8)
such runs at once (nextest's test groups); the limit counts runs, and a run may start more than one container. It is
found from the source, so no mark is forgotten; a container started another way (a shell script calling docker, a
helper in another module) is not seen. A class may also say:

    PARALLEL_EACH_TEST = True     each of its tests in its own process (tests that each start their own container)

While the free memory (the machine's, or what a memory limit over this process leaves: tests/machine.py) is under
KIZ_TEST_MEMORY_FLOOR_MB (default 3072), no other run starts; when none is running, one starts anyway (waiting would
never end). A full memory took the whole WSL down.

Stopped (Ctrl+C, a closed terminal, a kill), it stops its tests and removes their containers; what a run that could
not do so left, the next one removes at its start (tests/containers.py).
"""

import ast
import inspect
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

from tests import containers, machine

DURATIONS = Path("tests/durations.json")
# at once (a group not here: no limit). Containers: ~190 MiB each (2026-12-27); KIZ_TEST_CONTAINERS changes it
GROUPS = {"containers": 8}
RESULT = re.compile(r"^Ran (\d+) tests? in ", re.M)
COUNTS = re.compile(r"(failures|errors|skipped|unexpected successes)=(\d+)")


def _tests(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _tests(test)
        else:
            yield test


_CONTAINERS: dict[str, set[str]] = {}


def _starts_containers(node) -> bool:
    """Its words name a container that stays: "docker" with "run" and "-d", or with "compose" and "up"."""
    words = {n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return "docker" in words and ({"run", "-d"} <= words or {"compose", "up"} <= words)


def _uses_containers(cls) -> bool:
    """Whether the class, or a class it inherits from (in any module), starts containers that stay."""
    for c in cls.__mro__:
        if c.__module__ in ("builtins", "unittest.case"):
            continue
        try:
            path = inspect.getsourcefile(c)
        except (TypeError, OSError):   # made at run time, or no file: nothing to read
            continue
        if c.__name__ in _container_classes(path):
            return True
    return False


def _container_classes(path: str | None) -> set[str]:
    """The names of a module's top-level classes and functions that start containers, or use one that does."""
    if path is None:
        return set()
    if path not in _CONTAINERS:
        try:
            tree = ast.parse(Path(path).read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeDecodeError):
            tree = ast.Module(body=[], type_ignores=[])
        tops = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
        hot = {name for name, n in tops.items() if _starts_containers(n)}
        grew = True
        while grew:
            more = {name for name, n in tops.items() if name not in hot
                    and any(isinstance(x, ast.Name) and x.id in hot for x in ast.walk(n))}
            hot |= more
            grew = bool(more)
        _CONTAINERS[path] = hot
    return _CONTAINERS[path]


def units(suite):
    """[(name, [test ids], group)]: one run per test class, or per test of a class with PARALLEL_EACH_TEST."""
    classes = {}
    for test in _tests(suite):
        cls = None if isinstance(test, unittest.loader._FailedTest) else type(test)
        classes.setdefault(cls, []).append(test)
    out = []
    for cls, tests in classes.items():
        if cls is None:
            out += [(t._testMethodName, [t.id()], None) for t in tests]
            continue
        group = "containers" if _uses_containers(cls) else None
        if getattr(cls, "PARALLEL_EACH_TEST", False):
            out += [(t.id(), [t.id()], group) for t in tests]
        else:
            out.append((f"{cls.__module__}.{cls.__qualname__}", [t.id() for t in tests], group))
    return out


_running: set[subprocess.Popen] = set()
_stopping = False
_starting = threading.Lock()   # held while a test starts and is noted in _running, and from a stop on


def _stop(sig, _frame):
    """A signal to stop: the tests first, so none starts another container, then the containers of this run."""
    global _stopping
    if _stopping:   # a second Ctrl+C while the containers are being removed
        return
    _stopping = True
    print("\ntests.parallel: stopped: removing the tests' containers", file=sys.stderr, flush=True)
    _starting.acquire()   # never given back: no test starts any more (the main thread, this one, never holds it)
    for p in list(_running):   # a copy: the workers take the ended ones out
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:   # it ended just now
            pass
    me = containers.this_process()
    containers.remove(lambda run: run == me)
    os._exit(128 + sig)   # the workers still wait for their tests: a plain exit would wait for them


def _run(item):
    """Run the tests discover found (their ids, not the whole class: a load_tests may leave some out). The result is
    read from unittest's last summary on stderr: a test's own output (stdout) may say anything."""
    name, ids, _group = item
    start = time.monotonic()
    failed_import = ids[0].startswith("unittest.loader._FailedTest.")   # run by the module's name: its import error
    # its own process group: a process a test leaves behind holding the output open is stopped with it
    with _starting:
        p = subprocess.Popen([sys.executable, "-m", "unittest", *([name] if failed_import else ids)], text=True,
                             errors="replace", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, start_new_session=True)
        _running.add(p)
    try:
        stdout, stderr = p.communicate(timeout=_CLASS_TIMEOUT)
        late = ""
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        stdout, stderr = p.communicate()
        late = f"\ntests.parallel: did not end within {_CLASS_TIMEOUT} s (a test, or a process it left behind)"
    finally:
        _running.discard(p)
    found = list(RESULT.finditer(stderr))
    m = found[-1] if found else None
    counts = {k: int(v) for k, v in COUNTS.findall(stderr[m.end():])} if m else {}
    n = int(m[1]) if m else 0
    if late:
        counts["errors"] = counts.get("errors", 0) + 1
    return name, not late and p.returncode == 0 and n == len(ids), n, counts, stdout + stderr + late, \
        time.monotonic() - start


def _number(name, default):
    v = os.environ.get(name, "")
    if not v:
        return default
    if not re.fullmatch(r"[0-9]+", v) or int(v) < 1:   # not str.isdigit: it takes "²", which int() does not
        raise SystemExit(f"tests.parallel: {name} is {v!r}, not a whole number of 1 or more")
    return int(v)


_CLASS_TIMEOUT = _number("KIZ_TEST_CLASS_TIMEOUT", 900)   # seconds for one run; the longest took 319 (2026-12-27)


def _jobs():
    """KIZ_TEST_JOBS, or the CPUs this process may use (os.process_cpu_count is new in Python 3.13)."""
    return _number("KIZ_TEST_JOBS", getattr(os, "process_cpu_count", os.cpu_count)() or 1)


def _order(runs):
    """The longest first by tests/durations.json; a run not in it counts as their average (1 s with none)."""
    try:
        known = json.loads(DURATIONS.read_text())
    except (OSError, ValueError):
        known = {}
    if not isinstance(known, dict):   # only a guess at the order: another shape is left aside
        known = {}
    known = {k: v for k, v in known.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
    guess = sum(known.values()) / len(known) if known else 1.0
    return sorted(runs, key=lambda r: -known.get(r[0], guess))


def _schedule(runs, jobs, floor):
    """Every run's result, once all have ended: at most jobs at once, a group's GROUPS limit at once, and none
    started while free memory is under floor (MB) unless none is running."""
    pending, results = list(runs), []
    busy, in_group = 0, {}
    cond = threading.Condition()
    told_low_memory = False

    def next_run():   # with cond held
        nonlocal told_low_memory
        free = machine.free_mb()
        if busy and free is not None and free < floor:
            if not told_low_memory:
                told_low_memory = True
                print(f"tests.parallel: free memory {free} MB is under {floor} MB: waiting before starting more",
                      file=sys.stderr)
            return None
        for i, r in enumerate(pending):
            if r[2] is None or in_group.get(r[2], 0) < GROUPS.get(r[2], jobs):
                return pending.pop(i)
        return None

    def worker():
        nonlocal busy
        while True:
            with cond:
                while True:
                    if not pending:
                        return
                    r = next_run() if busy < jobs else None
                    if r:
                        break
                    cond.wait(timeout=1)   # free memory changes without telling
                busy += 1
                if r[2]:
                    in_group[r[2]] = in_group.get(r[2], 0) + 1
            try:
                out = _run(r)
            except Exception as e:   # the runner's own failure (Popen with no file descriptors left): a failed run
                out = r[0], False, 0, {"errors": 1}, f"tests.parallel: could not run it: {type(e).__name__}: {e}", 0.0
            finally:   # its places back, whatever happened: the others would wait for them for ever
                with cond:
                    busy -= 1
                    if r[2]:
                        in_group[r[2]] -= 1
                    cond.notify_all()
            with cond:
                results.append(out)

    threads = [threading.Thread(target=worker) for _ in range(jobs)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    return results


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv not in ([], ["--store-durations"]):
        print("usage: python3 -m tests.parallel [--store-durations]", file=sys.stderr)
        return 2
    start = time.monotonic()
    os.environ["KIZ_TEST_OWNER"] = containers.this_process()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        if signal.getsignal(sig) is not signal.SIG_IGN:   # ignored on purpose (nohup)
            signal.signal(sig, _stop)
    containers.remove_abandoned()
    runs = units(unittest.defaultTestLoader.discover("tests", top_level_dir="."))
    if not runs:
        print("tests.parallel: no tests found under tests/", file=sys.stderr)
        return 1
    jobs = _jobs()
    floor = _number("KIZ_TEST_MEMORY_FLOOR_MB", 3072)
    GROUPS["containers"] = _number("KIZ_TEST_CONTAINERS", GROUPS["containers"])
    ran, total, bad, seconds = 0, {"failures": 0, "errors": 0, "skipped": 0, "unexpected successes": 0}, [], {}
    for name, ok, n, counts, out, took in _schedule(_order(runs), jobs, floor):
        seconds[name] = round(took, 1)
        ran += n
        for k, v in counts.items():
            total[k] += v
        if not ok:
            bad.append(name)
            if n == 0 and not counts:   # no result line: the process stopped (os._exit, a crash)
                total["errors"] += 1
                name += " (its process ended without a result)"
            print(f"\n==== {name}\n{out.rstrip()}", file=sys.stderr)
    print(f"\n{'-' * 70}\nRan {ran} tests in {time.monotonic() - start:.3f}s ({len(runs)} runs, {jobs} at a time)\n",
          file=sys.stderr)
    if argv and not bad:   # a failed run's times are not the suite's: the file keeps the last good ones
        DURATIONS.write_text(json.dumps(dict(sorted(seconds.items())), indent=1) + "\n")
    parts = ", ".join(f"{k}={v}" for k, v in total.items() if v)
    if bad:
        print(f"FAILED ({parts})\nNot passed: {', '.join(bad)}", file=sys.stderr)
        return 1
    print("OK" + (f" ({parts})" if parts else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""./dev mutate <file>: mutmut over one file of kiz_core: it changes the code a little at a time (< for <=, a
condition taken away...) and runs the tests that import the file; a change no test notices is code no test checks.

    python3 -m mutation.run kiz_core/wazuh.py   (from kiz-core; the path may also start with kiz-core/)

A bash script of scripts/ goes to mutation/shell.py (universalmutator) instead.

    ./dev mutate [--base <ref>]   (no file: the files of kiz_core/ and scripts/ changed since origin/main, or
                    since <ref>; every change no test notices in what changed is shown, and the exit status is 3
                    when there is one, 1 when a file could not be checked)

It runs in a copy of this checkout (uncommitted changes included) with kiz_core/ and tests/ at the copy's top, the
place mutmut takes them from. mutmut's results are kept in mutants/<module>/ of this checkout (KIZ_MUTATE_CACHE
moves it): the next run of the file tests again only the functions changed since, and collects which tests run
which function again only when a test file changed (mutmut's README, "Between runs, mutmut only re-tests mutants in
functions whose source changed"). Nothing else here changes. A test that fails before any change (one timed too tightly for
mutmut's way of running) is left out, and said. It prints each change no test noticed, and a summary line.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from tests import machine

KIZ_CORE = Path(__file__).resolve().parents[1]
REPO = KIZ_CORE.parent
PYTHON = "3.14"
TEST_DIRS = ("tests", "pbt")
SHOWN = 40   # changes printed in full, at most, for a whole file (what changed shows them all)
WORKERS = 8  # changes run at the same time, at most: the PC has other work too
MEMORY_MB = 3072   # free before mutmut starts (it took 1.8 GB before its first change, 2027-01-01), as tests.parallel
MEMORY_WAIT = 1800   # seconds to wait for it
LEFT = 3     # exit status: what changed has a change no test notices (./dev ci lists them and goes on)
# mutmut's states of a change in what changed: the ones no test noticed (shown, with what each says), and the ones
# it did not finish checking (the run fails: nothing is known of them)
NOT_NOTICED = {"survived": "survived", "no tests": "no test runs it", "suspicious": "survived, slowly"}
NOT_CHECKED = ("not checked", "check was interrupted by user")


def _cache() -> Path:
    return Path(os.environ.get("KIZ_MUTATE_CACHE") or REPO / "mutants")


def _key(tests: list[str]) -> dict:
    """What the kept results hold for: other tests or other versions of the tools make them wrong."""
    return {"mutmut": _pin("MUTMUT_VERSION"), "pytest": _pin("PYTEST_VERSION"),
            "hypothesis": _pin("HYPOTHESIS_VERSION"), "python": PYTHON, "tests": tests}


def _restore(where: Path, module: str, key: dict) -> list[str] | None:
    """The kept results of the module into the copy (their times kept: mutmut makes a file's changes again only when
    the file is newer), and the tests left out then; None when there are none for this key."""
    kept = _cache() / module
    try:
        meta = json.loads((kept / "kiz-key.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if meta.get("key") != key or not (kept / "mutants").is_dir():
        return None
    shutil.copytree(kept / "mutants", where / "mutants", symlinks=True)
    return list(meta.get("deselect", []))


def _keep(where: Path, module: str, key: dict, deselect: list[str]) -> None:
    """The copy's results in place of the kept ones, whole or not at all (a stopped run leaves the last ones)."""
    cache = _cache()
    cache.mkdir(parents=True, exist_ok=True)
    new = Path(tempfile.mkdtemp(prefix=f".{module}.", dir=cache))
    try:
        shutil.copytree(where / "mutants", new / "mutants", symlinks=True)
        (new / "kiz-key.json").write_text(json.dumps({"key": key, "deselect": deselect}), encoding="utf-8")
        old = cache / module
        if old.exists():
            gone = Path(tempfile.mkdtemp(prefix=f".{module}.old.", dir=cache))
            old.rename(gone / "x")
            new.rename(old)
            shutil.rmtree(gone, ignore_errors=True)
        else:
            new.rename(old)
    finally:
        shutil.rmtree(new, ignore_errors=True)


def _pin(name: str) -> str:
    for line in (REPO / "versions.env").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}="):
            return line.partition("=")[2].strip()
    raise SystemExit(f"mutate: {name} is missing from versions.env")


def module_of(path: str) -> str:
    """kiz-core/kiz_core/x/y.py or kiz_core/x/y.py -> kiz_core.x.y"""
    p = Path(path.removeprefix("kiz-core/"))
    if p.parts[:1] != ("kiz_core",) or p.suffix != ".py" or not (KIZ_CORE / p).is_file():
        raise SystemExit(f"mutate: {path} is not a file of kiz-core/kiz_core/")
    parts = p.with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _imports(tree: ast.AST, here: str) -> set[str]:
    """The modules a file imports, each import form (here: the file's package, for from . and from .x)."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                up = here.split(".")[: len(here.split(".")) - (node.level - 1)]
                base = ".".join(up + ([node.module] if node.module else []))
            out.add(base)
            out |= {f"{base}.{a.name}" for a in node.names}   # from pkg import mod
    return out


def _importers(module: str) -> set[str]:
    """The module and every module of kiz_core that imports it, directly or through another one
    (notify/__init__.py imports notify/slack.py; findings/build.py imports findings/cvss.py)."""
    graph = {}
    for f in (KIZ_CORE / "kiz_core").rglob("*.py"):
        name = module_of(str(f.relative_to(KIZ_CORE)))
        pkg = name if f.name == "__init__.py" else name.rpartition(".")[0]
        graph[name] = _imports(ast.parse(f.read_text(encoding="utf-8")), pkg)
    reach = {module}
    grew = True
    while grew:
        more = {m for m, imported in graph.items() if m not in reach and imported & reach}
        reach |= more
        grew = bool(more)
    return reach


def tests_for(module: str) -> list[str]:
    """tests/test_*.py and pbt/test_*.py (the PBT) that import the module, or a module of kiz_core that imports it
    (by any import form)."""
    reach = _importers(module)
    out = []
    for d in TEST_DIRS:
        for t in sorted((KIZ_CORE / d).glob("test_*.py")):
            if _imports(ast.parse(t.read_text(encoding="utf-8")), d) & reach:
                out.append(f"{d}/{t.name}")
    return out


def _checkout_files(tmp: Path) -> None:
    """This checkout's files (tracked or new, not ignored) into tmp. A link is not followed (it could bring in a
    file of this machine, a key), nor copied."""
    files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=REPO, capture_output=True,
                           check=True).stdout.split(b"\0")
    for f in filter(None, files):
        name = os.fsdecode(f)
        src = REPO / name
        if src.is_symlink() or not src.is_file():
            continue
        dst = tmp / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst, follow_symlinks=False)
    _git_of_this_checkout(tmp)


def _git_of_this_checkout(tmp: Path) -> None:
    """A git of tmp's own at this checkout's HEAD, reading this checkout's objects without changing them
    (objects/info/alternates): tests that read an old version of a file from git (git show <commit>:<file>) pass in
    the copy, and what a test does to the copy's git (refs, index) does not reach this checkout."""
    def git(*args: str, cwd: Path = REPO) -> str:
        return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()

    objects = (REPO / git("rev-parse", "--git-common-dir")).resolve() / "objects"
    head = git("rev-parse", "HEAD")
    git("init", "-q", str(tmp))
    (tmp / ".git" / "objects" / "info" / "alternates").write_text(f"{objects}\n")
    git("update-ref", "HEAD", head, cwd=tmp)
    git("read-tree", head, cwd=tmp)


def _copy(tmp: Path) -> None:
    """This checkout's files into tmp, kiz_core/, tests/ and pbt/ on top (where mutmut takes them from)."""
    _checkout_files(tmp)
    for d in ("kiz_core", *TEST_DIRS):
        shutil.copytree(tmp / "kiz-core" / d, tmp / d, symlinks=True)


def _baseline_fails(where: Path, tests: list[str]) -> bool:
    """Whether these tests fail in the copy without mutmut (then they are broken, not slowed by mutmut)."""
    cmd = ["uv", "run", "--no-project", "--quiet", "--python", PYTHON, *_with(), "python", "-m", "pytest", "-q", "-p",
           "no:cacheprovider", *tests]
    return subprocess.run(cmd, cwd=where, capture_output=True, text=True, env=_env()).returncode != 0


def _env() -> dict[str, str]:
    """The PBT's settings for mutmut's way of running them (pbt/__init__.py)."""
    return {**os.environ, "KIZ_MUTATE": "1"}


def _with() -> list[str]:
    """pytest, and Hypothesis for the PBT."""
    return ["--with", f"pytest=={_pin('PYTEST_VERSION')}", "--with", f"hypothesis=={_pin('HYPOTHESIS_VERSION')}"]


def _mutmut(where: Path, *args: str) -> subprocess.CompletedProcess:
    cmd = ["uv", "run", "--no-project", "--quiet", "--python", PYTHON, "--with", f"mutmut=={_pin('MUTMUT_VERSION')}",
           *_with(), "mutmut", *args]
    return subprocess.run(cmd, cwd=where, capture_output=True, text=True, env=_env())


def _config(where: Path, source: str, tests: list[str], deselect: list[str]) -> None:
    extra = [x for t in deselect for x in ("--deselect", t)]
    (where / "pyproject.toml").write_text(
        "[tool.mutmut]\n"
        f"source_paths = [{json.dumps(source)}]\n"
        f"pytest_add_cli_args_test_selection = {json.dumps(tests)}\n"
        f"pytest_add_cli_args = {json.dumps(extra)}\n"
        f'also_copy = {json.dumps(["kiz_core", *TEST_DIRS])}\n\n'
        "[tool.pytest.ini_options]\n"
        'addopts = "-p no:cacheprovider"\n', encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return _changed_since("origin/main")
    if argv[0] == "--base":
        if len(argv) != 2:
            print("usage: ./dev mutate --base <ref>", file=sys.stderr)
            return 2
        return _changed_since(argv[1])
    if argv and not argv[-1].removeprefix("kiz-core/").startswith("kiz_core/"):
        from mutation import shell   # a bash script of scripts/: universalmutator
        return shell.main(argv)
    if len(argv) != 1:
        print("usage: ./dev mutate kiz-core/kiz_core/<file>.py | [--slow] scripts/<file>", file=sys.stderr)
        return 2
    return mutate_file(argv[0])


def _changed_since(ref: str) -> int:
    """Each file of kiz_core/ and bash script of scripts/ changed since ref, only its changed part shown."""
    from mutation import diff, shell
    since = diff.base(ref)
    files = [f for f in diff.changed_files(since) if f.startswith("kiz-core/kiz_core/") and f.endswith(".py")
             or f.startswith("scripts/") and shell.is_script(f)]
    if not files:
        print(f"mutate: no file of kiz-core/kiz_core/ or bash script of scripts/ changed since {ref}")
        return 0
    codes = []
    for f in files:
        lines = diff.changed_lines(f, since)
        if f.startswith("scripts/"):
            codes.append(shell.main([f], lines=lines, since=ref))
        else:
            codes.append(mutate_file(f, diff.functions_at((REPO / f).read_text(encoding="utf-8"), lines), since=ref))
    return overall(codes)


def overall(codes: list[int]) -> int:
    """The exit status of several files: one that could not be checked first (its changes left are unknown), then
    LEFT."""
    failed = [c for c in codes if c not in (0, LEFT)]
    return max(failed) if failed else LEFT if LEFT in codes else 0


def mutate_file(path: str, changed: set[str] | None = None, since: str = "origin/main") -> int:
    """mutmut over one file; with changed (mutmut's function names), every change no test notices (or no test
    runs) is shown, only in them, and LEFT is returned when there is one."""
    module = module_of(path)
    source = str(Path(path.removeprefix("kiz-core/")))
    if changed is not None and not changed:
        print(f"mutate {source}: no function changed since {since} (mutmut changes only functions)")
        return 0
    tests = tests_for(module)
    if not tests:
        if changed:   # what changed has no test: a test missing, not a run that failed
            print(f"mutate: no test imports {module}: no test notices any change of {', '.join(sorted(changed))}",
                  file=sys.stderr)
            return LEFT
        print(f"mutate: no test imports {module}: every change would survive", file=sys.stderr)
        return 1
    if not shutil.which("uv"):
        print("mutate: uv is not installed, so mutmut cannot run (https://docs.astral.sh/uv/)", file=sys.stderr)
        return 1
    # only the changed functions' changes run, and mutmut's clean run before them is only of the tests that run
    # those functions (with no name, it is every test, minutes even when nothing is run again)
    names = [f"*.{fn}__mutmut_*" for fn in sorted(changed or ())]
    if not memory(source):
        return 1
    print(f"mutate {source}: with {', '.join(tests)}")
    where = Path(tempfile.mkdtemp(prefix="kiz-mutate-"))
    try:
        _copy(where)
        key = _key(tests)
        kept = _restore(where, module, key)
        deselect: list[str] = kept or []
        for attempt in range(4):
            if attempt or kept is None:   # a new list of tests left out: mutmut collects again from the start
                shutil.rmtree(where / "mutants", ignore_errors=True)
            _config(where, source, tests, deselect)
            r = _mutmut(where, "run", "--max-children", str(min(WORKERS, os.cpu_count() or 2)), *names)
            if "failed to collect stats" not in r.stdout + r.stderr:
                break
            failed = re.findall(r"^FAILED (\S+)", r.stdout + r.stderr, re.M)
            # a test left out only when it passes without mutmut (one timed too tightly for its way of running)
            if not failed or set(failed) <= set(deselect) or _baseline_fails(where, failed):
                print(f"mutate: the tests do not pass before any change:\n{(r.stdout + r.stderr)[-3000:]}", file=sys.stderr)
                return 1
            deselect += [f for f in failed if f not in deselect]
        else:
            print("mutate: the tests kept failing before any change, each try a test that passes without mutmut:\n"
                  + "\n".join(f"  {f}" for f in deselect + [f for f in failed if f not in deselect]), file=sys.stderr)
            return 1
        if r.returncode != 0:
            print(f"mutate: mutmut stopped (exit {r.returncode}):\n{(r.stdout + r.stderr)[-3000:]}", file=sys.stderr)
            return 1
        res = _mutmut(where, "results", "--all", "true")
        states = dict(re.findall(r"^\s+(\S+): (.+)$", res.stdout, re.M))
        if res.returncode != 0 or not states:   # not read is not "nothing found"
            print(f"mutate: mutmut's results could not be read (exit {res.returncode}):\n{res.stderr[-2000:]}",
                  file=sys.stderr)
            return 1
        try:
            _keep(where, module, key, deselect)
        except OSError as e:   # another ./dev mutate of the file kept its results at the same moment
            print(f"mutate: the results were not kept in {_cache() / module} ({e}): the next run starts over",
                  file=sys.stderr)
        count = Counter(states.values())
        if changed is None:   # a whole file: its changes that survived, the first SHOWN
            left = sorted(k for k, v in states.items() if v == "survived")
            unchecked: list[str] = []
            cap = SHOWN
        else:   # what changed: every change no test notices, and none left unchecked
            mine = {k: v for k, v in states.items() if _function_of(k) in changed}
            left = sorted(k for k, v in mine.items() if v in NOT_NOTICED)
            unchecked = sorted(k for k, v in mine.items() if v in NOT_CHECKED)
            print(f"mutate {source}: {len(left)} not noticed in the {len(changed)} functions changed since {since}"
                  + (f" ({', '.join(sorted(changed))})" if changed else ""))
            cap = len(left)
        for name in left[:cap]:
            shown = _mutmut(where, "show", name)
            if shown.returncode != 0:
                print(f"mutate: mutmut could not show {name}: {shown.stderr[-500:]}", file=sys.stderr)
                return 1
            print(f"--- {NOT_NOTICED[states[name]]}: {name}\n" + "\n".join(
                line for line in shown.stdout.splitlines()
                if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))))
        if len(left) > cap:
            print(f"... and {len(left) - cap} more")
        if deselect:
            print(f"mutate: left out, failing before any change: {', '.join(deselect)}")
        named = ("killed", "survived", "no tests", "timeout")
        print(f"mutate {source}: {len(states)} changes: {count['killed']} noticed by a test, "
              f"{count['survived']} not noticed, {count['no tests']} run by no test, {count['timeout']} timed out, "
              f"{len(states) - sum(count[k] for k in named)} other")
        if unchecked:
            print(f"mutate {source}: mutmut did not finish checking {len(unchecked)} changes of what changed: "
                  + ", ".join(f"{k} ({states[k]})" for k in unchecked), file=sys.stderr)
            return 1
        return LEFT if left and changed is not None else 0
    finally:
        shutil.rmtree(where, ignore_errors=True)


def memory(source: str) -> bool:
    """Wait until MEMORY_MB are free (or cannot be read); False, said, when they are not after MEMORY_WAIT seconds."""
    for waited in range(0, MEMORY_WAIT + 1, 10):
        free = machine.free_mb()
        if free is None or free >= MEMORY_MB:
            return True
        if not waited:
            print(f"mutate: free memory {free} MB is under {MEMORY_MB} MB: waiting before starting", file=sys.stderr)
        if waited < MEMORY_WAIT:
            time.sleep(10)
    print(f"mutate {source}: not checked: too little free memory for {MEMORY_WAIT // 60} minutes", file=sys.stderr)
    return False


def _function_of(mutant: str) -> str:
    """kiz_core.x.y.xǁCǁf__mutmut_3 -> xǁCǁf"""
    return mutant.rpartition("__mutmut_")[0].rpartition(".")[2]


if __name__ == "__main__":
    os.nice(10)   # after the developer's other work, for the CPU
    sys.exit(main())

"""./dev mutate scripts/<file>: mutation testing of one bash script. universalmutator (pinned in versions.env)
makes each small change kiz's rules allow (mutation/bash.rules: == for !=, a check that lets everything through, a
command not run...), and each change runs the quick tests that name the script; a change no test notices is code no
test checks.

    python3 -m mutation.run [--slow] scripts/<file>   (from kiz-core; ../scripts/<file> also works)

The quick tests are the test functions whose text names the script's file, and the fuzz tests when a fuzz target
names the script in REACHES. --slow adds every test file that names the script anywhere: the ones that start a
container for each run, about ten minutes a change.

It runs in copies of this checkout (uncommitted changes included), one change at a time in each copy; nothing here
changes. The tests run once without a change first: if they fail, it stops and shows why. A change to a comment and
one bash cannot read are not run, and counted. It prints each change no test noticed, with its function and line,
and a summary line.
"""

from __future__ import annotations

import ast
import concurrent.futures
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from mutation import run

KIZ_CORE = run.KIZ_CORE
REPO = run.REPO
RULES = Path(__file__).resolve().parent / "bash.rules"
SHOWN = 40       # changes printed in full, at most
CORPUS_REPLAY = "tests.test_fuzz_corpus.FuzzCorpusTest.test_every_kept_input_goes_through_its_target"
FUZZ_TESTS = ("tests.test_fuzz_shell_targets", CORPUS_REPLAY)   # a script a fuzz target REACHES is run with these
_FUNCTION = re.compile(r"^(?:function\s+)?([A-Za-z_][\w:-]*)\s*(?:\(\s*\))?\s*[{(]\s*(?:#.*)?$")


def _is_bash(path: Path) -> bool:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return False
    return bool(lines) and (re.match(r"#!.*\bbash\b", lines[0]) is not None
                            or any(line.strip() == "# shellcheck shell=bash" for line in lines))


def script_of(path: str) -> str:
    """scripts/x or ../scripts/x (from kiz-core) -> scripts/x, when it is a bash script of scripts/ (not a link)."""
    scripts = REPO / "scripts"
    for top in (REPO, KIZ_CORE):
        p = Path(os.path.normpath(top / path))
        if p.is_relative_to(scripts) and p.is_file() and not p.is_symlink() and _is_bash(p):
            return p.relative_to(REPO).as_posix()
    raise SystemExit(f"mutate: {path} is not a bash script of scripts/")


def is_script(path: str) -> bool:
    """Whether the path (from the repo's top) is a bash script of scripts/ that ./dev mutate takes."""
    try:
        return script_of(path) == path
    except SystemExit:
        return False


def tests_for(script: str, slow: bool = False) -> list[str]:
    """unittest ids: the test classes that name the script's file outside their tests (setUp copies it; and their
    subclasses), the other test functions whose text names it (with --slow, whole test files that name it anywhere),
    and the fuzz tests when a fuzz target names the script in REACHES."""
    from fuzz.run import _reaches   # kiz-core/fuzz: which scripts each fuzz target runs

    names = [Path(s).name for s in [script, *_sourced_by(script)]]
    named = re.compile("|".join(rf"(?<![\w.-]){re.escape(n)}(?![\w-])" for n in names))
    out: list[str] = []
    for t in sorted((KIZ_CORE / "tests").glob("test_*.py")):
        src = t.read_text(encoding="utf-8")
        if t.stem.startswith("test_mutation") or not named.search(src):
            continue   # the mutation tests name scripts, and would run ./dev mutate for each change
        if slow:
            out.append(f"tests.{t.stem}")
            continue
        classes = [c for c in ast.parse(src).body if isinstance(c, ast.ClassDef)]
        tests_here = _test_classes(classes)
        whole: set[str] = set()   # classes that name the script outside their tests (setUp copies it): every test
        for cls in classes:
            if cls.name in tests_here and _names_outside_tests(src, cls, named):
                whole.add(cls.name)
        grew = True
        while grew:   # and their subclasses here, which run the same tests
            more = {c.name for c in classes if c.name not in whole
                    and any(isinstance(b, ast.Name) and b.id in whole for b in c.bases)}
            whole |= more
            grew = bool(more)
        for cls in classes:
            if cls.name in whole:
                out.append(f"tests.{t.stem}.{cls.name}")
                continue
            for fn in cls.body:
                if (isinstance(fn, ast.FunctionDef) and fn.name.startswith("test_")
                        and named.search(ast.get_source_segment(src, fn) or "")):
                    out.append(f"tests.{t.stem}.{cls.name}.{fn.name}")
    if any(script in _reaches(f) for f in sorted((KIZ_CORE / "fuzz").glob("fuzz_*.py"))):
        for t in FUZZ_TESTS:
            if t not in out and not (slow and t.rpartition(".")[0].rpartition(".")[0] in out):
                out.append(t)
    return out


def _test_classes(classes: list[ast.ClassDef]) -> set[str]:
    """The test classes of a test file: the ones with test methods, and those that inherit from TestCase or from one
    of them (a helper class such as test_otel_agent_setup.KizServer is not one: unittest stops on it)."""
    out = {c.name for c in classes if any(isinstance(f, ast.FunctionDef) and f.name.startswith("test_")
                                          for f in c.body)
           or any((isinstance(b, ast.Name) and b.id == "TestCase") or (isinstance(b, ast.Attribute)
                                                                        and b.attr == "TestCase") for b in c.bases)}
    grew = True
    while grew:
        more = {c.name for c in classes if c.name not in out
                and any(isinstance(b, ast.Name) and b.id in out for b in c.bases)}
        out |= more
        grew = bool(more)
    return out


def _names_outside_tests(src: str, cls: ast.ClassDef, named: re.Pattern) -> bool:
    """Whether the class names the script outside its test methods (its docstring, setUp, a helper), and does not
    write a stand-in in its place there (UpdateScriptTest writes a fake access-hint.sh, WazuhUpgradeTest a fake
    install-certs.sh and chmods it on the next line: their tests do not run the script)."""
    tests = [(fn.lineno, fn.end_lineno) for fn in cls.body
             if isinstance(fn, ast.FunctionDef) and fn.name.startswith("test_")]
    lines = src.splitlines()
    naming = [lines[n - 1] for n in range(cls.lineno, (cls.end_lineno or cls.lineno) + 1)
              if not any(a <= n <= (b or a) for a, b in tests) and named.search(lines[n - 1])]
    return bool(naming) and not any(re.search(r"\.write_(?:text|bytes)\(", line) for line in naming)


def _sourced_by(script: str) -> list[str]:
    """The scripts of scripts/ that source this one by its path under scripts/ (lib/crowdsec.sh: scan-host.sh)."""
    under = script.removeprefix("scripts/")
    source = re.compile(rf"^\s*(?:source|\.)\s+\S*{re.escape(under)}\b", re.M)
    out = []
    for p in sorted((REPO / "scripts").rglob("*")):
        rel = p.relative_to(REPO).as_posix()
        if rel != script and p.is_file() and not p.is_symlink() and _is_bash(p) and source.search(
                p.read_text(encoding="utf-8")):
            out.append(rel)
    return out


def _changed(original: list[str], mutant: list[str]) -> list[int]:
    n = max(len(original), len(mutant))
    return [i for i in range(n) if (original[i:i + 1] or [None]) != (mutant[i:i + 1] or [None])]


def why_not_run(original: list[str], mutant: list[str]) -> str | None:
    """Why a change is not run: "no change", "comment" (it changes a comment), "not bash" (bash -n refuses it)."""
    changed = _changed(original, mutant)
    if not changed:
        return "no change"
    if all(i < len(original) and original[i].lstrip().startswith("#") for i in changed):
        return "comment"
    r = subprocess.run(["bash", "-n"], input="\n".join(mutant) + "\n", capture_output=True, text=True)
    return "not bash" if r.returncode != 0 else None


def function_at(lines: list[str], i: int) -> str:
    """The function line i (from 0) is in: one starts at a name at the start of a line (name() {, name() (,
    function name {) and ends at a } or ) at the start of a line."""
    current = None
    for line in lines[:i + 1]:
        if m := _FUNCTION.match(line):
            current = m.group(1)
        elif current and re.match(r"^[})]\s*(?:#.*)?$", line):
            current = None
    return current or "the top level"


def _run_tests(where: Path, tests: list[str], timeout: float | None = None
               ) -> tuple[subprocess.CompletedProcess, float]:
    """The tests in a copy, stopping at the first failure. On a timeout the whole process group is killed (a test
    may have started bash and containers' clients) and TimeoutExpired is raised."""
    cmd = ["python3", "-m", "unittest", "-f", *tests]
    start = time.monotonic()
    p = subprocess.Popen(cmd, cwd=where / "kiz-core", stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        raise
    return subprocess.CompletedProcess(cmd, p.returncode, out, err), time.monotonic() - start


def _mutants(where: Path, script: str) -> list[Path]:
    """universalmutator's changed copies of the script (of the copy at where/w0), in its order."""
    out = where / "mutants"
    out.mkdir()
    # universalmutator takes the part after the last dot of the whole path as the ending: give it a path whose only
    # dot is .sh (scripts/kiz-agent has none, and a folder's name may have one)
    source = where / "source" / "script.sh"
    source.parent.mkdir()
    shutil.copyfile(where / "w0" / script, source)
    r = subprocess.run(["uvx", "--from", f"universalmutator=={run._pin('UNIVERSALMUTATOR_VERSION')}", "mutate",
                        str(source), "--only", str(RULES), "--noCheck", "--mutantDir", str(out)],
                       cwd=where, capture_output=True, text=True)
    made = sorted(out.iterdir(), key=lambda p: int(m.group(1)) if (m := re.search(r"\.mutant\.(\d+)", p.name)) else -1)
    if r.returncode != 0 or not made:   # not made is not "nothing found"
        raise SystemExit(f"mutate: universalmutator made no change of {script} (exit {r.returncode}):\n"
                         f"{(r.stdout + r.stderr)[-2000:]}")
    return made


def main(argv: list[str], lines: set[int] | None = None, since: str = "origin/main") -> int:
    """With lines (from 1, of the script as it is now, changed since since), only the changes of those lines run,
    every change no test notices is shown, and run.LEFT is returned when there is one."""
    slow = argv[:1] == ["--slow"]
    args = argv[1:] if slow else argv
    if len(args) != 1:
        print("usage: ./dev mutate [--slow] scripts/<file>", file=sys.stderr)
        return 2
    script = script_of(args[0])
    tests = tests_for(script, slow)
    if not tests:
        if lines:   # what changed has no test: a test missing, not a run that failed
            print(f"mutate: no test names {Path(script).name}: no test notices any change of lines "
                  f"{', '.join(map(str, sorted(lines)))}", file=sys.stderr)
            return run.LEFT
        print(f"mutate: no test names {Path(script).name}: every change would survive", file=sys.stderr)
        return 1 if lines is None else 0
    if not shutil.which("uvx"):
        print("mutate: uv is not installed, so universalmutator cannot run (https://docs.astral.sh/uv/)",
              file=sys.stderr)
        return 1
    if not run.memory(script):
        return 1
    print(f"mutate {script}: with {len(tests)} tests" + (" (--slow: whole test files)" if slow else ""))
    where = Path(tempfile.mkdtemp(prefix="kiz-mutate-"))
    try:
        run._checkout_files(where / "w0")
        before, took = _run_tests(where / "w0", tests)
        if before.returncode != 0:
            print(f"mutate: the tests do not pass before any change:\n{(before.stdout + before.stderr)[-3000:]}",
                  file=sys.stderr)
            return 1
        original = (where / "w0" / script).read_text(encoding="utf-8").splitlines()
        only = lines
        usable: list[tuple[Path, list[str]]] = []
        skipped = {"comment": 0, "not bash": 0, "no change": 0}
        for m in _mutants(where, script):
            lines = m.read_text(encoding="utf-8").splitlines()
            if reason := why_not_run(original, lines):
                skipped[reason] += 1
            elif only is None or _changed(original, lines)[0] + 1 in only:
                usable.append((m, lines))
        n = min(run.WORKERS, os.cpu_count() or 2, max(len(usable), 1))
        copies: queue.Queue[Path] = queue.Queue()
        copies.put(where / "w0")
        for k in range(1, n):
            shutil.copytree(where / "w0", where / f"w{k}", symlinks=True)
            copies.put(where / f"w{k}")
        timeout = took * 10 + 30

        def one(m: Path) -> str:
            copy = copies.get()
            target = copy / script
            try:
                shutil.copyfile(m, target)   # the whole changed script over the last one; keeps the script's mode
                try:
                    r, _ = _run_tests(copy, tests, timeout)
                except subprocess.TimeoutExpired:
                    return "timeout"
                if r.returncode == 5:   # unittest ran no test: the change broke the run itself, not a test
                    return "other"
                return "killed" if r.returncode != 0 else "survived"
            finally:
                copies.put(copy)

        with concurrent.futures.ThreadPoolExecutor(n) as pool:
            states = list(pool.map(one, [m for m, _ in usable]))
        survived = [lines for (_, lines), s in zip(usable, states) if s == "survived"]
        shown = SHOWN if only is None else len(survived)
        for lines in survived[:shown]:
            changed = _changed(original, lines)
            print(f"--- survived: {function_at(original, changed[0])}, line {changed[0] + 1}")
            for i in changed:
                if i < len(original):
                    print(f"-{original[i]}")
                if i < len(lines):
                    print(f"+{lines[i]}")
        if len(survived) > shown:
            print(f"... and {len(survived) - shown} more")
        same = f", {skipped['no change']} the same as the script" if skipped["no change"] else ""
        print(f"mutate {script}: {sum(skipped.values())} more not run: {skipped['comment']} in a comment, "
              f"{skipped['not bash']} bash cannot read{same}")
        if only is not None:
            print(f"mutate {script}: the changes of the {len(only)} lines changed since {since} only")
        print(f"mutate {script}: {len(states)} changes: {states.count('killed')} noticed by a test, "
              f"{states.count('survived')} not noticed, {states.count('timeout')} timed out, {states.count('other')} other")
        if "other" in states:
            return 1
        return run.LEFT if only is not None and "survived" in states else 0
    finally:
        shutil.rmtree(where, ignore_errors=True)

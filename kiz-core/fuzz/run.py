"""./dev fuzz: Atheris over kiz-core's fuzz targets (fuzz/fuzz_<name>.py), each for a while.

    python3 -m fuzz.run (from kiz-core) [--all | --targets a,b | --changed FILE... | --base REF] [--seconds N] [--keep]

Which targets: --all; --targets by name; --changed the repo paths a change touched; --base the paths changed since
that ref (git). A target runs when a file it reaches changed: its own file, what it imports of kiz_core and fuzz/
(followed through every import, inside functions too), the scripts it names in REACHES (a target of a shell
function: bash is not imported), or its kept inputs. The fuzz tools themselves (any
fuzz/*.py, or ATHERIS_VERSION in versions.env) run them all: that is also the first run, the folder being new.

The fuzzer starts from fuzz/corpus/<name>/. Without --keep it works on a copy (./dev ci: the commit stays as it was);
with --keep the inputs that reach new code are added there, to be committed. An input that breaks a target is kept
in a new folder of the run's own (in $KIZ_FUZZ_CRASHES, else the temporary folder: outside ./dev ci's clone, which
is removed), and the run fails with the target's exception. When git cannot compare with the base, every target runs.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KIZ_CORE = Path(__file__).resolve().parents[1]
REPO = KIZ_CORE.parent
FUZZ = KIZ_CORE / "fuzz"
SECONDS = 60
PYTHON = "3.14"
# the longest input a target is given: what each reads at most (libFuzzer's default is about the largest seed, so a
# 1 MiB body would never be tried); the others take lines or files of a few KB
MAX_LEN = {"otlp_gateway": 1 << 20, "metrics": 1 << 20, "agent_files": 1 << 20}
MAX_LEN_DEFAULT = 64 << 10


def targets() -> list[str]:
    return sorted(p.stem.removeprefix("fuzz_") for p in FUZZ.glob("fuzz_*.py"))


def _module_file(name: str) -> Path | None:
    """kiz_core.x.y or fuzz.x -> its file (a package's __init__.py); None for any other module."""
    if name.split(".")[0] not in ("kiz_core", "fuzz"):
        return None
    base = KIZ_CORE.joinpath(*name.split("."))
    for p in (base.with_suffix(".py"), base / "__init__.py"):
        if p.is_file():
            return p
    return None


def _imports(path: Path) -> set[str]:
    """The kiz_core and fuzz modules a file imports anywhere in it, and the packages they are in."""
    pkg = ".".join(path.relative_to(KIZ_CORE).with_suffix("").parts)
    if path.name != "__init__.py":
        pkg = pkg.rpartition(".")[0]
    else:
        pkg = pkg.removesuffix(".__init__")
    out: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                up = pkg.split(".")[: len(pkg.split(".")) - (node.level - 1)]
                base = ".".join([*up, base] if base else up)
            names = [base] + [f"{base}.{a.name}" for a in node.names]   # "from . import sca": a module or a name
        for n in names:
            parts = n.split(".")
            out.update(".".join(parts[:i]) for i in range(1, len(parts) + 1))
    return out


def _reaches(path: Path) -> set[str]:
    """The repo paths a target names in REACHES = ("scripts/...", ...): the shell scripts it runs."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "REACHES" for t in node.targets):
            value = ast.literal_eval(node.value)
            if not (isinstance(value, tuple) and all(isinstance(v, str) for v in value)):
                raise ValueError(f"{path}: REACHES is not a tuple of paths")
            return set(value)
    return set()


def kiz_files(target: str) -> set[str]:
    """Repo paths of every file the target reaches: kiz-core's by its imports, and the scripts it names."""
    seen: set[Path] = set()
    todo = [FUZZ / f"fuzz_{target}.py"]
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        for name in _imports(p):
            f = _module_file(name)
            if f is not None and f not in seen:
                todo.append(f)
    return {str(p.relative_to(REPO)) for p in seen} | _reaches(FUZZ / f"fuzz_{target}.py")


def _atheris(versions: str | None) -> str | None:
    for line in (versions or "").splitlines():
        if line.startswith("ATHERIS_VERSION="):
            return line.partition("=")[2].strip()
    return None


def chosen(changed: list[str], versions_before: str | None, versions_now: str) -> tuple[list[str], str]:
    """(the targets a change reaches, why), from the repo paths it touched and versions.env before and now."""
    names = targets()
    tools = [c for c in changed if c.startswith("kiz-core/fuzz/") and c.endswith(".py")]
    if tools:
        return names, f"the fuzz tools changed ({', '.join(sorted(tools))}): every target"
    if "versions.env" in changed and (versions_before is None or _atheris(versions_before) != _atheris(versions_now)):
        return names, f"Atheris {_atheris(versions_before)} -> {_atheris(versions_now)}: every target"
    out, why = [], []
    for name in names:
        kept = (f"kiz-core/fuzz/corpus/{name}/", f"kiz-core/fuzz/crashes/{name}/")
        hit = sorted(c for c in changed if c in kiz_files(name) or c.startswith(kept))
        if hit:
            out.append(name)
            why.append(f"{name} ({', '.join(hit)})")
    return out, ("reached by the change: " + "; ".join(why)) if why else "no target reaches the change"


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True, check=True).stdout


def _paths(out: str) -> set[str]:
    return set(filter(None, out.split("\0")))   # -z: a name with spaces or quoted by git stays whole


def _since(base: str) -> tuple[list[str], str | None] | None:
    """The paths changed since the merge base with ref (committed, staged or not), and versions.env there; None
    when git cannot tell (no such ref)."""
    try:
        mb = _git("merge-base", "HEAD", base).strip()
        changed = _paths(_git("diff", "--name-only", "-z", mb)) | _paths(
            _git("ls-files", "--others", "--exclude-standard", "-z"))
    except subprocess.CalledProcessError:
        return None
    try:
        before = _git("show", f"{mb}:versions.env")
    except subprocess.CalledProcessError:
        before = None
    return sorted(changed), before


# the input run again without Atheris; what it raised, and where in kiz-core, goes to the file argv[3] apart from
# what the target prints (the exception's message shows the input, over any lines it likes)
REPLAY = """import importlib, json, logging, os, sys, traceback
logging.disable(logging.CRITICAL)
try:
    importlib.import_module('fuzz.fuzz_' + sys.argv[1]).one(open(sys.argv[2], 'rb').read())
except BaseException as e:
    root = os.getcwd() + os.sep
    frames = [(f.filename[len(root):], f.lineno, f.name) for f in traceback.extract_tb(e.__traceback__)
              if f.filename.startswith(root)]
    with open(sys.argv[3], 'w') as out:
        json.dump({'raised': type(e).__name__, 'frames': frames}, out)
    raise
"""
# the runner's own lines a target's exception could look like: weekly.py reads these, never the target's text
TARGET_SAYS = "    | "
SAFE_NAME = re.compile(r"[\w<>.]+\Z")
SAFE_PATH = re.compile(r"[\w./-]+\Z")


def kept_name(name: str, n: int) -> str:
    """The name an input is kept under: libFuzzer's own (crash-<sha1>), or input-<n> when it is not a plain one (its
    path is printed on a line of the runner's, which a line break in the name would split)."""
    return name if re.fullmatch(r"\w[\w.-]*", name) else f"input-{n}"


def _theirs(text: str) -> str:
    """What a target (or Atheris, which prints the input) said, each line marked as not the runner's."""
    return "\n".join(TARGET_SAYS + line for line in text.splitlines())


def _where(record: Path) -> list[str]:
    """The runner's lines on what the replay raised and where in kiz-core, from the replay's own record."""
    try:
        got = json.loads(record.read_text(encoding="utf-8"))
        raised, frames = got["raised"], got["frames"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    out = [f"  raised: {raised}"] if isinstance(raised, str) and SAFE_NAME.match(raised) else []
    shown = [f"{f}:{n} in {fn}" for f, n, fn in frames
             if isinstance(f, str) and SAFE_PATH.match(f) and isinstance(n, int) and isinstance(fn, str)
             and SAFE_NAME.match(fn)]
    if shown:
        out.append("  where: " + " → ".join(shown))
    return out


def fuzz_one(name: str, seconds: int, keep: bool, version: str, crashes: Path) -> bool:
    corpus = FUZZ / "corpus" / name
    with tempfile.TemporaryDirectory(prefix=f"kiz-fuzz-{name}-") as tmp:
        work = corpus if keep else Path(tmp) / "corpus"
        links = [p for p in corpus.rglob("*") if p.is_symlink()] if corpus.is_dir() else []
        if links:   # an input is a file of its own, never another file of this machine
            print(f"fuzz {name}: the corpus has links ({', '.join(map(str, links))}): remove them", file=sys.stderr)
            return False
        if not keep:
            shutil.copytree(corpus, work) if corpus.is_dir() else work.mkdir()
        out = Path(tmp) / "out"
        out.mkdir()
        cmd = ["uv", "run", "--no-project", "--quiet", "--python", PYTHON, "--with", f"atheris=={version}",
               "python", "-m", "fuzz.harness", name, str(work), f"-max_total_time={seconds}",
               f"-artifact_prefix={out}/", "-timeout=10", "-rss_limit_mb=2048", "-print_final_stats=0",
               f"-max_len={MAX_LEN.get(name, MAX_LEN_DEFAULT)}"]
        # the targets' own folders go in this run's (libFuzzer ends the process without Python's atexit)
        r = subprocess.run(cmd, cwd=KIZ_CORE, capture_output=True, text=True,
                           env={**os.environ, "PYTHONPATH": str(KIZ_CORE), "TMPDIR": tmp})
        broken = sorted(out.iterdir())
        if r.returncode == 0 and not broken:
            print(f"fuzz {name}: ok ({seconds} s, {len(list(work.iterdir()))} inputs in the corpus)")
            return True
        dest = crashes / name
        dest.mkdir(exist_ok=True)
        kept = []
        for n, f in enumerate(broken, 1):
            if f.is_symlink() or not f.is_file():
                continue
            k = dest / kept_name(f.name, n)
            with open(f, "rb") as src, open(k, "xb") as dst:   # a new file: never one already there
                shutil.copyfileobj(src, dst)
            kept.append(k)
        print(f"fuzz {name}: BROKEN (Atheris exit {r.returncode})", file=sys.stderr)
        if not kept:   # no input: Atheris itself stopped (a timeout of the run, memory): its last words
            print(_theirs("\n".join(r.stderr.strip().splitlines()[-25:])), file=sys.stderr)
        for k in kept:
            # the target's exception, from the input run again without Atheris (Atheris does not print it for an
            # input of the corpus it starts from)
            record = Path(tmp) / "raised.json"
            record.unlink(missing_ok=True)
            again = subprocess.run([sys.executable, "-c", REPLAY, name, str(k), str(record)], cwd=KIZ_CORE,
                                   capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(KIZ_CORE)},
                                   timeout=120)
            print(_theirs("\n".join((again.stderr.strip() or "(it raised nothing when run again: a timeout or memory)")
                                    .splitlines()[-30:])), file=sys.stderr)
            for line in _where(record):
                print(line, file=sys.stderr)
            print(f"  the input: {k}\n  once fixed, keep it so every ./dev test replays it:"
                  f" cp {k} kiz-core/fuzz/crashes/{name}/", file=sys.stderr)
        return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="./dev fuzz")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--targets")
    ap.add_argument("--changed", nargs="+")
    ap.add_argument("--base")
    ap.add_argument("--seconds", type=int, default=SECONDS)
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args(argv)
    versions_now = (REPO / "versions.env").read_text(encoding="utf-8")
    version = _atheris(versions_now)
    if not version:
        print("fuzz: ATHERIS_VERSION is missing from versions.env", file=sys.stderr)
        return 1
    if a.all:
        names, why = targets(), "--all"
    elif a.targets:
        names, why = a.targets.split(","), "--targets"
    elif a.changed:
        names, why = chosen(a.changed, versions_now, versions_now)
    else:
        base = a.base or "origin/main"
        since = _since(base)
        if since is None:   # not known what changed: every target, rather than none
            names, why = targets(), f"git cannot compare with {base} here: every target"
        else:
            names, why = chosen(*since, versions_now)
    print(f"fuzz: {why}")
    unknown = [n for n in names if not (FUZZ / f"fuzz_{n}.py").is_file()]
    if unknown:
        print(f"fuzz: no such target: {', '.join(unknown)} (there are: {', '.join(targets())})", file=sys.stderr)
        return 2
    if not shutil.which("uv"):
        print("fuzz: uv is not installed, so Atheris cannot run (https://docs.astral.sh/uv/)", file=sys.stderr)
        return 1
    # a folder of this run's own, only its user's (a fixed name in /tmp could be another user's); outside ./dev ci's
    # clone, which is removed
    crashes = Path(tempfile.mkdtemp(prefix="kiz-fuzz-crashes-", dir=os.environ.get("KIZ_FUZZ_CRASHES") or None))
    ok = [fuzz_one(n, a.seconds, a.keep, version, crashes) for n in names]
    return 0 if all(ok) else 1


if __name__ == "__main__":
    sys.exit(main())

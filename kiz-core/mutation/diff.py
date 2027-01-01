"""What changed since origin/main, for ./dev mutate with no file: the files, their lines, and the functions those
lines are in (named as mutmut names them: x_name, xǁClassǁname)."""

from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _git(*args: str) -> str:
    r = subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"mutate: git {' '.join(args)} failed: {r.stderr.strip()}")
    return r.stdout


def base(ref: str = "origin/main") -> str:
    """The commit this branch left ref at (the changes of the branch and of the checkout are after it)."""
    return _git("merge-base", ref, "HEAD").strip()


def changed_files(since: str) -> list[str]:
    """Files changed since the commit, committed or not, and new files; deleted ones are left out."""
    names = set(_git("diff", "--no-ext-diff", "--name-only", "--diff-filter=d", since).split("\n"))
    names |= set(_git("ls-files", "-o", "--exclude-standard").split("\n"))
    return sorted(n for n in names if n and (REPO / n).is_file())


def changed_lines(path: str, since: str) -> set[int]:
    """The lines (from 1) of the file as it is now that are new or changed since the commit: every line of a new
    file."""
    if path in _git("ls-files", "-o", "--exclude-standard", "--", path).split("\n"):
        return set(range(1, len((REPO / path).read_text(encoding="utf-8").splitlines()) + 1))
    out: set[int] = set()
    # --no-ext-diff: a diff.external of the user's (difftastic) prints no @@ lines
    hunks = _git("diff", "--no-ext-diff", "--no-color", "-U0", since, "--", path)
    for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", hunks, re.M):
        start, count = int(m.group(1)), int(m.group(2) or 1)
        out |= set(range(start, start + count))
    return out


def functions_at(source: str, lines: set[int]) -> set[str]:
    """The functions and methods (mutmut's names: x_name, xǁClassǁname) that hold any of the lines, decorators
    included. A line outside them (an import, a constant) is in no function: mutmut does not change it."""
    out: set[str] = set()

    def holds(node: ast.AST) -> bool:
        first = min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))])
        return any(first <= n <= (node.end_lineno or node.lineno) for n in lines)

    for node in ast.parse(source).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and holds(node):
            out.add(f"x_{node.name}")
        elif isinstance(node, ast.ClassDef):
            for fn in node.body:
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and holds(fn):
                    out.add(f"xǁ{node.name}ǁ{fn.name}")
    return out

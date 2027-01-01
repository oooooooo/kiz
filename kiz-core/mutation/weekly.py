"""./dev weekly's GitHub issue: what the week's fuzz and mutation found, read from the run's report.

    python3 -m mutation.weekly <report> <fuzz exit> <mutation exit> <body file>   (from kiz-core of the clone checked)

Prints the issue's title and writes its body; exits 4, writing nothing, when fuzz and mutation could not run here at
all (uv missing: nothing was checked, so there is nothing in kiz to fix). The body stands alone (the conversation that fixes it cannot read
this PC's report): each change no test notices with its file, function, line and the change, each fuzz target that
broke with where it broke and where its input is kept on this PC, and the tools' own words of what they could not
check. Nothing of a fuzz input is copied (its bytes, the exception's message, which shows them): a public issue
must not carry what an input held. The body stays within GitHub's limit, saying how many were left out.
"""

from __future__ import annotations

import ast
import re
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path

from mutation.run import _function_of

KIZ_CORE = Path(__file__).resolve().parents[1]
LIMIT = 60000   # GitHub takes 65536 characters in a body; the rest is room for what is said of the cut


@dataclass
class Found:
    commits: list[str] = field(default_factory=list)
    mutants: list[str] = field(default_factory=list)       # one Markdown item each
    broken: list[str] = field(default_factory=list)        # fuzz targets that broke, one item each
    unchecked: list[str] = field(default_factory=list)     # the tools' lines on what they could not check


SURVIVED = re.compile(r"^--- (survived|no test runs it|survived, slowly): (.+)$")
# what is taken of a broken target: the runner's own lines (fuzz/run.py), which say what the input raised and where
# in kiz-core from the replay's record. The target's own words (the exception's message shows the input, and may run
# over lines that look like anything) come marked "    | " and are never read
RAISED = re.compile(r"^  raised: ([\w.]+)$")
FRAME = re.compile(r"^([\w./-]+):(\d+) in ([\w<>.]+)$")
# what fuzz and mutation say when they could not run here at all (nothing checked, nothing in kiz to fix)
CANNOT_RUN = ("is not installed", "is missing from versions.env")
NOTHING_TO_FILE = 4


def _function(mutant: str) -> tuple[str, str, list[str]]:
    """kiz_core.x.xǁCǁf__mutmut_3 -> (kiz-core/kiz_core/x.py, C.f, [C, f])"""
    fn = _function_of(mutant)
    module = mutant.rpartition("__mutmut_")[0].removesuffix("." + fn)
    names = fn.removeprefix("x_").removeprefix("xǁ").split("ǁ")
    return "kiz-core/" + module.replace(".", "/") + ".py", ".".join(names), names


def _line(path: str, names: list[str], before: str) -> str:
    """The line of the code a change was made to, in the function it is in ("3 or 4" when the same code is on more
    than one; mutmut's diff does not say which); "?" when it cannot be found."""
    try:
        text = (KIZ_CORE.parent / path).read_text(encoding="utf-8")
        tree = ast.parse(text)
    except (OSError, SyntaxError, ValueError):
        return "?"
    nodes: list[ast.AST] = [tree]
    for name in names:
        nodes = [n for parent in nodes for n in ast.iter_child_nodes(parent)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == name]
    lines = text.splitlines()
    for same in (lambda a: a == before, lambda a: a.strip() == before.strip()):   # mutmut may move the indent
        found = [str(i + 1) for n in nodes for i in range(n.lineno - 1, n.end_lineno or n.lineno) if same(lines[i])]
        if found:
            return " or ".join(found)
    return "?"


def _fence(lines: list[str]) -> str:
    fence = "`" * max([3, *(len(m) + 1 for line in lines for m in re.findall(r"`+", line))])
    return f"{fence}diff\n" + "\n".join(lines) + f"\n{fence}"


def _mutant(source: str, head: str, change: list[str]) -> str:
    kind, what = SURVIVED.match(head).groups()
    before = next((line[1:] for line in change if line.startswith("-")), "")
    if source.startswith("scripts/"):   # bash: "<function>, line <n>"
        fn, _, line = what.rpartition(", line ")
        where = f"`{source}`: `{fn}`, line {line}"
    else:
        path, fn, names = _function(what)
        where = f"`{path}`: `{fn}`, line {_line(path, names, before)} (mutmut's `{what}`)"
    return f"- {where}: {kind}\n\n{_fence(change)}"


def _broken(target: str, lines: list[str]) -> str:
    raised = [m[1] for m in map(RAISED.match, lines) if m]
    frames = [f"`kiz-core/{m[1]}:{m[2]}` in `{m[3]}`" for line in lines if line.startswith("  where: ")
              for m in [FRAME.match(f) for f in line.removeprefix("  where: ").split(" → ")] if m]
    inputs = [line.split("the input: ", 1)[1] for line in lines if line.startswith("  the input: ")]
    out = [f"- fuzz target `{target}`" + (f": `{raised[-1]}`" if raised else "")]
    if frames:
        out.append("  - where: " + " → ".join(frames))
    for k in inputs:
        out.append(f"  - its input, on the PC that ran it (not copied here): `{k}`; once fixed, keep it so every "
                   f"`./dev test` replays it: `cp {shlex.quote(k)} kiz-core/fuzz/crashes/{target}/`")
    if not inputs:
        out.append("  - no input was kept: Atheris itself stopped (a timeout of the run, or memory). See the report")
    return "\n".join(out)


def read(report: str, fuzz_rc: int, mutate_rc: int) -> Found:
    found = Found()
    lines = report.splitlines()
    i = 1
    while i < len(lines) and lines[i].startswith("  "):   # the commits, under the first line
        found.commits.append(lines[i].strip())
        i += 1
    source = ""
    while i < len(lines):
        line = lines[i]
        if m := re.match(r"^mutate (\S+): ", line):
            source = m[1] if m[1].startswith("scripts/") else "kiz-core/" + m[1]
        if SURVIVED.match(line):
            change = []
            while i + 1 < len(lines) and lines[i + 1][:1] in ("-", "+") and not SURVIVED.match(lines[i + 1]):
                i += 1
                change.append(lines[i])
            found.mutants.append(_mutant(source, line, change))
        elif m := re.match(r"^fuzz (\S+): BROKEN", line):
            j = i + 1
            while j < len(lines) and not re.match(r"^(fuzz \S+: |mutate|dev weekly)", lines[j]):
                j += 1
            found.broken.append(_broken(m[1], lines[i + 1:j]))
            i = j - 1
        elif line.startswith(("mutate: no test imports", "mutate: no test names")):
            found.mutants.append(f"- {line.removeprefix('mutate: ')}")
        # the tools' own words of what they could not check, never the test output printed below them
        elif mutate_rc not in (0, 3) and (line.startswith("mutate: ")
                                          or re.match(r"^mutate \S+: mutmut did not finish checking ", line)):
            found.unchecked.append(line.rstrip(":"))
        elif fuzz_rc != 0 and (line.startswith("fuzz: ") and not line.startswith("fuzz: reached by")
                               and "no target reaches" not in line
                               or re.match(r"^fuzz \S+: ", line) and not re.match(r"^fuzz \S+: ok ", line)):
            found.unchecked.append(line)
        i += 1
    if fuzz_rc != 0 and not found.broken and not any(u.startswith("fuzz") for u in found.unchecked):
        found.unchecked.append(f"fuzz exited {fuzz_rc} without an input that broke a target")
    if mutate_rc not in (0, 3) and not any(u.startswith("mutate") for u in found.unchecked):
        found.unchecked.append(f"the mutation exited {mutate_rc}")
    return found


def nothing_to_file(found: Found) -> bool:
    """Only that fuzz or mutation could not run here (uv missing): nothing was checked, so nothing in kiz to fix."""
    return not found.mutants and not found.broken and all(any(c in u for c in CANNOT_RUN) for u in found.unchecked)


def title(found: Found, day: str, base: str, head: str) -> str:
    parts = []
    if found.mutants:
        parts.append(f"{len(found.mutants)} change{'s' * (len(found.mutants) != 1)} no test notices")
    if found.broken:
        parts.append(f"{len(found.broken)} fuzz target{'s' * (len(found.broken) != 1)} broke")
    if found.unchecked:
        parts.append("not all checked")
    return f"weekly check {day} {base}..{head}: " + ", ".join(parts)


def body(found: Found, report: str, base: str, head: str) -> str:
    head_text = (f"`./dev weekly` checked what main gained from `{base}` to `{head}`: fuzz of the targets the change "
                 f"reaches, and mutation of the changed functions (bash: lines). For each item, fix it (a test that "
                 f"notices the change, or the code), or write why it needs none; then close this issue.\n\n"
                 f"The whole report, on the PC that ran it: `{report}`\n")
    # the few and short first: the many changes no test notices are the ones cut at the limit (issue #120)
    sections = [("Commits", [f"- {c}" for c in found.commits]), ("Fuzz targets that broke", found.broken),
                ("Not checked", [f"- {u}" for u in found.unchecked]), ("Changes no test notices", found.mutants)]
    out, cut = [head_text], 0
    size = len(head_text)
    for name, items in sections:
        if not items:
            continue
        heading = f"\n## {name}\n\n"
        for k, item in enumerate(items):
            add = (heading if k == 0 else "") + item + ("\n" if name == "Commits" else "\n\n")
            if size + len(add) > LIMIT or cut:
                cut += 1
                continue
            out.append(add)
            size += len(add)
    if cut:
        out.append(f"\n{cut} more not shown here (GitHub's limit on an issue's size): see the report on the PC, "
                   f"`{report}`\n")
    return "".join(out)


def main(argv: list[str] | None = None) -> int:
    report, fuzz_rc, mutate_rc, body_file, day, base, head = sys.argv[1:] if argv is None else argv
    text = Path(report).read_text(encoding="utf-8", errors="replace")
    found = read(text, int(fuzz_rc), int(mutate_rc))
    if nothing_to_file(found):
        return NOTHING_TO_FILE
    Path(body_file).write_text(body(found, report, base, head), encoding="utf-8")
    print(title(found, day, base, head))
    return 0


if __name__ == "__main__":
    sys.exit(main())

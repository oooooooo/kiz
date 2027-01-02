"""What the fuzz targets of shell functions share: an input split into fields, and one function of a script run in
bash with the fields as its variables.

The fuzzer sees only this Python, not the bash it starts, so it does not follow bash's branches: the seeds hold the
real shapes (a list of files, a host name, an ossec.conf) and the fuzzer changes their bytes. Each target checks
what the function accepted against the rule the function is for, and raises when it does not hold."""

from __future__ import annotations

import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SEP = b"\x00"   # an environment variable cannot hold it, so no field loses a byte to the split


def fields(data: bytes, names: tuple[str, ...]) -> dict[str, str]:
    """<data> split at NUL into the fields <names> (missing ones empty), as text the way bash gets it."""
    parts = data.split(SEP)
    out = {}
    for i, name in enumerate(names):
        out[name] = parts[i].decode("utf-8", "surrogateescape") if i < len(parts) else ""
    return out


def join(values: dict[str, str], names: tuple[str, ...]) -> bytes:
    return SEP.join(values.get(n, "").encode("utf-8", "surrogateescape") for n in names)


def bash(script: Path, body: str, env: dict[str, str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    """<body> run in bash after sourcing <script> (its main does not run: sourced, not executed), with <env> only
    (LC_ALL is C unless <env> has it)."""
    clean = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
    clean.update({k: v.replace("\0", "") for k, v in env.items()})
    return subprocess.run(["bash", "-c", f'source "$KIZ_FUZZ_SCRIPT"\n{body}'],
                          env={**clean, "KIZ_FUZZ_SCRIPT": str(script)}, cwd=cwd, capture_output=True, timeout=30)

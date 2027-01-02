"""Words kiz puts into a command that another machine's login shell reads (scripts/lib/remote-quote.sh
kiz_remote_quote): a folder's name comes from the target. Each word must come out of bash and of dash (/bin/sh of
Ubuntu and Debian) as the bytes that went in, and nothing else may run."""

from __future__ import annotations

import subprocess

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "lib" / "remote-quote.sh"
REACHES = ("scripts/lib/remote-quote.sh",)
NAMES = ("a", "b")


def encode(**values: str) -> bytes:
    return shell.join(values, NAMES)


def one(data: bytes) -> None:
    f = shell.fields(data, NAMES)
    r = shell.bash(SCRIPT, 'kiz_remote_quote "$KIZ_FUZZ_A" "$KIZ_FUZZ_B"',
                   {"KIZ_FUZZ_A": f["a"], "KIZ_FUZZ_B": f["b"], "LC_ALL": "C.UTF-8"})   # as on a user's PC
    assert r.returncode == 0 and not r.stderr, r.stderr[-300:]
    want = b"".join(v.encode("utf-8", "surrogateescape") + b"\0" for v in (f["a"], f["b"]))
    for sh in ("bash", "dash"):
        # no PATH, and only printf (a builtin): a word that got out of its quotes finds no program to run
        got = subprocess.run([f"/bin/{sh}".encode(), b"-c", b"printf '%s\\0' " + r.stdout], env={"PATH": "/nonexistent"},
                             cwd="/", capture_output=True, timeout=30)
        assert (got.returncode, got.stdout, got.stderr) == (0, want, b""), f"{sh} read {r.stdout!r} as {got.stdout!r}: {got.stderr[-200:]!r}"

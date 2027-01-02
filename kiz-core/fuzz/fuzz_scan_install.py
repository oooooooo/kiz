"""What ./kiz scan <target> reads from outside before it sets up the Wazuh agent (scripts/scan-install.sh): the key kiz
server answers with (key_is_for: sent to the target only when it is one key of the form kiz makes, for that target),
the Wazuh agent's package version the target says it has (is_newer: kiz never takes it back to an older one; epoch
and release count), and the
"<name>=<value>" lines the target answers its checks with (fact: the first line of that name, nothing else), and what
of a target's lines reaches the PC's terminal (no_control)."""

from __future__ import annotations

import base64
import binascii
import re

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "scan-install.sh"
REACHES = ("scripts/scan-install.sh", "scripts/lib/ui.sh")
NAMES = ("key", "host", "have", "want", "facts", "name")
VERSION = r"[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}"


def encode(**values: str) -> bytes:
    key = base64.b64encode(b"007 app01 any " + b"0123456789abcdef" * 4).decode()
    return shell.join({"key": key, "host": "app01", "have": "4.14.9-1", "want": "4.14.10",
                       "facts": "sudo=free\ninstalled=4.14.9-1\nreach=ok\n", "name": "installed", **values}, NAMES)


def one(data: bytes) -> None:
    f = {k: v.replace("\0", "") for k, v in shell.fields(data, NAMES).items()}
    r = shell.bash(SCRIPT, 'set +e\nsource "${KIZ_FUZZ_SCRIPT%/*}/lib/ui.sh"\nkey_is_for "$KIZ_FUZZ_KEY" "$KIZ_FUZZ_HOST"; echo "key=$?"\n'
                           'is_newer "$KIZ_FUZZ_HAVE" "$KIZ_FUZZ_WANT"; echo "newer=$?"\n'
                           'printf "fact=%s\\n" "$(fact "$KIZ_FUZZ_FACTS" "$KIZ_FUZZ_NAME" | base64 -w0)"\n'
                           'printf "shown=%s\\n" "$(no_control "$KIZ_FUZZ_FACTS" | base64 -w0)"',
                   {"KIZ_FUZZ_KEY": f["key"], "KIZ_FUZZ_HOST": f["host"], "KIZ_FUZZ_HAVE": f["have"],
                    "KIZ_FUZZ_WANT": f["want"], "KIZ_FUZZ_FACTS": f["facts"], "KIZ_FUZZ_NAME": f["name"]})
    out = dict(x.split("=", 1) for x in r.stdout.decode().splitlines() if "=" in x)
    assert r.returncode == 0 and set(out) == {"key", "newer", "fact", "shown"}, (r.returncode, r.stderr[-300:])
    if out["key"] == "0":
        try:
            line = base64.b64decode(f["key"], validate=True)
        except binascii.Error:
            raise AssertionError(f"took {f['key'][:80]!r}, which is not base64") from None
        m = re.fullmatch(rb"[0-9]{3,8} ([A-Za-z0-9._-]+) any [0-9a-f]{64}", line)
        assert m and m[1].decode() == f["host"], f"took the key {line[:120]!r} for {f['host']!r}"
    m = re.fullmatch(rf"(?:([0-9]{{1,9}}):)?({VERSION})(?:-([0-9]{{1,9}}))?", f["have"])
    w = re.fullmatch(rf"(?:([0-9]{{1,9}}):)?({VERSION})", f["want"])
    if m and w:
        # an epoch is newer than none; no release is release 1; this kiz installs <want>-1
        have = (int(m[1] or 0), *map(int, m[2].split(".")), int(m[3] or 1))
        want = (int(w[1] or 0), *map(int, w[2].split(".")), 1)
        assert out["newer"] == ("0" if have > want else "1"), f"{f['have']!r} against {f['want']!r}: {out['newer']}"
    else:
        assert out["newer"] == "2", f"read a version in {f['have']!r} / {f['want']!r}: {out['newer']}"
    # the names scan-install.sh asks for are plain words (awk -v would read a backslash in one as an escape)
    if re.fullmatch(r"[a-z]+", f["name"]):
        got = base64.b64decode(out["fact"]).decode("utf-8", "surrogateescape")
        want = next((l[len(f["name"]) + 1:] for l in f["facts"].split("\n") if l.startswith(f["name"] + "=")), "")
        assert got.rstrip("\n") == want.rstrip("\n"), f"fact {f['name']!r}: {got!r}, not {want!r}"
    shown = base64.b64decode(out["shown"])
    assert not re.search(rb"[\x00-\x08\x0b-\x1f\x7f]|\xc2[\x80-\x9f]", shown), f"a terminal acts on {shown!r}"
    said = f["facts"].encode("utf-8", "surrogateescape")
    if not re.search(rb"[\x00-\x08\x0b-\x1f\x7f]|\xc2[\x80-\x9f]", said):
        assert shown.rstrip(b"\n") == said.rstrip(b"\n"), f"{said!r} became {shown!r}"

"""The scan's checks of kiz's CrowdSec (scripts/lib/crowdsec.sh): a value from versions.env that goes into the line
the user runs as root (crowdsec_pin_ok), and the kiz-stamp a target sends back, which a broken-into target may fill
with anything (crowdsec_stamp_is_this_kizs). A value is taken only in its own shape; a stamp is this kiz's only when
it is exactly what this kiz's line writes."""

from __future__ import annotations

import re

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "lib" / "crowdsec.sh"
REACHES = ("scripts/lib/crowdsec.sh",)
NAMES = ("name", "value", "stamp")
SHAPES = {"CROWDSEC_VERSION": r"[0-9]+\.[0-9]+\.[0-9]+", "CROWDSEC_HUB_COMMIT": r"[0-9a-f]{40}",
          "CROWDSEC_SECLISTS_COMMIT": r"[0-9a-f]{40}", "CROWDSEC_SHA256_LINUX_X64": r"[0-9a-f]{64}"}


def encode(**values: str) -> bytes:
    return shell.join({"name": "CROWDSEC_VERSION", "value": "1.8.2", "stamp": wanted(), **values}, NAMES)


def wanted() -> str:
    """The stamp this kiz's line writes, from versions.env and scripts/crowdsec-items.txt."""
    pins = dict(x.split("=", 1) for x in (shell.REPO / "versions.env").read_text().splitlines()
                if x.startswith("CROWDSEC_") and "=" in x)
    items = [x for x in (shell.REPO / "scripts" / "crowdsec-items.txt").read_text().splitlines()
             if x.split() and not x.startswith("#")]
    return (f"crowdsec {pins['CROWDSEC_VERSION']} {pins['CROWDSEC_HUB_COMMIT']} {pins['CROWDSEC_SECLISTS_COMMIT']}\n"
            + "\n".join(items))


def one(data: bytes) -> None:
    f = {k: v.replace("\0", "") for k, v in shell.fields(data, NAMES).items()}
    r = shell.bash(SCRIPT, 'crowdsec_pin_ok "$KIZ_FUZZ_NAME" "$KIZ_FUZZ_VALUE"; echo "pin=$?"\n'
                           'crowdsec_stamp_is_this_kizs "$KIZ_FUZZ_STAMP"; echo "stamp=$?"',
                   {"KIZ_FUZZ_NAME": f["name"], "KIZ_FUZZ_VALUE": f["value"], "KIZ_FUZZ_STAMP": f["stamp"]},
                   cwd=shell.REPO)
    out = dict(x.split("=", 1) for x in r.stdout.decode().split())
    assert r.returncode == 0 and set(out) == {"pin", "stamp"}, (r.returncode, r.stderr[-300:])
    if out["pin"] == "0":
        shape = SHAPES.get(f["name"])
        assert shape and re.fullmatch(shape, f["value"]), f"took {f['name']}={f['value']!r}"
    assert (out["stamp"] == "0") == (f["stamp"] == wanted()), f"stamp {f['stamp'][:80]!r}: {out['stamp']}"

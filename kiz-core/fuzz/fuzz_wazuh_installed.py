"""./kiz scan's check on the PC and the setup as root read the Wazuh agent's package with one function
(scripts/wazuh-agent-setup.sh kiz_wazuh_installed): what dpkg-query or rpm says (given here by the input) gives the
installed version only for a package dpkg calls installed (or any version rpm gives), nothing for one removed with
its settings left or not there, "broken" for one dpkg left halfway, and "unknown" when the tool failed."""

from __future__ import annotations

import tempfile
from pathlib import Path

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "wazuh-agent-setup.sh"
REACHES = ("scripts/wazuh-agent-setup.sh",)
NAMES = ("tool", "says", "rc")


def encode(**values: str) -> bytes:
    return shell.join({"tool": "dpkg-query", "says": "install ok installed 4.14.10-1", "rc": "0", **values}, NAMES)


def one(data: bytes) -> None:
    f = {k: v.replace("\0", "") for k, v in shell.fields(data, NAMES).items()}
    tool = "rpm" if f["tool"] == "rpm" else "dpkg-query"
    rc = f["rc"] if f["rc"] in ("0", "1", "2") else "0"
    with tempfile.TemporaryDirectory() as tmp:
        b = Path(tmp)
        (b / tool).write_text(f'#!/bin/bash\nprintf "%s" "$KIZ_FUZZ_SAYS"\nexit {rc}\n')
        (b / tool).chmod(0o755)
        # only the stand-in: no other package tool of this machine answers
        r = shell.bash(SCRIPT, f'PATH="{b}"\nkiz_wazuh_installed; echo "rc=$?"', {"KIZ_FUZZ_SAYS": f["says"]})
    out = r.stdout.decode("utf-8", "surrogateescape")
    assert out.endswith("rc=0\n"), (r.returncode, out[-200:], r.stderr[-300:])
    said = out[:-len("rc=0\n")]
    says = f["says"].rstrip("\n")   # what $(...) gives the function
    if tool == "rpm":
        if rc == "0":
            want = says.removeprefix("(none):") + "\n"
        else:
            want = "" if says == "package wazuh-agent is not installed" else "unknown\n"
    elif rc == "2":
        want = "unknown\n"
    elif says == "":   # 1 is "no such package": what it said is read all the same
        want = ""
    elif " ok installed " in says:
        want = says.rsplit(" ", 1)[-1] + "\n"
    elif " not-installed" in says or " config-files " in says:
        want = ""
    else:
        want = "broken\n"
    assert said == want, f"{tool} said {f['says']!r} (exit {rc}), read as {said!r}, not {want!r}"

"""The setup finds the kiz agent the Wazuh agent runs from ossec.conf's kiz-agent block
(scripts/wazuh-agent-setup.sh kiz_agent_set_there), to copy its Betterleaks or keep that set: whatever ossec.conf
holds (given here by the input), the folder it names is /opt/kiz-agent itself or one set right under
/opt/kiz-agent/sets, under the root it was given, or none."""

from __future__ import annotations

import re
import tempfile
from pathlib import Path

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "wazuh-agent-setup.sh"
REACHES = ("scripts/wazuh-agent-setup.sh",)
NAMES = ("conf",)


def encode(**values: str) -> bytes:
    return shell.join({"conf": "<!-- kiz-agent: begin (written by scripts/wazuh-agent-setup.sh) -->\n<ossec_config>\n"
                               "  <wodle name=\"command\">\n    <command>/opt/kiz-agent/sets/AbC123xy/kiz-agent</command>\n"
                               "  </wodle>\n</ossec_config>\n<!-- kiz-agent: end -->\n", **values}, NAMES)


def one(data: bytes) -> None:
    f = shell.fields(data, NAMES)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "root"
        (root / "var/ossec/etc").mkdir(parents=True)
        (root / "var/ossec/etc/ossec.conf").write_bytes(f["conf"].replace("\0", "").encode("utf-8", "surrogateescape"))
        r = shell.bash(SCRIPT, 'kiz_agent_set_there "$KIZ_FUZZ_ROOT"; echo "rc=$?"', {"KIZ_FUZZ_ROOT": str(root)})
    out = r.stdout.decode("utf-8", "surrogateescape")
    assert out.endswith("rc=0\n"), (r.returncode, out[-200:], r.stderr[-300:])
    said = out[:-len("rc=0\n")]
    if said:
        assert re.fullmatch(re.escape(str(root)) + r"/opt/kiz-agent(/sets/[A-Za-z0-9]+)?\n", said), \
            f"named a folder that is no set of kiz's: {said!r}"

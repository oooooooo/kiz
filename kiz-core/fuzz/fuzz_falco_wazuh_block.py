"""The Falco line's block in the Wazuh agent's ossec.conf (scripts/falco-agent-setup.sh kiz_falco_block_ok,
kiz_falco_wazuh_block). The rest of ossec.conf is written by people and other tools, so the input is any ossec.conf.
The line takes a file with no kiz-falco marks, or with one begin mark and one end mark after it, each alone on its
line; any other file is left as it was (fuzz/ossec_block.py). Writing the block gives the other lines as they were,
then the one block."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fuzz import shell
from fuzz.ossec_block import lines, without_block

SCRIPT = shell.REPO / "scripts" / "falco-agent-setup.sh"
REACHES = ("scripts/falco-agent-setup.sh",)
BLOCK = [b"<!-- kiz-falco: begin (written by scripts/falco-agent-setup.sh; replaced on every run) -->",
         b"<ossec_config>", b"  <localfile>", b"    <log_format>json</log_format>",
         b"    <location>/var/log/kiz-falco/events.json</location>", b"  </localfile>", b"</ossec_config>",
         b"<!-- kiz-falco: end -->"]


def one(data: bytes) -> None:
    if b"\0" in data:
        return   # a file with NUL bytes is no text file: Wazuh would not read it either
    with tempfile.TemporaryDirectory() as d:
        conf = Path(d) / "ossec.conf"
        conf.write_bytes(data)
        os.chmod(conf, 0o640)
        r = shell.bash(SCRIPT, 'KIZ_WAZUH_CONF="$KIZ_FUZZ_CONF"\nkiz_falco_wazuh_block',
                       {"KIZ_FUZZ_CONF": str(conf)})
        kept = without_block(data, "kiz-falco")
        if kept is None:
            assert r.returncode != 0 and b"nothing was changed here" in r.stderr, r.stderr[-300:]
            assert conf.read_bytes() == data, "a file with marks kiz does not know was changed"
            return
        assert r.returncode == 0, r.stderr[-300:]
        assert lines(conf.read_bytes()) == kept + BLOCK, "writing the block changed another line"
        assert conf.read_bytes().endswith(b"\n")
        assert oct(os.stat(conf).st_mode & 0o777) == oct(0o640), "the file's mode changed"
        assert not [p for p in os.listdir(d) if ".kiz." in p], "a temporary file was left"

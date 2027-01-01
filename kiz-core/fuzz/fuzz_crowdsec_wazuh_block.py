"""The CrowdSec line's block in the Wazuh agent's ossec.conf (scripts/crowdsec-agent-setup.sh kiz_cs_block_ok,
kiz_cs_wazuh_block add|remove). The rest of ossec.conf is written by people and other tools, so the input is any
ossec.conf. The line takes a file with no kiz-crowdsec marks, or with one begin mark and one end mark after it, each
alone on its line; any other file is left as it was (fuzz/ossec_block.py). Adding gives one block and keeps every other
line; removing it again gives the file without the lines from the begin mark's to the end mark's."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from fuzz import shell
from fuzz.ossec_block import lines as _lines
from fuzz.ossec_block import without_block as _without

SCRIPT = shell.REPO / "scripts" / "crowdsec-agent-setup.sh"
REACHES = ("scripts/crowdsec-agent-setup.sh",)
BEGIN, END = b"<!-- kiz-crowdsec: begin", b"<!-- kiz-crowdsec: end -->"


def without_block(data: bytes) -> list[bytes] | None:
    return _without(data, "kiz-crowdsec")


def one(data: bytes) -> None:
    if b"\0" in data:
        return   # a file with NUL bytes is no text file: Wazuh would not read it either
    with tempfile.TemporaryDirectory() as d:
        conf = Path(d) / "ossec.conf"
        conf.write_bytes(data)
        os.chmod(conf, 0o640)
        env = {"KIZ_FUZZ_CONF": str(conf), "KIZ_FUZZ_LOCK": str(Path(d) / "lock")}
        body = ('KIZ_WAZUH_CONF="$KIZ_FUZZ_CONF" KIZ_WAZUH_CONF_LOCK="$KIZ_FUZZ_LOCK"\n'
                'kiz_cs_wazuh_block add && cp "$KIZ_WAZUH_CONF" "$KIZ_WAZUH_CONF.added" && kiz_cs_wazuh_block remove')
        r = shell.bash(SCRIPT, body, env)
        kept = without_block(data)
        if kept is None:
            assert r.returncode != 0 and b"nothing was changed here" in r.stderr, r.stderr[-300:]
            assert conf.read_bytes() == data, "a file with marks kiz does not know was changed"
            return
        assert r.returncode == 0, r.stderr[-300:]
        added = (Path(d) / "ossec.conf.added").read_bytes()
        assert sum(BEGIN in x for x in _lines(added)) == 1 and sum(END in x for x in _lines(added)) == 1, added[-300:]
        assert without_block(added) == kept, "adding the block changed another line"
        assert re.search(rb"<location>/var/lib/kiz-crowdsec/alerts/alerts\.json</location>", added)
        assert _lines(conf.read_bytes()) == kept, "removing the block changed another line"
        assert BEGIN not in conf.read_bytes()
        assert oct(os.stat(conf).st_mode & 0o777) == oct(0o640), "the file's mode changed"
        assert not [p for p in os.listdir(d) if ".kiz." in p], "a temporary file was left"

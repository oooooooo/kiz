"""The root process ./kiz scan runs on a target says it is ready for the Wazuh key only where sudo does not record what
the commands it runs read (scripts/wazuh-agent-setup.sh kiz_wazuh_from_pc_ok): sudo's own list of its settings for
the user (sudo -l -U, given here by the input) must hold no log_input or log_stdin flag and no LOG_INPUT tag, and the
user's name must be a plain one, and the list must be sudo's list of that user's settings."""

from __future__ import annotations

import re
import tempfile
from pathlib import Path

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "wazuh-agent-setup.sh"
REACHES = ("scripts/wazuh-agent-setup.sh",)
NAMES = ("says", "user")


def encode(**values: str) -> bytes:
    return shell.join({"says": "Matching Defaults entries for admin on app01:\n    env_reset, !log_input, use_pty\n",
                       "user": "admin", **values}, NAMES)


def records(says: str) -> bool:
    """What sudo's list says: a log_input or log_stdin flag on (not !), or a LOG_INPUT: tag."""
    flags = re.split(r"[ \t\n\v\f\r,]+", says)   # [[:space:]] of the C locale the setup runs in
    return any(x in ("log_input", "log_stdin") for x in flags) or re.search(r"(^|[^A-Z_])LOG_INPUT:", says) is not None


def one(data: bytes) -> None:
    f = {k: v.replace("\0", "") for k, v in shell.fields(data, NAMES).items()}
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "bin").mkdir()
        (t / "bin" / "sudo").write_text('#!/bin/bash\nprintf "%s" "$KIZ_FUZZ_SAYS"\n')
        (t / "bin" / "sudo").chmod(0o755)
        r = shell.bash(SCRIPT, f'set +e\nPATH="{t}/bin:$PATH"\nkiz_wazuh_from_pc_ok "$KIZ_FUZZ_ROOT"; echo "rc=$?"',
                       {"KIZ_FUZZ_SAYS": f["says"], "KIZ_SUDO_USER": f["user"], "KIZ_FROM_PC": "1",
                        "KIZ_FUZZ_ROOT": str(t / "root"), "WAZUH_AGENT_NAME": "app01"})
    rc = r.stdout.decode().strip().rsplit("rc=", 1)[-1]
    assert rc in ("0", "1"), (r.returncode, r.stdout[-200:], r.stderr[-300:])
    if rc == "0":
        assert re.fullmatch(r"[A-Za-z0-9._-]+", f["user"]), f"went on for the user {f['user']!r}"
        assert not records(f["says"]), f"went on where sudo says {f['says'][:200]!r}"
        assert re.search(rf"(?m)^(Matching Defaults entries for|User) {re.escape(f['user'])}( |$)", f["says"]), \
            f"went on with no list of {f['user']!r}'s settings: {f['says'][:200]!r}"

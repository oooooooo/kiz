"""The CrowdSec line's check that it runs on the machine it is for (scripts/crowdsec-agent-setup.sh kiz_on_target):
the host name the scan read (KIZ_TARGET_HOSTNAME, in the line) against this machine's (hostname -f, else hostname,
given here by the input). It may go on only when the line has a name of its own (not empty, not localhost), this
machine has one, and they are the same machine: equal, or the same short name when one side has no domain."""

from __future__ import annotations

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "crowdsec-agent-setup.sh"
REACHES = ("scripts/crowdsec-agent-setup.sh",)
NAMES = ("want", "full", "short")

# hostname as the input says: -f prints the full name, without it the short one
HOSTNAME = 'hostname() { if [[ "${1:-}" == -f ]]; then printf "%s\\n" "$KIZ_FUZZ_FULL"; else printf "%s\\n" "$KIZ_FUZZ_SHORT"; fi; }'


def encode(**values: str) -> bytes:
    return shell.join({"want": "app01.example", "full": "app01.example", "short": "app01", **values}, NAMES)


def _lower(s: str) -> str:
    return "".join(c.lower() if "A" <= c <= "Z" else c for c in s)   # tr in the C locale: ASCII only


def one(data: bytes) -> None:
    f = {k: v.replace("\0", "") for k, v in shell.fields(data, NAMES).items()}
    r = shell.bash(SCRIPT, f'{HOSTNAME}\nkiz_on_target "$KIZ_FUZZ_WANT" app01',
                   {"KIZ_FUZZ_WANT": f["want"], "KIZ_FUZZ_FULL": f["full"], "KIZ_FUZZ_SHORT": f["short"]})
    if r.returncode != 0:
        assert b"nothing was changed here" in r.stderr, r.stderr[-300:]
        return
    # $(...) drops the last newlines, as the script reads the name
    full, short = f["full"].rstrip("\n"), f["short"].rstrip("\n")
    here = short if full == "" or full.startswith("localhost") else full
    want = f["want"]
    assert want and not want.startswith("localhost"), f"went on with the line's name {want!r}"
    assert here, f"went on for {want!r} on a machine with no name"
    a, b = _lower(here), _lower(want.rstrip("\n"))   # the script reads the line's name with $(...) too
    same_short = ("." not in a or "." not in b) and a.split(".")[0] == b.split(".")[0] and a.split(".")[0] != ""
    assert a == b or same_short, f"went on for {want!r} on {here!r}"

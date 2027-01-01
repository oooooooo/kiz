"""The OTel line's values (scripts/otel-agent-setup.sh kiz_otel_inputs), which root takes from the line the user
pastes: the server's name, kiz server's address and ports, the versions and the sha256s. What it accepts must be safe
for root to put in paths, URLs, the Collector's settings and messages: each value of its own characters only, a name
that is not one kiz keeps for itself, and ports that are numbers of 1 to 65535."""

from __future__ import annotations

import re

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "otel-agent-setup.sh"
REACHES = ("scripts/otel-agent-setup.sh",)
NAMES = ("name", "server", "ca_port", "otlp_port", "otelcol", "step", "sha1", "sha2", "sha3", "sha4")
GOOD = {"name": "app01", "server": "kiz.example", "ca_port": "9000", "otlp_port": "4318", "otelcol": "0.166.0",
        "step": "0.31.0", "sha1": "1" * 64, "sha2": "2" * 64, "sha3": "3" * 64, "sha4": "4" * 64}
KEPT = {"kiz-server", "kiz-otlp", "kiz-ca", "localhost"}


def encode(**values: str) -> bytes:
    return shell.join({**GOOD, **values}, NAMES)


def one(data: bytes) -> None:
    f = shell.fields(data, NAMES)
    env = {"OTEL_HOSTNAME": f["name"], "KIZ_SERVER": f["server"], "KIZ_CA_PORT": f["ca_port"],
           "KIZ_OTLP_PORT": f["otlp_port"], "OTELCOL_VERSION": f["otelcol"], "STEP_VERSION": f["step"],
           "OTELCOL_SHA256_LINUX_X64": f["sha1"], "OTELCOL_SHA256_LINUX_ARM64": f["sha2"],
           "STEP_SHA256_LINUX_X64": f["sha3"], "STEP_SHA256_LINUX_ARM64": f["sha4"]}
    r = shell.bash(SCRIPT, "kiz_otel_inputs", env)
    if r.returncode != 0:
        assert r.returncode == 1 and r.stdout == b"", (r.returncode, r.stderr[-300:])
        assert b"nothing was changed here" in r.stderr or r.stderr.startswith(b"not a "), r.stderr[-300:]
        return
    assert r.stderr == b"", r.stderr[-300:]
    # accepted: each value the shape the rest of the line puts in paths, URLs and messages
    env = {k: v.replace("\0", "") for k, v in env.items()}
    name = env["OTEL_HOSTNAME"]
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,127}", name), name
    assert name.lower() not in KEPT, name
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", env["KIZ_SERVER"]), env["KIZ_SERVER"]
    for p in ("KIZ_CA_PORT", "KIZ_OTLP_PORT"):
        assert re.fullmatch(r"[0-9]{1,5}", env[p]) and 1 <= int(env[p], 10) <= 65535, env[p]
    for v in ("OTELCOL_VERSION", "STEP_VERSION"):
        assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", env[v]), env[v]
    for s in ("OTELCOL_SHA256_LINUX_X64", "OTELCOL_SHA256_LINUX_ARM64", "STEP_SHA256_LINUX_X64",
              "STEP_SHA256_LINUX_ARM64"):
        assert re.fullmatch(r"[0-9a-f]{64}", env[s]), env[s]

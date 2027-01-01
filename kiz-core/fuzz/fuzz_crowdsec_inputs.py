"""The CrowdSec line's values (scripts/crowdsec-agent-setup.sh kiz_cs_inputs), which root takes from the line the user
pastes: the server's name, the version, the sha256, the two commits and the list of files to download. What it
accepts must be safe for root to use: names and versions of their own characters only, and every file of the list
saved inside kiz's folder (no .., no /) under a path a URL takes as it is."""

from __future__ import annotations

import base64
import gzip
import posixpath
import re

from fuzz import shell

SCRIPT = shell.REPO / "scripts" / "crowdsec-agent-setup.sh"
REACHES = ("scripts/crowdsec-agent-setup.sh",)
NAMES = ("name", "version", "sha", "hub", "seclists", "items", "raw")
GOOD = {"name": "app01", "version": "1.8.2", "sha": "5" * 64, "hub": "6" * 40, "seclists": "7" * 40}
SEG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*")


def encode(**values: str) -> bytes:
    return shell.join({**GOOD, "items": "a" * 64 + " hub parsers/s01-parse/x.yaml\n", **values}, NAMES)


def _inside(base: str, rel: str) -> bool:
    full = posixpath.normpath(posixpath.join(base, rel))
    return full.startswith(base + "/") and ".." not in rel.split("/") and not rel.startswith("/")


def one(data: bytes) -> None:
    f = shell.fields(data, NAMES)
    if f["raw"]:
        packed = f["items"]   # the field as the line's value itself: base64 or not, gzip or not
    else:
        packed = base64.b64encode(gzip.compress(f["items"].encode("utf-8", "surrogateescape"), mtime=0)).decode()
    env = {"CROWDSEC_AGENT_NAME": f["name"], "CROWDSEC_VERSION": f["version"], "CROWDSEC_SHA256_LINUX_X64": f["sha"],
           "CROWDSEC_HUB_COMMIT": f["hub"], "CROWDSEC_SECLISTS_COMMIT": f["seclists"], "KIZ_CROWDSEC_ITEMS_GZ": packed}
    r = shell.bash(SCRIPT, 'kiz_cs_inputs\nprintf "%s" "$KIZ_CS_ITEMS"', env)
    if r.returncode != 0:
        assert b"nothing was changed here" in r.stderr or r.stderr.startswith(b"not a "), r.stderr[-300:]
        return
    # accepted: each value the shape the rest of the line puts in paths, URLs and messages
    env = {k: v.replace("\0", "") for k, v in env.items()}
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,127}", env["CROWDSEC_AGENT_NAME"]), env["CROWDSEC_AGENT_NAME"]
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", env["CROWDSEC_VERSION"]), env["CROWDSEC_VERSION"]
    assert re.fullmatch(r"[0-9a-f]{64}", env["CROWDSEC_SHA256_LINUX_X64"])
    for c in ("CROWDSEC_HUB_COMMIT", "CROWDSEC_SECLISTS_COMMIT"):
        assert re.fullmatch(r"[0-9a-f]{40}", env[c]), env[c]
    lines = [x for x in r.stdout.decode("utf-8", "surrogateescape").split("\n") if x.strip(" \t")]
    assert lines, "an empty list was accepted"
    for line in lines:
        # as bash's read -r sum kind path name splits it (spaces and tabs; the rest of the line into name)
        parts = line.strip(" \t").split(None, 3)
        assert len(parts) >= 3, line
        sum_, kind, path = parts[:3]
        name = parts[3].strip(" \t") if len(parts) > 3 else ""
        assert re.fullmatch(r"[0-9a-f]{64}", sum_), line
        assert all(SEG.fullmatch(s) for s in path.split("/")) and ".." not in path, line
        if kind == "hub":
            assert not name and path.endswith(".yaml") and path.split("/")[0] in ("parsers", "scenarios"), line
            assert _inside("/opt/kiz-crowdsec/etc", path), line
        else:
            assert kind == "sec-lists", line
            assert SEG.fullmatch(name) and ".." not in name, line
            assert _inside("/opt/kiz-crowdsec/data", name), line

"""What the quick tests of the lines root runs on a target server (scripts/*-agent-setup.sh) share: the script is
sourced (its main does not run) in bash as root of a user namespace (unshare -r), so the folders a test makes are
root's and the system's own folders are another account's (nobody), with the script's paths pointing into a folder of
the test. The commands that would reach the server (uname, systemctl, getent, id, curl) are stand-ins on PATH."""

import base64
import gzip
import hashlib
import io
import shlex
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
# by its full path: a test may put a stand-in unshare on the line's PATH
UNSHARE = shutil.which("unshare") or "/usr/bin/unshare"


def packed(text: str) -> str:
    """A list as a line carries it: gzip, base64."""
    return base64.b64encode(gzip.compress(text.encode(), mtime=0)).decode()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tgz(members: dict[str, bytes], mode=0o644) -> bytes:
    """A release archive: each member a file of <mode>."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


class Server:
    """A folder standing for the target server, with stand-ins for its commands. <paths> names the script's path
    variables, each set to a path in the folder; <env> is the line's values."""

    def __init__(self, cleanup, script: str, paths: dict[str, str], env: dict[str, str]):
        self.script = REPO / "scripts" / script
        tmp = tempfile.TemporaryDirectory()
        cleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.paths = {name: self.root / rel for name, rel in paths.items()}
        self.env = dict(env)
        self.fake("uname", '[[ "$*" == -r ]] && echo 6.8.0-test || echo x86_64')
        self.fake("systemctl", "exit 0")
        self.fake("getent", "exit 2")   # no such user
        self.fake("id", "exit 1")

    def fake(self, name: str, body: str) -> None:
        f = self.bin / name
        f.write_text("#!/bin/bash\n" + body + "\n")
        f.chmod(0o755)

    def serve(self, files: dict[str, bytes], args_to: Path | None = None) -> None:
        """curl stands in for the internet: it writes the file of the URL it is given to -o (no such URL: exit 22, as
        curl -f does for a 404), and its arguments one a line to <args_to>; with KIZ_CURL_RC it fails with that code."""
        q = shlex.quote
        web = self.root / "web"
        web.mkdir(exist_ok=True)
        body = [f"printf '%s\\n' \"$@\" > {q(str(args_to))}" if args_to else "",
                'while (( $# )); do [[ "$1" == -o ]] && out="$2"; url="$1"; shift; done',
                '[[ -n "${KIZ_CURL_RC:-}" ]] && exit "$KIZ_CURL_RC"']
        for i, (url, data) in enumerate(files.items()):
            (web / str(i)).write_bytes(data)
            body.append(f'[[ "$url" == {q(url)} ]] && cp {q(str(web / str(i)))} "$out" && exit 0')
        self.fake("curl", "\n".join(body + ["exit 22"]))

    def run(self, body: str, **env: str) -> subprocess.CompletedProcess:
        """<body> in bash, as root of a user namespace, after the script is sourced with its paths in this folder."""
        paths = " ".join(f"{name}={shlex.quote(str(p))}" for name, p in self.paths.items())
        return subprocess.run([UNSHARE, "-r", "bash", "-c", f'source "$KIZ_TEST_SCRIPT"\n{paths}\n{body}'],
                              env={"PATH": f"{self.bin}:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                                   "HOME": str(self.root), "KIZ_TEST_SCRIPT": str(self.script), **self.env, **env},
                              capture_output=True, text=True, timeout=60)

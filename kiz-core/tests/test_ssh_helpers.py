"""scripts/lib/target-ssh.sh and scripts/lib/kiz-server.sh, which ./kiz scan and ./kiz remove source, with a stand-in
ssh (tests/test_scan_install.py logs in for real)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LIB = Path(__file__).resolve().parents[2] / "scripts" / "lib"


class Helpers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "bin").mkdir()
        ssh = self.dir / "bin" / "ssh"
        ssh.write_text(f'#!{sys.executable}\nimport json, os, sys\n'
                       f'open({str(self.dir / "ssh.log")!r}, "a").write(json.dumps(sys.argv[1:]) + "\\n")\n'
                       'print("ssh says"); print("ssh complains", file=sys.stderr)\n'
                       'sys.exit(int(os.environ.get("SSH_RC", "0")))\n')
        ssh.chmod(0o755)

    def bash(self, lib: str, script: str, **env: str) -> subprocess.CompletedProcess:
        """script after sourcing lib, as ./kiz's scripts do"""
        given = {k: v for k, v in os.environ.items() if k != "KIZ_SERVER"}
        return subprocess.run(["bash", "-c", f'set -euo pipefail; source "{LIB / lib}"; {script}'], cwd=self.dir,
                              capture_output=True, text=True, timeout=30,
                              env={**given, "SSH_RC": "0", "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", **env})

    def ssh_calls(self) -> list[list[str]]:
        log = self.dir / "ssh.log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


class TargetSshTest(Helpers):
    LIB_FILE = "target-ssh.sh"

    def test_the_connection_is_opened_in_the_background_and_a_login_that_fails_is_told(self):
        r = self.bash(self.LIB_FILE, 'kiz_ssh_open app01 /run/s && echo opened')
        self.assertEqual((r.returncode, r.stdout), (0, "ssh says\nopened\n"))
        [args] = self.ssh_calls()
        # -f: ssh goes to the background once logged in (else ./kiz scan would wait for ever); -N: no command
        self.assertEqual(args[-4:], ["-f", "-N", "--", "app01"])
        self.assertIn("ControlPath=/run/s", args)
        self.assertNotEqual(self.bash(self.LIB_FILE, 'kiz_ssh_open app01 /run/s', SSH_RC="255").returncode, 0)

    def test_a_command_goes_through_that_connection_only_and_its_result_comes_back(self):
        r = self.bash(self.LIB_FILE, "kiz_ssh /run/s app01 cat '/srv/my app/Gemfile.lock' || echo \"ssh: $?\"", SSH_RC="3")
        self.assertEqual((r.returncode, r.stdout), (0, "ssh says\nssh: 3\n"))
        [args] = self.ssh_calls()
        self.assertEqual(args[-4:], ["--", "app01", "cat", "/srv/my app/Gemfile.lock"])
        # ProxyCommand=false: with the checked connection gone, ssh does not log in anew
        for option in ("ControlMaster=no", "ControlPath=/run/s", "ProxyCommand=false", "StrictHostKeyChecking=yes",
                       "ForwardAgent=no"):
            self.assertEqual(args[args.index(option) - 1], "-o")

    def test_the_connection_is_closed_at_the_end_so_none_is_left_on_the_pc(self):
        path = self.dir / "s"
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(str(path))
            for rc in ("0", "255"):   # 255: it had ended by itself; the scan's own result stands
                r = self.bash(self.LIB_FILE, f'kiz_ssh_close "{path}" app01; echo went on', SSH_RC=rc)
                self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "went on\n", ""))
        self.assertEqual(self.ssh_calls(), [["-o", f"ControlPath={path}", "-O", "exit", "--", "app01"]] * 2)

    def test_a_connection_that_was_never_opened_is_not_closed(self):
        r = self.bash(self.LIB_FILE, f'kiz_ssh_close "{self.dir}/none" app01; echo went on')
        self.assertEqual((r.returncode, r.stdout, self.ssh_calls()), (0, "went on\n", []))


class KizServerNameTest(Helpers):
    LIB_FILE = "kiz-server.sh"

    def test_a_folder_named_dot_kiz_server_names_none(self):
        (self.dir / ".kiz-server").mkdir()
        r = self.bash(self.LIB_FILE, "kiz_server_name")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))


if __name__ == "__main__":
    unittest.main()

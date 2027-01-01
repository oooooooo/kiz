"""./kiz agent-key --copy zabbix <host>: one target's own Zabbix key, made on kiz server and put on the clipboard
of the PC the user runs it on. The path is the real one: ./kiz -> scripts/agent-key.sh -> ./kiz core
zabbix-host-key -> docker compose run kiz-bootstrap (a stand-in that runs the real kiz-core against a stand-in
Zabbix) -> the clipboard."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests.test_bootstrap import PSK, SELF
from tests.test_kiz_cli import KizCliBase, copy_ui_lib
from tests.test_zabbix_hostkey import MASTER, expected_key
from tests.tools import missing

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "kiz-core"

# docker compose run --rm --no-deps -T kiz-bootstrap <command...>: runs kiz-core's main as the container would
# (its environment from .env, as compose.yaml hands it over), against a stand-in Zabbix kept in zabbix.pickle
RUNNER = r'''
import contextlib, os, pickle, sys
from pathlib import Path
from unittest import mock
sys.path[:0] = [sys.argv[1]]
from kiz_core import __main__ as cli
from tests.test_zabbix_hostkey import installed
state = Path(sys.argv[2])
api = pickle.loads(state.read_bytes()) if state.exists() else installed()
env = dict(l.split("=", 1) for l in Path(sys.argv[3]).read_text().splitlines() if "=" in l)
want = ("KIZ_ZABBIX_ADMIN_PASSWORD", "KIZ_ZABBIX_AGENT_PSK", "KIZ_ZABBIX_SELF_PSK", "KIZ_ZABBIX_AGENT_MASTER_KEY")
with mock.patch.dict(os.environ, {k: env.get(k, "") for k in want}, clear=True), \
        mock.patch("kiz_core.zabbix.api.ZabbixAPI", side_effect=lambda *a, **k: api), \
        mock.patch.object(api, "wait_ready", create=True, return_value="8.0.0"):
    rc = cli.main(sys.argv[4:])
state.write_bytes(pickle.dumps(api))
sys.exit(rc)
'''

DOCKER = r'''#!/usr/bin/env bash
d="$(dirname "$0")"
printf '%s\n' "$*" >> "$d/docker.calls"
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  if [[ "${args[*]:i:5}" == "run --rm --no-deps -T kiz-bootstrap" ]]; then
    [[ -n "${DOCKER_SAYS:-}" ]] && { echo "$DOCKER_SAYS"; exit 0; }
    [[ -n "${DOCKER_ERR:-}" ]] && { echo "$DOCKER_ERR" >&2; exit "${DOCKER_RC:-1}"; }
    # kiz-bootstrap's own command (CMD bootstrap): its result, as bootstrap prints it
    (( ${#args[@]} > i + 5 )) || { echo '{"mediatypes": []}'; exit 0; }
    exec python3 -I "$d/runner.py" "$KIZ_CORE" "$d/zabbix.pickle" "$KIZ_ROOT/.env" "${args[@]:i+5}"
  fi
done
'''


def clipboard(bin_):
    (bin_ / "clip.exe").write_text(f'#!/usr/bin/env bash\ncat > {bin_}/clipboard\n')
    (bin_ / "clip.exe").chmod(0o755)
    (bin_ / "powershell.exe").write_text(f'#!/usr/bin/env bash\n[[ "$*" == *Get-Clipboard* ]] && '
                                         f'{{ cat {bin_}/clipboard; printf "\\r\\n"; }}\n')
    (bin_ / "powershell.exe").chmod(0o755)


class ZabbixKeyOnKizServerTest(KizCliBase):
    """On kiz server (where .env is)."""

    def setUp(self):
        super().setUp()
        self._installed()
        (self.root / ".env").write_text(f"KIZ_ZABBIX_ADMIN_PASSWORD=pw\nKIZ_ZABBIX_AGENT_PSK={PSK}\n"
                                        f"KIZ_ZABBIX_SELF_PSK={SELF}\nKIZ_ZABBIX_AGENT_MASTER_KEY={MASTER}\n")
        shutil.copy(REPO / "scripts" / "agent-key.sh", self.root / "scripts" / "agent-key.sh")
        (self.root / "bin" / "runner.py").write_text(RUNNER)
        (self.root / "bin" / "docker").write_text(DOCKER)
        clipboard(self.root / "bin")
        self.env.update(KIZ_CORE=str(CORE), KIZ_ROOT=str(self.root), KIZ_CLIPBOARD_SECONDS="0")

    def calls(self):
        f = self.root / "bin" / "docker.calls"
        return f.read_text() if f.exists() else ""

    def zabbix(self):
        import pickle
        return pickle.loads((self.root / "bin" / "zabbix.pickle").read_bytes())

    def test_copy_puts_the_server_s_own_key_on_the_clipboard_and_makes_its_host(self):
        r = self.kiz("agent-key", "--copy", "zabbix", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        key = (self.root / "bin" / "clipboard").read_text()
        self.assertEqual(key, expected_key("app01"))
        self.assertNotIn(key, r.stdout + r.stderr + self.calls())         # not shown, not in any argument
        self.assertNotIn(MASTER, r.stdout + r.stderr + self.calls())
        self.assertIn("Zabbix key of app01", r.stdout)
        self.assertIn("Agent key:", r.stdout)                             # where to paste it
        h = next(h for h in self.zabbix().hosts.values() if h["host"] == "app01")
        self.assertEqual((h["tls_psk"], h["tls_accept"]), (key, "2"))
        # the admin password stays in the one-shot container: the key is made by kiz-bootstrap
        self.assertIn("run --rm --no-deps -T kiz-bootstrap zabbix-host-key -- app01", self.calls())

    def test_the_key_is_never_printed_to_a_terminal(self):
        import pty
        main, sub = pty.openpty()
        r = subprocess.run([str(self.root / "kiz"), "agent-key", "--print", "zabbix", "app01"], stdout=sub,
                           stderr=subprocess.PIPE, text=True, env=self.env, cwd=tempfile.gettempdir(), timeout=30)
        os.close(sub)
        os.close(main)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz agent-key --copy zabbix app01", r.stderr)
        self.assertEqual(self.calls(), "")

    def test_kiz_core_s_command_never_prints_the_key_to_a_terminal_either(self):
        import pty
        main, sub = pty.openpty()
        r = subprocess.run([str(self.root / "kiz"), "core", "zabbix-host-key", "app01"], stdout=sub,
                           stderr=subprocess.PIPE, text=True, env=self.env, cwd=tempfile.gettempdir(), timeout=30)
        os.close(sub)
        os.close(main)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz agent-key --copy zabbix app01", r.stderr)
        self.assertEqual(self.calls(), "")

    def test_kiz_core_s_command_run_by_hand_waits_for_the_lock_too(self):
        if shutil.which("flock") is None:
            missing(self, "flock", "install util-linux (Debian/Ubuntu: apt install util-linux; macOS: brew install util-linux)")
        lock = self.root / "config" / ".wazuh-agents.lock"
        holder = subprocess.Popen(["flock", str(lock), "sleep", "5"])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        r = subprocess.run([str(self.root / "kiz"), "core", "zabbix-host-key", "app01"], capture_output=True,
                           text=True, env={**self.env, "KIZ_LOCK_SECONDS": "1"}, cwd=tempfile.gettempdir(), timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertIn("another ./kiz agent-key", r.stderr)
        self.assertNotIn("kiz-bootstrap", self.calls())

    def test_what_is_not_a_key_is_not_handed_out(self):
        for said in ("", "not a key", "ab" * 15, "zabbix error: host.create: failed"):
            with self.subTest(said=said):
                r = subprocess.run([str(self.root / "kiz"), "agent-key", "--print", "zabbix", "app01"],
                                   capture_output=True, text=True, env={**self.env, "DOCKER_SAYS": said or " "},
                                   cwd=tempfile.gettempdir(), timeout=30)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")

    def test_a_kiz_server_whose_kiz_core_is_older_says_to_update_it(self):
        # git pull on kiz server, ./kiz update not run yet: its kiz-core image has no zabbix-host-key
        r = subprocess.run([str(self.root / "kiz"), "agent-key", "--copy", "zabbix", "app01"], capture_output=True,
                           text=True, cwd=tempfile.gettempdir(), timeout=30,
                           env={**self.env, "DOCKER_RC": "2", "DOCKER_ERR": "kiz-core: error: argument cmd: invalid "
                                "choice: 'zabbix-host-key' (choose from 'check-config', 'bootstrap')"})
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.root / "bin" / "clipboard").exists())
        self.assertIn("./kiz update", r.stderr)
        self.assertIn("older", r.stderr)

    def test_a_zabbix_that_does_not_answer_hands_out_nothing_and_says_so(self):
        r = subprocess.run([str(self.root / "kiz"), "agent-key", "--copy", "zabbix", "app01"], capture_output=True,
                           text=True, cwd=tempfile.gettempdir(), timeout=30,
                           env={**self.env, "DOCKER_ERR": "kiz: the Zabbix key of app01 was not made: Zabbix API not "
                                "ready after 300s"})
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.root / "bin" / "clipboard").exists())
        self.assertIn("Zabbix API not ready", r.stderr)

    def test_scan_reads_zabbix_while_a_key_is_being_made(self):
        # ./kiz scan must not wait for the lock: only the bootstrap and the key making change hosts
        if shutil.which("flock") is None:
            missing(self, "flock", "install util-linux (Debian/Ubuntu: apt install util-linux; macOS: brew install util-linux)")
        lock = self.root / "config" / ".wazuh-agents.lock"
        holder = subprocess.Popen(["flock", str(lock), "sleep", "5"])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        r = subprocess.run([str(self.root / "kiz"), "core", "zabbix-hosts"], capture_output=True, text=True,
                           env={**self.env, "KIZ_LOCK_SECONDS": "1"}, cwd=tempfile.gettempdir(), timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("exec -T kiz-core python -m kiz_core zabbix-hosts", self.calls())

    def test_a_name_the_line_cannot_take_is_refused_before_kiz_server_is_asked(self):
        for bad in ("-x", "user@app01", "app 01", "kiz-server"):
            with self.subTest(bad=bad):
                r = self.kiz("agent-key", "--print", "zabbix", bad)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")
                self.assertEqual(self.calls(), "")

    def test_the_key_every_server_shares_is_no_longer_handed_out(self):
        # it let one broken-into server send as any other (2026-11-21): each server gets its own key
        for args in (("--copy",), ("--print",)):
            with self.subTest(args=args):
                r = self.kiz("agent-key", *args)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn(PSK, r.stdout + r.stderr)
                self.assertIn("./kiz agent-key --copy zabbix <name>", r.stderr)
                self.assertFalse((self.root / "bin" / "clipboard").exists())
        # a PC with kiz from before asks kiz server for the shared key: it is told to update kiz there
        r = self.kiz("agent-key", "--print")
        self.assertIn("git pull", r.stderr)

    def test_it_waits_for_another_agent_key_or_update_and_then_stops(self):
        if shutil.which("flock") is None:
            missing(self, "flock", "install util-linux (Debian/Ubuntu: apt install util-linux; macOS: brew install util-linux)")
        lock = self.root / "config" / ".wazuh-agents.lock"
        holder = subprocess.Popen(["flock", str(lock), "sleep", "5"])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        for args in (("agent-key", "--print", "zabbix", "app01"), ("core", "bootstrap")):
            with self.subTest(args=args):
                r = subprocess.run([str(self.root / "kiz"), *args], capture_output=True, text=True,
                                   env={**self.env, "KIZ_LOCK_SECONDS": "1"}, cwd=tempfile.gettempdir(), timeout=30)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")
                self.assertIn("another ./kiz agent-key", r.stderr)
                self.assertNotIn("kiz-bootstrap", self.calls())

    def test_bootstrap_runs_once_the_lock_is_free(self):
        r = self.kiz("core", "bootstrap")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("run --rm --no-deps -T kiz-bootstrap", self.calls())


class ZabbixKeyFromAPcTest(unittest.TestCase):
    """On a PC (no .env): kiz server makes the key; the PC only copies it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "agent-key.sh", self.root / "scripts" / "agent-key.sh")
        copy_ui_lib(self.root)
        self.bin = Path(self.tmp.name) / "bin"
        self.bin.mkdir()
        clipboard(self.bin)

    def server_says(self, out, err="", rc=0):
        (self.root / "said.out").write_text(out)
        (self.root / "said.err").write_text(err)
        (self.root / "scripts" / "on-server.sh").write_text(
            '#!/usr/bin/env bash\nd="$(dirname "$0")/.."\nprintf "%s\\n" "$*" > "$d/asked"\n'
            f'cat "$d/said.out"\ncat "$d/said.err" >&2\nexit {rc}\n')
        (self.root / "scripts" / "on-server.sh").chmod(0o755)

    def copy(self, *args):
        return subprocess.run([str(self.root / "scripts" / "agent-key.sh"), "--copy", *args], capture_output=True,
                              text=True, cwd=tempfile.gettempdir(), timeout=30,
                              env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "KIZ_CLIPBOARD_SECONDS": "0"})

    def test_kiz_server_is_asked_for_that_server_s_key(self):
        key = expected_key("app01")
        self.server_says(key + "\n")
        r = self.copy("zabbix", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "asked").read_text(), "./kiz agent-key --print zabbix app01\n")
        self.assertEqual((self.bin / "clipboard").read_text(), key)
        self.assertNotIn(key, r.stdout + r.stderr)

    # kiz from before the servers' own keys
    BEFORE = REPO / "kiz-core" / "tests" / "fixtures" / "old-kiz" / "before-zabbix-host-keys" / "agent-key.sh"

    def old_server_says(self):
        """What kiz server's agent-key.sh from before this change says to --print zabbix app01 (run for real)."""
        old = Path(self.tmp.name) / "old-server"
        (old / "scripts").mkdir(parents=True)
        shutil.copy(self.BEFORE, old / "scripts" / "agent-key.sh")
        (old / "scripts" / "agent-key.sh").chmod(0o755)
        copy_ui_lib(old)
        (old / ".env").write_text(f"KIZ_ZABBIX_AGENT_PSK={PSK}\n")
        r = subprocess.run([str(old / "scripts" / "agent-key.sh"), "--print", "zabbix", "app01"], capture_output=True,
                           text=True, cwd=tempfile.gettempdir(), timeout=30)
        self.assertNotEqual(r.returncode, 0)
        return r.stdout, r.stderr, r.returncode

    def test_a_kiz_server_with_kiz_from_before_is_said_with_what_to_do_there(self):
        self.server_says(*self.old_server_says())
        r = self.copy("zabbix", "app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.bin / "clipboard").exists())
        self.assertIn("older", r.stderr)
        self.assertIn("./kiz update", r.stderr)
        self.assertIn("kiz server", r.stderr)


class MasterKeyEnvTest(unittest.TestCase):
    """./kiz install and ./kiz update (scripts/agent-key.sh env) make the master key the servers' keys come from."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "agent-key.sh", self.root / "scripts" / "agent-key.sh")
        copy_ui_lib(self.root)
        self.env_file = self.root / ".env"

    def env(self, text):
        self.env_file.write_text(text)
        self.env_file.chmod(0o600)
        r = subprocess.run([str(self.root / "scripts" / "agent-key.sh"), "env"], capture_output=True, text=True,
                           cwd=tempfile.gettempdir(), timeout=30)
        return r, dict(l.split("=", 1) for l in self.env_file.read_text().splitlines())

    def test_an_env_from_before_gets_a_master_key_and_keeps_the_rest(self):
        r, env = self.env(f"ZBX_DB_PASSWORD=x\nKIZ_ZABBIX_AGENT_PSK={PSK}\nKIZ_ZABBIX_SELF_PSK={SELF}\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        master = env["KIZ_ZABBIX_AGENT_MASTER_KEY"]
        self.assertRegex(master, r"^[0-9a-f]{64}$")
        self.assertNotIn(master, (PSK, SELF))
        self.assertNotIn(master, r.stdout + r.stderr)
        self.assertEqual((env["KIZ_ZABBIX_AGENT_PSK"], env["KIZ_ZABBIX_SELF_PSK"], env["ZBX_DB_PASSWORD"]),
                         (PSK, SELF, "x"))
        self.assertEqual(self.env_file.stat().st_mode & 0o777, 0o600)

    def test_the_master_key_is_kept_so_every_server_keeps_its_key(self):
        _, env = self.env(f"KIZ_ZABBIX_AGENT_PSK={PSK}\nKIZ_ZABBIX_AGENT_MASTER_KEY={MASTER}\n")
        self.assertEqual(env["KIZ_ZABBIX_AGENT_MASTER_KEY"], MASTER)

    def test_a_master_key_zabbix_keys_cannot_come_from_is_made_again_and_not_shown(self):
        for bad in ("abc", "g" * 64, PSK, SELF):
            with self.subTest(bad=bad[:6]):
                r, env = self.env(f"KIZ_ZABBIX_AGENT_PSK={PSK}\nKIZ_ZABBIX_SELF_PSK={SELF}\n"
                                  f"KIZ_ZABBIX_AGENT_MASTER_KEY={bad}\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertRegex(env["KIZ_ZABBIX_AGENT_MASTER_KEY"], r"^[0-9a-f]{64}$")
                self.assertNotIn(env["KIZ_ZABBIX_AGENT_MASTER_KEY"], (PSK, SELF))
                self.assertIn("KIZ_ZABBIX_AGENT_MASTER_KEY", r.stderr)
                self.assertNotIn(bad, r.stderr)


class MasterKeyComposeTest(unittest.TestCase):
    def test_only_the_one_shot_bootstrap_container_gets_the_master_key(self):
        text = (REPO / "compose.yaml").read_text()
        services, current = {}, None
        for line in text.splitlines():
            m = re.match(r"^  ([a-z0-9.-]+):\s*$", line)
            if m:
                current = m[1]
            if "KIZ_ZABBIX_AGENT_MASTER_KEY" in line and current:
                services.setdefault(current, []).append(line.strip())
        self.assertEqual(list(services), ["kiz-bootstrap"])
        self.assertEqual(services["kiz-bootstrap"],
                         ["KIZ_ZABBIX_AGENT_MASTER_KEY: ${KIZ_ZABBIX_AGENT_MASTER_KEY:-}"])
        # an .env from before has none until ./kiz update: ./kiz stop and ./kiz logs must still work then
        self.assertNotIn(":?", " ".join(services["kiz-bootstrap"]))


if __name__ == "__main__":
    unittest.main()

"""./kiz agent-key --copy otel <name>: a one-time token for one target server's certificate (docs/decisions.md 86.),
made by kiz's CA on kiz server (compose/step-ca/token.sh) and put on the clipboard of the PC the user runs it on.
The line on the target asks for it (OTel key:) and gets that server's certificate with it."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_kiz_cli import KizCliBase, copy_ui_lib
from tests.test_zabbix_agent_key_cli import clipboard

REPO = Path(__file__).resolve().parents[2]
# a token's form (three base64url parts), made up: not a real one
TOKEN = "sample-header.sample-claims.sample-signature_x"

# docker compose exec -T step-ca /kiz/token.sh <name>: kiz's CA answers with the token (TOKEN_SAYS: something else)
DOCKER = r'''#!/usr/bin/env bash
d="$(dirname "$0")"
printf '%s\n' "$*" >> "$d/docker.calls"
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  if [[ "${args[*]:i:6}" == "exec -T kiz-core python -m kiz_core" && "${args[i+6]}" == otel-token ]]; then
    [[ -n "${NOTE_FAIL:-}" ]] && { echo "$NOTE_FAIL" >&2; exit 1; }
    exit 0
  fi
  if [[ "${args[*]:i:4}" == "exec -T step-ca /kiz/token.sh" ]]; then
    [[ -n "${TOKEN_FAIL:-}" ]] && { echo "$TOKEN_FAIL" >&2; exit 1; }
    printf '%s\n' "${TOKEN_SAYS:-%s}"
    exit 0
  fi
done
'''.replace("%s}", TOKEN + "}")


class OtelKeyOnKizServerTest(KizCliBase):
    def setUp(self):
        super().setUp()
        self._installed()
        (self.root / ".env").write_text("KIZ_CA_PASSWORD=" + "c" * 64 + "\n")
        shutil.copy(REPO / "scripts" / "agent-key.sh", self.root / "scripts" / "agent-key.sh")
        (self.root / "bin" / "docker").write_text(DOCKER)
        clipboard(self.root / "bin")
        self.env.update(KIZ_CLIPBOARD_SECONDS="0")

    def calls(self):
        f = self.root / "bin" / "docker.calls"
        return f.read_text() if f.exists() else ""

    def clip(self):
        f = self.root / "bin" / "clipboard"
        return f.read_text() if f.exists() else None

    def test_copy_puts_the_server_s_one_time_token_on_the_clipboard(self):
        r = self.kiz("agent-key", "--copy", "otel", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.clip(), TOKEN)
        self.assertNotIn(TOKEN, r.stdout + r.stderr)
        self.assertIn("exec -T step-ca /kiz/token.sh app01", self.calls())
        self.assertIn("OTel key:", r.stdout)       # where the line on app01 asks for it
        self.assertIn("app01", r.stdout)

    def test_kiz_core_notes_that_the_server_was_given_a_token(self):
        """kiz-core makes a card for a server given a token whose values never came (kiz_core/otel_cards.py)."""
        r = self.kiz("agent-key", "--copy", "otel", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("exec -T kiz-core python -m kiz_core otel-token app01", self.calls())

    def test_a_token_kiz_core_could_not_note_is_not_handed_out(self):
        self.env["NOTE_FAIL"] = 'service "kiz-core" is not running'
        r = self.kiz("agent-key", "--copy", "otel", "app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNone(self.clip())
        self.assertIn("./kiz status", r.stderr)

    def test_a_kiz_core_from_before_is_said_with_the_update_to_run(self):
        self.env["NOTE_FAIL"] = "__main__.py: error: argument cmd: invalid choice: 'otel-token'"
        r = self.kiz("agent-key", "--copy", "otel", "app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNone(self.clip())
        self.assertIn("./kiz update", r.stderr)

    def test_the_token_is_never_printed_to_a_terminal(self):
        import pty
        main, sub = pty.openpty()
        r = subprocess.run([str(self.root / "kiz"), "agent-key", "--print", "otel", "app01"], stdout=sub,
                           stderr=subprocess.PIPE, text=True, env=self.env, cwd=tempfile.gettempdir(), timeout=30)
        os.close(sub)
        os.close(main)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz agent-key --copy otel app01", r.stderr)
        self.assertEqual(self.calls(), "")

    def test_kiz_server_s_own_name_and_names_kiz_does_not_give_get_no_token(self):
        for name in ("kiz-server", "kiz-otlp", "kiz-ca", "localhost", "LOCALHOST", "user@app01", "-x", "a", "10.0.0.1"):
            with self.subTest(name=name):
                r = self.kiz("agent-key", "--copy", "otel", name)
                self.assertNotEqual(r.returncode, 0)
                self.assertIsNone(self.clip())
        self.assertEqual(self.calls(), "")

    def test_something_that_is_not_a_token_is_not_copied(self):
        self.env["TOKEN_SAYS"] = "not a token"
        r = self.kiz("agent-key", "--copy", "otel", "app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNone(self.clip())
        self.assertNotIn("not a token", r.stdout)

    def test_a_ca_that_does_not_run_is_said_with_what_to_do(self):
        self.env["TOKEN_FAIL"] = 'service "step-ca" is not running'
        r = self.kiz("agent-key", "--copy", "otel", "app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNone(self.clip())
        self.assertIn("./kiz status", r.stderr)


class OtelKeyFromAPcTest(unittest.TestCase):
    """On a PC (no .env): kiz server's CA makes the token; the PC only copies it."""

    # kiz before the target servers' certificates: its agent-key.sh knows zabbix and wazuh only
    BEFORE = REPO / "kiz-core" / "tests" / "fixtures" / "old-kiz" / "before-otel-keys" / "agent-key.sh"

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

    def test_kiz_server_is_asked_for_that_server_s_token(self):
        self.server_says(TOKEN + "\n")
        r = self.copy("otel", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "asked").read_text(), "./kiz agent-key --print otel app01\n")
        self.assertEqual((self.bin / "clipboard").read_text(), TOKEN)
        self.assertNotIn(TOKEN, r.stdout + r.stderr)

    def test_a_kiz_server_with_kiz_from_before_is_said_with_what_to_do_there(self):
        """What kiz server's agent-key.sh from before this change says to --print otel app01 (run for real)."""
        old = Path(self.tmp.name) / "old-server"
        (old / "scripts").mkdir(parents=True)
        shutil.copy(self.BEFORE, old / "scripts" / "agent-key.sh")
        (old / "scripts" / "agent-key.sh").chmod(0o755)
        copy_ui_lib(old)
        (old / ".env").write_text("")
        said = subprocess.run([str(old / "scripts" / "agent-key.sh"), "--print", "otel", "app01"], capture_output=True,
                              text=True, cwd=tempfile.gettempdir(), timeout=30)
        self.assertNotEqual(said.returncode, 0)
        self.server_says(said.stdout, said.stderr, said.returncode)
        r = self.copy("otel", "app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.bin / "clipboard").exists())
        self.assertIn("older", r.stderr)
        self.assertIn("./kiz update", r.stderr)


class CaPasswordEnvTest(unittest.TestCase):
    """./kiz install and ./kiz update (scripts/agent-key.sh env) make the CA's password in .env, once."""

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

    def test_an_env_from_before_gets_a_ca_password_not_shown(self):
        r, env = self.env("ZBX_DB_PASSWORD=x\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(env["KIZ_CA_PASSWORD"], r"^[0-9a-f]{64}$")
        self.assertNotIn(env["KIZ_CA_PASSWORD"], r.stdout + r.stderr)
        self.assertEqual(env["ZBX_DB_PASSWORD"], "x")

    def test_the_ca_password_is_never_replaced(self):
        """The CA's keys are locked with it: a new one would lock kiz out of its own CA. Whatever it is, it stays."""
        for have in ("d" * 64, "short", "with space"):
            with self.subTest(have=have):
                r, env = self.env(f"KIZ_CA_PASSWORD={have}\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(env["KIZ_CA_PASSWORD"], have)


if __name__ == "__main__":
    unittest.main()

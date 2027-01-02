"""./kiz share: the dashboard through a Cloudflare Tunnel, behind Cloudflare Access (passkeys or Entra ID).

No port is opened on kiz server (cloudflared connects out). The tunnel token stays in .env and reaches
cloudflared as a secret file (not an environment variable: docker inspect would show it). The dashboard
also checks Access's token itself (tests/test_share_access.py).
"""
import base64
import json
import os
import pty
import re
import select
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TOKEN = base64.b64encode(json.dumps({"a": "0" * 32, "t": str(uuid.uuid4()), "s": base64.b64encode(b"x" * 32).decode()})
                         .encode()).decode()
AUD = "ab" * 32


def block(text, service):
    start = text.index(f"\n  {service}:\n")
    nxt = re.search(r"\n  [A-Za-z0-9_.-]+:\n|\n\S", text[start + 1:])
    return text[start:start + 1 + nxt.start()] if nxt else text[start:]


class ComposeTest(unittest.TestCase):
    compose = (REPO / "compose.yaml").read_text()

    def test_one_tunnel_container_with_no_port_and_no_privilege(self):
        b = block(self.compose, "share-tunnel")
        self.assertIn("image: ${CLOUDFLARED_IMAGE:-}", b)          # pinned by digest (versions.env)
        self.assertIn('profiles: ["share"]', b)
        self.assertIn('"--no-autoupdate"', b)                                # versions.env decides the version
        self.assertIn('"--token-file", "/run/secrets/kiz_share_tunnel_token"', b)
        self.assertNotIn("ports:", b)
        self.assertNotIn("TUNNEL_TOKEN", b)                                  # not an environment variable
        for line in ("cap_drop: [ALL]", 'security_opt: ["no-new-privileges:true"]',
                     "- source: kiz_share_tunnel_token", 'uid: "65532"', "mode: 0400"):
            self.assertIn(line, b)
        # Compose copies a secret made from an environment variable into the container, so its root file
        # system cannot be read-only (tried: "`file` is the sole supported option"); it runs as a non-root user
        self.assertNotIn("read_only: true", b)
        top = self.compose[self.compose.index("\nsecrets:\n"):]
        self.assertIn("kiz_share_tunnel_token:\n    environment: KIZ_SHARE_TUNNEL_TOKEN", top)

    def test_the_tunnel_reaches_the_dashboard_alone(self):
        # where the tunnel leads is set at Cloudflare: whoever holds that account must not reach Zabbix or Wazuh by it
        from tests.test_metrics_compose import rendered
        services = rendered("COMPOSE_PROFILES=share\nKIZ_SHARE_TUNNEL_TOKEN=x\n")["services"]
        nets = {n: set(s.get("networks") or {}) for n, s in services.items()}
        self.assertEqual(nets["share-tunnel"], {"kiz-share"})
        self.assertEqual({n for n, has in nets.items() if "kiz-share" in has}, {"share-tunnel", "kiz-dashboard"})
        self.assertIn("default", nets["kiz-dashboard"])           # Zabbix, as before

    def test_the_old_way_is_gone(self):
        for gone in ("share-proxy", "share-auth", "oauth2-proxy", "share-certs", "OAUTH2_PROXY", "\"80:80\"", "443:443"):
            self.assertNotIn(gone, self.compose)
        self.assertFalse((REPO / "compose" / "share").exists())
        versions = (REPO / "versions.env").read_text()
        self.assertNotIn("OAUTH2_PROXY_VERSION", versions)
        self.assertRegex(versions, r"\nCLOUDFLARED_IMAGE=cloudflare/cloudflared:\d{4}\.\d+\.\d+@sha256:[0-9a-f]{64}\n")

    def test_the_dashboard_knows_the_access_application(self):
        b = block(self.compose, "kiz-dashboard")
        for var in ("KIZ_SHARE_HOST", "KIZ_SHARE_TEAM", "KIZ_SHARE_AUD"):
            self.assertIn(f"{var}: ${{{var}:-}}", b)
        self.assertNotIn("KIZ_SHARE_TUNNEL_TOKEN", b)


class ShareScriptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts" / "lib").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "share.sh", self.root / "scripts")
        for lib in (REPO / "scripts" / "lib").glob("*.sh"):
            shutil.copy(lib, self.root / "scripts" / "lib")
        (self.root / "kiz").write_text('#!/usr/bin/env bash\necho "kiz $*" >> "$(dirname "$0")/calls.log"\n')
        (self.root / "kiz").chmod(0o755)
        (self.root / "bin").mkdir()
        (self.root / "bin" / "curl").write_text(
            '#!/usr/bin/env bash\necho "curl $*" >> "$(dirname "$0")/../calls.log"\n'
            'printf "%s" "${CURL_ANSWER:-302 https://kizteam.cloudflareaccess.com/cdn-cgi/access/login/kiz.example.com}"\n')
        (self.root / "bin" / "curl").chmod(0o755)
        self.dotenv = self.root / ".env"
        self.dotenv.write_text("ZBX_DB_PASSWORD=Unrelated-Secret-777\n")
        self.dotenv.chmod(0o600)
        self.env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}"}

    def setup_with(self, answers):
        """./kiz share setup in a terminal, answering each prompt in turn; returns (exit code, screen)."""
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(tempfile.gettempdir())
            os.execve(str(self.root / "scripts" / "share.sh"), [str(self.root / "scripts" / "share.sh"), "setup"], self.env)
        out, pending, deadline = b"", list(answers), time.time() + 15
        while time.time() < deadline:
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
                if pending and chunk.rstrip().endswith((b":", b"]:")):
                    os.write(fd, (pending.pop(0) + "\n").encode())
        done, status = os.waitpid(pid, os.WNOHANG)
        if done == 0:                     # still asking: answers ran out (a stuck script fails, never hangs)
            os.kill(pid, 9)
            _, status = os.waitpid(pid, 0)
        os.close(fd)
        return os.waitstatus_to_exitcode(status), out.decode(errors="replace")

    def values(self):
        return dict(l.split("=", 1) for l in self.dotenv.read_text().splitlines() if "=" in l)

    def calls(self):
        f = self.root / "calls.log"
        return f.read_text().splitlines() if f.exists() else []

    def test_setup_stores_the_values_starts_the_tunnel_and_says_what_to_do_in_cloudflare(self):
        code, screen = self.setup_with(["kiz.example.com", "kizteam", AUD, TOKEN])
        self.assertEqual(code, 0, screen)
        v = self.values()
        self.assertEqual((v["KIZ_SHARE_HOST"], v["KIZ_SHARE_TEAM"], v["KIZ_SHARE_AUD"]), ("kiz.example.com", "kizteam", AUD))
        self.assertEqual(v["KIZ_SHARE_TUNNEL_TOKEN"], TOKEN)
        self.assertEqual(v["COMPOSE_PROFILES"], "share")
        self.assertEqual(v["ZBX_DB_PASSWORD"], "Unrelated-Secret-777")          # the rest of .env is kept
        self.assertNotIn(TOKEN, screen)                                        # typed without echo, never shown
        self.assertIn("kiz up -d kiz-dashboard", self.calls())
        # cloudflared reads the token once at start, and a changed secret does not make Compose recreate it
        self.assertIn("kiz up -d --force-recreate share-tunnel", self.calls())
        for step in ("http://kiz-dashboard:8090", "Passkeys", "Entra ID", "https://kiz.example.com/"):
            self.assertIn(step, screen)
        self.assertIn("Cloudflare account itself", screen)                     # protect the account itself
        self.assertIsNone(re.search(r"[\u3040-\u30ff\u4e00-\u9fff]", screen), screen)  # ./kiz speaks English (63.)
        done = screen[screen.index("Sharing started"):]
        self.assertLessEqual(len([l for l in done.splitlines() if l.strip()]), 5, done)

    def test_setup_refuses_values_that_are_not_cloudflares(self):
        code, screen = self.setup_with(["kiz.example.com", "evil.com/x", "kizteam", "short", AUD, "not-a-token", TOKEN])
        self.assertEqual(code, 0, screen)
        self.assertGreaterEqual(screen.count("not in the right form"), 3)
        self.assertEqual(self.values()["KIZ_SHARE_TUNNEL_TOKEN"], TOKEN)

    def test_status_checks_that_access_is_in_front(self):
        self.dotenv.write_text(f"KIZ_SHARE_HOST=kiz.example.com\nKIZ_SHARE_TEAM=kizteam\nCOMPOSE_PROFILES=share\n")
        run = lambda **e: subprocess.run([str(self.root / "scripts" / "share.sh"), "status"], capture_output=True,
                                         text=True, env={**self.env, **e}, cwd=tempfile.gettempdir(), timeout=30)
        r = run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Cloudflare Access", r.stdout)
        self.assertNotIn("kiz ps", "\n".join(self.calls()))       # container names are not the user's business
        self.assertEqual(len(r.stdout.strip().splitlines()), 1, r.stdout)
        # the dashboard answers without a login: Access is not in front of the shared name
        r = run(CURL_ANSWER="200 ")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Access", r.stdout + r.stderr)
        # only this team's Access sign-in counts: another team's, or the name only in the path, is not it
        for answer in ("302 https://evilteam.cloudflareaccess.com/cdn-cgi/access/login/kiz.example.com",
                       "302 https://public.example/path/.cloudflareaccess.com/login",
                       "302 https://kizteam.cloudflareaccess.com.evil.example/login"):
            with self.subTest(answer=answer):
                self.assertNotEqual(run(CURL_ANSWER=answer).returncode, 0)

    def test_status_reads_values_quoted_by_hand_as_compose_does(self):
        self.dotenv.write_text('KIZ_SHARE_HOST="kiz.example.com"\nKIZ_SHARE_TEAM=\'kizteam\'\nCOMPOSE_PROFILES=share\n')
        r = subprocess.run([str(self.root / "scripts" / "share.sh"), "status"], capture_output=True, text=True,
                           env=self.env, cwd=tempfile.gettempdir(), timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_off_stops_the_tunnel_and_keeps_the_values(self):
        self.dotenv.write_text(f"KIZ_SHARE_HOST=kiz.example.com\nKIZ_SHARE_TUNNEL_TOKEN={TOKEN}\nCOMPOSE_PROFILES=share\n")
        r = subprocess.run([str(self.root / "scripts" / "share.sh"), "off"], capture_output=True, text=True,
                           env=self.env, cwd=tempfile.gettempdir(), timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.values()["COMPOSE_PROFILES"], "")
        self.assertEqual(len(r.stdout.strip().splitlines()), 2, r.stdout)   # off, and what stays in Cloudflare
        self.assertIn("kiz stop share-tunnel", self.calls())
        self.assertIn("kiz rm -f share-tunnel", self.calls())


if __name__ == "__main__":
    unittest.main()

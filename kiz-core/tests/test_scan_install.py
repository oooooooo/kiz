"""./kiz scan <ssh-host> sets up the Wazuh agent and the kiz agent on the target over the user's ssh and the target's
sudo (docs/decisions.md 75.), run for real: the PC is this machine (the repository's ./kiz in a folder of the test,
the real OpenSSH client with the test's ssh settings), the target is an Ubuntu container with systemd, an ssh server
and sudo (UBUNTU_TARGET_TEST_IMAGE), and kiz server's Wazuh is the real manager (WAZUH_MANAGER_IMAGE) on the same
Docker network. kiz server's own ./kiz is stood in for by a folder with the real scripts/agent-key.sh and a `kiz` that
sends `exec -T wazuh.manager ...` into the manager container (the PC reaches it through scripts/on-server.sh, stood in
for too: its ssh is tested in test_kiz_cli.OnServerTest). The setup downloads the real Wazuh agent from
packages.wazuh.com and Betterleaks from GitHub. Needs Docker and the internet: without them the tests fail."""

import base64
import gzip
import os
import pty
import re
import select
import shlex
import shutil
import subprocess
import tempfile
import termios
import time
import unittest
import uuid
from pathlib import Path

from tests.test_otel_agent_setup import target_image, versions
from tests.test_real_tools import pinned
from tests.test_step_ca import docker

REPO = Path(__file__).resolve().parents[2]
HOST = "tgt"           # the target's ssh name, its host name and its Wazuh agent's name
SERVER = "kizsrv"      # kiz server's ssh name (.kiz-server)
# what the user types at kiz's sudo prompt: made per run, with the characters a shell or a quote would break on
TYPED = "Pw '\"\\ $x;" + uuid.uuid4().hex

SUDO_FREE = "admin ALL=(ALL) NOPASSWD: ALL"
SUDO_ASKS = "admin ALL=(ALL) ALL"

# kiz server's ./kiz, stood in for: the manager's commands go into its container; what kiz-core would answer is
# answered here (no kiz-core in these tests); the scan's bundle is swallowed
SERVER_KIZ = """#!/usr/bin/env bash
cd "$(dirname "$0")"
case "$1" in
  exec) [[ "$2 $3" == "-T wazuh.manager" ]] || exit 3; shift 3; exec docker exec -i "$KIZ_TEST_MANAGER" "$@" ;;
  port) echo ":0" ;;
  agent-key) shift; exec scripts/agent-key.sh "$@" ;;
  scan-ingest) cat > /dev/null; echo "kiz: stored" >&2 ;;
  core)
    case "$2" in
      secrets-skip) echo "secrets-skip: complete" ;;
      zabbix-hosts) printf 'zabbix\\t%s\\tavailable\\nzabbix-hosts: complete\\n' "$KIZ_TEST_HOST" ;;
      otel-hosts) printf 'otel\\t%s\\tok\\notel-hosts: complete\\n' "$KIZ_TEST_HOST" ;;
      kiz-agent-reported) cat > /dev/null; echo "kiz-reported=${KIZ_TEST_REPORTED:-ok}" ;;
      *) exit 3 ;;
    esac ;;
  *) exit 3 ;;
esac
"""


def q(s: str) -> str:
    return shlex.quote(s)


class Lab:
    """kiz server's Wazuh manager, a target and a PC folder with kiz, on a network of their own."""

    def __init__(self, sudoers: str):
        if not shutil.which("docker"):
            raise AssertionError("docker is not installed: this test checked nothing")
        self.id = uuid.uuid4().hex[:8]
        self.tmp = Path(tempfile.mkdtemp(prefix="kiz-scan-install-"))
        self.net = f"kiz-scan-install-{self.id}"
        self.manager = f"kiz-scan-install-mgr-{self.id}"
        self.target = f"kiz-scan-install-tgt-{self.id}"
        try:
            docker("network", "create", self.net)
            docker("run", "-d", "--name", self.manager, "--network", self.net, pinned("WAZUH_MANAGER_IMAGE"),
                   timeout=900)
            docker("run", "-d", "--name", self.target, "--hostname", HOST, "--privileged", "--cgroupns=host",
                   "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "--tmpfs", "/run", "--tmpfs", "/run/lock",
                   "--network", self.net, target_image(), timeout=900)
            for _ in range(60):
                if self.sh("systemctl is-system-running", check=False).stdout.strip() in ("running", "degraded"):
                    break
                time.sleep(1)
            self.manager_ip = self.ip(self.manager)
            self.target_ip = self.ip(self.target)
            self.sudoers(sudoers)
            self.sh(f"printf '%s\\n' {q('admin:' + TYPED)} | chpasswd && systemctl start ssh")
            self.make_pc()
            self.make_server()
            self.wait_manager()
        except BaseException:
            self.close()
            raise

    def ip(self, name):
        return docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).stdout.strip()

    def sh(self, cmd, check=True, timeout=180):
        return docker("exec", "-i", self.target, "bash", "-c", cmd, check=check, timeout=timeout)

    def sudoers(self, text):
        self.sh(f"printf '%s\\n' {q(text)} > /etc/sudoers.d/admin && chmod 440 /etc/sudoers.d/admin && visudo -c")

    def make_pc(self):
        """The user's PC: kiz checked out, kiz server named in .kiz-server, an ssh key the target takes, its host key
        known, and ssh settings like a user's (accept-new and agent forwarding: kiz must turn both off)."""
        pc = self.tmp / "pc"
        self.kiz = pc / "kiz"
        shutil.copytree(REPO / "scripts", self.kiz / "scripts")
        shutil.copy(REPO / "kiz", self.kiz / "kiz")
        shutil.copy(REPO / "versions.env", self.kiz / "versions.env")
        (self.kiz / "config").mkdir()
        shutil.copy(REPO / "config" / "betterleaks.toml", self.kiz / "config" / "betterleaks.toml")
        (self.kiz / ".kiz-server").write_text(SERVER + "\n")
        # kiz server's ./kiz, reached as scripts/on-server.sh reaches it (the server's folder here)
        server_dir = self.tmp / "srv" / "kiz"
        (self.kiz / "scripts" / "on-server.sh").write_text(
            '#!/usr/bin/env bash\n'
            '[[ -n "${KIZ_TEST_SERVER_DOWN:-}" ]] && { echo "ssh: connect to host kizsrv port 22: Connection refused" >&2; '
            'exit 255; }\n'
            f'cd {q(str(server_dir))} && exec "$@"\n')
        self.home = pc / "home"
        (self.home / ".ssh").mkdir(parents=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.home / ".ssh" / "id")], check=True)
        pub = (self.home / ".ssh" / "id.pub").read_text().strip()
        self.sh(f"printf '%s\\n' {q(pub)} > /home/admin/.ssh/authorized_keys && chown admin: "
                "/home/admin/.ssh/authorized_keys && chmod 600 /home/admin/.ssh/authorized_keys")
        self.known = self.home / ".ssh" / "known_hosts"
        self.know_target()
        self.ssh_config = self.home / ".ssh" / "config"
        self.write_ssh_config(self.manager_ip)
        # ssh reads ~/.ssh/config from the passwd entry's home, not $HOME: the user's settings are given with -F
        self.bin = pc / "bin"
        self.bin.mkdir()
        (self.bin / "ssh").write_text(f'#!/usr/bin/env bash\nexec {shutil.which("ssh")} -F {q(str(self.ssh_config))} "$@"\n')
        (self.bin / "ssh").chmod(0o755)
        self.pc_tmp = pc / "tmp"
        self.pc_tmp.mkdir()

    def write_ssh_config(self, server_address):
        self.ssh_config.write_text(
            f"Host {HOST}\n  HostName {self.target_ip}\n  User admin\n  IdentityFile {self.home}/.ssh/id\n"
            f"  IdentitiesOnly yes\n  UserKnownHostsFile {self.known}\n  StrictHostKeyChecking accept-new\n"
            "  ForwardAgent yes\n"
            f"Host {SERVER}\n  HostName {server_address}\n")

    def know_target(self):
        key = self.sh("cat /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()
        self.known.write_text(f"{self.target_ip} {key[0]} {key[1]}\n")

    def make_server(self):
        srv = self.tmp / "srv" / "kiz"
        (srv / "scripts" / "lib").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "agent-key.sh", srv / "scripts" / "agent-key.sh")
        for lib in (REPO / "scripts" / "lib").glob("*.sh"):
            shutil.copy(lib, srv / "scripts" / "lib" / lib.name)
        shutil.copy(REPO / "versions.env", srv / "versions.env")
        (srv / ".env").write_text("")
        (srv / "kiz").write_text(SERVER_KIZ)
        (srv / "kiz").chmod(0o755)

    def server_kiz(self, *args):
        """kiz server's ./kiz, as an admin on kiz server runs it."""
        return subprocess.run([str(self.tmp / "srv" / "kiz" / "kiz"), *args], capture_output=True, text=True,
                              env={**os.environ, "KIZ_TEST_MANAGER": self.manager, "KIZ_TEST_HOST": HOST},
                              stdin=subprocess.DEVNULL, timeout=120)

    def wait_manager(self):
        r = None
        for _ in range(90):
            r = docker("exec", self.manager, "/var/ossec/bin/wazuh-control", "status", check=False)
            if "wazuh-remoted is running" in r.stdout and "wazuh-db is running" in r.stdout:
                return
            time.sleep(2)
        raise AssertionError("the Wazuh manager did not start: " + (r.stdout if r else ""))

    def env(self, **more):
        env = {"PATH": f"{self.bin}:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.home), "LANG": "C.UTF-8",
               "TMPDIR": str(self.pc_tmp), "KIZ_TEST_MANAGER": self.manager, "KIZ_TEST_HOST": HOST,
               "KIZ_SCAN_SAMPLE_SECONDS": "0"}
        env.update({k: v for k, v in more.items() if v is not None})
        return env

    def scan(self, *args, timeout=900, **env):
        """What the user runs on the PC, with no terminal (cron, or a pipe)."""
        return subprocess.run([str(self.kiz / "kiz"), "scan", HOST, *args], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, env=self.env(**env), timeout=timeout, start_new_session=True)

    def scan_on_terminal(self, typed: str, timeout=900, **env):
        """What the user runs on the PC at a terminal: a pty kiz is told about with KIZ_TTY (no other program here has
        it as its terminal). <typed>: what the user types each time the terminal shows a prompt for the password.
        Returns (the run, what the terminal showed, how many times the password was asked)."""
        master, slave = pty.openpty()
        p = subprocess.Popen([str(self.kiz / "kiz"), "scan", HOST], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, text=True, env=self.env(KIZ_TTY=os.ttyname(slave), **env),
                             start_new_session=True)
        shown, asked, echoed, end = b"", 0, False, time.time() + timeout
        try:
            while p.poll() is None and time.time() < end:
                ready, _, _ = select.select([master], [], [], 0.5)
                if ready:
                    shown += os.read(master, 4096)
                    if shown.count(b"sudo password of") > asked:
                        asked = shown.count(b"sudo password of")
                        echoed = echoed or bool(termios.tcgetattr(slave)[3] & termios.ECHO)
                        os.write(master, (typed + "\n").encode())
            out, err = p.communicate(timeout=max(1, end - time.time()))
        finally:
            if p.poll() is None:
                p.kill()
            os.close(master)
            os.close(slave)
        if echoed:   # what is typed right after the question would show (GitHub's machine, 2027-01-01)
            raise AssertionError("the terminal still echoed when it asked for the password")
        return subprocess.CompletedProcess(p.args, p.returncode, out, err), shown.decode(errors="replace"), asked

    def wait_active(self, seconds=120):
        """The manager takes an agent that just connected as Pending until its first keep-alive."""
        end = time.time() + seconds
        while time.time() < end:
            if [s for _, s in self.registrations()] == ["Active"]:
                return
            time.sleep(2)
        raise AssertionError(f"{HOST} is not Active on the manager: {self.registrations()}")

    def registrations(self):
        """The manager's agents named HOST: [(id, state)]."""
        out = docker("exec", self.manager, "/var/ossec/bin/agent_control", "-l").stdout
        return re.findall(rf"ID: (\d+), Name: {HOST}, IP: [^,]+, (\S+)", out)

    def key_of(self, agent_id):
        """The agent's key as kiz server hands it out (base64), and the 64 hex digits in it."""
        out = docker("exec", self.manager, "/var/ossec/bin/manage_agents", "-j", "-e", agent_id).stdout
        b64 = re.search(r'"data":\s*"([^"]+)"', out)[1]
        return b64, base64.b64decode(b64).decode().split()[3]

    def installed(self):
        return self.sh("dpkg-query -W -f='${Status} ${Version}' wazuh-agent 2>/dev/null || true").stdout.strip()

    def target_holds(self, text) -> list[str]:
        """Where on the target <text> is, but the agent's own key file: files, and the journal."""
        files = self.sh(f"grep -rlsF -e {q(text)} /tmp /var/tmp /home /root /etc /var/log /run /opt /var/lib /var/ossec "
                        "| grep -vx /var/ossec/etc/client.keys || true", timeout=300).stdout.split()
        journal = self.sh(f"journalctl --no-pager 2>/dev/null | grep -cF -e {q(text)} || true").stdout.strip()
        return files + ([f"journal ({journal} lines)"] if journal not in ("", "0") else [])

    def pc_holds(self, text) -> list[str]:
        r = subprocess.run(["grep", "-rlsF", "-e", text, str(self.tmp)], capture_output=True, text=True)
        return r.stdout.split()

    def kiz_agent_set_works(self) -> str:
        """The kiz agent Wazuh runs (ossec.conf's wodle): its program's sha256 is the wodle's verify_sha256, and the
        files it checks (KIZ_SUMS: Betterleaks, its settings) are its own. Returns the program's path."""
        conf = self.sh("cat /var/ossec/etc/ossec.conf").stdout
        command = re.search(r"<tag>kiz-agent</tag>\s*<command>([^<]+)</command>", conf)[1]
        want = re.search(r"<verify_sha256>([0-9a-f]{64})</verify_sha256>", conf)[1]
        self.sh(f"test \"$(sha256sum < {q(command)} | cut -c1-64)\" = {want}")
        sums = re.search(r"^KIZ_SUMS='([^']*)'", self.sh(f"cat {q(command)}").stdout, re.M)[1]
        assert len(sums.splitlines()) == 4, sums   # Betterleaks, its settings, the template, the skip list
        self.sh(f"cd \"$(dirname {q(command)})\" && printf '%s\\n' {q(sums)} | sha256sum -c --quiet")
        return command

    def setups_run(self) -> int:
        """How many times sudo ran kiz's setup as root on the target (its journal: COMMAND=/usr/bin/env -i ...)."""
        return int(self.sh("journalctl --no-pager -q _COMM=sudo | grep -c 'COMMAND=/usr/bin/env -i' || true")
                   .stdout.strip() or 0)

    def close(self):
        docker("rm", "-f", self.target, self.manager, check=False)
        docker("network", "rm", self.net, check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)


# kiz holds the agent at its version (apt-mark hold): never newer than kiz server's Wazuh
INSTALLED = "hold ok installed " + versions()["WAZUH_VERSION"] + "-1"


class ScanInstallsWithoutPasswordTest(unittest.TestCase):
    """A new server whose sudo needs no password, then the same server again (up to date)."""

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(SUDO_FREE)
        cls.addClassCleanup(cls.lab.close)   # also when setUpClass fails after this
        cls.first = cls.lab.scan()

    def test_a_new_server_gets_both_agents_and_says_each_one_s_state(self):
        r = self.first
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{HOST}: Wazuh agent: configured, connected to kiz server", r.stderr)
        self.assertIn(f"{HOST}: kiz agent: configured, waiting for its first report", r.stderr)
        # no Wazuh line to paste, no Wazuh key to copy
        self.assertNotIn("sudo env WAZUH", r.stderr)
        self.assertNotIn("agent-key --copy wazuh", r.stderr)
        self.lab.wait_active()
        self.assertEqual(self.lab.installed(), INSTALLED)
        self.assertIn("<tag>kiz-agent</tag>", self.lab.sh("cat /var/ossec/etc/ossec.conf").stdout)
        agent = self.lab.kiz_agent_set_works()
        self.assertEqual(self.lab.sh(f"stat -c '%U:%G %a' {agent} /var/ossec/etc/client.keys")
                         .stdout.split("\n")[:2], ["root:root 755", "root:wazuh 640"])

    def test_the_key_is_in_no_output_journal_or_searched_folder_but_the_agents_own_file(self):
        (agent_id, _), = self.lab.registrations()
        b64, hexkey = self.lab.key_of(agent_id)
        for text in (b64, hexkey):
            self.assertNotIn(text, self.first.stdout + self.first.stderr)
            self.assertEqual(self.lab.pc_holds(text), [])
            self.assertEqual(self.lab.target_holds(text), [])
        self.assertIn(hexkey, self.lab.sh("cat /var/ossec/etc/client.keys").stdout)

    def test_kiz_leaves_no_temporary_file_on_either_machine_nor_a_process_of_the_ssh_user(self):
        self.assertEqual(self.lab.sh("find /tmp /var/tmp -mindepth 1 -user admin").stdout.strip(), "")
        # (but the user's own systemd, which the login started and which stops by itself)
        left = self.lab.sh("pgrep -u admin -a . | grep -v -e 'systemd --user' -e '(sd-pam)' || true").stdout.strip()
        self.assertEqual(left, "")
        self.assertEqual(list(self.lab.pc_tmp.iterdir()), [])

    def test_zz_the_same_server_again_runs_no_setup_as_root_and_keeps_its_registration(self):   # zz: after the checks of the first run
        self.lab.wait_active()
        before, ids = self.lab.setups_run(), self.lab.registrations()
        r = self.lab.scan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("configured", r.stderr)
        self.assertEqual(self.lab.setups_run(), before)
        self.assertEqual(self.lab.registrations(), ids)


class ScanInstallsWithPasswordTest(unittest.TestCase):
    """A new server whose sudo asks for the user's password."""

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(SUDO_ASKS)
        cls.addClassCleanup(cls.lab.close)   # also when setUpClass fails after this

    def test_a_wrong_password_changes_nothing_and_makes_no_key(self):
        # a slow PC: half a second passes between the question and the hidden read, and nothing typed then may show
        slow = self.lab.kiz.parent / "slow-read.sh"
        slow.write_text('read() { [[ "$2" == -s ]] && sleep 0.5; builtin read "$@"; }\n')
        r, shown, asked = self.lab.scan_on_terminal("not-the-password", BASH_ENV=str(slow))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(asked, 1)
        self.assertNotIn("not-the-password", shown)
        self.assertIn(f"sudo on {HOST} did not take the password", r.stderr)
        self.assertIn(f"Nothing was changed on {HOST}", r.stderr)
        self.assertIn(f"./kiz scan {HOST}", r.stderr)
        self.assertEqual(self.lab.registrations(), [])
        self.assertEqual(self.lab.installed(), "")

    def test_no_terminal_fails_the_server_without_asking(self):
        r = self.lab.scan()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(f"sudo on {HOST} asks for a password, and this run has no terminal to ask it on", r.stderr)
        self.assertEqual(self.lab.registrations(), [])
        self.assertEqual(self.lab.installed(), "")

    def test_zz_the_password_is_asked_here_unechoed_and_is_in_no_output_journal_or_searched_folder(self):   # zz: after the ones that change nothing
        r, shown, asked = self.lab.scan_on_terminal(TYPED)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(asked, 1)
        self.assertIn(f"sudo password of admin on {HOST}", shown)
        self.assertNotIn(TYPED, shown)                                   # not echoed
        self.assertNotIn(TYPED, r.stdout + r.stderr)
        self.assertIn(f"{HOST}: Wazuh agent: configured, connected to kiz server", r.stderr)
        self.lab.wait_active()
        self.assertEqual(self.lab.pc_holds(TYPED), [])
        self.assertEqual(self.lab.target_holds(TYPED), [])


class ScanStopsBeforeTheTargetChangesTest(unittest.TestCase):
    """What stops ./kiz scan before anything changes on the target or kiz server makes a key. One lab: each test puts
    back what it changed."""

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(SUDO_FREE)
        cls.addClassCleanup(cls.lab.close)   # also when setUpClass fails after this

    def setUp(self):
        self.setups_before = self.lab.setups_run()

    def assert_nothing_done(self, r):
        self.assertNotEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.lab.registrations(), [])
        self.assertEqual(self.lab.installed(), "")
        self.assertEqual(self.lab.setups_run(), self.setups_before)
        self.assertNotIn("configured", r.stderr)

    def test_sudo_that_needs_a_terminal_is_refused_before_a_password_is_asked(self):
        self.lab.sudoers(SUDO_ASKS + "\nDefaults requiretty")
        try:
            r, shown, asked = self.lab.scan_on_terminal(TYPED)
        finally:
            self.lab.sudoers(SUDO_FREE)
        self.assert_nothing_done(r)
        self.assertEqual(asked, 0)
        self.assertIn("requiretty", r.stderr)

    def test_sudo_that_records_what_commands_read_is_refused_before_the_key(self):
        for sudoers in (SUDO_FREE + "\nDefaults log_input", SUDO_FREE + "\nDefaults log_stdin",
                        "admin ALL=(ALL) NOPASSWD: LOG_INPUT: ALL"):
            with self.subTest(sudoers=sudoers):
                self.lab.sudoers(sudoers)
                try:
                    r = self.lab.scan()
                finally:
                    self.lab.sudoers(SUDO_FREE)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(self.lab.registrations(), [])
                self.assertEqual(self.lab.installed(), "")
                self.assertIn("records what the commands it runs read", r.stderr)

    def test_an_unknown_or_changed_host_key_stops_and_is_not_taken(self):
        other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMmjvn4jYSGfKFoIbnOFtFSA8zAA4Ij0e5DDO0xn2D2d"
        for known in ("", f"{self.lab.target_ip} {other}\n"):
            with self.subTest(known=known[:20]):
                self.lab.known.write_text(known)
                try:
                    r = self.lab.scan()
                    after = self.lab.known.read_text()
                finally:
                    self.lab.know_target()
                self.assert_nothing_done(r)
                self.assertEqual(after, known)                   # the user's accept-new did not take it
                self.assertIn(f"ssh {HOST}", r.stderr)              # where the user checks the fingerprint

    def test_without_a_named_kiz_server_nothing_is_done(self):
        (self.lab.kiz / ".kiz-server").unlink()
        try:
            r = self.lab.scan(KIZ_SERVER=None)
        finally:
            (self.lab.kiz / ".kiz-server").write_text(SERVER + "\n")
        self.assert_nothing_done(r)
        self.assertIn("echo <ssh name of kiz server> > .kiz-server", r.stderr)

    def test_kiz_server_out_of_reach_stops_before_the_target_changes(self):
        r = self.lab.scan(KIZ_TEST_SERVER_DOWN="1")
        self.assert_nothing_done(r)

    def test_a_kiz_server_of_another_wazuh_version_stops(self):
        pins = self.lab.kiz / "versions.env"
        text = pins.read_text()
        pins.write_text(re.sub(r"^WAZUH_VERSION=.*$", "WAZUH_VERSION=4.14.9", text, flags=re.M))
        try:
            r = self.lab.scan()
        finally:
            pins.write_text(text)
        self.assert_nothing_done(r)
        self.assertIn(f"kiz server's Wazuh is {versions()['WAZUH_VERSION']}, and the kiz on this PC installs 4.14.9",
                      r.stderr)

    def test_a_target_that_cannot_reach_kiz_servers_agent_port_gets_no_key(self):
        self.lab.write_ssh_config("192.0.2.1")   # TEST-NET-1: nothing answers there
        try:
            r = self.lab.scan(timeout=300)
        finally:
            self.lab.write_ssh_config(self.lab.manager_ip)
        self.assert_nothing_done(r)
        self.assertIn(f"{HOST} cannot reach kiz server (192.0.2.1) on 1514", r.stderr)

    def test_a_scan_of_folders_reads_them_and_changes_nothing(self):
        r = self.lab.scan("/home/admin")
        self.assertEqual(self.lab.registrations(), [])
        self.assertEqual(self.lab.installed(), "")
        self.assertEqual(self.lab.setups_run(), self.setups_before)
        self.assertIn(f"./kiz scan {HOST}\n", r.stderr)                  # what sets the agents up
        self.assertIn("kiz: stored", r.stderr)                           # the folders were sent all the same

    def test_a_registration_kiz_did_not_make_is_not_replaced(self):
        out = docker("exec", self.lab.manager, "/var/ossec/bin/manage_agents", "-a", "any", "-n", HOST).stdout
        agent_id = re.search(r"Agent added with ID (\d+)", out)[1]
        try:
            time.sleep(5)   # right after an add the manager does not always know the ID yet
            key = self.lab.key_of(agent_id)
            r = self.lab.scan()
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertEqual([i for i, _ in self.lab.registrations()], [agent_id])
            self.assertEqual(self.lab.key_of(agent_id), key)
            self.assertEqual(self.lab.installed(), "")
            self.assertEqual(self.lab.setups_run(), self.setups_before)
            self.assertIn("whose key kiz did not make", r.stderr)
            self.assertIn(f"./kiz agent-key --copy wazuh {HOST}", r.stderr)   # the explicit way to replace it
        finally:
            docker("exec", self.lab.manager, "/var/ossec/bin/manage_agents", "-r", agent_id, check=False)

    def test_zz_a_wazuh_agent_kiz_did_not_set_up_is_left_as_it_is(self):   # zz: it installs a package
        self.lab.sh("curl -fsSL -o /tmp/a.deb https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/"
                    f"wazuh-agent_{versions()['WAZUH_VERSION']}-1_amd64.deb && WAZUH_MANAGER=192.0.2.9 dpkg -i "
                    "/tmp/a.deb && rm /tmp/a.deb", timeout=600)
        conf = self.lab.sh("md5sum /var/ossec/etc/ossec.conf").stdout
        r = self.lab.scan()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(self.lab.sh("md5sum /var/ossec/etc/ossec.conf").stdout, conf)
        self.assertEqual(self.lab.registrations(), [])
        self.assertIn(f"The Wazuh agent on {HOST} was not set up by kiz", r.stderr)


class ScanUpgradesAPastedLineServerTest(unittest.TestCase):
    """A server set up before by the line ./kiz scan printed to paste there (an older Wazuh agent), upgraded by
    ./kiz scan with its registration and key kept."""

    OLD = "4.14.9"

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(SUDO_FREE)
        cls.addClassCleanup(cls.lab.close)   # also when setUpClass fails after this
        # the line as the user ran it on the target (sudo there), the key pasted at "Wazuh key:" after
        # ./kiz agent-key --copy wazuh tgt on the PC
        key = cls.lab.server_kiz("agent-key", "--print", "wazuh", HOST)
        if key.returncode != 0:
            raise AssertionError("kiz server gave no key: " + key.stderr)
        gz = lambda p: base64.b64encode(gzip.compress((REPO / p).read_bytes())).decode()
        v = versions()
        env = {"WAZUH_VERSION": cls.OLD, "WAZUH_MANAGER": cls.lab.manager_ip, "WAZUH_AGENT_NAME": HOST,
               "KIZ_TARGET_HOSTNAME": HOST, "WAZUH_REPO_KEY_FPR": v["WAZUH_REPO_KEY_FPR"],
               "BETTERLEAKS_VERSION": v["BETTERLEAKS_VERSION"],
               "BETTERLEAKS_SHA256_LINUX_X64": v["BETTERLEAKS_SHA256_LINUX_X64"],
               "BETTERLEAKS_SHA256_LINUX_ARM64": v["BETTERLEAKS_SHA256_LINUX_ARM64"],
               "KIZ_AGENT_GZ": gz("scripts/kiz-agent"), "KIZ_BL_CONFIG_GZ": gz("config/betterleaks.toml")}
        r = docker("exec", "-i", "-e", "KIZ_TTY=/dev/stdin", cls.lab.target, "env",
                   *[f"{k}={v}" for k, v in env.items()], "bash", "-c",
                   (REPO / "scripts" / "wazuh-agent-setup.sh").read_text(), check=False,
                   input=key.stdout.strip() + "\n", timeout=900)
        if r.returncode != 0:
            raise AssertionError("the pasted line did not set up the target: " + r.stderr[-3000:])
        cls.before = cls.lab.registrations()
        cls.keys_before = cls.lab.sh("cat /var/ossec/etc/client.keys").stdout
        cls.r = cls.lab.scan()

    def test_the_older_agent_is_upgraded_with_its_registration_and_key(self):
        self.assertEqual(self.r.returncode, 0, self.r.stderr)
        self.assertEqual(self.lab.installed(), INSTALLED)
        self.assertEqual([i for i, _ in self.lab.registrations()], [i for i, _ in self.before])
        self.assertEqual(self.lab.sh("cat /var/ossec/etc/client.keys").stdout, self.keys_before)
        self.assertIn(f"{HOST}: Wazuh agent: configured, connected to kiz server", self.r.stderr)
        self.lab.wait_active()


class ScanTakesUpWhatItLeftTest(unittest.TestCase):
    """A first setup that stopped after the Wazuh agent's package was installed (apt-mark failed here), before kiz
    wrote its settings: the next ./kiz scan takes it up as kiz's own, not as an agent a person installed."""

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(SUDO_FREE)
        cls.addClassCleanup(cls.lab.close)   # also when setUpClass fails after this
        cls.lab.sh("cp -a /usr/bin/apt-mark /root/apt-mark && printf '#!/bin/sh\\nexit 1\\n' > /usr/bin/apt-mark")
        cls.first = cls.lab.scan()
        cls.lab.sh("cp -a /root/apt-mark /usr/bin/apt-mark")
        cls.left = cls.lab.sh("grep -c 'kiz-' /var/ossec/etc/ossec.conf || true").stdout.strip()
        cls.again = cls.lab.scan()

    def test_the_second_scan_finishes_the_setup_the_first_left(self):
        self.assertEqual(self.first.returncode, 1, self.first.stderr)
        self.assertEqual(self.left, "0")                         # the package, and none of kiz's settings yet
        self.assertEqual(self.again.returncode, 0, self.again.stderr)
        self.assertIn(f"{HOST}: Wazuh agent: configured, connected to kiz server", self.again.stderr)
        self.lab.wait_active()
        self.lab.kiz_agent_set_works()
        self.assertIn("wazuh-agent", self.lab.sh("apt-mark showhold").stdout.split())   # the step the first missed


class ScanKeepsAWorkingKizAgentTest(unittest.TestCase):
    """An upgrade of the kiz agent whose new set cannot be made (Betterleaks' download is not the pinned one): the
    kiz agent there before stays the one Wazuh runs, whole (decision 75.: the set is replaced together, or not)."""

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(SUDO_FREE)
        cls.addClassCleanup(cls.lab.close)   # also when setUpClass fails after this
        first = cls.lab.scan()
        if first.returncode != 0:
            raise AssertionError("the first scan did not set up the target: " + first.stderr[-3000:])
        cls.lab.wait_active()
        cls.before = cls.lab.kiz_agent_set_works()
        cls.conf = cls.lab.sh("cat /var/ossec/etc/ossec.conf").stdout
        pins = cls.lab.kiz / "versions.env"
        # both pins: the target is the Docker host's architecture
        pins.write_text(re.sub(r"^(BETTERLEAKS_SHA256_LINUX_(?:X64|ARM64))=.*$", r"\1=" + "0" * 64,
                               pins.read_text(), flags=re.M))
        # a kiz agent kiz server takes for an old one: the scan sets it up again
        cls.r = cls.lab.scan(KIZ_TEST_REPORTED="old")

    def test_the_kiz_agent_wazuh_runs_is_the_one_before_and_still_whole(self):
        self.assertEqual(self.r.returncode, 1, self.r.stderr)
        self.assertIn("kept the kiz agent that was there", self.r.stderr)
        self.assertEqual(self.lab.kiz_agent_set_works(), self.before)
        self.assertEqual(self.lab.sh("cat /var/ossec/etc/ossec.conf").stdout, self.conf)


class ScanReinstallsARemovedAgentTest(unittest.TestCase):
    """The Wazuh agent removed with its settings left (apt-get remove: dpkg's config-files, the version still on
    record): the PC and the root process both take it for not installed, and the scan installs it again."""

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(SUDO_FREE)
        cls.addClassCleanup(cls.lab.close)   # also when setUpClass fails after this
        first = cls.lab.scan()
        if first.returncode != 0:
            raise AssertionError("the first scan did not set up the target: " + first.stderr[-3000:])
        cls.lab.sh("DEBIAN_FRONTEND=noninteractive apt-get remove -y -q --allow-change-held-packages wazuh-agent",
                   timeout=600)
        cls.state = cls.lab.installed()
        cls.r = cls.lab.scan(KIZ_TEST_REPORTED="old")

    def test_the_agent_is_installed_again(self):
        self.assertTrue(self.state.startswith("deinstall ok config-files"), self.state)
        self.assertEqual(self.r.returncode, 0, self.r.stderr)
        self.assertEqual(self.lab.installed(), INSTALLED)
        self.assertIn(f"{HOST}: Wazuh agent: configured, connected to kiz server", self.r.stderr)


if __name__ == "__main__":
    unittest.main()

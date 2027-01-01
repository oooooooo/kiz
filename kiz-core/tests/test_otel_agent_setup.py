"""The line ./kiz scan <target> prints for the Collector (scripts/otel-agent-setup.sh), run for real: on a target
server stood in for by an Ubuntu container with systemd as its first process (UBUNTU_TARGET_TEST_IMAGE), against
kiz server stood in for by the real CA (compose/step-ca/start.sh in STEP_CA_IMAGE) and the real gateway
(kiz_core.otlp_gateway), both on ports the target reaches at the Docker network's host address, as a target reaches
kiz server's published ports. The line downloads the real Collector and step from GitHub and checks them against
versions.env. Needs Docker and github.com: without them the test fails, never skips."""

import json
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

from kiz_core import otlp_gateway
from tests.test_otlp_gateway import FakeVM
from tests.test_real_tools import pinned
from tests.test_step_ca import CA_DIR, PASSWORD, docker, free_port

REPO = Path(__file__).resolve().parents[2]
SETUP = REPO / "scripts" / "otel-agent-setup.sh"
TARGET_DIR = Path(__file__).resolve().parent / "fixtures" / "otel-target"
NAME = "app01"   # the target's ssh name, its short host name and its certificate's name
SERVER_NAME = "kizsrv"   # kiz server's name, as the target looks it up


def versions() -> dict:
    out = {}
    for line in (REPO / "versions.env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def target_image() -> str:
    """The test target's image, built once (Docker's cache keeps it)."""
    tag = "kiz-test-otel-target:" + re.sub(r"[^0-9a-f]", "", pinned("UBUNTU_TARGET_TEST_IMAGE").split("@sha256:")[1])[:12]
    docker("build", "-q", "-t", tag, "--build-arg", f"IMAGE={pinned('UBUNTU_TARGET_TEST_IMAGE')}", str(TARGET_DIR),
           timeout=900)
    return tag


class KizServer:
    """kiz server as a target sees it: the CA and the gateway on the host's address of one Docker network."""

    def __init__(self):
        if not shutil.which("docker"):
            raise AssertionError("docker is not installed: this test checked nothing")
        self.id = uuid.uuid4().hex[:8]
        self.net = f"kiz-otel-test-{self.id}"
        self.ca = f"kiz-otel-test-ca-{self.id}"
        self.ca_vol = f"kiz-otel-test-ca-{self.id}"
        self.tmp = Path(tempfile.mkdtemp())
        docker("network", "create", self.net)
        self.address = docker("network", "inspect", self.net, "-f", "{{(index .IPAM.Config 0).Gateway}}").stdout.strip()
        self.ca_port, self.otlp_port = free_port(), free_port()
        # no network alias kiz-ca: the target must reach the CA by kiz server's address alone, as a real one does
        docker("run", "-d", "--name", self.ca, "--network", self.net, "--read-only",
               "--tmpfs", "/tmp", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
               "--security-opt", "no-new-privileges:true", "-e", f"KIZ_CA_PASSWORD={PASSWORD}",
               "-p", f"{self.address}:{self.ca_port}:9000", "-v", f"{self.ca_vol}:/home/step",
               "-v", f"{CA_DIR}:/kiz:ro", "--entrypoint", "/bin/bash", pinned("STEP_CA_IMAGE"), "/kiz/start.sh")
        self.wait_ca()
        for f in ("crt", "key", "root_ca.crt"):   # the gateway's own, as compose/step-ca/start.sh writes them
            (self.tmp / f).write_text(docker("run", "--rm", "-v", f"{self.ca_vol}:/ca:ro", "--entrypoint", "cat",
                                             pinned("STEP_CLI_IMAGE"), f"/ca/kiz-otlp-tls/{f}").stdout)
        self.vm = FakeVM()
        self.seen = self.tmp / "seen.json"
        self.gateway = otlp_gateway.gateway_server(
            otlp_gateway.tls_context(self.tmp / "crt", self.tmp / "key", self.tmp / "root_ca.crt"),
            self.vm.url, self.seen, address=(self.address, self.otlp_port))
        threading.Thread(target=self.gateway.serve_forever, daemon=True).start()

    def wait_ca(self):
        for _ in range(90):
            r = docker("exec", self.ca, "step", "ca", "health", "--ca-url", "https://localhost:9000",
                       "--root", "/home/step/certs/root_ca.crt", check=False, timeout=30)
            if r.returncode == 0 and "ok" in r.stdout:
                return
            time.sleep(1)
        raise AssertionError("the CA did not start: " + docker("logs", self.ca, check=False).stderr[-2000:])

    def token(self, name=NAME) -> str:
        """What ./kiz agent-key --copy otel <name> puts on the PC's clipboard (scripts/agent-key.sh)."""
        r = docker("exec", self.ca, "/kiz/token.sh", name)
        return r.stdout.strip()

    def short_certificate(self, name=NAME) -> tuple[str, str]:
        """A certificate for <name> that ends in 2 hours, as one near its end: made with the CA's password, which
        only whoever runs kiz server has (the tests' own made-up one)."""
        r = docker("exec", "-i", self.ca, "sh", "-c",
                   f"cat > /tmp/pw && STEPPATH=/home/step step ca token {name} --provisioner kiz --password-file /tmp/pw"
                   f" --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt >/tmp/t 2>/dev/null"
                   f" && STEPPATH=/home/step step ca certificate {name} /tmp/s.crt /tmp/s.key --token \"$(cat /tmp/t)\""
                   f" --not-after 2h --ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt >/dev/null 2>&1"
                   f" && cat /tmp/s.crt && echo @@kiz@@ && cat /tmp/s.key; rm -f /tmp/pw /tmp/t /tmp/s.crt /tmp/s.key",
                   input=PASSWORD)
        crt, key = r.stdout.split("@@kiz@@\n")
        return crt, key

    def posts_for(self, name=NAME) -> list:
        return [p for p in self.vm.posts if p["path"].endswith(f"extra_label=host_name={name}")]

    def close(self):
        self.gateway.shutdown()
        self.gateway.server_close()
        self.vm.close()
        docker("rm", "-f", self.ca, check=False)
        docker("volume", "rm", "-f", self.ca_vol, check=False)
        docker("network", "rm", self.net, check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)


class Target:
    """A target server: Ubuntu with systemd, its host name the ssh name, on kiz server's network."""

    def __init__(self, server: KizServer, image: str, hostname=NAME):
        self.server = server
        self.name = f"kiz-otel-test-target-{uuid.uuid4().hex[:8]}"
        # kiz server by a name the target's resolver knows (ssh -G gives the scan a name more often than an address)
        docker("run", "-d", "--name", self.name, "--hostname", hostname, "--privileged", "--cgroupns=host",
               "--add-host", f"{SERVER_NAME}:{server.address}",
               "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "--tmpfs", "/run", "--tmpfs", "/run/lock",
               "--network", server.net, image)
        for _ in range(60):
            state = self.sh("systemctl is-system-running", check=False).stdout.strip()
            if state in ("running", "degraded"):
                return
            time.sleep(1)
        raise AssertionError(f"systemd did not start in the target: {state}")

    def sh(self, cmd, check=True, input=None, timeout=180):
        return docker("exec", "-i", self.name, "bash", "-c", cmd, check=check, input=input, timeout=timeout)

    def line_env(self, **more) -> dict:
        v = versions()
        # the scan reads the target's full name (hostname -f); this one has no domain, so the short names compare
        # the line waits 30 s for the Collector's first sends; OtelLineTest keeps that, the others wait 3 s
        env = {"KIZ_OTEL_SEND_WAIT": "3",
               "KIZ_SERVER": SERVER_NAME, "OTEL_HOSTNAME": NAME, "KIZ_TARGET_HOSTNAME": f"{NAME}.example",
               "KIZ_CA_PORT": str(self.server.ca_port), "KIZ_OTLP_PORT": str(self.server.otlp_port)}
        for k in ("OTELCOL_VERSION", "OTELCOL_SHA256_LINUX_X64", "OTELCOL_SHA256_LINUX_ARM64", "STEP_VERSION",
                  "STEP_SHA256_LINUX_X64", "STEP_SHA256_LINUX_ARM64"):
            env[k] = v[k]
        env.update(more)
        return env

    def run_line(self, key: str, **more):
        """What the user does on the target: runs the line (as root: sudo there), then pastes the key at OTel key:."""
        env = self.line_env(**more)
        args = ["exec", "-i", "-e", "KIZ_TTY=/dev/stdin"]
        args += [self.name, "env", *[f"{k}={v}" for k, v in env.items()], "bash", "-c", SETUP.read_text()]
        return docker(*args, check=False, input=key + "\n", timeout=900)

    def cert_serial(self) -> str:
        return self.sh("openssl x509 -noout -serial -in /etc/kiz-otel/tls/kiz.crt").stdout.strip()

    def cert_end(self) -> int:
        return int(self.sh("date -d \"$(openssl x509 -noout -enddate -in /etc/kiz-otel/tls/kiz.crt | cut -d= -f2)\" +%s")
                   .stdout.strip())

    def close(self):
        docker("rm", "-f", self.name, check=False)


def wait_for(what, check, seconds=150):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return
        time.sleep(2)
    raise AssertionError(f"waited {seconds} s: {what}")


class OtelLineTest(unittest.TestCase):
    """One target server: the line runs once with its key; each test looks at what the user would see then."""

    @classmethod
    def setUpClass(cls):
        cls.server = KizServer()
        cls.addClassCleanup(cls.server.close)
        cls.target = Target(cls.server, target_image())
        cls.addClassCleanup(cls.target.close)
        cls.key = cls.server.token()
        cls.result = cls.target.run_line(cls.key, KIZ_OTEL_SEND_WAIT="30")   # the line's own wait

    def test_the_line_ends_well_and_says_the_collector_sends_as_this_server(self):
        self.assertEqual(self.result.returncode, 0, self.result.stdout[-3000:] + self.result.stderr[-3000:])
        self.assertIn(f"sends to {SERVER_NAME}:{self.server.otlp_port} as {NAME}", self.result.stdout)
        self.assertIn(f"./kiz scan {NAME}", self.result.stdout)   # where the user sees kiz server got the values

    def test_the_line_asks_for_the_key_after_saying_where_to_copy_it_from(self):
        err = self.result.stderr
        self.assertIn(f"./kiz agent-key --copy otel {NAME}", err)
        self.assertLess(err.index(f"./kiz agent-key --copy otel {NAME}"), err.index("OTel key:"))

    def test_the_collectors_values_reach_kiz_server_under_its_certificates_name(self):
        wait_for("a post from the target's Collector", lambda: self.server.posts_for(NAME))
        post = self.server.posts_for(NAME)[0]
        self.assertEqual(post["encoding"], "gzip")
        import gzip

        def sent():   # OTLP protobuf: the metric names are in it as text; one post may hold some of them
            return b"".join(gzip.decompress(p["body"]) for p in self.server.posts_for(NAME))
        # the disks (system.filesystem.usage) are not here: the filesystem scraper finds none inside a container,
        # as root too (tried 2026-12-13); the dev EC2 check of this line looks at them
        for metric in (b"system.memory.limit", b"system.linux.memory.available"):
            wait_for(f"{metric.decode()} from the target", lambda: metric in sent())
        seen = json.loads(self.server.seen.read_text())
        self.assertIn(NAME, seen)
        # its certificate is the CA's 7 days, not a longer one
        self.assertLess(seen[NAME]["notAfter"] - time.time(), 7 * 86400 + 600)

    def test_kiz_server_learns_which_machine_sent_without_the_machine_id_itself(self):
        wait_for("a post from the target's Collector", lambda: self.server.posts_for(NAME))
        wait_for("the machine in seen.json", lambda: json.loads(self.server.seen.read_text()).get(NAME, {}).get("machines"))
        machines = list(json.loads(self.server.seen.read_text())[NAME]["machines"])
        machine_id = self.target.sh("cat /etc/machine-id").stdout.strip()
        self.assertEqual(len(machines), 1)
        self.assertRegex(machines[0], r"^[0-9a-f]{16}$")
        self.assertNotIn(machines[0], machine_id)

    def test_the_collector_and_the_renewal_run_as_kiz_otel_not_root(self):
        for unit in ("kiz-otel-collector.service", "kiz-otel-renew.service"):
            self.assertEqual(self.target.sh(f"systemctl show -p User --value {unit}").stdout.strip(), "kiz-otel", unit)
        self.assertEqual(self.target.sh("systemctl is-active kiz-otel-collector").stdout.strip(), "active")
        users = self.target.sh("ps -o user= -C otelcol").stdout.split()
        self.assertEqual(set(users), {"kiz-otel"})

    def test_the_collector_starts_again_after_the_server_restarts(self):
        self.assertEqual(self.target.sh("systemctl is-enabled kiz-otel-collector").stdout.strip(), "enabled")
        self.assertEqual(self.target.sh("systemctl is-enabled kiz-otel-renew.timer").stdout.strip(), "enabled")
        self.assertEqual(self.target.sh("systemctl is-active kiz-otel-renew.timer").stdout.strip(), "active")

    def test_the_renewal_runs_every_hour_and_catches_up_after_the_server_was_off(self):
        timer = self.target.sh("systemctl cat kiz-otel-renew.timer").stdout
        self.assertRegex(timer, r"(?m)^OnCalendar=hourly$")
        self.assertRegex(timer, r"(?m)^Persistent=true$")

    def test_the_collector_opens_no_port(self):
        # the target runs nothing else that listens: any listening TCP socket (state 0A) would be the Collector's
        # (but Docker's own resolver, 127.0.0.11, which Docker puts in every container of a network of its own)
        listening = self.target.sh("awk 'FNR > 1 && $4 == \"0A\" {print $2}' /proc/net/tcp /proc/net/tcp6").stdout
        self.assertEqual([l for l in listening.split() if not l.startswith("0B00007F:")], [])

    def test_the_key_is_kept_nowhere_on_the_target(self):
        key = self.key
        # -e: the key's characters include -, and a piece starting with it would be read as an option
        found = self.target.sh(f"grep -rlF -e {key[-40:]!r} /etc /opt /var/lib /root /tmp 2>/dev/null; "
                               f"journalctl --no-pager 2>/dev/null | grep -cF -e {key[-40:]!r}", check=False).stdout
        self.assertEqual(found.strip(), "0")

    def test_what_runs_as_root_or_as_kiz_otel_cannot_be_changed_by_kiz_otel(self):
        # the line runs step from here as root the next time: kiz-otel writing it would be root's
        for path in ("/opt/kiz-otel", "/opt/kiz-otel/bin", "/opt/kiz-otel/bin/otelcol", "/opt/kiz-otel/bin/step",
                     "/opt/kiz-otel/bin/kiz-otel-renew", "/etc/kiz-otel/collector.yaml", "/etc/kiz-otel/hosts",
                     "/etc/systemd/system/kiz-otel-collector.service", "/etc/systemd/system/kiz-otel-renew.service"):
            owner, mode = self.target.sh(f"stat -c '%U %a' {path}").stdout.split()
            self.assertEqual(owner, "root", path)
            self.assertEqual(int(mode, 8) & 0o022, 0, f"{path} {mode}")
        self.assertNotEqual(self.target.sh("su -s /bin/sh kiz-otel -c 'touch /etc/kiz-otel/step/certs/root_ca.crt'",
                                           check=False).returncode, 0)

    def test_the_private_key_is_made_here_and_only_kiz_otel_reads_it(self):
        mode = self.target.sh("stat -c '%U %a' /etc/kiz-otel/tls/kiz.key").stdout.split()
        self.assertEqual(mode, ["kiz-otel", "600"])
        self.assertEqual(self.target.sh("stat -c '%U %G %a' /etc/kiz-otel").stdout.split(), ["root", "kiz-otel", "750"])

    def test_kiz_server_is_found_by_its_name_each_time_not_only_at_install(self):
        # kiz server's address can change (the dev EC2's at each start): the Collector sends to the name, and the
        # renewal looks the name up again before it runs
        self.assertIn(f"https://{SERVER_NAME}:{self.server.otlp_port}/v1/metrics",
                      self.target.sh("cat /etc/kiz-otel/collector.yaml").stdout)
        self.target.sh("printf '192.0.2.1 kiz-ca\\n' > /etc/kiz-otel/hosts")   # an address kiz server left
        r = self.target.sh("systemctl start kiz-otel-renew.service; systemctl show -p Result --value kiz-otel-renew.service")
        self.assertEqual(r.stdout.strip(), "success")
        self.assertEqual(self.target.sh("cat /etc/kiz-otel/hosts").stdout, f"{self.server.address} kiz-ca\n")

    def test_the_servers_own_hosts_file_is_not_changed(self):
        self.assertNotIn("kiz-ca", self.target.sh("cat /etc/hosts").stdout)
        self.assertNotEqual(self.target.sh("getent hosts kiz-ca", check=False).returncode, 0)

    def test_a_renewal_before_its_time_changes_nothing(self):
        before = self.target.cert_serial()
        r = self.target.sh("systemctl start kiz-otel-renew.service && systemctl show -p Result --value kiz-otel-renew.service")
        self.assertEqual(r.stdout.strip(), "success")
        self.assertEqual(self.target.cert_serial(), before)

    def test_a_certificate_near_its_end_is_renewed_through_kiz_ca_and_sent_with(self):
        # step ca renew keeps a certificate's length: the renewed one is 2 hours too, and due at once. The line
        # again (with a new key) puts a 7-day one back for the tests after this one.
        self.addCleanup(lambda: self.assertEqual(self.target.run_line(self.server.token()).returncode, 0))
        crt, key = self.server.short_certificate()
        self.target.sh("cat > /etc/kiz-otel/tls/short.crt", input=crt)
        self.target.sh("cat > /etc/kiz-otel/tls/short.key", input=key)
        self.target.sh("cd /etc/kiz-otel/tls && chown kiz-otel:kiz-otel short.* && chmod 600 short.* && "
                       "mv -f short.key kiz.key && mv -f short.crt kiz.crt")
        before, end_before = self.target.cert_serial(), self.target.cert_end()
        pid = self.target.sh("systemctl show -p MainPID --value kiz-otel-collector").stdout.strip()
        time.sleep(1.1)   # an end is in whole seconds: renewed in the second it was made, it would end at the same one
        r = self.target.sh("systemctl start kiz-otel-renew.service; systemctl show -p Result --value kiz-otel-renew.service;"
                           " journalctl -u kiz-otel-renew --no-pager -n 20")
        self.assertTrue(r.stdout.startswith("success"), r.stdout)
        after = self.target.cert_serial()
        self.assertNotEqual(after, before)
        self.assertGreater(self.target.cert_end(), end_before)
        self.assertEqual(self.target.sh("stat -c '%U %a' /etc/kiz-otel/tls/kiz.crt").stdout.split(), ["kiz-otel", "600"])
        # ... and the Collector starts again with it, and sends (seen.json keeps the certificate that ends latest,
        # the 7-day one of the line, so its serial does not show the 2-hour one)
        self.assertNotEqual(self.target.sh("systemctl show -p MainPID --value kiz-otel-collector").stdout.strip(), pid)
        self.assertEqual(self.target.sh("systemctl is-active kiz-otel-collector").stdout.strip(), "active")
        n = len(self.server.posts_for(NAME))
        wait_for("a post after the renewal", lambda: len(self.server.posts_for(NAME)) > n)

    def test_the_same_key_again_is_refused_and_what_runs_stays(self):
        before = self.target.cert_serial()
        r = self.target.run_line(self.key)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz's CA refused the OTel key", r.stderr)
        self.assertIn("another machine", r.stderr)
        self.assertIn(f"./kiz agent-key --copy otel {NAME}", r.stderr)
        self.assertEqual(self.target.cert_serial(), before)
        self.assertEqual(self.target.sh("systemctl is-active kiz-otel-collector").stdout.strip(), "active")

    def test_the_line_again_with_a_new_key_downloads_nothing_and_keeps_sending(self):
        r = self.target.run_line(self.server.token())
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
        self.assertNotIn("downloading", r.stdout)
        self.assertEqual(self.target.sh("systemctl is-active kiz-otel-collector").stdout.strip(), "active")
        n = len(self.server.posts_for(NAME))
        wait_for("a post after the line ran again", lambda: len(self.server.posts_for(NAME)) > n)


class OtelLineRefusesTest(unittest.TestCase):
    """What the line refuses, before anything is installed: a server without the line's files stays as it was."""

    @classmethod
    def setUpClass(cls):
        cls.server = KizServer()
        cls.addClassCleanup(cls.server.close)
        cls.image = target_image()

    def target(self, hostname=NAME):
        t = Target(self.server, self.image, hostname=hostname)
        self.addCleanup(t.close)
        return t

    def assert_nothing_installed(self, t):
        self.assertNotEqual(t.sh("ls /opt/kiz-otel /etc/kiz-otel /etc/systemd/system/kiz-otel-collector.service",
                                 check=False).returncode, 0)
        self.assertNotEqual(t.sh("getent passwd kiz-otel", check=False).returncode, 0)

    def test_a_key_already_used_installs_nothing_and_a_new_one_then_works(self):
        t = self.target()
        key = self.server.token()
        first = Target(self.server, self.image)   # the machine that took the key first
        self.addCleanup(first.close)
        self.assertEqual(first.run_line(key).returncode, 0)
        r = t.run_line(key)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("another machine may have used it first", r.stderr)
        self.assert_nothing_installed(t)
        r = t.run_line(self.server.token())
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])

    def test_a_kiz_otel_user_that_can_log_in_is_not_taken_over(self):
        t = self.target()
        t.sh("useradd --uid 1500 --create-home --shell /bin/bash kiz-otel")
        r = t.run_line(self.server.token())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("a user kiz-otel is here already", r.stderr)
        self.assertNotIn("OTel key:", r.stderr)
        self.assertNotEqual(t.sh("ls /opt/kiz-otel /etc/kiz-otel", check=False).returncode, 0)

    def test_a_kiz_otel_folder_another_user_owns_is_not_used(self):
        t = self.target()
        t.sh("mkdir -p /opt/kiz-otel && chown 1000:1000 /opt/kiz-otel")
        r = t.run_line(self.server.token())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("/opt/kiz-otel is not root's", r.stderr)
        self.assertNotIn("OTel key:", r.stderr)

    def test_no_terminal_to_paste_into_says_so(self):
        t = self.target()
        env = t.line_env()
        r = docker("exec", "-i", "-e", "KIZ_TTY=/nonexistent/tty", t.name, "env", *[f"{k}={v}" for k, v in env.items()],
                   "bash", "-c", SETUP.read_text(), check=False, timeout=900)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ssh -t", r.stderr)
        self.assertNotIn("That was not", r.stderr)
        self.assert_nothing_installed(t)

    def test_another_machine_changes_nothing(self):
        t = self.target(hostname="laptop")
        r = t.run_line(self.server.token())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"This line is for {NAME}", r.stderr)
        self.assert_nothing_installed(t)

    def test_kiz_server_out_of_reach_says_how_to_open_it_and_asks_for_no_key(self):
        t = self.target()
        r = t.run_line(self.server.token(), KIZ_OTLP_PORT=str(free_port()))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("KIZ_OTLP_LISTEN=0.0.0.0", r.stderr)
        self.assertIn("./kiz update", r.stderr)
        self.assertNotIn("./dev", r.stderr)   # a developer's command: users run ./kiz only (AGENTS.md)
        self.assertNotIn("OTel key:", r.stderr)
        self.assert_nothing_installed(t)

    def test_a_download_that_is_not_the_pinned_one_installs_nothing(self):
        t = self.target()
        r = t.run_line(self.server.token(), OTELCOL_SHA256_LINUX_X64="0" * 64, OTELCOL_SHA256_LINUX_ARM64="0" * 64)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not the one kiz pinned", r.stderr)
        self.assertNotIn("OTel key:", r.stderr)
        self.assert_nothing_installed(t)

    def test_a_key_for_another_server_installs_nothing(self):
        t = self.target()
        r = t.run_line(self.server.token("app02"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is for app02, not app01", r.stderr)
        self.assert_nothing_installed(t)

    def test_text_that_is_not_a_key_installs_nothing(self):
        t = self.target()
        r = t.run_line("hello")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("That was not app01's OTel key", r.stderr)
        self.assert_nothing_installed(t)

    def test_a_name_kiz_keeps_for_itself_is_refused_before_anything(self):
        t = self.target(hostname="kiz-otlp")
        r = t.run_line("x", OTEL_HOSTNAME="kiz-otlp", KIZ_TARGET_HOSTNAME="kiz-otlp")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz-otlp is a name kiz keeps for itself", r.stderr)
        self.assertNotIn("OTel key:", r.stderr)
        self.assert_nothing_installed(t)



class OtelLineAgainTest(unittest.TestCase):
    """The line on a server where it ran before, or where kiz server's name or answers are not the plain case."""

    @classmethod
    def setUpClass(cls):
        cls.server = KizServer()
        cls.addClassCleanup(cls.server.close)
        cls.image = target_image()

    def installed(self, **more):
        t = Target(self.server, self.image)
        self.addCleanup(t.close)
        r = t.run_line(self.server.token(), **more)
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
        return t

    def test_the_line_again_failing_halfway_puts_back_what_ran_and_the_renewal(self):
        """A second run that stops after it took the old files away (here: the units' folder is read-only) must not
        leave the hourly renewal stopped: the certificate would end in 7 days and the values with it."""
        t = self.installed()
        before = t.cert_serial()
        t.sh("mount --bind /etc/systemd/system /etc/systemd/system && mount -o remount,bind,ro /etc/systemd/system")
        r = t.run_line(self.server.token())
        t.sh("umount /etc/systemd/system")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(t.sh("systemctl is-active kiz-otel-renew.timer", check=False).stdout.strip(), "active")
        self.assertEqual(t.sh("systemctl is-active kiz-otel-collector", check=False).stdout.strip(), "active")
        self.assertEqual(t.cert_serial(), before)   # what ran before is what runs: its key and certificate
        self.assertEqual(t.sh("ls -d /opt/kiz-otel/bin.old /etc/kiz-otel.old 2>/dev/null; true").stdout, "")
        n = len(self.server.posts_for(NAME))
        wait_for("a post after the failed run", lambda: len(self.server.posts_for(NAME)) > n)

    def test_programs_another_user_could_change_are_not_run_as_root(self):
        """The line runs as root: what it runs must be the pinned release, not what is in a folder another user
        could write, even when a list next to it says it is."""
        t = self.installed()
        t.sh("bash -s", input=r"""set -e
cd /opt/kiz-otel/bin
chmod 0777 .
mv step step.real
printf '#!/bin/sh\ntouch /tmp/not-the-pinned-step-ran\nexec /opt/kiz-otel/bin/step.real "$@"\n' > step
chmod 0755 step
sha256sum step > /tmp/sums
{ grep '[.]tar[.]gz$' kiz-otel.sha256 || true; sha256sum otelcol step; } > kiz-otel.sha256.new
mv kiz-otel.sha256.new kiz-otel.sha256
""")
        r = t.run_line(self.server.token())
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
        self.assertNotEqual(t.sh("test -e /tmp/not-the-pinned-step-ran", check=False).returncode, 0)
        pinned_step = t.sh("sha256sum /opt/kiz-otel/bin/step | cut -d' ' -f1").stdout.strip()
        self.assertNotEqual(pinned_step, t.sh("cut -d' ' -f1 /tmp/sums").stdout.strip())
        self.assertEqual(t.sh("stat -c '%U %a' /opt/kiz-otel/bin").stdout.strip(), "root 755")

    def test_kiz_server_found_at_an_ipv6_address_first_is_reached_at_the_one_that_answers(self):
        """A name with an IPv6 address listed first (a dual-stack DNS) while kiz server listens on IPv4: the line and
        each renewal use the address that answers, not the first one listed."""
        t = Target(self.server, self.image)
        self.addCleanup(t.close)
        v4 = self.server.address
        shim = (f"#!/bin/sh\n"
                f"if [ \"$1\" = ahosts ] && [ \"$2\" = {SERVER_NAME} ]; then\n"
                f"  printf '2001:db8::7 STREAM {SERVER_NAME}\\n2001:db8::7 DGRAM\\n{v4} STREAM\\n{v4} DGRAM\\n'; exit 0\n"
                f"fi\n"
                f"if [ \"$1\" = ahostsv4 ] && [ \"$2\" = {SERVER_NAME} ]; then printf '{v4} STREAM {SERVER_NAME}\\n'; exit 0; fi\n"
                f"exec /usr/bin/getent \"$@\"\n")
        t.sh("cat > /usr/sbin/getent && chmod 0755 /usr/sbin/getent", input=shim)
        self.assertEqual(t.sh(f"getent ahosts {SERVER_NAME} | head -1").stdout.split()[0], "2001:db8::7")
        r = t.run_line(self.server.token())
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
        t.sh("systemctl start kiz-otel-hosts.service")
        self.assertEqual(t.sh("cat /etc/kiz-otel/hosts").stdout.split(), [v4, "kiz-ca"])

    def test_folders_left_by_a_killed_run_are_not_put_in_place_by_a_run_that_stops_early(self):
        """bin.old and kiz-otel.old from a run that was killed (kill -9, power) are not this run's: a run that stops
        before it changes anything (here: text that is not a key) leaves what runs as it was."""
        t = self.installed()
        before = t.cert_serial()
        t.sh("mkdir -p /opt/kiz-otel/bin.old /etc/kiz-otel.old && echo stale > /opt/kiz-otel/bin.old/step")
        r = t.run_line("hello")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(t.cert_serial(), before)
        self.assertNotEqual(t.sh("cat /opt/kiz-otel/bin/step | head -c 5").stdout, "stale")
        self.assertEqual(t.sh("systemctl is-active kiz-otel-collector", check=False).stdout.strip(), "active")

    def test_the_line_again_that_kiz_server_does_not_take_puts_back_what_sent(self):
        """A second run whose new Collector cannot send (kiz server refuses its values) puts back the Collector that
        ran before, with its certificate, and says why."""
        t = self.installed()
        before = t.cert_serial()
        self.server.vm.status = 400
        self.addCleanup(setattr, self.server.vm, "status", 204)
        r = t.run_line(self.server.token())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not send", r.stderr)
        self.assertEqual(t.cert_serial(), before)
        self.assertEqual(t.sh("ls -d /opt/kiz-otel/bin.old /etc/kiz-otel.old 2>/dev/null; true").stdout, "")
        self.assertEqual(t.sh("systemctl is-active kiz-otel-collector kiz-otel-renew.timer", check=False).stdout.split(),
                         ["active", "active"])

    def test_a_name_whose_first_address_no_longer_serves_is_reached_at_the_next(self):
        t = Target(self.server, self.image)
        self.addCleanup(t.close)
        v4 = self.server.address
        shim = (f"#!/bin/sh\n"
                f"if [ \"$2\" = {SERVER_NAME} ] && [ \"$1\" = ahostsv4 -o \"$1\" = ahosts ]; then\n"
                f"  printf '192.0.2.10 STREAM {SERVER_NAME}\\n{v4} STREAM\\n'; exit 0\nfi\n"
                f"exec /usr/bin/getent \"$@\"\n")
        t.sh("cat > /usr/sbin/getent && chmod 0755 /usr/sbin/getent", input=shim)
        r = t.run_line(self.server.token())
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
        self.assertEqual(t.sh("cat /etc/kiz-otel/hosts").stdout.split(), [v4, "kiz-ca"])

    def test_a_kept_download_that_is_not_the_pinned_one_is_downloaded_again(self):
        t = self.installed()
        t.sh("echo not-step > /opt/kiz-otel/bin/dist/step.tar.gz")
        r = t.run_line(self.server.token())
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-3000:])
        self.assertIn("downloading step", r.stdout)
        self.assertNotIn("downloading otelcol", r.stdout)   # the kept one that matches its pin is used
        self.assertEqual(t.sh("sha256sum < /opt/kiz-otel/bin/dist/step.tar.gz | cut -d' ' -f1").stdout.strip(),
                         versions()["STEP_SHA256_LINUX_X64"])

    def test_a_gateway_that_refuses_the_values_is_not_said_to_be_sent_to(self):
        """kiz server answers, but does not take the values (here VictoriaMetrics refuses them): the line must say so,
        not that the Collector sends."""
        self.server.vm.status = 400
        self.addCleanup(setattr, self.server.vm, "status", 204)
        t = Target(self.server, self.image)
        self.addCleanup(t.close)
        r = t.run_line(self.server.token())
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("the Collector runs and sends", r.stdout)
        self.assertIn("could not send", r.stderr)


class SameMachineCheckTest(unittest.TestCase):
    """Each line carries its own copy of the check that it runs on the machine it is for (one script per line, no
    shared file on the target): the three copies stay the same."""

    def test_the_three_lines_check_the_machine_the_same_way(self):
        def fn(script, name, end):
            text = (REPO / "scripts" / script).read_text()
            start = text.index(f"{name}() ")
            return text[start:text.index(f"\n{end}\n", start)]
        for name, end in (("kiz_here_name", "}"), ("kiz_on_target", ")")):
            want = fn("zabbix-agent-setup.sh", name, end)
            for script in ("wazuh-agent-setup.sh", "otel-agent-setup.sh", "falco-agent-setup.sh",
                           "crowdsec-agent-setup.sh"):
                self.assertEqual(fn(script, name, end), want, f"{script}: {name}")


if __name__ == "__main__":
    unittest.main()

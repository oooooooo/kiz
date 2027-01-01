"""The checks and steps of the OTel line (scripts/otel-agent-setup.sh) one function at a time, quickly, as root of a
user namespace with stand-ins for the server's commands (tests/target_line.py). The whole line, with the real
Collector, step and kiz's CA, runs in tests/test_otel_agent_setup.py (in containers: slow). Each class names the script
where it makes its Server: ./dev mutate runs the classes that name it outside their tests."""

import os
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path

from tests import target_line
from tests.target_line import sha, tgz

OTELCOL, STEP = "0.166.0", "0.31.0"


class Server(target_line.Server):
    """A folder standing for the target server, with the OTel line's paths in it."""

    def __init__(self, cleanup, script: str):
        super().__init__(cleanup, script,
                         {"KIZ_OTEL_OPT": "opt/kiz-otel", "KIZ_OTEL_ETC": "etc/kiz-otel", "KIZ_OTEL_UNITS": "systemd"},
                         {"OTEL_HOSTNAME": "app01", "KIZ_SERVER": "kiz.example", "KIZ_CA_PORT": "9000",
                          "KIZ_OTLP_PORT": "4318", "OTELCOL_VERSION": OTELCOL, "STEP_VERSION": STEP,
                          "OTELCOL_SHA256_LINUX_X64": "0123456789abcdef" * 4, "OTELCOL_SHA256_LINUX_ARM64": "f" * 64,
                          "STEP_SHA256_LINUX_X64": "a" * 64, "STEP_SHA256_LINUX_ARM64": "b" * 64})
        p = self.paths
        self.opt, self.etc, self.units = p["KIZ_OTEL_OPT"], p["KIZ_OTEL_ETC"], p["KIZ_OTEL_UNITS"]
        for d in ("opt", "etc", "systemd"):
            (self.root / d).mkdir()
        self.tty = self.root / "tty"
        self.tty.write_text("")
        self.env["KIZ_TTY"] = str(self.tty)


def listening(test, host="127.0.0.1", port=0) -> int:
    """A port on <host> that answers, for as long as the test runs."""
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
    s.bind((host, port))
    s.listen()
    test.addCleanup(s.close)
    return s.getsockname()[1]


def closed_port(test) -> int:
    """A port on 127.0.0.1 that does not answer: held (bound, not listening) for as long as the test runs, so no other
    test takes it."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    test.addCleanup(s.close)
    return s.getsockname()[1]


class LineValuesTest(unittest.TestCase):
    """kiz_otel_inputs: root takes the values from the line the user pastes; only the shapes kiz gives go on."""

    def setUp(self):
        self.server = Server(self.addCleanup, "otel-agent-setup.sh")

    def check(self, said=None, **env):
        r = self.server.run("kiz_otel_inputs; echo went-on", **env)
        if said is None:
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "went-on\n", ""))
        else:
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn(said, r.stderr)

    def test_the_values_kiz_gives_go_on(self):
        self.check()
        for name in ("ab", "z9", "App-01.example_x", "a" * 128):
            with self.subTest(name=name):
                self.check(OTEL_HOSTNAME=name)
        for server in ("10.0.0.5", "kiz.example", "fd00::5", "Z9", "zz.example", "a-b:c"):
            with self.subTest(server=server):
                self.check(KIZ_SERVER=server)
        for port in ("1", "65535", "09000", "08080"):
            with self.subTest(port=port):
                self.check(KIZ_CA_PORT=port)
                self.check(KIZ_OTLP_PORT=port)
        self.check(OTELCOL_VERSION="10.20.30", STEP_VERSION="1.2.3")

    def test_a_server_name_kiz_gives_no_key_to_stops(self):
        for name in ("", "a", "-x", ".x", "_x", "a@b", "a b", "a;b", "a/b", "a\nb", "a" * 129):
            with self.subTest(name=name):
                self.check(f'kiz gives no OTel key to a server named "{name}" (letters, digits and . _ - only, 2 to '
                           "128 of them): nothing was changed here", OTEL_HOSTNAME=name)

    def test_a_name_kiz_keeps_for_itself_stops(self):
        for name in ("kiz-server", "KIZ-OTLP", "kiz-ca", "Localhost"):
            with self.subTest(name=name):
                self.check(f"{name} is a name kiz keeps for itself (kiz server's values, its gateway, its CA): "
                           "nothing was changed here", OTEL_HOSTNAME=name)
        r = self.server.run("kiz_otel_inputs", OTEL_HOSTNAME="kiz-ca")
        self.assertIn("then scan it again: ./kiz scan <name>", r.stderr)
        self.check(OTEL_HOSTNAME="kiz-ca2")

    def test_a_kiz_server_address_kiz_does_not_make_stops(self):
        for v in ("", "-x", ".x", "a b", "a;b", "a/b", "[fd00::5]"):
            with self.subTest(v=v):
                self.check(f"not a kiz server address: {v}", KIZ_SERVER=v)

    def test_a_port_kiz_does_not_make_stops(self):
        for var in ("KIZ_CA_PORT", "KIZ_OTLP_PORT"):
            for v in ("", "0", "00000", "65536", "065536", "123456", "x", "x9000", "-1", "9000 "):
                with self.subTest(var=var, v=v):
                    self.check(f"not a port: {v}", **{var: v})

    def test_a_version_kiz_does_not_make_stops(self):
        for var in ("OTELCOL_VERSION", "STEP_VERSION"):
            for v in ("", "1.8", "v1.8.2", "1.8.2-rc1", "1x2y3"):
                with self.subTest(var=var, v=v):
                    self.check("not a version: ", **{var: v})

    def test_a_sha256_kiz_does_not_make_stops(self):
        for var in ("OTELCOL_SHA256_LINUX_X64", "OTELCOL_SHA256_LINUX_ARM64", "STEP_SHA256_LINUX_X64",
                    "STEP_SHA256_LINUX_ARM64"):
            for v in ("", "5" * 63, "5" * 65, "A" * 64, "g" * 64):
                with self.subTest(var=var, v=v):
                    self.check(f"not a sha256: {v}", **{var: v})


class KizServerAddressTest(unittest.TestCase):
    """kiz_otel_address and kiz_otel_reach: the address step and the Collector use, and that its ports answer."""

    def setUp(self):
        self.server = Server(self.addCleanup, "otel-agent-setup.sh")
        self.port = listening(self)

    def address(self, name, v4="", any_=""):
        # getent knows kiz.example only
        self.server.fake("getent", '[[ "$2" == kiz.example ]] || exit 2\n'
                                   f'[[ "$1" == ahostsv4 && -n {shlex.quote(v4)} ]] && {{ printf "%s" '
                                   f'{shlex.quote(v4)}; exit 0; }}\n'
                                   f'[[ "$1" == ahosts && -n {shlex.quote(any_)} ]] && {{ printf "%s" '
                                   f'{shlex.quote(any_)}; exit 0; }}\nexit 2')
        r = self.server.run(f"kiz_otel_address {shlex.quote(name)}", KIZ_CA_PORT=str(self.port))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def test_an_address_is_taken_as_it_is(self):
        for a in ("10.0.0.5", "fd00::5"):
            with self.subTest(a=a):
                self.assertEqual(self.address(a).stdout, a)

    def test_a_name_is_the_first_of_its_addresses_kiz_s_ca_answers_on(self):
        # 127.0.0.2 does not answer on the port: the next one does, and so does the one after it
        listening(self, "127.0.0.3", self.port)
        r = self.address("kiz.example", v4="127.0.0.2 STREAM kiz.example\n127.0.0.2 DGRAM\n127.0.0.1 STREAM\n"
                                           "127.0.0.3 STREAM\n")
        self.assertEqual(r.stdout, "127.0.0.1")

    def test_an_ipv4_address_comes_before_another(self):
        # kiz server publishes its ports on IPv4: with both, the IPv4 list is the one asked (::1 answers too)
        listening(self, "::1", self.port)
        r = self.address("kiz.example", v4="127.0.0.1 STREAM\n", any_="::1 STREAM\n127.0.0.2 STREAM\n")
        self.assertEqual(r.stdout, "127.0.0.1")

    def test_a_name_with_no_ipv4_address_takes_any(self):
        self.assertEqual(self.address("kiz.example", any_="127.0.0.1 STREAM kiz.example\n").stdout, "127.0.0.1")

    def test_none_answering_gives_the_first_for_the_message(self):
        r = self.address("kiz.example", v4="127.0.0.2 STREAM\n127.0.0.3 STREAM\n")
        self.assertEqual(r.stdout, "127.0.0.2")

    def test_a_name_not_known_gives_nothing(self):
        for name in ("nowhere.example", "app1", "kiz."):   # a name ending in a digit or a dot is still a name
            with self.subTest(name=name):
                self.assertEqual(self.address(name).stdout, "")

    def test_ports_that_answer_go_on(self):
        other = listening(self)
        r = self.server.run(f"kiz_otel_reach 127.0.0.1 {self.port} {other}; echo went-on")
        self.assertEqual((r.returncode, r.stdout), (0, "went-on\n"), r.stderr)

    def test_every_port_that_does_not_answer_is_named(self):
        a, b = closed_port(self), closed_port(self)
        for ports, named in (((a, self.port), f"on {a} (tcp)"), ((a, b), f"on {a} {b} (tcp)")):
            with self.subTest(ports=ports):
                r = self.server.run(f"kiz_otel_reach 127.0.0.1 {ports[0]} {ports[1]}")
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"cannot reach kiz server (127.0.0.1) {named}, so nothing was changed here", r.stderr)

    def test_a_port_that_does_not_answer_says_how_to_open_it(self):
        shut = closed_port(self)
        r = self.server.run(f"kiz_otel_reach 127.0.0.1 {self.port} {shut}", KIZ_CA_PORT="9000", KIZ_OTLP_PORT="4318")
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"This server cannot reach kiz server (127.0.0.1) on {shut} (tcp), so nothing was changed here. "
                      "kiz's CA (port 9000) and its gateway (port 4318) listen only on kiz server itself", r.stderr)
        for step in ("set KIZ_OTLP_LISTEN=0.0.0.0 in .env, then run:\n       ./kiz update",
                     "2. Let this server in on those ports", "3. Run this line again."):
            self.assertIn(step, r.stderr)


class ThisServerTest(unittest.TestCase):
    """kiz_otel_here_ok: a terminal for the key, a kiz-otel user that cannot log in, a /opt/kiz-otel only root
    changes, and a mount namespace of step's own."""

    def setUp(self):
        self.server = Server(self.addCleanup, "otel-agent-setup.sh")

    def check(self, said=None, **env):
        r = self.server.run("kiz_otel_here_ok; echo went-on", **env)
        if said is None:
            self.assertEqual((r.returncode, r.stdout), (0, "went-on\n"), r.stderr)
        else:
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn(said, r.stderr)

    def test_a_server_that_is_ready_goes_on(self):
        self.check()
        self.server.opt.mkdir()
        self.server.opt.chmod(0o755)
        self.check()

    def test_no_terminal_stops(self):
        self.check(f"This line asks for a key, but it has no terminal to read it from ({self.server.root}/none), so "
                   "nothing was changed here. Log in to this server with a terminal (ssh -t app01",
                   KIZ_TTY=str(self.server.root / "none"))

    def user(self, uid, shell):
        self.server.fake("getent", f'[[ "$*" == "passwd kiz-otel" ]] && echo "kiz-otel:x:{uid}:{uid}::/x:{shell}"'
                                   ' && exit 0; exit 2')

    def test_a_kiz_otel_user_that_can_log_in_stops(self):
        # a person's uid (1000 and up), a login shell, or a uid that is not a number
        for uid, shell in ((1000, "/usr/sbin/nologin"), (999, "/bin/bash"), ("x", "/bin/false"), (-5, "/bin/false")):
            with self.subTest(uid=uid, shell=shell):
                self.user(uid, shell)
                self.check(f"a user kiz-otel is here already (uid {uid}, shell {shell}), and it is not the system user "
                           "without a login the line makes")

    def test_a_kiz_otel_system_user_without_a_login_goes_on(self):
        # the one the line made before; the line checks the login, not which system uid it has
        for uid, shell in ((999, "/usr/sbin/nologin"), (0, "/bin/false")):
            with self.subTest(uid=uid, shell=shell):
                self.user(uid, shell)
                self.check()

    def test_no_mount_namespace_of_step_s_own_stops(self):
        self.server.fake("unshare", "exit 1")
        self.check("This server cannot give step a view of /etc/hosts of its own (unshare -m and mount --bind did not "
                   "work: a container without CAP_SYS_ADMIN?), so nothing was changed here")

    def test_a_kiz_otel_folder_others_may_change_stops(self):
        said = f"{self.server.opt} is not root's alone (a link, or another user may change it), and root runs what is in it"
        opt = self.server.opt
        for mode in (0o775, 0o757):
            with self.subTest(mode=oct(mode)):
                opt.mkdir(exist_ok=True)
                opt.chmod(mode)
                self.check(said)
        opt.rmdir()
        for target in ("etc", "nowhere"):   # a folder of root's, or nothing: a link all the same
            with self.subTest(target=target):
                opt.symlink_to(self.server.root / target)
                self.check(said)
                opt.unlink()
        opt.write_text("")
        self.check(said)
        opt.unlink()
        r = self.server.run("KIZ_OTEL_OPT=/usr/share kiz_otel_here_ok")   # the system's: another account's here
        self.assertEqual(r.returncode, 1)
        self.assertIn("/usr/share is not root's alone", r.stderr)


class DownloadTest(unittest.TestCase):
    """kiz_otel_download: the archive kept from the last run when it is still the pinned one, else a download over
    https, the pinned one or none."""

    def setUp(self):
        self.server = Server(self.addCleanup, "otel-agent-setup.sh")
        self.args = self.server.root / "curl-args"
        self.server.serve({"https://example.invalid/f": b"the file"}, args_to=self.args)
        self.work = self.server.root / "work"
        self.work.mkdir()
        self.kept = self.server.opt / "bin" / "dist" / "otelcol.tar.gz"

    def download(self, want, **env):
        return self.server.run(f"kiz_otel_download {shlex.quote(str(self.work))} otelcol https://example.invalid/f "
                               f"{want}", **env)

    def test_the_pinned_file_is_downloaded_over_https_only(self):
        r = self.download(sha(b"the file"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.work / "otelcol.tar.gz").read_bytes(), b"the file")
        self.assertIn("downloading otelcol: https://example.invalid/f", r.stdout)
        args = self.args.read_text().splitlines()
        self.assertEqual(args[args.index("--proto") + 1], "=https")
        for a in ("-fsSL", "--tlsv1.2", "--connect-timeout", "--max-time"):
            self.assertIn(a, args)
        self.assertEqual(args[-3:], ["-o", str(self.work / "otelcol.tar.gz"), "https://example.invalid/f"])

    def test_the_kept_archive_is_used_when_it_is_the_pinned_one(self):
        self.kept.parent.mkdir(parents=True)
        self.kept.write_bytes(b"kept file")
        r = self.download(sha(b"kept file"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.work / "otelcol.tar.gz").read_bytes(), b"kept file")
        self.assertIn("otelcol: the pinned download kept here (its sha256 matches)", r.stdout)
        self.assertFalse(self.args.exists())   # no download

    def test_a_kept_archive_that_is_not_the_pinned_one_is_downloaded_again(self):
        self.kept.parent.mkdir(parents=True)
        self.kept.write_bytes(b"changed")
        r = self.download(sha(b"the file"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.work / "otelcol.tar.gz").read_bytes(), b"the file")
        self.assertTrue(self.args.exists())

    def test_a_kept_folder_is_not_used(self):
        self.kept.mkdir(parents=True)
        r = self.download(sha(b"the file"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.work / "otelcol.tar.gz").read_bytes(), b"the file")
        self.assertTrue(self.args.exists())

    def test_a_kept_archive_behind_a_link_is_not_used(self):
        real = self.server.root / "real"
        real.mkdir()
        (real / "otelcol.tar.gz").write_bytes(b"kept file")
        for link in ("bin", "dist", "file"):
            with self.subTest(link=link):
                self.args.unlink(missing_ok=True)
                if self.server.opt.exists():
                    shutil.rmtree(self.server.opt)
                if link == "bin":
                    self.server.opt.mkdir()
                    (real / "dist").mkdir(exist_ok=True)
                    (real / "dist/otelcol.tar.gz").write_bytes(b"kept file")
                    self.kept.parent.parent.symlink_to(real)
                    r = self.download(sha(b"kept file"))
                    self.assertEqual(r.returncode, 1)
                    self.assertTrue(self.args.exists())
                    continue
                self.kept.parent.parent.mkdir(parents=True)
                if link == "dist":
                    self.kept.parent.symlink_to(real)
                else:
                    self.kept.parent.mkdir()
                    self.kept.symlink_to(real / "otelcol.tar.gz")
                r = self.download(sha(b"kept file"))
                self.assertEqual(r.returncode, 1)   # downloaded instead: not the kept file
                self.assertTrue(self.args.exists())

    def test_another_file_stops(self):
        r = self.download("0" * 64)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"The otelcol downloaded from https://example.invalid/f is not the one kiz pinned (sha256 "
                      f"{sha(b'the file')}, not {'0' * 64}), so nothing was changed here", r.stderr)
        self.assertIn("(./kiz scan app01)", r.stderr)

    def test_a_download_that_fails_stops_with_curl_s_code(self):
        r = self.download(sha(b"the file"), KIZ_CURL_RC="7")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not download otelcol from https://example.invalid/f (curl exit 7), so nothing was "
                      "changed here. Check that this server reaches github.com", r.stderr)
        self.assertTrue(r.stderr.strip().splitlines()[-1].startswith("Could not download"), r.stderr)   # stops there


class ProgramsTest(unittest.TestCase):
    """kiz_otel_programs: otelcol and step for this machine, from the pinned releases, and the archives kept."""

    def setUp(self):
        self.server = Server(self.addCleanup, "otel-agent-setup.sh")
        self.new = self.server.root / "new"
        self.new.mkdir()

    def serve(self, arch):
        # each program another mode in its archive: the line sets its own
        otelcol = tgz({"otelcol": f"otelcol {arch}".encode(), "README.md": b"not taken"}, mode=0o777)
        step = tgz({f"step_{STEP}/bin/step": f"step {arch}".encode()}, mode=0o700)
        self.server.serve({
            "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/"
            f"v{OTELCOL}/otelcol_{OTELCOL}_linux_{arch}.tar.gz": otelcol,
            f"https://github.com/smallstep/cli/releases/download/v{STEP}/step_linux_{STEP}_{arch}.tar.gz": step})
        x = "X64" if arch == "amd64" else "ARM64"
        return {f"OTELCOL_SHA256_LINUX_{x}": sha(otelcol), f"STEP_SHA256_LINUX_{x}": sha(step)}, otelcol, step

    def programs(self, machine, **env):
        self.server.fake("uname", f'[[ "$*" == -m ]] && echo {machine} || echo other')
        return self.server.run(f"kiz_otel_programs {shlex.quote(str(self.new))}", **env)

    def test_the_programs_for_this_machine_are_put_and_their_archives_kept(self):
        for machine, arch in (("x86_64", "amd64"), ("amd64", "amd64"), ("aarch64", "arm64"), ("arm64", "arm64")):
            with self.subTest(machine=machine):
                pins, otelcol, step = self.serve(arch)
                r = self.programs(machine, **pins)
                self.assertEqual(r.returncode, 0, r.stderr)
                b = self.new / "bin"
                self.assertEqual((b / "otelcol").read_bytes(), f"otelcol {arch}".encode())
                self.assertEqual((b / "step").read_bytes(), f"step {arch}".encode())
                for p in ("otelcol", "step"):
                    self.assertEqual((b / p).stat().st_mode & 0o777, 0o755)
                self.assertEqual((b / "dist/otelcol.tar.gz").read_bytes(), otelcol)
                self.assertEqual((b / "dist/step.tar.gz").read_bytes(), step)
                for p in ("otelcol.tar.gz", "step.tar.gz"):
                    self.assertEqual((b / "dist" / p).stat().st_mode & 0o777, 0o644)
                self.assertEqual(sorted(p.name for p in self.new.iterdir()), ["bin"])   # no download folder left
                shutil.rmtree(b)

    def test_a_machine_with_no_build_stops(self):
        r = self.programs("riscv64")
        self.assertEqual(r.returncode, 1)
        self.assertIn("The Collector and step have no Linux build for this machine (riscv64): nothing was changed "
                      "here", r.stderr)

    def test_each_must_be_the_pinned_one(self):
        for var, said in (("OTELCOL_SHA256_LINUX_X64", "The otelcol downloaded from"),
                          ("STEP_SHA256_LINUX_X64", "The step downloaded from")):
            with self.subTest(var=var):
                shutil.rmtree(self.new)   # each run of the line makes its own new folder
                self.new.mkdir()
                pins, _, _ = self.serve("amd64")
                r = self.programs("x86_64", **{**pins, var: "0" * 64})
                self.assertEqual(r.returncode, 1)
                self.assertIn(said, r.stderr)
                self.assertFalse((self.new / "bin/otelcol").exists())


class KeyTest(unittest.TestCase):
    """kiz_otel_key_claims: the name and root fingerprint the pasted key gives; kiz_otel_ask_key: the key read from
    the terminal, never shown."""

    def setUp(self):
        self.server = Server(self.addCleanup, "otel-agent-setup.sh")
        self.step = self.server.root / "step"
        self.payload = self.server.root / "payload"

    def claims(self, key, payload, read="aa.bb.cc"):
        self.payload.write_text(payload)
        # step: the payload of the key it is given on stdin (that one only)
        self.step.write_text(f'#!/bin/bash\n[[ "$*" == "crypto jwt inspect --insecure" ]] || exit 9\n'
                             f'[[ "$(cat)" == {shlex.quote(read)} ]] || exit 1\ncat {shlex.quote(str(self.payload))}\n')
        self.step.chmod(0o755)
        r = self.server.run(f"kiz_otel_key_claims {shlex.quote(str(self.step))} {shlex.quote(key)}")
        self.assertEqual(r.returncode, 0, r.stderr)   # nothing is not a stop: the caller says what is wrong
        return r.stdout

    def test_the_name_and_the_fingerprint_of_a_key(self):
        payload = ('{\n  "header": {"alg": "ES256"},\n  "payload": {\n    "sub": "app01",\n    "sha": "'
                   + "ab" * 32 + '",\n    "aud": "x"\n  }\n}')
        self.assertEqual(self.claims("aa.bb.cc", payload), "app01 " + "ab" * 32)
        self.assertEqual(self.claims("aa.bb.dd", payload), "")   # step does not read it
        self.assertEqual(self.claims("zz.zz.zz", payload.replace("ab" * 32, "f" * 64), read="zz.zz.zz"),
                         "app01 " + "f" * 64)   # z and f are in a key and a fingerprint too

    def test_text_that_is_not_such_a_key_gives_nothing(self):
        good = '{"payload": {"sub": "app01", "sha": "' + "ab" * 32 + '"}}'
        for key in ("not a key", "aa.bb", "aa.bb.cc.dd", "a=.b.c", "a=aa.bb.cc", "aa.bb.cc\n", ".bb.cc", "aa..cc"):
            with self.subTest(key=key):
                self.assertEqual(self.claims(key, good, read=key), "")   # step would read it: the line does not ask
        for key, payload in (
                             ("aa.bb.cc", '{"payload": {"sub": "app01"}}'),
                             ("aa.bb.cc", '{"payload": {"sha": "' + "ab" * 32 + '"}}'),
                             ("aa.bb.cc", '{"payload": {"sub": "app01", "sha": "' + "AB" * 32 + '"}}'),
                             ("aa.bb.cc", '{"payload": {"sub": "", "sha": "' + "ab" * 32 + '"}}'),
                             ("aa.bb.cc", '{"payload": {"sub": "app01", "sha": "' + "a" * 63 + '"}}')):
            with self.subTest(key=key, payload=payload):
                self.assertEqual(self.claims(key, payload), "")

    def test_the_key_is_read_from_the_terminal_without_spaces_and_said_where_to_copy_it(self):
        self.server.tty.write_text("  aa.bb\n.cc \n")
        self.server.fake("hostname", "echo ip-10-0-0-7")
        r = self.server.run("kiz_otel_ask_key")
        self.assertEqual(r.stdout, "aa.bb")   # one line: what read -r takes, without spaces
        self.assertTrue(r.stderr.startswith("On your PC (not here on ip-10-0-0-7), in the kiz folder, "), r.stderr)
        self.assertTrue(r.stderr.endswith("OTel key: received. Working on it: this can take a minute or two\n"), r.stderr)
        self.assertIn("put app01's own OTel key on the clipboard (it holds for 15 minutes, once):\n"
                      "  ./kiz agent-key --copy otel app01\nThen paste it here (it is not shown).\n"
                      "OTel key: ", r.stderr)
        self.assertNotIn("aa.bb", r.stderr)

    def test_the_key_typed_on_a_terminal_is_not_shown(self):
        main, other = os.openpty()
        self.addCleanup(os.close, main)
        self.addCleanup(os.close, other)
        done = {}
        t = threading.Thread(target=lambda: done.setdefault("r", self.server.run(
            "kiz_otel_ask_key", KIZ_TTY=os.ttyname(other))))
        t.start()
        # the key is typed once the line reads it: the terminal has stopped showing what is typed by then
        until = time.monotonic() + 10
        while termios.tcgetattr(other)[3] & termios.ECHO and time.monotonic() < until:
            time.sleep(0.01)
        os.write(main, b"aa.bb.cc\n")
        t.join(30)
        self.assertEqual(done["r"].stdout, "aa.bb.cc", done["r"].stderr)
        os.set_blocking(main, False)
        try:
            shown = os.read(main, 4096)
        except BlockingIOError:
            shown = b""
        self.assertNotIn(b"aa.bb", shown)
        self.assertTrue(termios.tcgetattr(other)[3] & termios.ECHO)   # shown again after the key

    def test_a_server_whose_name_is_not_known_is_this_server(self):
        self.server.tty.write_text("aa.bb.cc")   # no line end: still the key
        self.server.fake("hostname", "exit 1")
        r = self.server.run("kiz_otel_ask_key")
        self.assertEqual((r.returncode, r.stdout), (0, "aa.bb.cc"), r.stderr)
        self.assertTrue(r.stderr.startswith("On your PC (not here on this server), in the kiz folder, "), r.stderr)


class CertificateTest(unittest.TestCase):
    """kiz_otel_certificate: kiz's root by its fingerprint, then this server's key and certificate from kiz's CA, with
    the key given to step in its environment only and kiz-ca seen as kiz server's address."""

    def setUp(self):
        self.server = Server(self.addCleanup, "otel-agent-setup.sh")
        self.new = self.server.root / "new"
        (self.new / "etc/tls").mkdir(parents=True)
        (self.new / "etc/hosts").write_text("10.0.0.5 kiz-ca\n")
        self.log = self.server.root / "step-log"
        self.step = self.server.root / "step"

    def stand_in(self, fail=""):
        # step: its arguments, its STEP_TOKEN and the /etc/hosts it sees, one call a line; writes the certificate
        self.step.write_text(
            "#!/bin/bash\n"
            f'printf "%s|%s|%s|%s\\n" "$*" "${{STEP_TOKEN:-}}" "$(cat /etc/hosts)" "$STEPPATH" '
            f'>> {shlex.quote(str(self.log))}\n'
            f'[[ "$1 $2" == {shlex.quote(fail)} ]] && {{ echo "step: refused here" >&2; exit 1; }}\n'
            '[[ "$1 $2" == "ca certificate" ]] && { echo crt > "$4"; echo key > "$5"; }\nexit 0\n')
        self.step.chmod(0o755)

    def certificate(self, **env):
        return self.server.run(f"kiz_otel_certificate {shlex.quote(str(self.new))} {shlex.quote(str(self.step))} "
                               f"the.key.here {'ab' * 32}", **env)

    def test_the_root_then_the_certificate_with_the_key_in_the_environment_only(self):
        self.stand_in()
        hosts = Path("/etc/hosts").read_text()
        r = self.certificate()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = [x.split("|") for x in self.log.read_text().splitlines()]
        self.assertEqual(len(calls), 2)
        (boot, boot_token, boot_hosts, boot_path), (cert, cert_token, cert_hosts, cert_path) = calls
        self.assertEqual((boot_path, cert_path), (f"{self.new}/etc/step", f"{self.new}/etc/step"))
        self.assertEqual(Path("/etc/hosts").read_text(), hosts)
        self.assertEqual(boot, f"ca bootstrap --ca-url https://kiz-ca:9000 --fingerprint {'ab' * 32}")
        self.assertEqual(cert, f"ca certificate app01 {self.new}/etc/tls/kiz.crt {self.new}/etc/tls/kiz.key --kty EC "
                               f"--curve P-256 --ca-url https://kiz-ca:9000 --root {self.new}/etc/step/certs/root_ca.crt")
        self.assertEqual((boot_token, cert_token), ("", "the.key.here"))
        self.assertNotIn("the.key.here", boot + cert)
        # step sees kiz-ca as kiz server's address; this machine's /etc/hosts is not changed
        self.assertEqual((boot_hosts, cert_hosts), ("10.0.0.5 kiz-ca", "10.0.0.5 kiz-ca"))

    def test_the_ports_kiz_server_was_given(self):
        self.stand_in()
        self.assertEqual(self.certificate(KIZ_CA_PORT="19000").returncode, 0)
        calls = self.log.read_text().splitlines()
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn("--ca-url https://kiz-ca:19000 ", call)

    def test_a_root_that_is_not_the_fingerprinted_one_stops(self):
        self.stand_in(fail="ca bootstrap")
        r = self.certificate()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(len(self.log.read_text().splitlines()), 1)   # no certificate asked for
        self.assertIn("kiz's CA at kiz.example:9000 did not give its root with the fingerprint the OTel key names, so "
                      "nothing was changed here: step: refused here", r.stderr)
        self.assertIn("(./kiz agent-key --copy otel app01)", r.stderr)

    def test_a_key_kiz_s_ca_refuses_stops(self):
        self.stand_in(fail="ca certificate")
        r = self.certificate()
        self.assertEqual(r.returncode, 1)
        self.assertIn("kiz's CA refused the OTel key, so nothing was changed here: step: refused here", r.stderr)
        self.assertIn("A key holds for 15 minutes and is taken once.", r.stderr)
        self.assertIn("  ./kiz agent-key --copy otel app01\n", r.stderr)

    def test_a_refusal_after_step_wrote_the_files_stops(self):
        self.stand_in(fail="ca certificate")
        self.step.write_text(self.step.read_text().replace(
            '[[ "$1 $2" == \'ca certificate\' ]] && {', '[[ "$1 $2" == \'ca certificate\' ]] && { echo crt > "$4"; '
            'echo key > "$5";'))
        r = self.certificate()
        self.assertEqual(r.returncode, 1)
        self.assertEqual([(self.new / "etc/tls" / f).read_text() for f in ("kiz.crt", "kiz.key")], ["crt\n", "key\n"])
        self.assertIn("kiz's CA refused the OTel key, so nothing was changed here: step: refused here", r.stderr)

    def test_no_certificate_or_key_written_stops(self):
        for written in ('echo key > "$5"', 'echo crt > "$4"', ': > "$4"; echo key > "$5"', 'echo crt > "$4"; : > "$5"'):
            with self.subTest(written=written):
                for f in ("kiz.crt", "kiz.key"):
                    (self.new / "etc/tls" / f).unlink(missing_ok=True)
                self.stand_in()
                self.step.write_text(self.step.read_text().replace('echo crt > "$4"; echo key > "$5";', written + ";"))
                r = self.certificate()
                self.assertEqual(r.returncode, 1)
                self.assertIn("kiz's CA refused the OTel key", r.stderr)


class CollectorSettingsTest(unittest.TestCase):
    """kiz_otel_config: the host's memory and disks, sent to kiz server's gateway with this server's certificate."""

    def setUp(self):
        self.server = Server(self.addCleanup, "otel-agent-setup.sh")
        self.new = self.server.root / "new"
        (self.new / "etc").mkdir(parents=True)

    def config(self, addr, machine=""):
        r = self.server.run(f"kiz_otel_config {shlex.quote(str(self.new))} {shlex.quote(addr)} "
                            f"{shlex.quote(machine)}")
        self.assertEqual(r.returncode, 0, r.stderr)
        return (self.new / "etc/collector.yaml").read_text()

    def test_no_machine_sends_no_header(self):
        c = self.config("10.0.0.5")
        self.assertNotIn("headers", c)
        self.assertIn("    compression: gzip\n    tls:\n", c)

    def test_the_gateway_s_port_kiz_server_was_given(self):
        r = self.server.run(f"kiz_otel_config {shlex.quote(str(self.new))} kiz.example ''", KIZ_OTLP_PORT="14318")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("metrics_endpoint: https://kiz.example:14318/v1/metrics\n",
                      (self.new / "etc/collector.yaml").read_text())

    def test_an_ipv6_address_goes_in_brackets(self):
        self.assertIn("metrics_endpoint: https://[fd00::5]:4318/v1/metrics\n", self.config("fd00::5"))

    def test_the_host_s_memory_and_disks_go_to_the_gateway_with_this_server_s_certificate_and_no_port_opens(self):
        e = self.server.etc
        self.assertEqual(self.config("kiz.example", "0123456789abcdef"), f"""\
# Written by kiz (scripts/otel-agent-setup.sh); replaced each time its line runs.
# This server's memory and disks, sent to kiz server's gateway with this server's own certificate from kiz's CA.
# The Collector opens no port: no receiver listens, and its own metrics are off.
receivers:
  host_metrics:
    collection_interval: 60s
    scrapers:
      memory:
        metrics:
          system.memory.limit: {{enabled: true}}
          system.linux.memory.available: {{enabled: true}}
      filesystem:
        exclude_fs_types:
          fs_types: [autofs, binfmt_misc, bpf, cgroup, cgroup2, configfs, debugfs, devpts, devtmpfs, fusectl,
                     hugetlbfs, mqueue, nsfs, overlay, proc, procfs, pstore, rpc_pipefs, securityfs, squashfs,
                     sysfs, tmpfs, tracefs, ramfs]
          match_type: strict
        exclude_mount_points:
          mount_points: ["/var/lib/docker/.*", "/run/.*", "/snap/.*"]
          match_type: regexp
processors:
  batch: {{}}
exporters:
  otlp_http/kiz:
    metrics_endpoint: https://kiz.example:4318/v1/metrics
    compression: gzip
    headers:
      X-Kiz-Machine: 0123456789abcdef
    tls:
      ca_file: {e}/step/certs/root_ca.crt
      cert_file: {e}/tls/kiz.crt
      key_file: {e}/tls/kiz.key
      server_name_override: kiz-otlp
      reload_interval: 10m
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    metrics:
      receivers: [host_metrics]
      processors: [batch]
      exporters: [otlp_http/kiz]
""")


class UnitsTest(unittest.TestCase):
    """kiz_otel_units: the Collector, the hourly renewal and the look-up of kiz server's address, as kiz-otel; the
    renewal and the look-up programs run here with stand-ins for step and getent."""

    @classmethod
    def setUpClass(cls):
        cls.server = Server(cls.addClassCleanup, "otel-agent-setup.sh")
        cls.new = cls.server.root / "new"
        (cls.new / "bin").mkdir(parents=True)
        r = cls.server.run(f"kiz_otel_units {shlex.quote(str(cls.new))}")
        assert r.returncode == 0, r.stderr

    def unit(self, name):
        return (self.new / "units" / name).read_text()

    def test_the_collector_runs_as_kiz_otel_and_starts_again(self):
        o, e = self.server.opt, self.server.etc
        self.assertEqual(self.unit("kiz-otel-collector.service"), f"""\
# Written by kiz (scripts/otel-agent-setup.sh): this server's memory and disks to kiz server
[Unit]
Description=kiz: OpenTelemetry Collector (sends this server's memory and disks to kiz server)
After=network-online.target
Wants=network-online.target

[Service]
User=kiz-otel
Group=kiz-otel
ExecStart={o}/bin/otelcol --config {e}/collector.yaml
Restart=always
RestartSec=10
NoNewPrivileges=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectHostname=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
""")

    def test_the_renewal_runs_as_kiz_otel_seeing_kiz_ca_as_kiz_server(self):
        o, e = self.server.opt, self.server.etc
        self.assertEqual(self.unit("kiz-otel-renew.service"), f"""\
# Written by kiz (scripts/otel-agent-setup.sh): this server's certificate from kiz's CA, renewed before its end
[Unit]
Description=kiz: renew this server's certificate for kiz server (step)
After=network-online.target kiz-otel-hosts.service
Wants=network-online.target kiz-otel-hosts.service

[Service]
Type=oneshot
User=kiz-otel
Group=kiz-otel
Environment=STEPPATH={e}/step
# step reaches kiz's CA by its certificate's name, kiz-ca: only this service sees it as kiz server's address,
# looked up again before each run by kiz-otel-hosts.service (outside this service's view of /etc/hosts)
BindReadOnlyPaths={e}/hosts:/etc/hosts
ExecStart={o}/bin/kiz-otel-renew
# a new certificate: the Collector starts again with it (+: as root, the one step that needs it)
ExecStartPost=+/bin/sh -c 'if [ -e {e}/tls/renewed ]; then rm -f {e}/tls/renewed; systemctl try-restart kiz-otel-collector.service; fi'
NoNewPrivileges=true
PrivateTmp=true
""")

    def test_the_address_is_looked_up_as_root_before_each_renewal(self):
        o = self.server.opt
        self.assertEqual(self.unit("kiz-otel-hosts.service"), f"""\
# Written by kiz (scripts/otel-agent-setup.sh): kiz server's address for the renewal, looked up again each time
[Unit]
Description=kiz: look up kiz server's address for the certificate's renewal
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart={o}/bin/kiz-otel-hosts
""")

    def test_the_renewal_runs_each_hour_and_catches_up(self):
        self.assertEqual(self.unit("kiz-otel-renew.timer"), """\
# Written by kiz (scripts/otel-agent-setup.sh)
[Unit]
Description=kiz: renew this server's certificate for kiz server, each hour

[Timer]
OnCalendar=hourly
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
""")

    def program(self, name, fixed):
        """The program the line wrote, run from a folder of the test's own (returned too), with its fixed paths (the
        defaults, as a server has them) each changed to the path <fixed> gives for it in that folder."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        text = (self.new / "bin" / name).read_text()
        self.assertEqual(stat.S_IMODE((self.new / "bin" / name).stat().st_mode), 0o755)
        for old, new in fixed(d).items():
            self.assertIn(old, text)
            text = text.replace(old, new)
        (d / "program").mkdir()
        (d / "program" / name).write_text(text)
        return d / "program" / name, d

    def renew(self, needs, renew="echo new > \"$5\""):
        """kiz-otel-renew with step's needs-renewal answering <needs> and its renew running <renew>."""
        p, d = self.program("kiz-otel-renew", lambda d: {"/opt/kiz-otel/bin/step": f"{d}/step",
                                                         "d=/etc/kiz-otel/tls": f"d={d}/tls"})
        tls = d / "tls"
        tls.mkdir()
        (tls / "kiz.crt").write_text("old")
        # step: only the calls the renewal makes, with the arguments it must give
        crt, key, out = tls / "kiz.crt", tls / "kiz.key", tls / "kiz.crt.new"
        (d / "step").write_text(
            "#!/bin/sh\n"
            f'[ "$*" = "certificate needs-renewal --expires-in 120h {crt}" ] && exit {needs}\n'
            f'[ "$*" = "ca renew --force --out {out} {crt} {key}" ] && {{ {renew}; exit $?; }}\n'
            'echo "step: not a call the renewal makes: $*" >&2; exit 9\n')
        (d / "step").chmod(0o755)
        r = subprocess.run(["sh", str(p)], capture_output=True, text=True, timeout=30,
                           env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return r, tls

    def test_the_renewal_takes_a_new_certificate_when_fewer_than_5_days_are_left(self):
        r, tls = self.renew(needs=0)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((tls / "kiz.crt").read_text(), "new\n")
        self.assertEqual(sorted(f.name for f in tls.iterdir()), ["kiz.crt", "renewed"])   # the Collector starts again

    def test_the_renewal_keeps_a_certificate_with_more_days_left(self):
        r, tls = self.renew(needs=1)
        self.assertEqual((r.returncode, r.stdout), (0, "not renewed: more than 5 days are left\n"), r.stderr)
        self.assertEqual(sorted(f.name for f in tls.iterdir()), ["kiz.crt"])
        self.assertEqual((tls / "kiz.crt").read_text(), "old")

    def test_the_renewal_stops_on_a_certificate_it_cannot_read(self):
        r, tls = self.renew(needs=2)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"could not read the certificate {tls}/kiz.crt: run the line ./kiz scan prints for this server "
                      "again", r.stderr)
        self.assertEqual(sorted(f.name for f in tls.iterdir()), ["kiz.crt"])

    def test_a_renewal_kiz_s_ca_refuses_keeps_the_certificate(self):
        r, tls = self.renew(needs=0, renew='echo "half a certificate" > "$5"; exit 1')
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((tls / "kiz.crt").read_text(), "old")
        self.assertFalse((tls / "renewed").exists())   # the Collector is not started again

    def look_up(self, server, v4="", any_="", keep_server=True):
        """kiz-otel-hosts, root's look-up before each renewal, with getent knowing kiz.example only."""
        p, d = self.program("kiz-otel-hosts", lambda d: {"e=/etc/kiz-otel": f"e={d}"})
        if keep_server:
            (d / "server").write_text(server)
        (d / "hosts").write_text("10.9.9.9 kiz-ca\n")
        self.hosts_before = (d / "hosts").stat()
        b = d / "bin"
        b.mkdir()
        (b / "getent").write_text(
            f'#!/bin/sh\n[ "$2" = kiz.example ] || exit 2\n'
            f'[ "$1" = ahostsv4 ] && [ -n {shlex.quote(v4)} ] && {{ printf "%s" {shlex.quote(v4)}; exit 0; }}\n'
            f'[ "$1" = ahosts ] && [ -n {shlex.quote(any_)} ] && {{ printf "%s" {shlex.quote(any_)}; exit 0; }}\n'
            'exit 2\n')
        (b / "getent").chmod(0o755)
        # umask 077: the file kiz-otel reads is 0644 for the program's chmod, not for the umask it runs under
        r = subprocess.run(["sh", "-c", 'umask 077; exec sh "$1"', "-", str(p)], capture_output=True, text=True,
                           timeout=30, env={"PATH": f"{b}:/usr/bin:/bin", "LC_ALL": "C"})
        if keep_server:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r, d / "hosts"

    def test_the_look_up_writes_kiz_ca_with_kiz_server_s_ipv4_address_first(self):
        for server, v4, any_, addr in (("10.0.0.5", "", "", "10.0.0.5"), ("fd00::5", "", "", "fd00::5"),
                                       ("kiz.example", "10.0.0.6 STREAM\n10.0.0.7 STREAM\n",
                                        "fd00::6 STREAM\n", "10.0.0.6"),
                                       ("kiz.example", "", "fd00::6 STREAM\n10.0.0.6 STREAM\n", "fd00::6")):
            with self.subTest(server=server, v4=v4, any_=any_):
                _, hosts = self.look_up(server, v4, any_)
                self.assertEqual(hosts.read_text(), f"{addr} kiz-ca\n")
                self.assertEqual(stat.S_IMODE(hosts.stat().st_mode), 0o644)
                self.assertEqual(sorted(f.name for f in hosts.parent.iterdir()),
                                 ["bin", "hosts", "program", "server"])   # no hosts.new left

    def test_the_look_up_writes_nothing_when_the_address_is_the_same(self):
        # each write below /etc is a High alert of Falco's ("Write below etc"): one an hour hid the real ones
        for server, v4 in (("10.9.9.9", ""), ("kiz.example", "10.9.9.9 STREAM\n")):
            with self.subTest(server=server):
                _, hosts = self.look_up(server, v4)
                now = hosts.stat()
                self.assertEqual((now.st_ino, now.st_mtime_ns), (self.hosts_before.st_ino, self.hosts_before.st_mtime_ns))
                self.assertEqual(sorted(f.name for f in hosts.parent.iterdir()), ["bin", "hosts", "program", "server"])

    def test_the_look_up_stops_when_it_cannot_read_kiz_server_s_name(self):
        r, hosts = self.look_up("kiz.example", keep_server=False)
        self.assertNotEqual(r.returncode, 0)   # systemd shows the look-up failed
        self.assertEqual(hosts.read_text(), "10.9.9.9 kiz-ca\n")

    def test_the_look_up_keeps_the_address_when_the_name_is_not_found(self):
        for server in ("kiz.example", "nowhere.example", "app1"):
            with self.subTest(server=server):
                r, hosts = self.look_up(server)
                self.assertEqual(hosts.read_text(), "10.9.9.9 kiz-ca\n")
                self.assertIn(f"kiz server's name {server} is not found now: the renewal uses the address found "
                              "before", r.stderr)

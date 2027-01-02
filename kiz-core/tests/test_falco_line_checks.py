"""The checks and steps of the Falco line (scripts/falco-agent-setup.sh) one function at a time, quickly, as root of a
user namespace with stand-ins for the server's commands (tests/target_line.py). The whole line, with the real Falco,
runs in tests/test_falco_agent_setup.py (in a container: slow). Each class names the script where it makes its
Server: ./dev mutate runs the classes that name it outside their tests."""

import os
import re
import shlex
import shutil
import subprocess
import unittest
from pathlib import Path

from tests import target_line
from tests.target_line import REPO, sha, tgz

VERSION, INCUBATING, SANDBOX = "0.45.2", "6.0.1", "6.2.0"
RULES = ("User mgmt binaries", "Write below etc", "Adding ssh keys to authorized_keys", "Terminal shell in container",
         "Read sensitive file untrusted", "Launch Ingress Remote File Copy Tools in Container")


class Server(target_line.Server):
    """A folder standing for the target server, with Falco's paths in it."""

    def __init__(self, cleanup, script: str):
        super().__init__(cleanup, script,
                         {"KIZ_FALCO_OPT": "opt/kiz-falco", "KIZ_FALCO_EVENTS": "varlib/kiz-falco/events.json",
                          "KIZ_FALCO_UNIT": "systemd/kiz-falco.service", "KIZ_FALCO_ROTATE": "logrotate.d/kiz-falco",
                          "KIZ_FALCO_ROTATE_SERVICE": "systemd/kiz-falco-rotate.service",
                          "KIZ_FALCO_ROTATE_TIMER": "systemd/kiz-falco-rotate.timer",
                          "KIZ_FALCO_STATE": "varlib/kiz-falco", "KIZ_FALCO_LOCK": "falco.lock",
                          "KIZ_FALCO_BTF": "btf/vmlinux", "KIZ_WAZUH_CONF": "ossec.conf"},
                         {"FALCO_AGENT_NAME": "app01", "FALCO_VERSION": VERSION,
                          "FALCO_INCUBATING_RULES_VERSION": INCUBATING, "FALCO_SANDBOX_RULES_VERSION": SANDBOX,
                          "FALCO_SHA256_LINUX_X64": "0123456789abcdef" * 4, "FALCO_SHA256_LINUX_ARM64": "f" * 64,
                          "FALCO_INCUBATING_RULES_SHA256": "a" * 64, "FALCO_SANDBOX_RULES_SHA256": "b" * 64})
        p = self.paths
        self.opt, self.events, self.state = p["KIZ_FALCO_OPT"], p["KIZ_FALCO_EVENTS"], p["KIZ_FALCO_STATE"]
        self.unit, self.conf, self.btf = p["KIZ_FALCO_UNIT"], p["KIZ_WAZUH_CONF"], p["KIZ_FALCO_BTF"]
        self.files = [p[n] for n in ("KIZ_FALCO_UNIT", "KIZ_FALCO_ROTATE", "KIZ_FALCO_ROTATE_SERVICE",
                                     "KIZ_FALCO_ROTATE_TIMER")]
        for d in ("opt", "varlib", "systemd", "logrotate.d", "btf"):
            (self.root / d).mkdir()
        self.btf.write_text("")
        self.conf.write_text("<ossec_config>\n</ossec_config>\n")
        # the list of files the line writes is made when it is sourced, from the paths it had then: made again here,
        # from the script's own line, with the paths above
        text = self.script.read_text()
        self.files_line = next(x for x in text.splitlines() if x.startswith("KIZ_FALCO_FILES=("))

    def run(self, body: str, **env: str):
        return super().run(f"{self.files_line}\n{body}", **env)


class FalcoPathsTest(unittest.TestCase):
    """The places the line writes, as other parts of kiz find them: kiz server's Wazuh rule takes events from that one
    file only, systemd starts the units by name, ./kiz scan asks systemctl for kiz-falco."""

    def setUp(self):
        script = REPO / "scripts" / "falco-agent-setup.sh"
        names = ("KIZ_FALCO_OPT", "KIZ_FALCO_EVENTS", "KIZ_FALCO_UNIT", "KIZ_FALCO_ROTATE",
                 "KIZ_FALCO_ROTATE_SERVICE", "KIZ_FALCO_ROTATE_TIMER", "KIZ_FALCO_STATE", "KIZ_FALCO_LOCK",
                 "KIZ_FALCO_BTF", "KIZ_WAZUH_CONF")
        r = subprocess.run(["bash", "-c", f'source "$1"; printf "%s\\n" {" ".join("$" + n for n in names)}', "-",
                            str(script)], capture_output=True, text=True, timeout=30, check=True)
        self.p = dict(zip(names, r.stdout.splitlines()))

    def test_the_events_file_is_the_one_kiz_server_s_rule_reads(self):
        rules = (REPO / "compose/wazuh-manager/kiz_rules.xml").read_text()
        where = re.search(r'<location type="pcre2">(.*kiz-falco.*)</location>', rules).group(1)
        self.assertRegex(f"(app01) any->{self.p['KIZ_FALCO_EVENTS']}", where)
        # in a folder of root's alone, in one only root may write in (/var/log: Ubuntu's syslog group may, and could
        # put another folder in its place)
        self.assertEqual(self.p["KIZ_FALCO_EVENTS"], f"{self.p['KIZ_FALCO_STATE']}/events.json")

    def test_the_units_are_where_systemd_reads_them_by_the_names_the_line_starts(self):
        p = self.p
        self.assertEqual(p["KIZ_FALCO_UNIT"], "/etc/systemd/system/kiz-falco.service")
        # a timer starts the service of its own name
        self.assertEqual(p["KIZ_FALCO_ROTATE_SERVICE"], "/etc/systemd/system/kiz-falco-rotate.service")
        self.assertEqual(p["KIZ_FALCO_ROTATE_TIMER"], "/etc/systemd/system/kiz-falco-rotate.timer")
        self.assertEqual(p["KIZ_FALCO_ROTATE"], "/etc/logrotate.d/kiz-falco")

    def test_kiz_s_own_folders_and_the_lock(self):
        p = self.p
        self.assertEqual((p["KIZ_FALCO_OPT"], p["KIZ_FALCO_STATE"]), ("/opt/kiz-falco", "/var/lib/kiz-falco"))
        self.assertEqual(p["KIZ_FALCO_LOCK"], "/run/kiz-falco.lock")   # /run: root's alone, unlike /run/lock
        self.assertEqual(p["KIZ_FALCO_BTF"], "/sys/kernel/btf/vmlinux")
        self.assertEqual(p["KIZ_WAZUH_CONF"], "/var/ossec/etc/ossec.conf")


class LineValuesTest(unittest.TestCase):
    """kiz_falco_inputs: root takes the values from the line the user pastes; only the shapes kiz gives go on."""

    def setUp(self):
        self.server = Server(self.addCleanup, "falco-agent-setup.sh")

    def check(self, said=None, **env):
        r = self.server.run("kiz_falco_inputs; echo went-on", **env)
        if said is None:
            self.assertEqual((r.returncode, r.stdout), (0, "went-on\n"), r.stderr)
        else:
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn(said, r.stderr)

    def test_the_values_kiz_gives_go_on(self):
        self.check()
        for name in ("a", "9", "zeta", "Z9", "9z", "App-01.example_x@y", "a" * 128):
            with self.subTest(name=name):
                self.check(FALCO_AGENT_NAME=name)
        self.check(FALCO_VERSION="10.20.30")

    def test_a_server_name_kiz_does_not_make_stops(self):
        for name in ("", "-x", ".x", "_x", "@x", "a b", "a;b", "a/b", "a\nb", "a" * 129):
            with self.subTest(name=name):
                self.check(f"not a server name: {name}", FALCO_AGENT_NAME=name)

    def test_a_version_kiz_does_not_make_stops(self):
        for var in ("FALCO_VERSION", "FALCO_INCUBATING_RULES_VERSION", "FALCO_SANDBOX_RULES_VERSION"):
            for v in ("", "1.8", "v1.8.2", "1.8.2-rc1", "1.8.2 x", "x1.8.2", "1x2y3"):
                with self.subTest(var=var, v=v):
                    self.check(f"not a version: {v}", **{var: v})

    def test_a_sha256_kiz_does_not_make_stops(self):
        for var in ("FALCO_SHA256_LINUX_X64", "FALCO_SHA256_LINUX_ARM64", "FALCO_INCUBATING_RULES_SHA256",
                    "FALCO_SANDBOX_RULES_SHA256"):
            for v in ("", "5" * 63, "5" * 65, "A" * 64, "g" * 64, " " + "5" * 64):
                with self.subTest(var=var, v=v):
                    self.check(f"not a sha256: {v}", **{var: v})


class ThisServerTest(unittest.TestCase):
    """kiz_falco_here_ok: what the server must be before anything is downloaded."""

    def setUp(self):
        self.server = Server(self.addCleanup, "falco-agent-setup.sh")

    def test_a_server_that_is_ready_goes_on(self):
        r = self.server.run("kiz_falco_here_ok; echo went-on")
        self.assertEqual((r.returncode, r.stdout), (0, "went-on\n"), r.stderr)

    def test_no_wazuh_agent_stops(self):
        said = "This server has no Wazuh agent"
        self.server.fake("systemctl", '[[ "$*" == "cat wazuh-agent.service" ]] && exit 1; exit 0')
        r = self.server.run("kiz_falco_here_ok")
        self.assertEqual(r.returncode, 1)
        self.assertIn(said, r.stderr)
        self.assertIn("On your PC, in the kiz folder, scan app01 and run the Wazuh agent's line it prints first, then "
                      "this line again:\n  ./kiz scan app01\n", r.stderr)
        self.server.fake("systemctl", "exit 0")
        for kind in ("none", "folder"):
            with self.subTest(kind=kind):
                if self.server.conf.is_file():
                    self.server.conf.unlink()
                if kind == "folder":
                    self.server.conf.mkdir()
                r = self.server.run("kiz_falco_here_ok")
                self.assertEqual(r.returncode, 1)
                self.assertIn(said, r.stderr)

    def test_a_kernel_without_btf_stops(self):
        self.server.btf.unlink()
        r = self.server.run("kiz_falco_here_ok")
        self.assertEqual(r.returncode, 1)
        self.assertIn("This server's kernel (6.8.0-test) gives no BTF (", r.stderr)
        self.assertIn("which Falco's modern eBPF driver needs (Linux 5.8 or later, built with BTF): nothing was "
                      "changed here", r.stderr)

    def test_an_unsafe_folder_stops_before_anything_is_downloaded(self):
        self.server.state.mkdir()
        self.server.state.chmod(0o777)
        r = self.server.run("kiz_falco_here_ok")
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"{self.server.state} is ", r.stderr)

    def test_marks_kiz_does_not_know_in_ossec_conf_stop(self):
        for text, said in (("<!-- kiz-falco: begin x -->\n", "has 1 begin and 0 end marks of kiz-falco's block, not one pair"),
                           ("<!-- kiz-falco: end -->\n<x/>\n<!-- kiz-falco: begin -->\n",
                            "has the end mark of kiz-falco's block before its begin mark"),
                           ("<!-- kiz-falco: begin --><keep/>\n<!-- kiz-falco: end -->\n",
                            "has a line with a mark of kiz-falco's block and other text on it")):
            with self.subTest(text=text):
                self.server.conf.write_text("<ossec_config/>\n" + text)
                r = self.server.run("kiz_falco_here_ok")
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"{self.server.conf} {said}: kiz does not know where its block ends, so nothing was "
                              "changed here", r.stderr)


class FalcoFoldersTest(unittest.TestCase):
    """kiz_falco_paths_ok: root writes only into folders and files no one else can change."""

    def setUp(self):
        self.server = Server(self.addCleanup, "falco-agent-setup.sh")

    def check(self, said=None):
        r = self.server.run("kiz_falco_paths_ok")
        if said is None:
            self.assertEqual(r.returncode, 0, r.stderr)
        else:
            self.assertEqual(r.returncode, 1)
            self.assertIn(said, r.stderr)
            self.assertIn("kiz's Falco writes there as root, so nothing was changed here", r.stderr)

    def folders(self):
        s = self.server
        return (s.opt.parent, s.state.parent, s.state, s.opt, Path(f"{s.opt}.old"))

    def test_folders_and_files_that_are_root_s_alone_go_on(self):
        for d in self.folders():
            d.mkdir(exist_ok=True)
            d.chmod(0o755)
        for f in [self.server.events, *self.server.files]:
            f.write_text("")
        self.check()

    def test_none_of_them_yet_goes_on(self):
        self.server.opt.parent.rmdir()   # not even /opt
        self.server.state.parent.rmdir()
        self.check()

    def test_a_link_or_a_file_where_a_folder_goes_stops(self):
        for d in self.folders():
            for kind in ("link", "file"):
                with self.subTest(d=d.name, kind=kind):
                    if d.exists():
                        os.rmdir(d)
                    if kind == "link":   # to a folder of root's that would pass: a link all the same
                        safe = self.server.root / "safe"
                        safe.mkdir(exist_ok=True)
                        d.symlink_to(safe)
                    else:
                        d.write_text("")
                    self.check(f"{d} is not a folder (a link or a file)")
                    d.unlink()
                    if d in (self.server.opt.parent, self.server.state.parent):
                        d.mkdir()

    def test_a_folder_others_may_write_in_stops(self):
        for d in self.folders():
            for mode in (0o775, 0o757, 0o777):
                with self.subTest(d=d.name, mode=oct(mode)):
                    d.mkdir(exist_ok=True)
                    d.chmod(mode)
                    self.check(f"{d} is ")
                    self.check("not root's alone (others may write in it)")
                    d.chmod(0o755)
        self.check()

    def test_a_folder_of_another_account_stops(self):
        # the system's own folders are nobody's in the user namespace: another account's
        for name, path, said in (("KIZ_FALCO_OPT", "/usr/share/kiz-falco", "/usr/share is nobody:"),
                                 ("KIZ_FALCO_STATE", "/usr/share/kiz-falco", "/usr/share is nobody:")):
            with self.subTest(name=name):
                r = self.server.run(f"{name}={path} kiz_falco_paths_ok")
                self.assertEqual(r.returncode, 1)
                self.assertIn(said, r.stderr)

    def test_each_file_root_writes_must_be_a_plain_file_of_root_s_with_one_name(self):
        for f in [self.server.events, *self.server.files]:
            with self.subTest(f=f.name):
                f.parent.mkdir(exist_ok=True)
                f.write_text("")
                other = self.server.root / "other-name"
                os.link(f, other)
                self.check(f"{f} is root's or has other names (links)")
                other.unlink()
                f.unlink()
                plain = self.server.root / "plain"   # a plain file of root's: a link to it is a link all the same
                plain.write_text("")
                f.symlink_to(plain)
                self.check(f"{f} is not a plain file (a link or a folder)")
                f.unlink()
                f.mkdir()
                self.check(f"{f} is not a plain file (a link or a folder)")
                f.rmdir()
        r = self.server.run("KIZ_FALCO_EVENTS=/etc/hostname kiz_falco_paths_ok")   # the system's: another account's
        self.assertEqual(r.returncode, 1)
        self.assertIn("/etc/hostname is nobody's or has other names (links)", r.stderr)


class PutAFileTest(unittest.TestCase):
    """kiz_falco_put: a file replaced whole, with its mode; a link there is replaced, not followed."""

    def setUp(self):
        self.server = Server(self.addCleanup, "falco-agent-setup.sh")
        self.f = self.server.root / "f"

    def put(self, mode="0644"):
        return self.server.run(f"printf new | kiz_falco_put {shlex.quote(str(self.f))} {mode}")

    def test_the_file_is_replaced_whole_with_its_mode(self):
        self.f.write_text("old and longer\n")
        other = self.server.root / "other"
        os.link(self.f, other)
        self.assertEqual(self.put("0640").returncode, 0)
        self.assertEqual((self.f.read_text(), other.read_text()), ("new", "old and longer\n"))
        self.assertEqual(self.f.stat().st_mode & 0o777, 0o640)
        self.assertEqual([p.name for p in self.server.root.iterdir() if p.name.startswith("f.kiz.")], [])

    def test_a_link_there_is_replaced_not_followed(self):
        for target in ("file", "folder"):
            with self.subTest(target=target):
                elsewhere = self.server.root / f"elsewhere-{target}"
                elsewhere.mkdir() if target == "folder" else elsewhere.write_text("keep")
                self.f.unlink(missing_ok=True)
                self.f.symlink_to(elsewhere)
                r = self.put()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertFalse(self.f.is_symlink())
                self.assertEqual(self.f.read_text(), "new")
                if target == "folder":
                    self.assertEqual(list(elsewhere.iterdir()), [])
                else:
                    self.assertEqual(elsewhere.read_text(), "keep")

    def test_a_folder_where_the_file_goes_fails_and_leaves_no_copy(self):
        self.f.mkdir()
        self.assertNotEqual(self.put().returncode, 0)
        self.assertEqual([p.name for p in self.server.root.iterdir() if p.name.startswith("f.kiz.")], [])
        self.assertEqual(list(self.f.iterdir()), [])


class DownloadTest(unittest.TestCase):
    """kiz_falco_download: a file over https only, and the pinned one or none."""

    def setUp(self):
        self.server = Server(self.addCleanup, "falco-agent-setup.sh")
        self.args = self.server.root / "curl-args"
        self.server.serve({"https://example.invalid/f": b"the file"}, args_to=self.args)
        self.work = self.server.root / "work"
        self.work.mkdir()

    def download(self, want, **env):
        return self.server.run(f"kiz_falco_download {shlex.quote(str(self.work))} got https://example.invalid/f "
                               f"{want}", **env)

    def test_the_pinned_file_is_kept(self):
        r = self.download(sha(b"the file"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.work / "got").read_bytes(), b"the file")
        self.assertIn("downloading https://example.invalid/f", r.stdout)
        args = self.args.read_text().splitlines()
        for a in ("-fsSL", "--tlsv1.2", "--connect-timeout", "--max-time"):
            self.assertIn(a, args)
        self.assertEqual(args[args.index("--proto") + 1], "=https")
        self.assertEqual(args[-3:], ["-o", str(self.work / "got"), "https://example.invalid/f"])

    def test_another_file_stops(self):
        r = self.download("0" * 64)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"The file downloaded from https://example.invalid/f is not the one kiz pinned (sha256 "
                      f"{sha(b'the file')}, not {'0' * 64}), so nothing was changed here", r.stderr)
        self.assertIn("(./kiz scan app01)", r.stderr)

    def test_a_download_that_fails_stops_with_curl_s_code(self):
        r = self.download(sha(b"the file"), KIZ_CURL_RC="6")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not download https://example.invalid/f (curl exit 6), so nothing was changed here. "
                      "Check that this server reaches download.falco.org", r.stderr)


class FalcoFilesTest(unittest.TestCase):
    """kiz_falco_files: Falco, its container plugin and the rules, from the pinned downloads, laid out in order."""

    def setUp(self):
        self.server = Server(self.addCleanup, "falco-agent-setup.sh")
        self.new = self.server.root / "new"
        self.new.mkdir()

    def serve(self, arch):
        top = f"falco-{VERSION}-{arch}"
        falco = tgz({f"{top}/usr/bin/falco": f"falco {arch}".encode(),
                     f"{top}/usr/share/falco/plugins/libcontainer.so": b"container plugin",
                     f"{top}/etc/falco/falco_rules.yaml": b"stable rules", f"{top}/other": b"not taken"}, mode=0o777)
        incubating = tgz({"falco-incubating_rules.yaml": b"incubating rules"})
        sandbox = tgz({"falco-sandbox_rules.yaml": b"sandbox rules"})
        self.server.serve({
            f"https://download.falco.org/packages/bin/{arch}/falco-{VERSION}-{arch}.tar.gz": falco,
            f"https://download.falco.org/rules/falco-incubating-rules-{INCUBATING}.tar.gz": incubating,
            f"https://download.falco.org/rules/falco-sandbox-rules-{SANDBOX}.tar.gz": sandbox})
        return {"FALCO_SHA256_LINUX_X64" if arch == "x86_64" else "FALCO_SHA256_LINUX_ARM64": sha(falco),
                "FALCO_INCUBATING_RULES_SHA256": sha(incubating), "FALCO_SANDBOX_RULES_SHA256": sha(sandbox)}

    def files_in(self, machine, **env):
        self.server.fake("uname", f'[[ "$*" == -m ]] && echo {machine} || echo other')
        return self.server.run(f"kiz_falco_files {shlex.quote(str(self.new))}", **env)

    def test_falco_and_the_rules_are_laid_out_for_this_machine(self):
        for machine, arch in (("x86_64", "x86_64"), ("amd64", "x86_64"), ("aarch64", "aarch64"), ("arm64", "aarch64")):
            with self.subTest(machine=machine):
                pins = self.serve(arch)
                r = self.files_in(machine, **pins)
                self.assertEqual(r.returncode, 0, r.stderr)
                n = self.new
                self.assertEqual((n / "bin/falco").read_bytes(), f"falco {arch}".encode())
                self.assertEqual((n / "bin/falco").stat().st_mode & 0o777, 0o755)
                self.assertEqual((n / "plugins/libcontainer.so").read_bytes(), b"container plugin")
                self.assertEqual((n / "plugins/libcontainer.so").stat().st_mode & 0o777, 0o644)
                # in the order Falco loads them: stable, incubating, sandbox
                self.assertEqual(sorted(p.name for p in (n / "rules.d").iterdir()),
                                 ["10-falco_rules.yaml", "20-falco-incubating_rules.yaml",
                                  "30-falco-sandbox_rules.yaml"])
                self.assertEqual((n / "rules.d/10-falco_rules.yaml").read_bytes(), b"stable rules")
                self.assertEqual((n / "rules.d/20-falco-incubating_rules.yaml").read_bytes(), b"incubating rules")
                self.assertEqual((n / "rules.d/30-falco-sandbox_rules.yaml").read_bytes(), b"sandbox rules")
                for p in (n / "rules.d").iterdir():
                    self.assertEqual(p.stat().st_mode & 0o777, 0o644, p)
                self.assertFalse((n / "download").exists())
                for url in ("packages/bin/", "rules/falco-incubating-rules-", "rules/falco-sandbox-rules-"):
                    self.assertIn(f"downloading https://download.falco.org/{url}", r.stdout)
                shutil.rmtree(n)
                n.mkdir()

    def test_a_machine_falco_does_not_build_for_stops(self):
        r = self.files_in("riscv64", **self.serve("x86_64"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("Falco has no Linux build for this machine (riscv64): nothing was changed here", r.stderr)
        self.assertEqual(list(self.new.iterdir()), [])

    def test_each_download_must_be_the_pinned_one(self):
        for machine, var, said in (
                ("x86_64", "FALCO_SHA256_LINUX_X64", f"falco-{VERSION}-x86_64.tar.gz is not the one kiz pinned"),
                ("aarch64", "FALCO_SHA256_LINUX_ARM64", f"falco-{VERSION}-aarch64.tar.gz is not the one kiz pinned"),
                ("x86_64", "FALCO_INCUBATING_RULES_SHA256", f"falco-incubating-rules-{INCUBATING}.tar.gz is not"),
                ("x86_64", "FALCO_SANDBOX_RULES_SHA256", f"falco-sandbox-rules-{SANDBOX}.tar.gz is not")):
            with self.subTest(var=var):
                pins = self.serve("x86_64" if machine == "x86_64" else "aarch64")
                r = self.files_in(machine, **{**pins, var: "0" * 64})
                self.assertEqual(r.returncode, 1)
                self.assertIn(said, r.stderr)
                self.assertFalse((self.new / "bin/falco").exists())

    def test_a_pinned_release_without_falco_in_it_stops(self):
        pins = self.serve("x86_64")
        empty = tgz({})
        self.server.serve({f"https://download.falco.org/packages/bin/x86_64/falco-{VERSION}-x86_64.tar.gz": empty,
                           f"https://download.falco.org/rules/falco-incubating-rules-{INCUBATING}.tar.gz":
                               tgz({"falco-incubating_rules.yaml": b"incubating rules"}),
                           f"https://download.falco.org/rules/falco-sandbox-rules-{SANDBOX}.tar.gz":
                               tgz({"falco-sandbox_rules.yaml": b"sandbox rules"})})
        r = self.files_in("x86_64", **{**pins, "FALCO_SHA256_LINUX_X64": sha(empty)})
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.new / "bin/falco").exists())


class FalcoSettingsTest(unittest.TestCase):
    """kiz_falco_config: what kiz's Falco is set to do, and kiz's exceptions to its rules."""

    @classmethod
    def setUpClass(cls):
        cls.server = Server(cls.addClassCleanup, "falco-agent-setup.sh")
        cls.new = cls.server.root / "new"
        (cls.new / "rules.d").mkdir(parents=True)
        r = cls.server.run(f"kiz_falco_config {shlex.quote(str(cls.new))}")
        assert r.returncode == 0, r.stderr
        cls.conf = (cls.new / "falco.yaml").read_text()
        cls.exceptions = (cls.new / "rules.d/90-kiz_exceptions.yaml").read_text()

    def test_falco_writes_one_json_line_per_event_into_the_events_file_only(self):
        c, o = self.conf, self.server.opt
        for want in ("engine:\n  kind: modern_ebpf\n", f"rules_files:\n  - {o}/rules.d\n",
                     "load_plugins: [container]\n", f"    library_path: {o}/plugins/libcontainer.so\n",
                     "json_output: true\n", "json_include_output_property: true\n",
                     "json_include_tags_property: true\n", "priority: debug\n",
                     "    init_config:\n      label_max_len: 100\n      with_size: false\n",
                     f"file_output:\n  enabled: true\n  keep_alive: false\n  filename: {self.server.events}\n",
                     "watch_config_files: false\n", "log_syslog: false\n"):
            self.assertIn(want, c)
        for other in ("stdout_output", "syslog_output", "http_output", "program_output", "grpc_output", "webserver"):
            self.assertIn(f"{other}:\n  enabled: false\n", c)

    def test_the_ssh_user_can_read_the_settings_whatever_the_server_s_umask(self):
        # ./kiz scan reads them as the ssh user; UMASK 027 in login.defs made them 640 in a folder of 750
        new = self.server.root / "umask"
        r = self.server.run(f"umask 027; mkdir -p {new}/rules.d; kiz_falco_config {shlex.quote(str(new))}")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([oct((new / x).stat().st_mode)[-3:] for x in ("rules.d", "falco.yaml", "rules.d/90-kiz_exceptions.yaml")],
                         ["755", "644", "644"])

    def test_only_the_rules_kiz_chose_are_on(self):
        tail = self.conf[self.conf.index("rules:\n  - disable:"):]
        self.assertEqual(tail, 'rules:\n  - disable:\n      rule: "*"\n'
                         + "".join(f'  - enable:\n      rule: "{r}"\n' for r in RULES))

    def test_the_wazuh_agent_s_own_programs_on_the_host_are_no_event(self):
        for macro in ("user_known_read_sensitive_files_activities", "user_known_write_below_etc_activities"):
            self.assertIn(f"- macro: {macro}\n  condition: (proc.exepath startswith /var/ossec/bin/ and container.id "
                          "= host)\n  override:\n    condition: replace\n", self.exceptions)

    def test_no_event_says_a_command_line(self):
        outputs = re.findall(r'- rule: "([^"]+)"\n  output: >-\n    (.*)\n  override:\n    output: replace\n',
                             self.exceptions)
        self.assertEqual([r for r, _ in outputs], list(RULES))
        # the program, its parent and grandparent, the user, the file and the container; no command line, no arguments
        said = ("file=%fd.name evt_type=%evt.type user=%user.name user_uid=%user.uid user_loginuid=%user.loginuid "
                "process=%proc.name proc_exepath=%proc.exepath parent=%proc.pname gparent=%proc.aname[2] "
                "terminal=%proc.tty container_id=%container.id container_name=%container.name "
                "container_image_repository=%container.image.repository "
                + " ".join(f"ancestor{n}=%proc.aexepath[{n}]" for n in range(1, 8)))
        for rule, output in outputs:
            self.assertEqual(output, f"{rule} | {said}")
        self.assertEqual(self.exceptions.count("- rule:"), len(RULES))


class WazuhReadsTheEventsTest(unittest.TestCase):
    """kiz_falco_wazuh_block: the Wazuh agent reads Falco's file, in a block of its own in ossec.conf."""

    BLOCK = ("<!-- kiz-falco: begin (written by scripts/falco-agent-setup.sh; replaced on every run) -->\n"
             "<ossec_config>\n  <localfile>\n    <log_format>json</log_format>\n    <location>{}</location>\n"
             "  </localfile>\n</ossec_config>\n<!-- kiz-falco: end -->\n")

    def setUp(self):
        self.server = Server(self.addCleanup, "falco-agent-setup.sh")
        self.block = self.BLOCK.format(self.server.events)

    def block_in(self, before):
        c = self.server.conf
        c.write_text(before)
        c.chmod(0o640)
        r = self.server.run("kiz_falco_wazuh_block")
        return r, c.read_text()

    def test_the_block_goes_after_the_rest(self):
        for before, rest in (("<a/>\n", "<a/>\n"), ("<a/>", "<a/>\n"), ("", "")):
            with self.subTest(before=before):
                r, after = self.block_in(before)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(after, rest + self.block)
                self.assertEqual(self.server.conf.stat().st_mode & 0o777, 0o640)
                self.assertEqual([p.name for p in self.server.root.iterdir() if ".kiz." in p.name], [])

    def test_the_block_of_an_earlier_run_is_replaced(self):
        crowdsec = "<!-- kiz-crowdsec: begin (x) -->\n<ossec_config/>\n<!-- kiz-crowdsec: end -->\n"
        r, after = self.block_in("<a/>\n" + self.BLOCK.format("/old") + crowdsec + "<b/>\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(after, "<a/>\n" + crowdsec + "<b/>\n" + self.block)
        # once more: the same file
        r = self.server.run("kiz_falco_wazuh_block")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.server.conf.read_text(), after)

    def test_the_file_keeps_its_mode(self):
        self.server.conf.write_text("<a/>\n")
        self.server.conf.chmod(0o600)
        self.server.run("kiz_falco_wazuh_block")
        self.assertEqual(self.server.conf.stat().st_mode & 0o777, 0o600)

    def test_marks_kiz_does_not_know_leave_ossec_conf_as_it_was(self):
        for before in ("<a/>\n<!-- kiz-falco: begin -->\n<b/>\n",
                       "<a/>\n<!-- kiz-falco: end -->\n<b/>\n",
                       "<!-- kiz-falco: begin -->\n<!-- kiz-falco: end --><keep/>\n",
                       "<a/>\n<!-- kiz-falco: begin <!-- kiz-falco: end -->\n<b/>\n",
                       "<a/>\n<!-- kiz-falco: end -->\n<b/>\n<!-- kiz-falco: begin -->\n<c/>\n",
                       "<!-- kiz-falco: end --><keep/><!-- kiz-falco: begin -->\n",
                       "<!-- kiz-falco: begin -->\n<!-- kiz-falco: end -->\n" * 2):
            with self.subTest(before=before):
                r, after = self.block_in(before)
                self.assertEqual(r.returncode, 1)
                self.assertIn("kiz does not know where its block ends, so nothing was changed here", r.stderr)
                self.assertEqual(after, before)
                self.assertEqual(self.server.conf.stat().st_mode & 0o777, 0o640)
                self.assertEqual([p.name for p in self.server.root.iterdir() if ".kiz." in p.name], [])

    def test_another_kiz_block_inside_falco_s_stops(self):
        # writing Falco's block takes out every line between its marks: the other block would go with them
        before = ("<a/>\n<!-- kiz-falco: begin -->\n<!-- kiz-crowdsec: begin (x) -->\n<crowdsec/>\n"
                  "<!-- kiz-crowdsec: end -->\n<!-- kiz-falco: end -->\n")
        r, after = self.block_in(before)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"{self.server.conf} has another kiz block inside kiz-falco's block: kiz does not know where "
                      "its block ends, so nothing was changed here", r.stderr)
        self.assertEqual(after, before)

    def test_a_check_that_cannot_count_the_marks_stops(self):
        # grep -c: 1 is "no mark", anything else (2: it could not read) is no answer
        self.server.fake("grep", '[[ "$1" == -c ]] && { echo "grep: cannot read" >&2; exit 2; }; exec /usr/bin/grep "$@"')
        before = "<a/>\n<!-- kiz-falco: begin -->\n<keep/>\n"
        r, after = self.block_in(before)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(after, before)
        self.assertNotEqual(self.server.run("kiz_falco_here_ok").returncode, 0)

    def test_the_check_is_the_crowdsec_line_s_with_its_own_name(self):
        def fn(script, name):
            text = (REPO / "scripts" / script).read_text()
            start = text.index(f"{name}() {{")
            return text[start:text.index("\n}\n", start)]
        self.assertEqual(fn("falco-agent-setup.sh", "kiz_falco_block_ok").replace("falco", "X"),
                         fn("crowdsec-agent-setup.sh", "kiz_cs_block_ok").replace("crowdsec", "X")
                         .replace("kiz_cs_", "kiz_X_").replace("KIZ_CS_", "KIZ_X_"))


class UnitAndRotationTest(unittest.TestCase):
    """kiz_falco_unit and kiz_falco_rotate: Falco's unit, and the events file rotated daily and past 100 MB."""

    def setUp(self):
        self.server = Server(self.addCleanup, "falco-agent-setup.sh")

    def test_falco_runs_from_kiz_s_folder_with_its_settings_and_starts_again(self):
        r = self.server.run("kiz_falco_unit")
        self.assertEqual(r.returncode, 0, r.stderr)
        text, o = self.server.unit.read_text(), self.server.opt
        self.assertIn("[Unit]\nDescription=", text)
        self.assertIn("After=network-online.target wazuh-agent.service\n\n[Service]\n"
                      f"ExecStart={o}/bin/falco -c {o}/falco.yaml\nUMask=0077\nRestart=always\nRestartSec=10\n\n"
                      "[Install]\nWantedBy=multi-user.target\n", text)
        self.assertEqual(self.server.unit.stat().st_mode & 0o777, 0o644)

    def test_the_events_file_is_rotated_daily_and_every_ten_minutes_past_100_mb(self):
        r = self.server.run("kiz_falco_rotate")
        self.assertEqual(r.returncode, 0, r.stderr)
        rot = self.server.paths["KIZ_FALCO_ROTATE"].read_text()
        self.assertIn(f"{self.server.events} {{\n  daily\n  maxsize 100M\n  rotate 7\n", rot)
        self.assertIn("  compress\n  delaycompress\n  missingok\n  notifempty\n  create 0600 root root\n}\n", rot)
        service = self.server.paths["KIZ_FALCO_ROTATE_SERVICE"].read_text().splitlines()
        self.assertIn("Type=oneshot", service)
        self.assertIn(f"ExecStart=/usr/sbin/logrotate --state {self.server.state}/logrotate.status "
                      f"{self.server.paths['KIZ_FALCO_ROTATE']}", service)
        self.assertIn(f"ConditionPathExists={self.server.paths['KIZ_FALCO_ROTATE']}", service)
        timer = self.server.paths["KIZ_FALCO_ROTATE_TIMER"].read_text().splitlines()
        for want in ("OnBootSec=10min", "OnUnitActiveSec=10min", "WantedBy=timers.target"):
            self.assertIn(want, timer)
        for f in self.server.files[1:]:
            self.assertEqual(f.stat().st_mode & 0o777, 0o644, f)


if __name__ == "__main__":
    unittest.main()

"""The checks and steps of the CrowdSec line (scripts/crowdsec-agent-setup.sh) one function at a time, quickly: the
script is sourced (its main does not run) in bash as root of a user namespace (unshare -r), so the folders the test
makes are root's and the system's own folders are another account's (nobody), and its paths point into a folder of
the test. The commands that would reach the server (uname, systemctl, getent, id, curl) are stand-ins on PATH.
The whole line, with the real CrowdSec, runs in tests/test_crowdsec_agent_setup.py (in a container: slow). Each class
names the script where it makes its Server: ./dev mutate runs the classes that name it outside their tests."""

import base64
import io
import os
import shlex
import shutil
import tarfile
import unittest
from pathlib import Path

from tests import target_line
from tests.target_line import packed, sha

VERSION, SHA = "1.8.2", "0123456789abcdef" * 4
HUB, SECLISTS = "0123456789abcdef0123456789abcdef01234567", "f" * 40


class Server(target_line.Server):
    """A folder standing for the target server, with CrowdSec's paths in it."""

    def __init__(self, cleanup, script: str):
        super().__init__(cleanup, script,
                         {"KIZ_CS_OPT": "opt/kiz-crowdsec", "KIZ_CS_VAR": "varlib/kiz-crowdsec",
                          "KIZ_CS_LOG": "varlib/kiz-crowdsec/alerts",
                          "KIZ_CS_ALERTS": "varlib/kiz-crowdsec/alerts/alerts.json",
                          "KIZ_CS_STATE": "varlib/kiz-crowdsec/db", "KIZ_CS_UNIT": "kiz-crowdsec.service",
                          "KIZ_WAZUH_CONF": "ossec.conf", "KIZ_WAZUH_CONF_LOCK": "conf.lock"},
                         {"CROWDSEC_AGENT_NAME": "app01", "CROWDSEC_VERSION": VERSION,
                          "CROWDSEC_SHA256_LINUX_X64": SHA, "CROWDSEC_HUB_COMMIT": HUB,
                          "CROWDSEC_SECLISTS_COMMIT": SECLISTS,
                          "KIZ_CROWDSEC_ITEMS_GZ": packed("a" * 64 + " hub parsers/s01-parse/x.yaml\n")})
        p = self.paths
        self.opt, self.var, self.log, self.state = p["KIZ_CS_OPT"], p["KIZ_CS_VAR"], p["KIZ_CS_LOG"], p["KIZ_CS_STATE"]
        self.alerts, self.unit, self.conf = p["KIZ_CS_ALERTS"], p["KIZ_CS_UNIT"], p["KIZ_WAZUH_CONF"]
        self.opt.parent.mkdir()
        self.var.parent.mkdir()
        self.conf.write_text("<ossec_config>\n</ossec_config>\n")


class LineValuesTest(unittest.TestCase):
    """kiz_cs_inputs: root takes the values from the line the user pastes; only the shapes kiz gives go on."""

    def setUp(self):
        self.server = Server(self.addCleanup, "crowdsec-agent-setup.sh")

    def check(self, said=None, **env):
        r = self.server.run('kiz_cs_inputs\nprintf "%s" "$KIZ_CS_ITEMS"', **env)
        if said is None:
            self.assertEqual(r.returncode, 0, r.stderr)
        else:
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn(said, r.stderr)
        return r

    def test_the_values_kiz_gives_go_on_with_the_list_unpacked(self):
        items = ("f" * 64 + " hub scenarios/crowdsecurity/ssh-bf.yaml\n\n" + "0123456789abcdef" * 4
                 + " hub parsers/s01-parse/crowdsecurity/sshd-logs.yaml\n" + "b" * 64 + " sec-lists web/x.txt _x-1.txt\n")
        r = self.check(KIZ_CROWDSEC_ITEMS_GZ=packed(items), CROWDSEC_AGENT_NAME="App-01.example_x@y")
        self.assertEqual(r.stdout, items.rstrip("\n"))
        for name in ("zeta", "Z9", "9z", "_x"[1:]):
            with self.subTest(name=name):
                self.check(CROWDSEC_AGENT_NAME=name)
        self.check(CROWDSEC_VERSION="10.20.30")

    def test_a_server_name_kiz_does_not_make_stops(self):
        for name in ("", "-x", ".x", "_x", "a b", "a;b", "a/b", "a\nb", "a" * 129):
            with self.subTest(name=name):
                self.check(f"not a server name: {name}", CROWDSEC_AGENT_NAME=name)
        self.check(CROWDSEC_AGENT_NAME="a" * 128)

    def test_a_version_kiz_does_not_make_stops(self):
        for v in ("", "1.8", "v1.8.2", "1.8.2-rc1", "1.8.2 x", "x1.8.2"):
            with self.subTest(v=v):
                self.check(f"not a version: {v}", CROWDSEC_VERSION=v)

    def test_a_sha256_kiz_does_not_make_stops(self):
        for v in ("", "5" * 63, "5" * 65, "A" * 64, "g" * 64, " " + "5" * 64):
            with self.subTest(v=v):
                self.check(f"not a sha256: {v}", CROWDSEC_SHA256_LINUX_X64=v)

    def test_a_commit_kiz_does_not_make_stops(self):
        for name in ("CROWDSEC_HUB_COMMIT", "CROWDSEC_SECLISTS_COMMIT"):
            for v in ("", "6" * 39, "6" * 41, "G" * 40, "main"):
                with self.subTest(name=name, v=v):
                    self.check(f"not a commit: {v}", **{name: v})

    def test_a_list_that_does_not_unpack_stops(self):
        good = packed("a" * 64 + " hub parsers/x.yaml\n")
        for v in ("not base64 !", base64.b64encode(b"not gzip").decode(), good + "!!!"):
            with self.subTest(v=v):
                r = self.check("(KIZ_CROWDSEC_ITEMS_GZ) does not unpack: nothing was changed here. Print the line "
                               "again on your PC (./kiz scan app01)", KIZ_CROWDSEC_ITEMS_GZ=v)
                self.assertNotIn("is empty", r.stderr)   # it stops there

    def test_an_empty_list_stops(self):
        self.check("The list of CrowdSec's files in this line is empty", KIZ_CROWDSEC_ITEMS_GZ=packed("\n\n"))

    def test_a_list_line_kiz_does_not_make_stops(self):
        s = "a" * 64
        for line in (f"{'a' * 63} hub parsers/x.yaml",           # not a sha256
                     f"{s} hub parsers/x.yml",                   # a hub file is a rule (.yaml)
                     f"{s} hub collections/x.yaml",              # only parsers and scenarios
                     f"{s} hub parsers/x.yaml extra",            # a hub line names no data file
                     f"{s} hub parsers/../../etc/x.yaml",        # out of kiz's folder
                     f"{s} hub /parsers/x.yaml",
                     f"{s} hub parsers//x.yaml",
                     f"{s} hub parsers/a..b.yaml",
                     f"{s} hub parsers/.hidden/x.yaml",
                     f"{s} hub x/parsers/x.yaml",                # parsers/ is where the path starts
                     f"{'g' * 64} hub parsers/x.yaml",
                     f"{s} sec-lists web/x.txt a/b",
                     f"{s} sec-lists web/x.txt -x",
                     f"{s} sec-lists web/x.txt .x",
                     f"{s} sec-lists web/x.txt",                 # a data file without its name
                     f"{s} sec-lists web/x.txt ../x",
                     f"{s} sec-lists web/x.txt a..b",
                     f"{s} sec-lists ../x.txt x",
                     f"{s} other parsers/x.yaml",
                     f"x{s} hub parsers/x.yaml"):
            with self.subTest(line=line):
                self.check(f"has a line kiz does not make ({line}): nothing was changed here",
                           KIZ_CROWDSEC_ITEMS_GZ=packed(f"{s} hub parsers/ok.yaml\n{line}\n"))


class ThisServerTest(unittest.TestCase):
    """kiz_cs_here_ok and the checks it runs: what the server must be before anything is downloaded."""

    def setUp(self):
        self.server = Server(self.addCleanup, "crowdsec-agent-setup.sh")

    def test_a_server_that_is_ready_goes_on(self):
        r = self.server.run("kiz_cs_here_ok; echo went-on")
        self.assertEqual((r.returncode, r.stdout), (0, "went-on\n"), r.stderr)

    def test_a_machine_crowdsec_does_not_build_for_stops(self):
        # uname -m: the machine; anything else would say another thing
        self.server.fake("uname", '[[ "$*" == -m ]] && echo aarch64 || echo Linux')
        r = self.server.run("kiz_cs_here_ok")
        self.assertEqual(r.returncode, 1)
        self.assertIn("CrowdSec has no Linux build for this machine (aarch64)", r.stderr)
        self.server.fake("uname", '[[ "$*" == -m ]] && echo amd64 || echo Linux')
        self.assertEqual(self.server.run("kiz_cs_here_ok").returncode, 0)

    def test_no_wazuh_agent_stops(self):
        said = "This server has no Wazuh agent"
        self.server.fake("systemctl", '[[ "$*" == "cat wazuh-agent.service" ]] && exit 1; exit 0')
        r = self.server.run("kiz_cs_here_ok")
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
                r = self.server.run("kiz_cs_here_ok")
                self.assertEqual(r.returncode, 1)
                self.assertIn(said, r.stderr)

    def test_an_unsafe_user_or_folder_stops_before_anything_is_downloaded(self):
        self.server.fake("getent", '[[ "$*" == "passwd kiz-crowdsec" ]] && echo "kiz-crowdsec:x:1000:1000::/x:/bin/bash"'
                                   ' && exit 0; exit 2')
        r = self.server.run("kiz_cs_here_ok")
        self.assertEqual(r.returncode, 1)
        self.assertIn("a user kiz-crowdsec is here already", r.stderr)
        self.server.fake("getent", "exit 2")
        self.server.var.mkdir()
        self.server.var.chmod(0o777)
        r = self.server.run("kiz_cs_here_ok")
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"{self.server.var} is ", r.stderr)

    def test_a_half_block_in_ossec_conf_stops(self):
        for text, b, e in (("<!-- kiz-crowdsec: begin x -->\n", 1, 0), ("<!-- kiz-crowdsec: end -->\n", 0, 1),
                           ("<!-- kiz-crowdsec: begin -->\n<!-- kiz-crowdsec: end -->\n" * 2, 2, 2)):
            with self.subTest(text=text):
                self.server.conf.write_text("<ossec_config/>\n" + text)
                r = self.server.run("kiz_cs_here_ok")
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"has {b} begin and {e} end marks of kiz-crowdsec's block", r.stderr)
                self.assertIn("not one pair", r.stderr)
        self.server.conf.write_text("<!-- kiz-crowdsec: begin -->\n<!-- kiz-crowdsec: end -->\n")
        self.assertEqual(self.server.run("kiz_cs_here_ok").returncode, 0)

    def test_a_mark_with_other_text_on_its_line_stops(self):
        # taking the block out drops the marks' whole lines, and what else is on them
        for before in ("<x/>\n<!-- kiz-crowdsec: end --><keep/><!-- kiz-crowdsec: begin -->\n<y/>\n",
                       "<keep/><!-- kiz-crowdsec: begin (x) -->\n<y/>\n<!-- kiz-crowdsec: end -->\n",
                       "<!-- kiz-crowdsec: begin -->\n<y/>\n<!-- kiz-crowdsec: end --><keep/>\n",
                       "<!-- kiz-crowdsec: begin --><keep/><!-- x -->\n<!-- kiz-crowdsec: end -->\n",
                       "<y/>\n<!-- kiz-crowdsec: begin <!-- kiz-crowdsec: end -->\n<z/>\n"):
            with self.subTest(before=before):
                self.server.conf.write_text(before)
                r = self.server.run("kiz_cs_wazuh_block remove")
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"{self.server.conf} has a line with a mark of kiz-crowdsec's block and other text on "
                              "it: kiz does not know where its block ends, so nothing was changed here", r.stderr)
                self.assertEqual(self.server.conf.read_text(), before)

    def test_marks_alone_on_their_lines_go_on_with_space_around_them(self):
        before = "<x/>\n  <!-- kiz-crowdsec: begin (written by kiz; replaced) -->  \n<y/>\n\t<!-- kiz-crowdsec: end -->\n<z/>\n"
        self.server.conf.write_text(before)
        r = self.server.run("kiz_cs_wazuh_block remove")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.server.conf.read_text(), "<x/>\n<z/>\n")

    def test_another_kiz_block_inside_crowdsec_s_stops(self):
        before = ("<a/>\n<!-- kiz-crowdsec: begin -->\n<!-- kiz-falco: begin (x) -->\n<falco/>\n"
                  "<!-- kiz-falco: end -->\n<!-- kiz-crowdsec: end -->\n")
        self.server.conf.write_text(before)
        r = self.server.run("kiz_cs_wazuh_block remove")
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"{self.server.conf} has another kiz block inside kiz-crowdsec's block: kiz does not know "
                      "where its block ends, so nothing was changed here", r.stderr)
        self.assertEqual(self.server.conf.read_text(), before)

    def test_a_check_that_cannot_count_the_marks_stops(self):
        self.server.fake("grep", '[[ "$1" == -c ]] && { echo "grep: cannot read" >&2; exit 2; }; exec /usr/bin/grep "$@"')
        before = "<a/>\n<!-- kiz-crowdsec: begin -->\n<keep/>\n"
        self.server.conf.write_text(before)
        self.assertNotEqual(self.server.run("kiz_cs_wazuh_block add").returncode, 0)
        self.assertEqual(self.server.conf.read_text(), before)
        self.assertNotEqual(self.server.run("kiz_cs_here_ok").returncode, 0)

    def test_the_end_mark_before_the_begin_mark_stops(self):
        # taking that block out would drop everything after the begin mark
        before = "<x/>\n<!-- kiz-crowdsec: end -->\n<y/>\n<!-- kiz-crowdsec: begin -->\n<z/>\n"
        self.server.conf.write_text(before)
        r = self.server.run("kiz_cs_here_ok")
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"{self.server.conf} has the end mark of kiz-crowdsec's block before its begin mark: kiz does "
                      "not know where its block ends, so nothing was changed here", r.stderr)
        r = self.server.run("kiz_cs_wazuh_block remove")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.server.conf.read_text(), before)


class CrowdSecUserTest(unittest.TestCase):
    """kiz_cs_user_ok: a kiz-crowdsec user already here must be a system user without a login (it reads every file)."""

    def setUp(self):
        self.server = Server(self.addCleanup, "crowdsec-agent-setup.sh")

    def user(self, uid, shell):
        self.server.fake("getent", f'[[ "$*" == "passwd kiz-crowdsec" ]] && echo "kiz-crowdsec:x:{uid}:{uid}::/x:{shell}"'
                                   ' && exit 0; exit 2')
        return self.server.run("kiz_cs_user_ok")

    def test_no_such_user_goes_on(self):
        self.assertEqual(self.server.run("kiz_cs_user_ok").returncode, 0)

    def test_the_system_user_the_line_makes_goes_on(self):
        for uid, shell in ((999, "/usr/sbin/nologin"), (1, "/bin/false"), (998, "/sbin/nologin")):
            with self.subTest(uid=uid, shell=shell):
                self.assertEqual(self.user(uid, shell).returncode, 0)

    def test_another_user_stops(self):
        for uid, shell in ((0, "/usr/sbin/nologin"), (1000, "/usr/sbin/nologin"), (999, "/bin/bash"), (-5, "/bin/false"),
                           ("x", "/usr/sbin/nologin"), (999, "/bin/nologin-not")):
            with self.subTest(uid=uid, shell=shell):
                r = self.user(uid, shell)
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"a user kiz-crowdsec is here already (uid {uid}, shell {shell})", r.stderr)
                self.assertIn("sudo userdel kiz-crowdsec", r.stderr)


class CrowdSecFoldersTest(unittest.TestCase):
    """kiz_cs_paths_ok: root writes only where no one else can, and CrowdSec's own folders are root's or its own."""

    def setUp(self):
        self.server = Server(self.addCleanup, "crowdsec-agent-setup.sh")

    def check(self, said=None, uid=None):
        if uid is not None:
            self.server.fake("id", f'[[ "$*" == "-u kiz-crowdsec" ]] && echo {uid} && exit 0; exit 1')
        r = self.server.run("kiz_cs_paths_ok")
        if said is None:
            self.assertEqual(r.returncode, 0, r.stderr)
        else:
            self.assertEqual(r.returncode, 1)
            self.assertIn(said, r.stderr)
            self.assertIn("kiz's CrowdSec keeps its programs, database and alerts there, so nothing was changed here",
                          r.stderr)

    def parents(self):
        """/opt and /var/lib, and kiz-crowdsec's folder in /var/lib: the folders the others are in."""
        s = self.server
        return (s.root / "opt", s.root / "varlib", s.var)

    def folders(self):
        s = self.server
        return (*self.parents(), s.opt, Path(f"{s.opt}.old"), s.log, s.state)

    def test_folders_that_are_root_s_alone_go_on(self):
        for d in self.folders():
            d.mkdir(exist_ok=True)
            d.chmod(0o755)
        self.check()

    def test_none_of_the_folders_yet_goes_on(self):
        self.check()

    def test_a_link_or_a_file_where_a_folder_goes_stops(self):
        for d in self.folders():
            for kind in ("link", "file"):
                with self.subTest(d=d.name, kind=kind):
                    if d.exists():
                        shutil.rmtree(d)
                    d.parent.mkdir(exist_ok=True)
                    if kind == "link":
                        d.symlink_to(self.server.root / "nowhere")   # a link to nothing is a link all the same
                    else:
                        d.write_text("")
                    self.check(f"{d} is not a folder (a link or a file)")
                    d.unlink()
                    if d in self.parents():
                        d.mkdir()

    def test_a_folder_others_may_write_in_stops(self):
        for d in self.folders():
            for mode in (0o775, 0o757, 0o777):
                with self.subTest(d=d.name, mode=oct(mode)):
                    for each in self.parents():
                        each.mkdir(exist_ok=True)
                    d.mkdir(exist_ok=True)
                    d.chmod(mode)
                    self.check(f"{d} is ")
                    self.check("not root's or kiz-crowdsec's alone (others may write in it)")
                    d.chmod(0o755)
        self.check()

    def test_a_folder_of_another_account_stops(self):
        # the system's own folders are nobody's in the user namespace: another account's
        for name in ("KIZ_CS_OPT", "KIZ_CS_VAR"):   # the folder they are in (/opt, /var/lib)
            with self.subTest(name=name):
                r = self.server.run(f"{name}=/usr/share/kiz-crowdsec kiz_cs_paths_ok")
                self.assertEqual(r.returncode, 1)
                self.assertIn("/usr/share is nobody:", r.stderr)

    def test_crowdsec_s_own_folders_may_be_its_own(self):
        # nobody stands in for kiz-crowdsec: its database and alerts folders may be its, the others not
        # (/usr/lib: on GitHub's machines anyone may write in /usr/share)
        for name in ("KIZ_CS_LOG", "KIZ_CS_STATE"):
            with self.subTest(name=name):
                self.server.fake("id", '[[ "$*" == "-u kiz-crowdsec" ]] && echo 65534 && exit 0; exit 1')
                self.assertEqual(self.server.run(f"{name}=/usr/lib kiz_cs_paths_ok").returncode, 0)
                self.server.fake("id", '[[ "$*" == "-u kiz-crowdsec" ]] && echo 1234 && exit 0; exit 1')
                self.assertEqual(self.server.run(f"{name}=/usr/lib kiz_cs_paths_ok").returncode, 1)
        self.server.fake("id", '[[ "$*" == "-u kiz-crowdsec" ]] && echo 65534 && exit 0; exit 1')
        self.assertEqual(self.server.run("KIZ_CS_OPT=/usr/lib kiz_cs_paths_ok").returncode, 1)

    def test_the_unit_must_be_a_plain_file_of_root_s_with_one_name(self):
        self.server.unit.write_text("")
        self.check()
        other = self.server.root / "other-name"
        os.link(self.server.unit, other)
        self.check(f"{self.server.unit} is root's or has other names (links)")
        other.unlink()
        self.server.unit.unlink()
        self.server.unit.symlink_to(self.server.root / "x")
        self.check(f"{self.server.unit} is not a plain file (a link or a folder)")
        self.server.unit.unlink()
        self.server.unit.mkdir()
        self.check(f"{self.server.unit} is not a plain file (a link or a folder)")
        r = self.server.run("KIZ_CS_UNIT=/etc/hostname kiz_cs_paths_ok")   # the system's: another account's here
        self.assertEqual(r.returncode, 1)
        self.assertIn("/etc/hostname is nobody's or has other names (links)", r.stderr)


class PutAFileTest(unittest.TestCase):
    """kiz_cs_put: a file replaced whole, with its mode; a link there is replaced, not followed."""

    def setUp(self):
        self.server = Server(self.addCleanup, "crowdsec-agent-setup.sh")

    def test_the_file_is_replaced_whole_with_its_mode(self):
        f = self.server.root / "f"
        f.write_text("old and longer\n")
        r = self.server.run(f"printf new | kiz_cs_put {shlex.quote(str(f))} 0640")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(f.read_text(), "new")
        self.assertEqual(f.stat().st_mode & 0o777, 0o640)
        self.assertEqual(sorted(p.name for p in self.server.root.iterdir() if p.name.startswith("f")), ["f"])

    def test_another_name_of_the_file_keeps_the_old_contents(self):
        f, other = self.server.root / "f", self.server.root / "other"
        f.write_text("old")
        os.link(f, other)
        self.server.run(f"printf new | kiz_cs_put {shlex.quote(str(f))} 0600")
        self.assertEqual((f.read_text(), other.read_text()), ("new", "old"))

    def test_a_link_to_a_folder_there_is_replaced_not_followed(self):
        folder, f = self.server.root / "folder", self.server.root / "f"
        folder.mkdir()
        f.symlink_to(folder)
        r = self.server.run(f"printf new | kiz_cs_put {shlex.quote(str(f))} 0644")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(list(folder.iterdir()), [])
        self.assertFalse(f.is_symlink())
        self.assertEqual(f.read_text(), "new")

    def test_a_folder_where_the_file_goes_fails_and_leaves_no_copy(self):
        f = self.server.root / "f"
        f.mkdir()
        r = self.server.run(f"printf new | kiz_cs_put {shlex.quote(str(f))} 0644")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual([p.name for p in self.server.root.iterdir() if p.name.startswith("f.kiz.")], [])
        self.assertEqual(list(f.iterdir()), [])

    def test_a_link_there_is_replaced_not_followed(self):
        target, f = self.server.root / "elsewhere", self.server.root / "f"
        target.write_text("keep")
        f.symlink_to(target)
        self.server.run(f"printf new | kiz_cs_put {shlex.quote(str(f))} 0644")
        self.assertEqual(target.read_text(), "keep")
        self.assertFalse(f.is_symlink())
        self.assertEqual(f.read_text(), "new")


class DownloadTest(unittest.TestCase):
    """kiz_cs_download: a file over https only, and the pinned one or none."""

    def setUp(self):
        self.server = Server(self.addCleanup, "crowdsec-agent-setup.sh")
        self.args = self.server.root / "curl-args"
        self.server.serve({"https://example.invalid/f": b"the file"}, args_to=self.args)
        self.out = self.server.root / "got"

    def download(self, want, **env):
        return self.server.run(f"kiz_cs_download {shlex.quote(str(self.out))} https://example.invalid/f {want}", **env)

    def test_the_pinned_file_is_kept(self):
        r = self.download(sha(b"the file"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.out.read_bytes(), b"the file")
        args = self.args.read_text().splitlines()
        # https only (no redirect to http), TLS 1.2 at least, a deadline, and an error for an HTTP error
        for a in ("-fsSL", "--proto", "=https", "--tlsv1.2", "--connect-timeout", "--max-time"):
            self.assertIn(a, args)
        self.assertEqual(args[args.index("--proto") + 1], "=https")
        self.assertEqual(args[-3:], ["-o", str(self.out), "https://example.invalid/f"])

    def test_another_file_stops(self):
        r = self.download("0" * 64)
        self.assertEqual(r.returncode, 1)
        self.assertIn(f"The file downloaded from https://example.invalid/f is not the one kiz pinned (sha256 "
                      f"{sha(b'the file')}, not {'0' * 64}), so nothing was changed here", r.stderr)
        self.assertIn("(./kiz scan app01)", r.stderr)

    def test_a_download_that_fails_stops_with_curl_s_code(self):
        r = self.download(sha(b"the file"), KIZ_CURL_RC="22")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Could not download https://example.invalid/f (curl exit 22), so nothing was changed here",
                      r.stderr)


class CrowdSecFilesTest(unittest.TestCase):
    """kiz_cs_files: CrowdSec, its plugin, its patterns and the pinned rules and data, laid out in the new folder."""

    def setUp(self):
        self.server = Server(self.addCleanup, "crowdsec-agent-setup.sh")
        tgz = io.BytesIO()
        top = f"crowdsec-v{VERSION}"
        with tarfile.open(fileobj=tgz, mode="w:gz") as t:
            for name, data in ((f"{top}/cmd/crowdsec/crowdsec", b"crowdsec"), (f"{top}/cmd/crowdsec-cli/cscli", b"cscli"),
                               (f"{top}/cmd/notification-file/notification-file", b"plugin"),
                               (f"{top}/config/patterns/ssh", b"SSH patterns"), (f"{top}/other", b"not taken")):
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o777   # others may write: the new folder must not keep that
                t.addfile(info, io.BytesIO(data))
        self.release = f"https://github.com/crowdsecurity/crowdsec/releases/download/v{VERSION}/crowdsec-release.tgz"
        self.files = {
            self.release: tgz.getvalue(),
            f"https://raw.githubusercontent.com/crowdsecurity/hub/{HUB}/parsers/s01-parse/crowdsecurity/sshd-logs.yaml":
                b"sshd rule",
            f"https://raw.githubusercontent.com/crowdsecurity/sec-lists/{SECLISTS}/web/bad_user_agents.txt": b"agents"}
        self.server.serve(self.files)
        self.items = (f"{sha(b'sshd rule')} hub parsers/s01-parse/crowdsecurity/sshd-logs.yaml\n"
                      f"{sha(b'agents')} sec-lists web/bad_user_agents.txt agents.txt\n")
        self.new = self.server.root / "new"
        self.new.mkdir()
        self.server.env["CROWDSEC_SHA256_LINUX_X64"] = sha(tgz.getvalue())

    def files_in(self, **env):
        return self.server.run(f'KIZ_CS_ITEMS={shlex.quote(self.items)}\nkiz_cs_files {shlex.quote(str(self.new))}',
                               **env)

    def test_crowdsec_and_its_pinned_rules_are_laid_out(self):
        r = self.files_in()
        self.assertEqual(r.returncode, 0, r.stderr)
        n = self.new
        self.assertEqual((n / "bin/crowdsec").read_bytes(), b"crowdsec")
        self.assertEqual((n / "bin/cscli").read_bytes(), b"cscli")
        self.assertEqual((n / "bin/crowdsec").stat().st_mode & 0o777, 0o755)
        self.assertEqual((n / "bin/cscli").stat().st_mode & 0o777, 0o755)
        self.assertEqual((n / "plugins/notification-file").read_bytes(), b"plugin")
        self.assertEqual((n / "plugins/notification-file").stat().st_mode & 0o777, 0o500)
        self.assertEqual((n / "etc/patterns/ssh").read_bytes(), b"SSH patterns")
        self.assertEqual((n / "etc/parsers/s01-parse/crowdsecurity/sshd-logs.yaml").read_bytes(), b"sshd rule")
        self.assertEqual((n / "data/agents.txt").read_bytes(), b"agents")   # the name the rule reads it by
        self.assertFalse((n / "data/bad_user_agents.txt").exists())
        self.assertEqual(n.stat().st_mode & 0o022, 0)
        # no hub index: CrowdSec reads the rules as local ones and cscli downloads nothing
        self.assertEqual((n / "etc/hub/.index.json").read_text(), "{}\n")
        self.assertTrue((n / "etc/notifications").is_dir())
        self.assertEqual(os.readlink(n / "data/trace"), f"{self.server.state}/trace")
        self.assertFalse((n / "download").exists())
        for p in n.rglob("*"):
            if not p.is_symlink():
                self.assertEqual(p.stat().st_mode & 0o022, 0, p)
        # what ./kiz scan compares with what it would put now
        self.assertEqual((n / "kiz-stamp").read_text(), f"crowdsec {VERSION} {HUB} {SECLISTS}\n{self.items}")
        self.assertEqual((n / "kiz-stamp").stat().st_mode & 0o777, 0o644)
        self.assertIn(f"downloading CrowdSec {VERSION} and its rules", r.stdout)

    def test_a_rule_that_is_not_the_pinned_one_stops(self):
        self.items = self.items.replace(sha(b"sshd rule"), "0" * 64)
        r = self.files_in()
        self.assertEqual(r.returncode, 1)
        self.assertIn("sshd-logs.yaml is not the one kiz pinned", r.stderr)

    def test_a_data_file_that_is_not_the_pinned_one_stops(self):
        self.items = self.items.replace(sha(b"agents"), "0" * 64)
        r = self.files_in()
        self.assertEqual(r.returncode, 1)
        self.assertIn("bad_user_agents.txt is not the one kiz pinned", r.stderr)
        self.assertFalse((self.new / "kiz-stamp").exists())

    def test_a_pinned_release_without_crowdsec_in_it_stops_before_the_stamp(self):
        empty = io.BytesIO()
        with tarfile.open(fileobj=empty, mode="w:gz"):
            pass
        self.server.serve({**self.files, self.release: empty.getvalue()})
        r = self.files_in(CROWDSEC_SHA256_LINUX_X64=sha(empty.getvalue()))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.new / "kiz-stamp").exists())
        self.assertFalse((self.new / "bin/crowdsec").exists())

    def test_a_crowdsec_that_is_not_the_pinned_one_stops(self):
        r = self.files_in(CROWDSEC_SHA256_LINUX_X64="0" * 64)
        self.assertEqual(r.returncode, 1)
        self.assertIn("crowdsec-release.tgz is not the one kiz pinned", r.stderr)
        self.assertFalse((self.new / "bin/crowdsec").exists())


class CrowdSecSettingsTest(unittest.TestCase):
    """kiz_cs_config: what kiz's CrowdSec is set to do (read by the real CrowdSec in the slow test)."""

    @classmethod
    def setUpClass(cls):
        cls.server = Server(cls.addClassCleanup, "crowdsec-agent-setup.sh")
        cls.new = cls.server.root / "new"
        (cls.new / "etc/notifications").mkdir(parents=True)
        r = cls.server.run(f"kiz_cs_config {shlex.quote(str(cls.new))}")
        assert r.returncode == 0, r.stderr

    def lines(self, name):
        return [x.strip() for x in (self.new / "etc" / name).read_text().splitlines()]

    def test_crowdsec_s_own_api_is_a_socket_and_there_is_no_central_api_and_no_port(self):
        conf = "".join(x + "\n" for x in (self.new / "etc/config.yaml").read_text().splitlines()
                       if not x.lstrip().startswith("#"))
        self.assertIn("    listen_socket: /run/kiz-crowdsec/lapi.sock\n", conf)
        self.assertNotIn("online_client", conf)
        self.assertNotIn("listen_uri", conf)
        self.assertIn("prometheus:\n  enabled: false\n", conf)
        self.assertIn("    insecure_skip_verify: false\n", conf)
        self.assertIn(f"    credentials_path: {self.server.state}/local_api_credentials.yaml\n", conf)

    def test_crowdsec_reads_kiz_s_folders_and_writes_its_database_in_its_own(self):
        lines, o = self.lines("config.yaml"), self.server.opt
        for want in (f"config_dir: {o}/etc/", f"data_dir: {o}/data/", f"hub_dir: {o}/etc/hub/",
                     f"index_path: {o}/etc/hub/.index.json", f"notification_dir: {o}/etc/notifications/",
                     f"plugin_dir: {o}/plugins/", f"acquisition_path: {o}/etc/acquis.yaml",
                     f"simulation_path: {o}/etc/simulation.yaml", f"profiles_path: {o}/etc/profiles.yaml",
                     f"console_path: {o}/etc/console.yaml", f"db_path: {self.server.state}/crowdsec.db",
                     "type: sqlite", "user: kiz-crowdsec", "group: kiz-crowdsec", "max_items: 5000", "max_age: 7d"):
            self.assertIn(want, lines)

    def test_nothing_is_shared_and_nothing_is_simulated(self):
        self.assertEqual((self.new / "etc/console.yaml").read_text(),
                         "share_manual_decisions: false\nshare_custom: false\nshare_tainted: false\nshare_context: false\n")
        self.assertEqual((self.new / "etc/simulation.yaml").read_text(), "simulation: false\nexclusions: []\n")

    def test_ssh_from_root_s_journal_lines_and_the_web_servers_logs(self):
        acquis = (self.new / "etc/acquis.yaml").read_text()
        docs = [d for d in acquis.split("\n---\n")]
        self.assertEqual(len(docs), 3)
        self.assertIn("source: journalctl\njournalctl_filter:\n  - _UID=0\nlabels:\n  type: syslog", docs[0])
        self.assertIn("filenames:\n  - /var/log/nginx/*.log\nlabels:\n  type: nginx", docs[1])
        self.assertIn("filenames:\n  - /var/log/apache2/*.log\n  - /var/log/httpd/*_log\nlabels:\n  type: apache2",
                      docs[2])

    def test_every_alert_goes_to_kiz_s_file_and_none_is_acted_on(self):
        self.assertEqual([x for x in self.lines("profiles.yaml") if not x.startswith("#")],
                         ["name: kiz", "filters:", '- Alert.GetScope() != ""', "notifications:", "- kiz_file",
                          "on_success: break"])

    def test_an_alert_s_line_says_who_attacked_with_which_rule_never_what_they_sent(self):
        text = (self.new / "etc/notifications/kiz.yaml").read_text()
        lines = [x.strip() for x in text.splitlines()]
        self.assertIn("type: file", lines)
        self.assertIn("name: kiz_file", lines)
        self.assertIn(f"log_path: {self.server.alerts}", lines)
        for kept in ("max_size: 100", "max_files: 7", "max_age: 7", "compress: true", "enabled: true"):
            self.assertIn(kept, lines)
        start = text.index("format: |\n")
        self.assertEqual(text[start:text.index("log_path:")],
                         'format: |\n  {{range . -}}\n  {"crowdsec": "alert", "scenario": {{.Scenario | toJson}}, '
                         '"srcip": {{.Source.IP | toJson}}, "events_count": {{.EventsCount | toJson}}, '
                         '"start_at": {{.StartAt | toJson}}, "stop_at": {{.StopAt | toJson}}}\n  {{ end -}}\n')


if __name__ == "__main__":
    unittest.main()

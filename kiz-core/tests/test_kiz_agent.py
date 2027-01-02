"""scripts/kiz-agent: the program the Wazuh agent runs as root on a server, once a night. It finds the apps on the
server, has Betterleaks look for secret values in each (as the app's owner, without network), and prints lines
for kiz server: where each value is, and a keyed hash of it. The value itself never leaves the server."""

import base64
import gzip
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from tests.tools import missing

REPO = Path(__file__).resolve().parents[2]
AGENT = REPO / "scripts" / "kiz-agent"

# Stand-in for Betterleaks (run as `betterleaks dir . ... --report-template <t> -r -`): the template kiz-agent gives
# it prints one line per value: rule, line, base64 of the path, base64 of the value. Values are planted in files as
# SECRET=<value> lines; FAKE_SECRET_RULE changes the rule's name.
FAKE_BETTERLEAKS = r"""#!/usr/bin/env python3
import base64, os, sys
if sys.argv[1] != "dir" or "--report-template" not in sys.argv or sys.argv[sys.argv.index("-r") + 1] != "-":
    sys.exit(9)
if "--ignore-gitleaks-allow" not in sys.argv:   # else a "gitleaks:allow" comment hides a value (seen with v1.9.0)
    sys.exit(9)
rule = os.environ.get("FAKE_SECRET_RULE", "github-pat")
for top, dirs, files in os.walk("."):
    dirs.sort()
    for f in sorted(files):
        p = os.path.join(top, f)[2:]
        if f == ".env" or not os.path.isfile(p) or os.path.islink(p):   # Betterleaks reads plain files only
            continue
        try:
            data = open(p, "rb").read()
        except OSError:
            continue
        for n, line in enumerate(data.split(b"\n"), 1):
            if line.startswith(b"SECRET="):
                v = line[len(b"SECRET="):].replace(b"\\n", b"\n")
                sys.stdout.write("F\t%s\t%d\t%s\t%s\n" % (rule, n, base64.b64encode(p.encode()).decode(),
                                                         base64.b64encode(v).decode()))
"""


class AgentRun(unittest.TestCase):
    """A fake root with the kiz agent installed, and one run of it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        for d in ("opt/kiz-agent", "var/lib/kiz-agent", "srv", "var/www", "home", "tmp"):
            (self.root / d).mkdir(parents=True)
        bl = self.root / "opt/kiz-agent/betterleaks"
        bl.write_text(FAKE_BETTERLEAKS)
        bl.chmod(0o755)
        (self.root / "opt/kiz-agent/betterleaks.toml").write_text("[extend]\nuseDefault = true\n")
        (self.root / "opt/kiz-agent/report.tmpl").write_text("x\n")
        (self.root / "opt/kiz-agent/skip").write_text("")

    def app(self, path, files):
        d = self.root / path
        d.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (d / name).parent.mkdir(parents=True, exist_ok=True)
            (d / name).write_text(text)
        return d

    def run_agent(self, pre="", env=None, pass_fds=(), mounts=""):
        """One run, as the Wazuh agent starts it. The steps only root can take (a network and process namespace,
        the app owner's uid) are replaced: the rest is the agent's own code."""
        script = ('source "$1"; R="$2"\n'
                  'kiz_isolate() { local secs="$1"; shift 3; timeout -s KILL "$secs" env -i PATH="$PATH" '
                  '${FAKE_SECRET_RULE:+FAKE_SECRET_RULE="$FAKE_SECRET_RULE"} "$@"; }\n'
                  # as installed: the hashes of what the agent runs (wazuh-agent-setup.sh fills them in)
                  'KIZ_SUMS="$(cd "$R/opt/kiz-agent" && sha256sum betterleaks betterleaks.toml report.tmpl skip 2>/dev/null)"\n'
                  f'{pre}\n'
                  'kiz_agent_main')
        e = {"PATH": os.environ["PATH"], "TMPDIR": str(self.root / "tmp")}
        e.update(env or {})
        argv = ["bash", "-c", script, "-", str(AGENT), str(self.root)]
        if mounts:   # shell commands with $2 = the root, run first as root of a user and mount namespace of its own
            argv = ["unshare", "-rm", "bash", "-c", mounts + '\nexec bash -c "$0" - "$1" "$2"', script, str(AGENT), str(self.root)]
        r = subprocess.run(argv, capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=120, env=e, pass_fds=pass_fds)
        lines = [json.loads(line) for line in r.stdout.splitlines()]
        self.assertEqual(r.stderr, "")
        for line in r.stdout.splitlines():
            self.assertLess(len(json.dumps(json.loads(line))), 16000)   # kiz server keeps lines under 32 KB
        return r, lines

    def key(self):
        return bytes.fromhex((self.root / "var/lib/kiz-agent/key").read_text().strip())

    @staticmethod
    def of(lines, kind):
        return [x for x in lines if x.get("type") == kind]

    @staticmethod
    def path(b64):
        return base64.b64decode(b64).decode()

    def bin_dir(self, **progs):
        """programs that stand in for the system's, first on PATH"""
        b = Path(self.tmp.name) / "bin"
        b.mkdir(exist_ok=True)
        for name, text in progs.items():
            (b / name).write_text(text)
            (b / name).chmod(0o755)
        return {"PATH": f"{b}:{os.environ['PATH']}"}


class KizAgentTest(AgentRun):

    def test_a_value_is_sent_as_where_it_is_and_a_keyed_hash_never_as_itself(self):
        self.app("srv/shop", {"Gemfile.lock": "x", "config/app.rb": "a\nSECRET=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"})
        r, lines = self.run_agent()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("ghp_AAAA", r.stdout)
        self.assertNotIn(base64.b64encode(b"ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").decode(), r.stdout)
        [s] = self.of(lines, "secrets")
        self.assertEqual(self.path(s["app64"]), f"{self.root}/srv/shop")
        self.assertEqual(s["status"], "ok")
        [f] = s["found"]
        self.assertEqual((f["r"], f["l"], self.path(f["f64"])), ("github-pat", "2", "config/app.rb"))
        want = hmac.new(self.key(), b"ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", hashlib.sha256).hexdigest()[:32]
        self.assertEqual(f["h"], want)
        self.assertEqual(s["kg"], hashlib.sha256(self.key()).hexdigest()[:16])
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["apps"], done["checked"], done["not_checked"]), ("ok", 1, 1, 0))

    def test_the_hash_takes_every_byte_of_the_value(self):
        # a value ending in a newline, or with a NUL in it, is not cut: bash variables and $(...) would cut both
        self.app("srv/a", {"go.sum": "x", "a.go": "SECRET=tok\\n\nSECRET=tok\n"})
        _, lines = self.run_agent()
        [s] = self.of(lines, "secrets")
        hs = [f["h"] for f in s["found"]]
        want = [hmac.new(self.key(), v, hashlib.sha256).hexdigest()[:32] for v in (b"tok\n", b"tok")]
        self.assertEqual(hs, want)

    def test_a_file_the_user_skips_is_not_counted_as_unreadable(self):
        # config/kiz.toml [secrets] skip: Betterleaks does not read it (its settings), so not reading it is no gap
        d = self.app("srv/shop", {"Gemfile.lock": "x", ".env.prd": "x", "config/master.key": "x", "other.key": "x"})
        (self.root / "opt/kiz-agent/skip").write_text(".env.prd\nmaster.key\n")
        for f in (".env.prd", "config/master.key"):
            (d / f).chmod(0)
            self.addCleanup((d / f).chmod, 0o644)
        if os.access(d / ".env.prd", os.R_OK):
            self.skipTest("running as root")
        _, lines = self.run_agent()
        self.assertEqual(self.of(lines, "done")[0]["status"], "ok")
        self.assertEqual(self.of(lines, "secrets"), [])
        (d / "other.key").chmod(0)
        self.addCleanup((d / "other.key").chmod, 0o644)
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        [s] = self.of(lines, "secrets")
        self.assertEqual((s["status"], s["unreadable"], self.path(s["first64"])), ("unreadable", 1, "other.key"))

    def test_a_skip_list_with_other_than_plain_names_is_not_used_to_hide_anything(self):
        # one bad line and none is used: not "the rest of the list"; no list (an install before the list) the same
        d = self.app("srv/shop", {"Gemfile.lock": "x", "a.key": "x"})
        (d / "a.key").chmod(0)
        self.addCleanup((d / "a.key").chmod, 0o644)
        if os.access(d / "a.key", os.R_OK):
            self.skipTest("running as root")
        for text in ("*\n", "a.key\n*\n", "a.key\n../x\n", None):
            with self.subTest(text=text):
                skip = self.root / "opt/kiz-agent/skip"
                if text is None:
                    skip.unlink()
                else:
                    skip.write_text(text)
                _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
                [s] = self.of(lines, "secrets")
                self.assertEqual(s["status"], "unreadable")

    def test_a_folder_named_like_a_skipped_file_is_not_left_out_unsaid(self):
        # Betterleaks (v1.9.0) does not look inside a folder whose path matches a skipped name, .env too: code put
        # in such a folder is said as not read, so the app is never "ok"
        (self.root / "opt/kiz-agent/skip").write_text("master.key\n")
        for folder in ("master.key", "config/.env"):
            with self.subTest(folder=folder):
                d = self.app("srv/shop", {"Gemfile.lock": "x", f"{folder}/app.py": "x"})
                _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
                [s] = self.of(lines, "secrets")
                self.assertEqual((s["status"], self.path(s["first64"])), ("unreadable", folder))
                import shutil
                shutil.rmtree(d / folder.split("/")[0])

    def test_every_done_line_says_the_version_kiz_server_expects(self):
        # kiz server asks for the line again on a server whose kiz agent says another version (scan_status)
        from kiz_core.scan_status import KIZ_AGENT_VERSION
        self.app("srv/a", {"go.sum": "x"})
        _, lines = self.run_agent()
        self.assertEqual((self.of(lines, "done")[0]["agent"], KIZ_AGENT_VERSION), ("5", "5"))
        _, lines = self.run_agent()                                      # skipped (at most once an hour) too
        self.assertEqual((self.of(lines, "done")[0]["skipped"], self.of(lines, "done")[0]["agent"]), ("hourly", KIZ_AGENT_VERSION))
        self.assertEqual(len(set(__import__("re").findall(r'"agent":"([^"]*)"', AGENT.read_text()))), 1)   # every form of it

    def test_every_done_line_says_which_list_of_files_to_skip_it_uses(self):
        # kiz server compares it with config/kiz.toml: a server with an older list gets its line again
        import hashlib
        self.app("srv/a", {"go.sum": "x"})
        (self.root / "opt/kiz-agent/skip").write_text(".env.prd\nmaster.key\n")
        want = hashlib.sha256(b".env.prd\nmaster.key\n").hexdigest()[:16]
        _, lines = self.run_agent()
        self.assertEqual(self.of(lines, "done")[0]["skip"], want)
        _, lines = self.run_agent()                                      # skipped (at most once an hour) too
        self.assertEqual((self.of(lines, "done")[0]["skipped"], self.of(lines, "done")[0]["skip"]), ("hourly", want))
        (self.root / "opt/kiz-agent/skip").unlink()                      # none: an empty list
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.assertEqual(self.of(lines, "done")[0]["skip"], hashlib.sha256(b"").hexdigest()[:16])

    def test_the_key_is_made_once_root_only_and_kept(self):
        self.app("srv/a", {"go.sum": "x"})
        self.run_agent()
        key = self.root / "var/lib/kiz-agent/key"
        self.assertRegex(key.read_text(), r"^[0-9a-f]{64}\n$")
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        before = key.read_text()
        self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.assertEqual(key.read_text(), before)

    def test_apps_are_found_under_the_usual_places_without_being_named(self):
        self.app("srv/shop", {"Gemfile.lock": "x"})
        self.app("var/www/html", {"wp-config.php": "x"})          # no lock file: a folder right under /var/www
        self.app("home/tanaka/work/api", {"requirements.txt": "x"})
        self.app("home/tanaka/work/api/node_modules/x", {"package-lock.json": "x"})   # dependencies: not apps
        self.app("home/tanaka/lib/vendor/bundle/x", {"Gemfile.lock": "x"})
        self.app("opt/kiz-agent/x", {"go.sum": "x"})              # kiz's own folder: not an app
        _, lines = self.run_agent()
        found = sorted(self.path(s["app64"]) for s in self.of(lines, "secrets") + self.of(lines, "clean")
                       for s in ([s] if "app64" in s else [{"app64": a} for a in s["apps64"]]))
        self.assertEqual(found, [f"{self.root}/home/tanaka/work/api", f"{self.root}/srv/shop",
                                 f"{self.root}/var/www/html"])

    def test_an_app_inside_another_is_read_once_with_the_outer_one(self):
        self.app("srv/mono", {"package-lock.json": "x", "web/package-lock.json": "x", "web/a.js": "SECRET=v1\n"})
        _, lines = self.run_agent()
        [s] = self.of(lines, "secrets")
        self.assertEqual(self.path(s["app64"]), f"{self.root}/srv/mono")
        self.assertEqual([self.path(f["f64"]) for f in s["found"]], ["web/a.js"])
        self.assertEqual(self.of(lines, "done")[0]["apps"], 1)

    def test_apps_with_nothing_found_are_listed_together_not_one_line_each(self):
        for i in range(30):
            self.app(f"srv/app{i:02d}", {"go.sum": "x"})
        _, lines = self.run_agent()
        clean = self.of(lines, "clean")
        self.assertEqual(sum(len(c["apps64"]) for c in clean), 30)
        self.assertLess(len(clean), 3)
        self.assertEqual(self.of(lines, "secrets"), [])

    @unittest.skipIf(os.geteuid() == 0, "root reads every file")
    def test_a_file_the_owner_cannot_read_makes_the_result_unreadable_not_ok(self):
        # Betterleaks skips a file it cannot read without a word: "nothing found" there would close a card
        d = self.app("srv/a", {"go.sum": "x", "conf/db.yml": "SECRET=v\n"})
        (d / "conf/db.yml").chmod(0)
        self.addCleanup((d / "conf/db.yml").chmod, 0o644)
        _, lines = self.run_agent()
        [s] = self.of(lines, "secrets")
        self.assertEqual(s["status"], "unreadable")
        self.assertEqual(s["unreadable"], 1)
        self.assertEqual(self.path(s["first64"]), "conf/db.yml")
        self.assertEqual(self.of(lines, "clean"), [])

    def test_more_than_200_values_in_an_app_are_cut_and_said(self):
        self.app("srv/a", {"go.sum": "x", "many.txt": "".join(f"SECRET=v{i}\n" for i in range(250))})
        _, lines = self.run_agent()
        parts = self.of(lines, "secrets")
        self.assertEqual(sum(len(p["found"]) for p in parts), 200)
        self.assertTrue(all(p["more"] for p in parts))
        self.assertEqual([p["part"] for p in parts], list(range(1, len(parts) + 1)))
        self.assertTrue(all(p["of"] == len(parts) for p in parts))
        for line in json.dumps(parts).split("}, {"):
            self.assertLess(len(line), 16000)

    def test_a_rule_name_or_line_kiz_does_not_expect_is_dropped_and_the_result_is_not_complete(self):
        self.app("srv/a", {"go.sum": "x", "a.txt": "SECRET=v\n"})
        _, lines = self.run_agent(env={"FAKE_SECRET_RULE": 'x","h":"forged'})
        [s] = self.of(lines, "secrets")
        self.assertEqual((s["found"], s["status"], s["dropped"]), ([], "odd_output", 1))

    def test_out_of_time_the_apps_left_are_named_and_checked_first_next_time(self):
        for i in range(5):
            self.app(f"srv/app{i}", {"go.sum": "x"})
        # each app takes two seconds (a slow Betterleaks); the run has five
        slow = ('kiz_isolate() { local secs="$1"; shift 3; sleep 2; timeout -s KILL "$secs" env -i PATH="$PATH" "$@"; };'
                'KIZ_AGENT_DEADLINE=5;')
        r, lines = self.run_agent(pre=slow)
        self.assertEqual(r.returncode, 0, r.stderr)
        [done] = self.of(lines, "done")
        self.assertEqual(done["status"], "out_of_time")
        self.assertGreater(done["not_checked"], 0)
        self.assertGreater(done["checked"], 0)
        self.assertEqual(done["checked"] + done["not_checked"], 5)
        left = {self.path(a) for a in done["left64"]}
        self.assertEqual(len(left), done["not_checked"])
        # the next run (with time for all) starts with the apps left
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        first = [self.path(x["app64"]) for x in self.of(lines, "secrets")] + \
                [self.path(a) for c in self.of(lines, "clean") for a in c["apps64"]]
        self.assertTrue(first)
        self.assertIn(first[0], left)

    def test_without_betterleaks_it_says_so_and_ends_well(self):
        # the line could not fetch it (no way out to github.com): Wazuh and Zabbix were still installed
        (self.root / "opt/kiz-agent/betterleaks").unlink()
        self.app("srv/a", {"go.sum": "x"})
        r, lines = self.run_agent()
        self.assertEqual(r.returncode, 0)
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["checked"]), ("no_scanner", 0))

    def test_a_betterleaks_that_is_not_the_one_installed_is_not_run(self):
        self.app("srv/a", {"go.sum": "x", "a.txt": "SECRET=v\n"})
        sums = (f"{'0' * 64}  betterleaks\n")
        r, lines = self.run_agent(pre=f"KIZ_SUMS='{sums}';")
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["checked"]), ("bad_hash", 0))
        self.assertEqual(self.of(lines, "secrets"), [])

    def test_without_a_network_namespace_nothing_is_read(self):
        # LXC or OpenVZ may refuse unshare -n: Betterleaks is never run with a way out
        self.app("srv/a", {"go.sum": "x", "a.txt": "SECRET=v\n"})
        # setpriv may fail too (an old util-linux, a container without CAP_SETPCAP): tried before any app
        _, lines = self.run_agent(pre="kiz_isolate() { return 1; };")
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["checked"]), ("no_isolation", 0))
        self.assertEqual(self.of(lines, "secrets"), [])

    def test_no_value_reaches_a_file(self):
        # bash <= 5.0 writes here-strings to a temporary file; the agent pipes values only
        self.app("srv/a", {"go.sum": "x", "a.txt": "SECRET=planted-value-123\n"})
        self.run_agent()
        for p in list((self.root / "tmp").rglob("*")) + list((self.root / "var/lib/kiz-agent").rglob("*")):
            if p.is_file():
                self.assertNotIn(b"planted-value-123", p.read_bytes(), p)

    def test_at_most_once_an_hour(self):
        self.app("srv/a", {"go.sum": "x"})
        self.run_agent()
        _, lines = self.run_agent()
        [done] = self.of(lines, "done")
        self.assertEqual(done["skipped"], "hourly")
        self.assertEqual(self.of(lines, "clean"), [])


    def test_a_folder_name_that_is_not_utf_8_hides_no_other_app(self):
        # the Wazuh agent's service may get LANG=C.UTF-8: bash then cut the NUL-separated list at a bad name
        for name in (b"bad\xe3", b"zz", b" sp", b"trail\n"):
            d = self.root / "srv" / os.fsdecode(name)
            d.mkdir()
            (d / "go.sum").write_text("x")
        _, lines = self.run_agent(env={"LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"})
        [done] = self.of(lines, "done")
        self.assertEqual((done["apps"], done["checked"], done["status"]), (4, 4, "ok"))
        clean = sorted(base64.b64decode(a) for c in self.of(lines, "clean") for a in c["apps64"])
        self.assertIn(os.fsencode(self.root) + b"/srv/trail\n", clean)          # its last newline kept

    def test_finding_the_apps_out_of_time_is_not_ok(self):
        self.app("srv/a", {"go.sum": "x"})
        self.app("home/u/app", {"go.sum": "x"})
        slow_find = '#!/bin/bash\ncase "$*" in *"/home "*-xdev*) sleep 5 ;; esac\nexec /usr/bin/find "$@"\n'
        _, lines = self.run_agent(pre="KIZ_AGENT_FIND_SECONDS=1;", env=self.bin_dir(find=slow_find))
        [done] = self.of(lines, "done")
        self.assertEqual(done["status"], "find_incomplete")

    def test_a_pipe_kept_open_by_the_app_owner_does_not_hold_the_run_past_its_deadline(self):
        # Betterleaks runs as the owner: another process of the owner can keep writing to its output
        self.app("srv/a", {"go.sum": "x"})
        writer = (self.root / "opt/kiz-agent/betterleaks")
        writer.write_text("#!/bin/bash\n( for i in $(seq 200); do printf 'F\\tr\\t1\\tYQ==\\tYQ==\\n'; sleep 0.2; done ) &\n"
                          "disown; exit 0\n")
        import time
        t0 = time.monotonic()
        r, lines = self.run_agent(pre="KIZ_AGENT_DEADLINE=4; KIZ_AGENT_APP_SECONDS=2;")
        self.assertLess(time.monotonic() - t0, 12)
        [s] = self.of(lines, "secrets")
        self.assertEqual(s["status"], "timeout")      # not a complete look: kiz server keeps the app's cards

    def test_long_names_never_make_a_line_too_long(self):
        deep = "/".join("d" * 250 for _ in range(4))
        for i in range(25):
            self.app(f"home/u/{i:02d}{deep}", {"go.sum": "x"})
        self.app("srv/b/" + "/".join("e" * 250 for _ in range(5)), {"x": "y"})   # an unreadable file deep inside
        _, lines = self.run_agent(pre="KIZ_AGENT_MAX_APPS=2;")   # run_agent checks every line's size
        [done] = self.of(lines, "done")
        self.assertEqual(done["not_checked"], done["apps"] - 2)

    def test_state_kiz_cannot_write_is_not_ok(self):
        # a full disk or a read-only folder: nothing is known about what was checked, and the hourly limit fails
        self.app("srv/a", {"go.sum": "x"})
        self.run_agent()
        state = self.root / "var/lib/kiz-agent"
        (state / "last").unlink()
        state.chmod(0o500)
        self.addCleanup(state.chmod, 0o700)
        _, lines = self.run_agent()
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["checked"]), ("no_state", 0))

    def test_betterleaks_runs_with_the_owner_s_own_group_not_the_folder_s(self):
        # a folder's group may be one its owner is not in (disk, docker, adm): Betterleaks must not get it
        uid = os.getuid()
        env = self.bin_dir(getent=f"#!/bin/bash\n[[ $1 == passwd && $2 == {uid} ]] && echo u:x:{uid}:777::/h:/bin/sh\n")
        out = subprocess.run(["bash", "-c", 'source "$1"; kiz_owner_ids "$2"', "-", str(AGENT), str(self.root / "srv")],
                             capture_output=True, text=True, env=env)
        self.assertEqual(out.stdout.split(), [str(uid), str(uid), "777"])
        env = self.bin_dir(getent="#!/bin/bash\nexit 2\n")                       # an owner with no account
        out = subprocess.run(["bash", "-c", 'source "$1"; kiz_owner_ids "$2"', "-", str(AGENT), str(self.root / "srv")],
                             capture_output=True, text=True, env=env)
        self.assertEqual(out.stdout.split(), [str(uid), "65534", "65534"])

    def test_descriptors_from_the_wazuh_agent_do_not_reach_betterleaks(self):
        self.app("srv/a", {"go.sum": "x"})
        (self.root / "opt/kiz-agent/betterleaks").write_text(
            "#!/bin/bash\n[ -e /proc/self/fd/97 ] && printf 'F\\tfd-leak\\t1\\tYQ==\\tYQ==\\n'\nexit 0\n")
        fd = os.open(os.devnull, os.O_RDONLY)
        os.dup2(fd, 97, inheritable=True)
        os.close(fd)
        self.addCleanup(os.close, 97)
        _, lines = self.run_agent(pass_fds=(97,))
        self.assertEqual(self.of(lines, "secrets"), [])

    def test_forged_counts_and_broken_base64_are_not_taken(self):
        self.app("srv/a", {"go.sum": "x"})
        (self.root / "opt/kiz-agent/betterleaks").write_text(
            "#!/bin/bash\nprintf 'U\\t08\\t\\n'\nprintf 'F\\tr\\t1\\tYQ==\\t====\\n'\nprintf 'F\\tr\\t1\\tA\\tYQ==\\n'\nexit 0\n")
        _, lines = self.run_agent()
        [s] = self.of(lines, "secrets")
        self.assertEqual((s["status"], s["found"], s["dropped"]), ("odd_output", [], 3))

    def test_a_folder_the_owner_cannot_reach_is_said_so_not_moved(self):
        self.app("srv/a", {"go.sum": "x"})
        _, lines = self.run_agent(pre="KIZ_CHILD='printf \"E\\t3\\n\"';")
        [s] = self.of(lines, "secrets")
        self.assertEqual(s["status"], "no_access")

    def test_an_ignore_file_in_the_app_makes_the_result_not_ok(self):
        # Betterleaks v1.9.0 reads .betterleaksignore and .gitleaksignore in the folder it reads, whatever -i says:
        # the owner can hide a value; kiz server must not take the rest as the whole
        for name in (".gitleaksignore", ".betterleaksignore"):
            with self.subTest(name=name):
                d = self.app(f"srv/{name[1:6]}", {"go.sum": "x", name: "a.py:github-pat:1\n"})
                _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
                [s] = [x for x in self.of(lines, "secrets") if self.path(x["app64"]) == str(d)]
                self.assertEqual(s["status"], "ignore_file")
                self.assertEqual(self.path(s["ignore64"]), name)

    def test_a_process_left_behind_by_an_app_does_not_block_the_next_run(self):
        # the run's lock (one run at a time) must not be held by something the app's owner started
        self.app("srv/a", {"go.sum": "x"})
        (self.root / "opt/kiz-agent/betterleaks").write_text("#!/bin/bash\n( sleep 20 ) >/dev/null 2>&1 &\nexit 0\n")
        self.run_agent()
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        [done] = self.of(lines, "done")
        self.assertNotIn("skipped", done)

    def test_on_bash_4_4_the_hourly_limit_and_the_deadlines_still_hold(self):
        # RHEL 8 and Rocky 8 have bash 4.4, which has no EPOCHSECONDS (bash 5.0): unset, it is empty as there
        import time
        self.app("srv/a", {"go.sum": "x"})
        _, lines = self.run_agent(pre="unset EPOCHSECONDS;")
        [done] = self.of(lines, "done")
        self.assertRegex(done["started"], r"^\d+$")
        self.assertLess(abs(int(done["started"]) - time.time()), 60)
        self.assertLess(abs(int((self.root / "var/lib/kiz-agent/last").read_text()) - time.time()), 60)
        [checked] = (self.root / "var/lib/kiz-agent/checked").read_text().splitlines()   # the oldest is read first
        self.assertLess(abs(int(checked.split("\t")[0]) - time.time()), 60)
        [slow] = done["slow"]
        self.assertTrue(0 <= slow["s"] < 60, slow)
        _, lines = self.run_agent(pre="unset EPOCHSECONDS;")
        self.assertEqual(self.of(lines, "done")[0]["skipped"], "hourly")
        # a process of the owner keeps the output open: the app's deadline still ends the read
        (self.root / "opt/kiz-agent/betterleaks").write_text(
            "#!/bin/bash\n( for i in $(seq 200); do printf 'F\\tr\\t1\\tYQ==\\tYQ==\\n'; sleep 0.2; done ) &\ndisown; exit 0\n")
        t0 = time.monotonic()
        _, lines = self.run_agent(pre="unset EPOCHSECONDS; KIZ_AGENT_EVERY=0; KIZ_AGENT_DEADLINE=4; KIZ_AGENT_APP_SECONDS=2;")
        self.assertLess(time.monotonic() - t0, 12)
        self.assertEqual(self.of(lines, "secrets")[0]["status"], "timeout")
        # finding the apps keeps to its time too
        (self.root / "opt/kiz-agent/betterleaks").write_text(FAKE_BETTERLEAKS)
        slow = '#!/bin/bash\ncase "$*" in *"/home "*-xdev*) exec sleep 30 ;; esac\nexec /usr/bin/find "$@"\n'
        t0 = time.monotonic()
        _, lines = self.run_agent(pre="unset EPOCHSECONDS; KIZ_AGENT_EVERY=0; KIZ_AGENT_FIND_SECONDS=2;",
                                  env=self.bin_dir(find=slow))
        self.assertLess(time.monotonic() - t0, 15)
        self.assertEqual(self.of(lines, "done")[0]["status"], "find_incomplete")

    def test_the_agent_uses_no_clock_bash_4_4_lacks(self):
        for f in ("scripts/kiz-agent", "scripts/wazuh-agent-setup.sh"):
            text = (REPO / f).read_text()
            for name in ("$EPOCHSECONDS", "${EPOCHSECONDS", "EPOCHREALTIME", "SRANDOM"):
                self.assertNotIn(name, text, f)

    def test_a_walk_of_the_app_that_fails_is_not_a_complete_look(self):
        # find stops on an I/O error: what it did not reach is not known to be readable
        self.app("srv/a", {"go.sum": "x", "a.txt": "SECRET=v\n"})
        failing = '#!/bin/bash\n[[ "$1" == . ]] && { /usr/bin/find "$@"; exit 1; }\nexec /usr/bin/find "$@"\n'
        _, lines = self.run_agent(env=self.bin_dir(find=failing))
        [s] = self.of(lines, "secrets")
        self.assertEqual(s["status"], "failed")
        self.assertEqual(len(s["found"]), 1)                       # what Betterleaks found is still sent
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;", env=self.bin_dir(find="#!/bin/bash\nexec /usr/bin/find \"$@\"\n"))
        self.assertEqual(self.of(lines, "secrets")[0]["status"], "ok")

    def test_finding_the_apps_with_an_error_is_not_ok_and_the_apps_found_are_still_read(self):
        self.app("srv/a", {"go.sum": "x"})
        self.app("home/u/app", {"go.sum": "x"})
        failing = '#!/bin/bash\ncase "$*" in *"/home "*-xdev*) /usr/bin/find "$@"; exit 1 ;; esac\nexec /usr/bin/find "$@"\n'
        _, lines = self.run_agent(env=self.bin_dir(find=failing))
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["apps"], done["checked"]), ("find_incomplete", 2, 2))

    def test_a_mount_right_under_srv_is_not_an_app(self):
        # an NFS share mounted at /srv/archive: the search keeps to /srv's own file system
        if subprocess.run(["unshare", "-rm", "true"], capture_output=True).returncode:
            missing(self, "unprivileged user namespaces (unshare -rm)", "allow them (sysctl kernel.unprivileged_userns_clone=1; Ubuntu 24.04: kernel.apparmor_restrict_unprivileged_userns=0)")
        self.app("srv/a", {"x": "y"})
        self.app("srv/archive", {"x": "y"})
        _, lines = self.run_agent(mounts='mount -t tmpfs none "$2/srv/archive" && echo y > "$2/srv/archive/x"')
        clean = [self.path(a) for c in self.of(lines, "clean") for a in c["apps64"]]
        self.assertEqual(clean, [f"{self.root}/srv/a"])
        # /srv a disk of its own: the folders on it are apps
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;",
                                  mounts='mount -t tmpfs none "$2/srv" && mkdir "$2/srv/b" && echo y > "$2/srv/b/x"')
        clean = [self.path(a) for c in self.of(lines, "clean") for a in c["apps64"]]
        self.assertEqual(clean, [f"{self.root}/srv/b"])

    def test_a_search_right_under_srv_that_fails_is_not_ok(self):
        self.app("srv/a", {"x": "y"})
        failing = ('#!/bin/bash\ncase "$*" in *"-mindepth 1 -maxdepth 1"*) /usr/bin/find "$@"; exit 1 ;; esac\n'
                   'exec /usr/bin/find "$@"\n')
        _, lines = self.run_agent(env=self.bin_dir(find=failing))
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["apps"], done["checked"]), ("find_incomplete", 1, 1))

    def test_the_search_right_under_srv_keeps_to_the_deadline(self):
        import time
        self.app("srv/a", {"go.sum": "x"})
        slow = '#!/bin/bash\ncase "$*" in *"-mindepth 1 -maxdepth 1"*) exec sleep 30 ;; esac\nexec /usr/bin/find "$@"\n'
        t0 = time.monotonic()
        _, lines = self.run_agent(pre="KIZ_AGENT_FIND_SECONDS=2;", env=self.bin_dir(find=slow))
        self.assertLess(time.monotonic() - t0, 15)
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["apps"]), ("find_incomplete", 1))   # srv/a has a lock file: still found

    def test_a_run_that_waited_for_the_lock_sees_the_last_run_of_the_one_before(self):
        # two starts close together: the second waits for the lock while the first runs, then must not look again
        import time
        self.app("srv/a", {"go.sum": "x"})
        slow_flock = '#!/bin/bash\nsleep 2\nexec /usr/bin/flock "$@"\n'
        script = ('source "$1"; R="$2"\n'
                  'kiz_isolate() { local secs="$1"; shift 3; timeout -s KILL "$secs" env -i PATH="$PATH" "$@"; }\n'
                  'KIZ_SUMS="$(cd "$R/opt/kiz-agent" && sha256sum betterleaks betterleaks.toml report.tmpl skip 2>/dev/null)"\n'
                  'kiz_agent_main')
        env = {"TMPDIR": str(self.root / "tmp"), **self.bin_dir(flock=slow_flock)}
        before = int(time.time()) - 1                                    # when the run before it started
        p = subprocess.Popen(["bash", "-c", script, "-", str(AGENT), str(self.root)], stdout=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, text=True, env=env)
        time.sleep(0.7)
        (self.root / "var/lib/kiz-agent/last").write_text(f"{before}\n")   # the run before it, now ended
        out, _ = p.communicate(timeout=60)
        [done] = [json.loads(x) for x in out.splitlines() if json.loads(x)["type"] == "done"]
        self.assertEqual(done.get("skipped"), "hourly")

    def test_a_state_folder_that_is_gone_is_said_not_taken_for_a_run_going_on(self):
        self.app("srv/a", {"go.sum": "x"})
        (self.root / "var/lib/kiz-agent").rmdir()
        _, lines = self.run_agent()
        [done] = self.of(lines, "done")
        self.assertNotIn("skipped", done)
        self.assertEqual(done["status"], "no_state")

    def test_progress_that_cannot_be_saved_is_said(self):
        # a full disk after the start: the next run would leave out the same apps again, unsaid
        self.app("srv/a", {"go.sum": "x"})
        failing_mv = '#!/bin/bash\n[[ "${@: -1}" == */checked ]] && exit 1\nexec /usr/bin/mv "$@"\n'
        _, lines = self.run_agent(env=self.bin_dir(mv=failing_mv))
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["checked"]), ("no_save", 1))
        self.assertFalse((self.root / "var/lib/kiz-agent/checked.new").exists())
        # a full disk partway through the list: the last app (never checked, left for later) writes nothing
        self.app("srv/b", {"go.sum": "x"})
        self.app("srv/c", {"go.sum": "x"})
        (self.root / "var/lib/kiz-agent/checked.new").symlink_to("/dev/full")
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0; KIZ_AGENT_MAX_APPS=1;")
        self.assertEqual(self.of(lines, "done")[0]["status"], "no_save")
        self.assertFalse((self.root / "var/lib/kiz-agent/checked").is_symlink())
        (self.root / "var/lib/kiz-agent/checked.new").mkdir()               # the write itself fails
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.assertEqual(self.of(lines, "done")[0]["status"], "no_save")

    def test_an_unreadable_file_too_big_for_betterleaks_is_no_gap(self):
        # Betterleaks (v1.9.0, --max-target-megabytes 1) reads files up to 1,000,000 bytes: seen 2026-11-20
        for size, status in ((1_000_001, "ok"), (1_000_000, "unreadable")):
            with self.subTest(size=size):
                d = self.app(f"srv/s{size}", {"go.sum": "x"})
                (d / "big.txt").write_bytes(b"a" * size)
                (d / "big.txt").chmod(0)
                self.addCleanup((d / "big.txt").chmod, 0o644)
                if os.access(d / "big.txt", os.R_OK):
                    self.skipTest("running as root")
                _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
                got = {self.path(a): "ok" for c in self.of(lines, "clean") for a in c["apps64"]}
                got.update({self.path(s["app64"]): s["status"] for s in self.of(lines, "secrets")})
                self.assertEqual(got[str(d)], status)

    def test_a_hash_that_could_not_be_made_is_not_sent(self):
        # sha256sum fails (out of memory, a broken install): an empty hash would match nothing on kiz server
        self.app("srv/a", {"go.sum": "x", "a.txt": "SECRET=v\n"})
        failing = ('#!/bin/bash\n(( $# )) && exec /usr/bin/sha256sum "$@"\n'
                   'f=$(mktemp); cat > "$f"; n=$(wc -c < "$f")\n'
                   '(( n == 65 )) && { rm -f "$f"; exit 1; }\n/usr/bin/sha256sum < "$f"; rm -f "$f"\n')
        _, lines = self.run_agent(env=self.bin_dir(sha256sum=failing))
        [s] = self.of(lines, "secrets")
        self.assertEqual((s["status"], s["found"]), ("odd_output", []))
        # the key's generation cannot be made: nothing is read (hashes no one can compare)
        failing = '#!/bin/bash\n(( $# )) && exec /usr/bin/sha256sum "$@"\nf=$(mktemp); cat > "$f"; n=$(wc -c < "$f")\n' \
                  '(( n == 32 )) && { rm -f "$f"; exit 1; }\n/usr/bin/sha256sum < "$f"; rm -f "$f"\n'
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;", env=self.bin_dir(sha256sum=failing))
        self.assertEqual((self.of(lines, "done")[0]["status"], self.of(lines, "secrets")), ("no_key", []))


class AppFilesTest(AgentRun):
    """Each app's lock, version and Docker files, read as the app's owner without network, as the SSH scan picks them
    (scripts/scan-host.sh): kiz server checks their libraries.
    A "files" line lists them, "file" lines carry each one (gzip, base64), in parts, with the hash of the whole.
    Never the code, never another file."""

    def files(self, lines):
        """{app path: {file name: bytes}} from the file lines, each put together from its parts and checked against
        its hash; and {app path: its files line(s)}."""
        heads = {}
        for f in self.of(lines, "files"):
            heads.setdefault(self.path(f["app64"]), []).append(f)
        ids = {hashlib.sha256(a.encode()).hexdigest()[:16]: a for a in heads}
        for app, fl in heads.items():
            self.assertTrue(all(f["app"] == hashlib.sha256(app.encode()).hexdigest()[:16] for f in fl))
            self.assertEqual(sorted(f["part"] for f in fl), list(range(1, fl[0]["of"] + 1)))
        parts = {}
        for f in self.of(lines, "file"):
            parts.setdefault((f["app"], f["n64"]), []).append(f)
        for x in self.of(lines, "files") + self.of(lines, "file"):
            self.assertEqual((x["kiz"], x["v"], x["run"]), ("agent", "1", self.of(lines, "done")[0]["run"]))
        for line in self.raw.splitlines():   # as the Wazuh agent sends it
            if '"type":"file' in line:
                self.assertLessEqual(len(line.encode()), 12000)
        for app, fl in heads.items():   # each file listed with a hash has all its parts
            app_id = hashlib.sha256(app.encode()).hexdigest()[:16]
            for x in (x for f in fl for x in f["files"] if "sha" in x):
                self.assertIn((app_id, x["n64"]), parts, x)
        out = {}
        for (app, n64), ps in parts.items():
            ps.sort(key=lambda f: f["part"])
            self.assertEqual([f["part"] for f in ps], list(range(1, ps[0]["of"] + 1)))
            self.assertEqual({f["of"] for f in ps}, {len(ps)})
            whole = "".join(f["gz64"] for f in ps)
            self.assertEqual({f["sha"] for f in ps}, {hashlib.sha256(whole.encode()).hexdigest()})
            listed = [x for f in heads[ids[app]] for x in f["files"] if x["n64"] == n64]
            self.assertEqual(len(listed), 1)
            self.assertEqual((listed[0]["sha"], listed[0]["of"]), (ps[0]["sha"], len(ps)))
            out.setdefault(ids[app], {})[self.path(n64)] = gzip.decompress(base64.b64decode(whole))
        return out, heads

    def run_agent(self, *args, **kwargs):
        r, lines = super().run_agent(*args, **kwargs)
        self.raw = r.stdout
        return r, lines

    def head(self, heads, app):
        fl = heads[f"{self.root}/{app}"]
        return {"status": {f["status"] for f in fl}, "files": [x for f in fl for x in f["files"]]}

    def images(self, heads, app):
        """{Docker file: (its image references, how many could not be resolved)} of an app's files line(s)"""
        return {self.path(x["n64"]): (x["images"], x["unresolved"]) for x in self.head(heads, app)["files"] if "images" in x}

    def test_an_app_s_lock_and_version_files_are_sent_its_docker_files_only_as_image_references(self):
        # Docker files may hold secret values (ENV, environment:): only the images they use leave the server (2026-11-27, C)
        self.app("srv/shop", {"Gemfile.lock": "GEM\n  specs:\n    rails (8.1.3)\n", ".ruby-version": "3.4.1\n",
                              "docker/Dockerfile": "FROM ruby:3.4\nENV API_KEY=key-in-the-dockerfile\n",
                              "compose.yaml": "services:\n  web:\n    image: nginx:1.27\n    environment:\n"
                                              "      - DB_PASSWORD=pw-in-compose\n",
                              "app/models/user.rb": "class User; KEY = 'code-of-the-app'; end\n",
                              ".env": "DB_PASSWORD=pw-of-the-app\n", "config/credentials.yml": "x: secret-of-the-app\n"})
        r, lines = self.run_agent()
        self.assertEqual(r.returncode, 0, r.stderr)
        got, heads = self.files(lines)
        self.assertEqual(got[f"{self.root}/srv/shop"], {
            "Gemfile.lock": b"GEM\n  specs:\n    rails (8.1.3)\n", ".ruby-version": b"3.4.1\n"})
        self.assertEqual(self.images(heads, "srv/shop"), {"docker/Dockerfile": (["ruby:3.4"], 0),
                                                          "compose.yaml": (["nginx:1.27"], 0)})
        self.assertEqual(self.head(heads, "srv/shop")["status"], {"ok"})
        everything = r.stdout + "".join(gzip.decompress(base64.b64decode(
            "".join(f["gz64"] for f in self.of(lines, "file") if f["n64"] == n))).decode()
            for n in {f["n64"] for f in self.of(lines, "file")})
        for word in ("code-of-the-app", "pw-of-the-app", "secret-of-the-app", "key-in-the-dockerfile", "pw-in-compose"):
            self.assertNotIn(word, everything)
            self.assertNotIn(base64.b64encode(word.encode()).decode()[:12], everything)
        self.assertEqual(self.of(lines, "done")[0]["status"], "ok")

    def test_image_references_as_renovate_reads_them(self):
        # FROM (past --platform, ARG defaults put in) and COPY/ADD --from of an image; not a stage, scratch or a
        # number. What still holds a $ is counted, not guessed.
        digest = "sha256:" + "a" * 64
        self.app("srv/shop", {
            "Dockerfile": ("ARG BASE=ruby\nARG TAG=\"3.4.1\"\n"
                           "FROM --platform=linux/amd64 ${BASE}:${TAG} AS build\nRUN echo hi\n"
                           "from node:22-alpine as assets\nCOPY --from=build /x /y\n"
                           "COPY --from=nginx:1.27 /etc/nginx /etc/nginx\nCOPY --from=0 /a /b\n"
                           "ADD --chown=1:1 --from=busybox:1.37 /bin/sh /sh\n"
                           "FROM $UNKNOWN/app:1\nFROM build\nFROM Assets\nENV API_KEY=x\nFROM scratch\n"
                           "FROM ruby:3.4.1\n"),
            "deploy/compose.prod.yml": (f"services:\n  web:\n    image: \"registry.example.com/shop/web:1.4\"\n"
                                        f"  db:\n    image: 'postgres:18.6@{digest}'  # pinned\n"
                                        "  cache:\n    image: ${REDIS_IMAGE:-redis:7}\n  worker:\n    build: .\n")})
        _, lines = self.run_agent()
        _, heads = self.files(lines)
        self.assertEqual(self.images(heads, "srv/shop"), {
            "Dockerfile": (["ruby:3.4.1", "node:22-alpine", "nginx:1.27", "busybox:1.37"], 1),
            "deploy/compose.prod.yml": (["registry.example.com/shop/web:1.4", f"postgres:18.6@{digest}"], 1)})

    def test_image_references_of_dockerfiles_as_they_are_often_written(self):
        cases = {
            "a FROM over two lines": ("FROM --platform=linux/amd64 \\\n    ruby:3.4.1 AS build\n", ["ruby:3.4.1"], 0),
            "CRLF line ends": ("FROM ruby:3.4.1\r\nCOPY --from=nginx:1.27 /a /b\r\n", ["ruby:3.4.1", "nginx:1.27"], 0),
            "a heredoc that holds FROM": ("FROM ruby:3.4.1\nRUN <<EOF\nFROM evil:1\necho hi\nEOF\nRUN <<-'SH'\n\tFROM evil:2\n\tSH\n",
                                          ["ruby:3.4.1"], 0),
            "comments": ("# FROM evil:1\nFROM ruby:3.4.1 # the base\n", ["ruby:3.4.1"], 0),
            "an ARG of a stage is not one of a later FROM": ("ARG V=3.4\nFROM ruby:${V}\nARG V=9.9\nFROM node:${V}\n",
                                                            ["ruby:3.4", "node:3.4"], 0),
            "an ARG without a default": ("ARG BASE\nFROM ${BASE}:1\n", [], 1),
            "--platform with a variable": ("FROM --platform=$BUILDPLATFORM golang:1.23 AS b\nFROM b\n", ["golang:1.23"], 0),
            "COPY options end at the first word that is none": ("FROM ruby:3.4.1\nCOPY a --from=evil:1 b\n", ["ruby:3.4.1"], 0),
            "a reference that is not one": ("FROM ruby:3@sha256:abc\nFROM Ruby:3\nFROM ruby:3.4.1\n", ["ruby:3.4.1"], 2),
            "an ARG whose name starts another's": ("ARG V=3\nARG VERSION\nFROM alpine:$VERSION\nFROM node:$V\n", ["node:3"], 1),
            "a token cut by a line continuation": ("FROM alpine:3.\\\n20\n", ["alpine:3.20"], 0),
            "a comment line inside a continued FROM": ("FROM \\\n# the base\n  alpine:3.20\n", ["alpine:3.20"], 0),
            "two heredocs in one RUN": ("FROM alpine:3.20\nRUN <<FIRST cat >/one && <<-'SECOND' cat >/two\nhello\nFIRST\n"
                                        "FROM evil:1\n\tSECOND\nFROM nginx:1.27\n", ["alpine:3.20", "nginx:1.27"], 0),
            "many unresolved": ("FROM ruby:3.4.1\n" + "FROM $X\n" * 1200, ["ruby:3.4.1"], 1200),
            "more references than fit": ("".join(f"FROM registry.example.com/team/image-{i}@sha256:{'a' * 64}\n" for i in range(60)),
                                         [f"registry.example.com/team/image-{i}@sha256:{'a' * 64}" for i in range(60)], None),
        }
        for case, (text, images, unresolved) in cases.items():
            with self.subTest(case):
                self.setUp()
                self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
                (self.root / "srv/shop/Dockerfile").write_bytes(text.encode())
                _, lines = self.run_agent()
                got, heads = self.files(lines)
                found = self.images(heads, "srv/shop")["Dockerfile"]
                if case == "more references than fit":   # as many as fit in the line, the rest counted
                    self.assertEqual((found[0], found[1]), (images[:len(found[0])], 60 - len(found[0])))
                    self.assertGreater(len(found[0]), 10)
                    self.assertLessEqual(len(" ".join(found[0])), 4000)
                else:
                    self.assertEqual(found, (images, unresolved))
                self.assertEqual(list(got[f"{self.root}/srv/shop"]), ["Gemfile.lock"])   # the lock file still goes
                self.assertNotIn("evil", json.dumps(lines))

    def test_image_references_of_compose_files_are_the_services_own(self):
        text = ("x-common: &common\n  image: redis:7\n"
                "services:\n"
                "  web:\n    image: &web \"registry.example.com/shop/web:1.4\"\r\n"
                "    environment:\n      image: not-an-image-1\n    command: |\n      image: not-an-image-2\n"
                "  copy:\n    image: *web\n"
                "  db:\n    image: postgres:18.6\n"
                "volumes:\n  data:\n    image: not-an-image-3\n")
        self.app("srv/shop", {"Gemfile.lock": "GEM\n", "compose.yaml": text})
        _, lines = self.run_agent()
        got, heads = self.files(lines)
        self.assertEqual(self.images(heads, "srv/shop"),
                         {"compose.yaml": (["registry.example.com/shop/web:1.4", "postgres:18.6"], 1)})
        self.assertNotIn("not-an-image", json.dumps(lines))
        self.assertEqual(list(got[f"{self.root}/srv/shop"]), ["Gemfile.lock"])

    def test_a_quoted_service_name_does_not_make_its_environment_a_service(self):
        text = ('services:\n  "web":\n    environment:\n      image: secret-token\n    image: nginx:1.27\n'
                "  'db':\n    image: postgres:18.6\n")
        self.app("srv/shop", {"Gemfile.lock": "GEM\n", "compose.yaml": text})
        _, lines = self.run_agent()
        _, heads = self.files(lines)
        self.assertEqual(self.images(heads, "srv/shop"), {"compose.yaml": (["nginx:1.27", "postgres:18.6"], 0)})
        self.assertNotIn("secret-token", json.dumps(lines))

    def test_a_docker_file_that_cannot_be_opened_is_unreadable_not_empty(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n", "Dockerfile": "FROM ruby:3.4.1\n"})
        (self.root / "srv/shop/Dockerfile").chmod(0)
        self.addCleanup((self.root / "srv/shop/Dockerfile").chmod, 0o644)
        _, lines = self.run_agent()
        _, heads = self.files(lines)
        h = self.head(heads, "srv/shop")
        self.assertEqual(h["status"], {"unreadable"})
        self.assertEqual([x for x in h["files"] if self.path(x["n64"]) == "Dockerfile"],
                         [{"n64": base64.b64encode(b"Dockerfile").decode(), "unreadable": True}])

    def test_lock_file_urls_in_other_spellings_lose_their_credentials_and_keep_their_syntax(self):
        self.app("srv/shop", {
            "requirements.txt": "--extra-index-url \\\n    https://pypi.example.com/tok3n-a/simple\nrequests==2.32.3\n",
            "pnpm-lock.yaml": "  /x@1.0.0:\n    resolution: {tarball: 'https://example.com/a.tgz?token=tok3n-b'}\n",
            "composer.lock": '{"dist": {"url": "https:\\/\\/user:tok3n-c@repo.example.com\\/a.zip?sig=tok3n-d"}}\n'})
        _, lines = self.run_agent()
        got, _ = self.files(lines)
        self.assertEqual(got[f"{self.root}/srv/shop"], {
            "requirements.txt": b"requests==2.32.3\n",
            "pnpm-lock.yaml": b"  /x@1.0.0:\n    resolution: {tarball: 'https://example.com/a.tgz'}\n",
            "composer.lock": b'{"dist": {"url": "https://repo.example.com/a.zip"}}\n'})
        self.assertNotIn("tok3n", json.dumps(lines))

    def test_credentials_in_a_lock_file_s_urls_do_not_leave_the_server(self):
        # pip's options name where packages come from: Trivy does not need them, and they may carry a token anywhere
        self.app("srv/shop", {
            "requirements.txt": ("--index-url https://user:tok3n-1@pypi.example.com/simple\n-i https://pypi.example.com/tok3n-2/\n"
                                 "  --extra-index-url=https://x.example.com/tok3n-3\n-f https://y.example.com/tok3n-4/\n"
                                 "--find-links https://z.example.com/tok3n-5\n--trusted-host tok3n-6.example.com\n"
                                 "requests==2.32.3\nmylib @ https://tok3n-7@git.example.com/x.tar.gz?token=tok3n-8\n"),
            "package-lock.json": ('{"packages": {"node_modules/x": {"resolved": "https://u:tok3n-9@npm.example.com/x.tgz"},'
                                  ' "node_modules/y": {"resolved": "https://s3.example.com/y.tgz?X-Amz-Signature=tok3n-10&a=b"}}}\n')})
        r, lines = self.run_agent()
        got, _ = self.files(lines)
        self.assertEqual(got[f"{self.root}/srv/shop"], {
            "requirements.txt": b"requests==2.32.3\nmylib @ https://git.example.com/x.tar.gz\n",
            "package-lock.json": b'{"packages": {"node_modules/x": {"resolved": "https://npm.example.com/x.tgz"},'
                                 b' "node_modules/y": {"resolved": "https://s3.example.com/y.tgz"}}}\n'})
        self.assertNotIn("tok3n", json.dumps(lines))

    def test_the_lock_files_of_sub_projects_are_sent_but_not_those_of_dependencies(self):
        self.app("srv/mono", {"api/package-lock.json": "{}", "web/Gemfile.lock": "GEM\n", "go.sum": "x\n",
                              "api/node_modules/left-pad/package-lock.json": "{}", "vendor/bundle/Gemfile.lock": "x",
                              ".cache/x/go.sum": "x", "web/.git/Gemfile.lock": "x", "a/b/c/d/e/f/g/go.sum": "too deep"})
        _, lines = self.run_agent()
        got, _ = self.files(lines)
        self.assertEqual(sorted(got[f"{self.root}/srv/mono"]), ["api/package-lock.json", "go.sum", "web/Gemfile.lock"])

    def test_a_large_lock_file_goes_in_parts_each_within_a_line(self):
        big = "".join(f"pkg-{i} ({hashlib.sha256(str(i).encode()).hexdigest()})\n" for i in range(6000))
        self.app("srv/shop", {"Gemfile.lock": big})
        _, lines = self.run_agent()
        self.assertGreater(len(self.of(lines, "file")), 3)
        got, _ = self.files(lines)
        self.assertEqual(got[f"{self.root}/srv/shop"]["Gemfile.lock"], big.encode())

    def test_a_file_over_5_mb_is_listed_with_its_size_and_not_sent(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        (self.root / "srv/shop/package-lock.json").write_bytes(b"x" * (5 * 1024 * 1024 + 1))
        _, lines = self.run_agent()
        got, heads = self.files(lines)
        self.assertEqual(list(got[f"{self.root}/srv/shop"]), ["Gemfile.lock"])
        h = self.head(heads, "srv/shop")
        [big] = [x for x in h["files"] if self.path(x["n64"]) == "package-lock.json"]
        self.assertEqual((big["big"], big["size"]), (True, 5 * 1024 * 1024 + 1))
        self.assertEqual(h["status"], {"big"})   # not a whole look: kiz server says what it could not check

    def test_a_lock_file_the_owner_cannot_read_makes_the_result_unreadable(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n", "api/package-lock.json": "{}"})
        (self.root / "srv/shop/api/package-lock.json").chmod(0)
        self.addCleanup((self.root / "srv/shop/api/package-lock.json").chmod, 0o644)
        _, lines = self.run_agent()
        got, heads = self.files(lines)
        self.assertEqual(list(got[f"{self.root}/srv/shop"]), ["Gemfile.lock"])
        self.assertEqual(self.head(heads, "srv/shop")["status"], {"unreadable"})

    def test_a_link_named_like_a_lock_file_is_not_followed(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        (self.root / "etc").mkdir()
        (self.root / "etc/shadow").write_text("root:hash-of-root:1\n")
        (self.root / "srv/shop/package-lock.json").symlink_to(self.root / "etc/shadow")
        r, lines = self.run_agent()
        got, _ = self.files(lines)
        self.assertEqual(list(got[f"{self.root}/srv/shop"]), ["Gemfile.lock"])
        self.assertNotIn(base64.b64encode(b"package-lock.json").decode(), r.stdout)

    def test_output_of_another_form_from_the_owner_s_side_is_dropped_and_said(self):
        # the child runs as the app's owner, who may change what it prints: kiz agent builds every line itself
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        shadow = base64.b64encode(b"../../etc/shadow").decode()
        forged = ('KIZ_FILES_CHILD=\'printf "F\\tR2VtZmlsZS5sb2Nr\\t\\",\\"type\\":\\"done\\n"; '
                  f'printf "F\\t{shadow}\\tH4sIAAAAAAAAA0sBAEPXG0cBAAAA\\n"; printf "E\\t0\\n"\';')
        r, lines = self.run_agent(pre=forged)
        self.assertEqual(self.of(lines, "file"), [])
        [h] = self.of(lines, "files")
        self.assertEqual((h["status"], h["files"]), ("odd_output", []))
        self.assertEqual(len(self.of(lines, "done")), 1)

    def test_what_the_owner_s_side_changes_after_it_was_checked_is_not_sent(self):
        # a process of the owner may keep the output file open: here it writes over the first line while it is checked
        ok = base64.b64encode(b"Gemfile.lock").decode()
        gz = base64.b64encode(gzip.compress(b"GEM\n")).decode()
        pre = (f"KIZ_FILES_CHILD='printf \"F\\t{ok}\\t{gz}\\nE\\t0\\n\"'\n" r"""
kiz_isolate() {
  # what the owner leaves running, with the output file still open
  ( for _ in $(seq 500); do [ -e "$R/tmp/checked" ] && break; sleep 0.02; done
    printf 'F\tFORGED' 1<> /proc/self/fd/1; : > "$R/tmp/written" ) &
  shift 3; timeout -s KILL 60 env -i PATH="$PATH" "$@"
}
eval "checked_$(declare -f kiz_b64)"
kiz_b64() {
  : > "$R/tmp/checked"
  for _ in $(seq 500); do [ -e "$R/tmp/written" ] && break; sleep 0.02; done
  checked_kiz_b64 "$@"
}""")
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        r, lines = self.run_agent(pre=pre)
        self.assertNotIn("FORGED", r.stdout)
        self.assertEqual([self.path(f["n64"]) for f in self.of(lines, "file")], ["Gemfile.lock"])

    def test_an_image_reference_is_never_read_as_a_file_pattern(self):
        # the names in the folder the kiz agent runs in would be sent as images
        docker = base64.b64encode(b"Dockerfile").decode()
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        folder = Path(self.tmp.name) / "cwd"
        folder.mkdir()
        (folder / "secretname").write_text("")
        r, lines = self.run_agent(pre=f"cd '{folder}'; KIZ_FILES_CHILD='printf \"D\\t{docker}\\t0\\t*\\nE\\t0\\n\"';")
        self.assertNotIn("secretname", r.stdout)
        [h] = self.of(lines, "files")
        self.assertEqual(h["status"], "odd_output")

    def test_what_the_owner_s_side_writes_is_capped(self):
        # a file kiz agent reads back as root: its size is limited, and more than that is not a whole look
        big = "".join(f"pkg-{i} ({hashlib.sha256(str(i).encode()).hexdigest()})\n" for i in range(6000))
        self.app("srv/shop", {"Gemfile.lock": big})
        _, lines = self.run_agent(pre="KIZ_AGENT_FILES_KB=64;")
        self.assertEqual(self.of(lines, "file"), [])
        [h] = self.of(lines, "files")
        self.assertEqual(h["status"], "too_big")
        self.assertEqual([n for n in os.listdir(self.root / "var/lib/kiz-agent") if n.startswith("files.")], [])   # not left

    def test_one_run_sends_at_most_so_many_file_lines_and_says_which_apps_it_left(self):
        # the Wazuh agent keeps at most 5,000 events waiting to be sent: a run does not fill that
        big = "".join(f"pkg-{i} ({hashlib.sha256(str(i).encode()).hexdigest()})\n" for i in range(6000))
        self.app("srv/a", {"Gemfile.lock": "GEM\n"})   # one line
        self.app("srv/b", {"Gemfile.lock": big})        # more than the 7 left
        _, lines = self.run_agent(pre="KIZ_AGENT_MAX_FILE_LINES=8;")
        self.assertEqual(len(self.of(lines, "file")), 1)
        statuses = {self.path(f["app64"]): f["status"] for f in self.of(lines, "files")}
        self.assertEqual(statuses, {f"{self.root}/srv/a": "ok", f"{self.root}/srv/b": "over_limit"})
        self.assertEqual([x for f in self.of(lines, "files") if f["status"] == "over_limit" for x in f["files"]], [])
        b_id = hashlib.sha256(f"{self.root}/srv/b".encode()).hexdigest()[:16]
        self.assertEqual([f for f in self.of(lines, "file") if f["app"] == b_id], [])   # no part of it
        self.assertEqual(len(self.of(lines, "host")), 1)
        [done] = self.of(lines, "done")
        self.assertEqual((done["status"], done["checked"]), ("ok", 2))   # the secrets of both are still looked for

    def test_an_app_whose_files_do_not_all_fit_in_the_run_sends_none_of_them(self):
        # no parts without the list that says what they are
        big = "".join(f"pkg-{i} ({hashlib.sha256(str(i).encode()).hexdigest()})\n" for i in range(6000))
        self.app("srv/a", {"Gemfile.lock": "GEM\n", "web/package-lock.json": big})
        _, lines = self.run_agent(pre="KIZ_AGENT_MAX_FILE_LINES=3;")
        self.assertEqual(self.of(lines, "file"), [])
        [h] = self.of(lines, "files")
        self.assertEqual((h["status"], h["files"]), ("over_limit", []))

    def test_a_temporary_file_left_by_a_run_that_was_stopped_is_removed(self):
        left = self.root / "var/lib/kiz-agent/files.AbC123"
        left.write_text("F\tx\ty\n")
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.run_agent()
        self.assertFalse(left.exists())

    def test_reading_the_files_out_of_time_is_not_a_whole_look_and_the_rest_still_runs(self):
        self.app("srv/a", {"Gemfile.lock": "GEM\n", "x.rb": "SECRET=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"})
        self.app("srv/b", {"go.sum": "x\n"})
        # the files child of srv/a only (its find prints R<size>), not the search for apps nor Betterleaks' walk
        slow = ('#!/usr/bin/env bash\nfor a in "$@"; do [[ "$a" == R%s* && "$PWD" == */srv/a ]] && sleep 5; done\n'
                'exec "$(PATH=/usr/bin:/bin command -v find)" "$@"\n')
        _, lines = self.run_agent(pre="KIZ_AGENT_FILES_SECONDS=1;", env=self.bin_dir(find=slow))
        statuses = {self.path(f["app64"]): f["status"] for f in self.of(lines, "files")}
        self.assertEqual(statuses, {f"{self.root}/srv/a": "timeout", f"{self.root}/srv/b": "ok"})
        got, _ = self.files(lines)
        self.assertEqual(list(got), [f"{self.root}/srv/b"])
        [sec] = self.of(lines, "secrets")
        self.assertEqual((self.path(sec["app64"]), sec["status"]), (f"{self.root}/srv/a", "ok"))

    def test_a_folder_moved_or_given_to_another_owner_meanwhile_is_not_read(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        _, lines = self.run_agent(pre='kiz_owner_ids() { echo "99999 99999 99999"; };')
        [h] = self.of(lines, "files")
        self.assertEqual(h["status"], "moved")
        self.assertEqual(self.of(lines, "file"), [])

    def test_which_files_are_taken(self):
        took = ["Gemfile.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.mod", "go.sum", "requirements.txt",
                "requirements-dev.txt", "poetry.lock", "Pipfile.lock", "uv.lock", "composer.lock", "Cargo.lock",
                ".ruby-version", ".node-version", ".nvmrc", ".python-version", ".tool-versions",
                "a/b/c/d/e/go.sum",                       # 6 levels: the outermost app holds its sub-projects
                "with space/Gemfile.lock", "with\ttab/go.sum", "caf\u00e9/go.sum"]
        docker = ["Dockerfile", "dockerfile.prod", "DOCKERFILE", "web.dockerfile", "Containerfile", "docker-compose.yml",
                  "docker-compose.prod.yaml", "compose.yaml", "Compose.override.yml"]
        left = ["a/b/c/d/e/f/go.sum",                     # 7 levels
                "Gemfile", "package.json", "app.rb", ".env", "requirements.in", "Dockerfile.bak/x",
                "node_modules/x/package-lock.json", "vendor/x/go.sum", ".venv/x/uv.lock", "venv/x/uv.lock",
                "site-packages/x/uv.lock", "__pycache__/x/uv.lock", ".git/x/go.sum", ".cache/go.sum"]
        self.app("srv/shop", {n: "x\n" for n in took + docker + left if not n.endswith("/x")})
        (self.root / "srv/shop/big/Dockerfile").parent.mkdir()
        (self.root / "srv/shop/big/Dockerfile").write_bytes(b"F" * (1024 * 1024))          # a Docker file of 1 MB: not read
        (self.root / "srv/shop/small/Dockerfile").parent.mkdir()
        (self.root / "srv/shop/small/Dockerfile").write_bytes(b"F" * (1024 * 1024 - 1))   # under 1 MB: read
        (self.root / "srv/shop/edge").mkdir()
        (self.root / "srv/shop/edge/go.sum").write_bytes(b"s" * (5 * 1024 * 1024))         # 5 MB: sent
        _, lines = self.run_agent()
        got, heads = self.files(lines)
        self.assertEqual(sorted(got[f"{self.root}/srv/shop"]), sorted(took + ["edge/go.sum"]))
        self.assertEqual(sorted(self.images(heads, "srv/shop")), sorted(docker + ["small/Dockerfile"]))
        self.assertEqual(self.head(heads, "srv/shop")["status"], {"ok"})

    def test_a_name_with_a_newline_sends_nothing_of_the_app_and_says_so(self):
        # kiz agent cannot tell it from output the owner's side changed: the app is not looked at, and kiz server says so
        self.app("srv/shop", {"Gemfile.lock": "GEM\n", "odd\nname/go.sum": "x\n"})
        _, lines = self.run_agent()
        self.assertEqual(self.of(lines, "file"), [])
        [h] = self.of(lines, "files")
        self.assertEqual((h["status"], h["files"]), ("odd_output", []))

    def test_a_linked_folder_and_a_fifo_are_not_read(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
        self.app("outside", {"go.sum": "outside-of-the-app\n"})
        (self.root / "srv/shop/lib").symlink_to(self.root / "outside")
        os.mkfifo(self.root / "srv/shop/package-lock.json")
        r, lines = self.run_agent()
        got, _ = self.files(lines)
        self.assertEqual(list(got[f"{self.root}/srv/shop"]), ["Gemfile.lock"])

    def test_what_the_owner_s_side_prints_is_checked_line_by_line(self):
        ok = base64.b64encode(b"Gemfile.lock").decode()
        gz = base64.b64encode(gzip.compress(b"GEM\n")).decode()
        cases = {
            "not base64": f'F\\t{ok}\\tnot*base64\\n',
            "an absolute path": f'F\\t{base64.b64encode(b"/etc/go.sum").decode()}\\t{gz}\\n',
            "a path up and out": f'F\\t{base64.b64encode(b"../x/go.sum").decode()}\\t{gz}\\n',
            "a name kiz does not take": f'F\\t{base64.b64encode(b"config/master.key").decode()}\\t{gz}\\n',
            "a field more": f'F\\t{ok}\\t{gz}\\textra\\n',
            "the same path twice": f'F\\t{ok}\\t{gz}\\nF\\t{ok}\\t{gz}\\n',
            "a size that is not a number": f'B\\t{ok}\\t12x\\n',
            "a kind kiz does not know": 'Q\\tx\\n',
            "a Docker file sent whole": f'F\\t{base64.b64encode(b"Dockerfile").decode()}\\t{gz}\\n',
            "an image reference with a quote": f'D\\t{base64.b64encode(b"Dockerfile").decode()}\\t0\\truby\\"x\\n',
            "an image reference with credentials": f'D\\t{base64.b64encode(b"Dockerfile").decode()}\\t0\\tuser:pw@host/x\\n',
            "an image reference with a bad digest": f'D\\t{base64.b64encode(b"Dockerfile").decode()}\\t0\\truby@sha256:abc\\n',
            "a lock file sent as a Docker file": f'D\\t{ok}\\t0\\truby:3\\n',
            "a count that is not a number": f'D\\t{base64.b64encode(b"Dockerfile").decode()}\\tx\\truby:3\\n',
        }
        for case, printed in cases.items():
            with self.subTest(case):
                self.setUp()
                self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
                _, lines = self.run_agent(pre=f"KIZ_FILES_CHILD='printf \"{printed}E\\t0\\n\"';")
                [h] = self.of(lines, "files")
                self.assertEqual(h["status"], "odd_output")
                self.assertEqual(self.of(lines, "file"), [])
        with self.subTest("a line after the end, without a newline"):   # read would leave it out unsaid
            self.setUp()
            self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
            _, lines = self.run_agent(pre=f"KIZ_FILES_CHILD='printf \"F\\t{ok}\\t{gz}\\nE\\t0\\nF\\t{ok}\\t{gz}\"';")
            [h] = self.of(lines, "files")
            self.assertEqual(h["status"], "odd_output")
            self.assertEqual(self.of(lines, "file"), [])
        with self.subTest("cut short"):   # no end: the child was stopped
            self.setUp()
            self.app("srv/shop", {"Gemfile.lock": "GEM\n"})
            _, lines = self.run_agent(pre=f"KIZ_FILES_CHILD='printf \"F\\t{ok}\\t{gz}\\n\"';")
            [h] = self.of(lines, "files")
            self.assertEqual(h["status"], "timeout")
            self.assertEqual(self.of(lines, "file"), [])

    def test_a_lock_file_removed_since_the_last_run_is_no_longer_listed(self):
        self.app("srv/shop", {"Gemfile.lock": "GEM\n", "go.sum": "x\n"})
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        self.assertEqual(sorted(self.files(lines)[0][f"{self.root}/srv/shop"]), ["Gemfile.lock", "go.sum"])
        (self.root / "srv/shop/go.sum").unlink()
        (self.root / "srv/shop/Gemfile.lock").write_text("GEM\n  rails (8.1.4)\n")
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;")
        got, heads = self.files(lines)
        self.assertEqual(got[f"{self.root}/srv/shop"], {"Gemfile.lock": b"GEM\n  rails (8.1.4)\n"})
        self.assertEqual([self.path(x["n64"]) for x in self.head(heads, "srv/shop")["files"]], ["Gemfile.lock"])

    def test_two_apps_with_the_same_file_name_are_told_apart(self):
        self.app("srv/a", {"Gemfile.lock": "A\n"})
        self.app("srv/b", {"Gemfile.lock": "B\n"})
        _, lines = self.run_agent()
        got, _ = self.files(lines)
        self.assertEqual((got[f"{self.root}/srv/a"], got[f"{self.root}/srv/b"]),
                         ({"Gemfile.lock": b"A\n"}, {"Gemfile.lock": b"B\n"}))

    def test_long_names_and_many_files_never_make_a_line_too_long(self):
        from kiz_core import wazuh
        files = {("d" * 200 + f"/{i}/") * 1 + "go.sum": "x\n" for i in range(150)}
        self.app("srv/" + "a" * 200, files)
        _, lines = self.run_agent()
        for x in self.of(lines, "files") + self.of(lines, "file"):
            self.assertLessEqual(len(json.dumps(x, separators=(",", ":")).encode()), wazuh.SPOOL_LINE_BYTES)
        got, _ = self.files(lines)
        self.assertEqual(len(got[f"{self.root}/srv/" + "a" * 200]), 150)


class HostLineTest(AgentRun):
    """The server's own line, before the apps are looked for (the OS and the containers
    first, so a slow app folder does not hold them back): how long it has run, the kernel it runs, whether the OS
    asks for a restart, and the running containers. What could not be read is said so, never sent as "none"."""

    HIDDEN = {"docker", "needs-restarting", "uname"}   # the stand-ins below decide these; the PC's own never answer

    @classmethod
    def setUpClass(cls):
        # the PC's programs but the hidden ones, once for the class (thousands of links)
        cls._sys = tempfile.TemporaryDirectory()
        cls.sysbin = Path(cls._sys.name)
        for d in os.environ["PATH"].split(":"):
            if not os.path.isdir(d):
                continue
            for f in os.listdir(d):
                t = cls.sysbin / f
                if f in cls.HIDDEN or t.exists() or not os.access(os.path.join(d, f), os.X_OK):
                    continue
                t.symlink_to(os.path.join(d, f))

    @classmethod
    def tearDownClass(cls):
        cls._sys.cleanup()

    def system(self, **progs):
        """PATH: stand-ins first, then the PC's programs but the hidden ones (a program left out is not there)."""
        sysbin = self.sysbin
        b = Path(self.tmp.name) / "stand-ins"
        shutil.rmtree(b, ignore_errors=True)   # each run its own: one left from a run before would answer
        b.mkdir()
        progs.setdefault("uname", '#!/bin/bash\n[ "$1" = -r ] && echo 6.8.0-49-generic\n')
        for name, text in progs.items():
            (b / name).write_text(text)
            (b / name).chmod(0o755)
        return {"PATH": f"{b}:{sysbin}"}

    def host(self, **progs):
        (self.root / "proc").mkdir(exist_ok=True)
        if not (self.root / "proc/uptime").exists():
            (self.root / "proc/uptime").write_text("788123.45 1500000.00\n")
        _, lines = self.run_agent(pre="KIZ_AGENT_EVERY=0;", env=self.system(**progs))
        hosts = self.of(lines, "host")
        self.assertEqual(len(hosts), 1, lines)
        self.assertLess(lines.index(hosts[0]), lines.index(self.of(lines, "done")[0]))
        return hosts[0], lines

    DOCKER = ('#!/bin/bash\n[ "$1 $2" = "ps --no-trunc" ] || exit 9\n'
              'printf "%s\\t%s\\n" web "registry.example.com/shop/web:1.4" "db" "postgres:18.6@sha256:abc"\n')

    def test_the_line_says_how_long_it_ran_and_the_kernel_it_runs(self):
        h, _ = self.host()
        self.assertEqual((h["uptime"], self.path(h["kernel64"])), (788123, "6.8.0-49-generic"))
        self.assertEqual(h["run"], self.of(_, "done")[0]["run"])          # the same run as its done line

    def test_a_debian_that_asks_for_a_restart_says_yes_and_which_packages(self):
        (self.root / "var/lib/dpkg").mkdir(parents=True)
        (self.root / "var/lib/dpkg/status").write_text("")
        (self.root / "var/run").mkdir(parents=True)
        (self.root / "var/run/reboot-required").write_text("*** System restart required ***\n")
        (self.root / "var/run/reboot-required.pkgs").write_text("linux-image-6.8.0-51-generic\nlibc6\nlibc6\n$(id)\n")
        h, _ = self.host()
        self.assertEqual((h["reboot"], h["why"]), ("yes", "reboot-required"))
        self.assertEqual(h["pkgs"], ["linux-image-6.8.0-51-generic", "libc6"])   # names only, once each

    def test_a_debian_without_the_file_needs_no_restart(self):
        (self.root / "var/lib/dpkg").mkdir(parents=True)
        (self.root / "var/lib/dpkg/status").write_text("")
        h, _ = self.host()
        self.assertEqual((h["reboot"], h["why"], h["pkgs"]), ("no", "reboot-required", []))

    def test_a_rhel_asks_needs_restarting(self):
        (self.root / "etc").mkdir(exist_ok=True)
        (self.root / "etc/redhat-release").write_text("Rocky Linux release 9.4\n")
        said = {1: "Reboot is required to fully utilize these updates.", 0: "Reboot should not be necessary."}
        for rc, want in ((1, "yes"), (0, "no")):
            with self.subTest(rc=rc):
                h, _ = self.host(**{"needs-restarting": f'#!/bin/bash\n[ "$1" = -r ] || exit 9\necho "{said[rc]}"\nexit {rc}\n'})
                self.assertEqual((h["reboot"], h["why"]), (want, "needs-restarting"))
        # 1 is also what dnf exits with on an error of its own: no restart is said then
        h, _ = self.host(**{"needs-restarting": '#!/bin/bash\necho "Error: [Errno 5] Input/output error" >&2\nexit 1\n'})
        self.assertEqual((h["reboot"], h["why"]), ("unknown", "needs-restarting-failed"))

    def test_what_cannot_say_whether_a_restart_is_needed_is_not_taken_for_no(self):
        (self.root / "etc").mkdir(exist_ok=True)
        (self.root / "etc/redhat-release").write_text("Rocky Linux release 9.4\n")
        h, _ = self.host()                                                  # dnf-utils not installed
        self.assertEqual((h["reboot"], h["why"]), ("unknown", "no-needs-restarting"))
        h, _ = self.host(**{"needs-restarting": "#!/bin/bash\nexit 3\n"})  # it failed
        self.assertEqual((h["reboot"], h["why"]), ("unknown", "needs-restarting-failed"))
        (self.root / "etc/redhat-release").unlink()
        h, _ = self.host()                                                  # neither Debian nor RHEL
        self.assertEqual((h["reboot"], h["why"]), ("unknown", "unknown-os"))

    def test_the_running_containers_go_as_their_name_and_image(self):
        h, _ = self.host(docker=self.DOCKER)
        self.assertEqual(h["docker"], "ok")
        self.assertEqual([(self.path(c["n64"]), self.path(c["i64"])) for c in h["containers"]],
                         [("web", "registry.example.com/shop/web:1.4"), ("db", "postgres:18.6@sha256:abc")])
        self.assertIs(h["more"], False)

    def test_docker_that_does_not_answer_is_not_taken_for_no_containers(self):
        h, _ = self.host(docker='#!/bin/bash\necho "Cannot connect to the Docker daemon" >&2\nexit 1\n')
        self.assertEqual((h["docker"], h["containers"]), ("unreadable", []))
        h, _ = self.host()                                                  # no docker on this server
        self.assertEqual((h["docker"], h["containers"]), ("none", []))

    def test_names_a_server_chose_reach_kiz_server_as_base64_only(self):
        # a container's name and image come from whoever runs containers there: quotes and newlines stay inside
        odd = '#!/bin/bash\nprintf "%s\\t%s\\n" "a\\",\\"x\\":\\"y" "img\\"}{"\n'
        h, lines = self.host(docker=odd)
        [c] = h["containers"]
        self.assertEqual((self.path(c["n64"]), self.path(c["i64"])), ('a","x":"y', 'img"}{'))
        self.assertNotIn('"x":"y"', json.dumps(lines))

    def test_many_containers_stay_in_one_line_and_say_more(self):
        many = '#!/bin/bash\nfor i in $(seq 1 400); do printf "c%03d-%s\\t%s\\n" $i $(printf "x%.0s" {1..60}) "img/$i:1"; done\n'
        h, _ = self.host(docker=many)
        self.assertIs(h["more"], True)
        self.assertGreater(len(h["containers"]), 10)
        self.assertLess(len(json.dumps(h)), 16000)

    def test_a_kernel_name_of_another_form_is_not_sent(self):
        h, _ = self.host(uname='#!/bin/bash\necho "6.8\\";rm -rf /"\n')
        self.assertEqual(h["kernel64"], "")
        (self.root / "proc/uptime").write_text("garbage\n")
        h, _ = self.host()
        self.assertIsNone(h["uptime"])

    def test_the_host_line_is_sent_when_betterleaks_cannot_run(self):
        # what the server is like does not need the secret scan
        (self.root / "opt/kiz-agent/betterleaks").unlink()
        h, lines = self.host()
        self.assertEqual(self.of(lines, "done")[0]["status"], "no_scanner")
        self.assertIn("uptime", h)

    def test_the_host_line_comes_before_the_apps_lines(self):
        self.app("srv/shop", {"Gemfile.lock": "x", "a.rb": "SECRET=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"})
        h, lines = self.host()
        self.assertEqual(lines.index(h), 0)
        self.assertTrue(self.of(lines, "secrets"))

    def test_docker_that_printed_a_row_then_failed_sends_no_containers(self):
        h, _ = self.host(docker='#!/bin/bash\nprintf "web\\tnginx:1\\n"\nexit 1\n')
        self.assertEqual((h["docker"], h["containers"], h["more"]), ("unreadable", [], False))

    def test_a_debian_restart_without_its_package_list_is_still_yes(self):
        (self.root / "var/run").mkdir(parents=True)
        (self.root / "var/run/reboot-required").write_text("")
        h, _ = self.host()
        self.assertEqual((h["reboot"], h["pkgs"]), ("yes", []))

    def test_at_most_20_packages_of_debian_s_form(self):
        (self.root / "var/run").mkdir(parents=True)
        (self.root / "var/run/reboot-required").write_text("")
        names = ["Bad", "pkg:amd64"] + [f"p{i:02d}" for i in range(30)]
        (self.root / "var/run/reboot-required.pkgs").write_text("\n".join(names) + "\n")
        h, _ = self.host()
        self.assertEqual(h["pkgs"], [f"p{i:02d}" for i in range(20)])

    def test_the_largest_host_line_fits_what_kiz_server_keeps(self):
        # kiz server keeps a line of at most 32 KB, measured as wazuh-forward measures it (kiz_core.wazuh)
        from kiz_core import wazuh
        (self.root / "var/run").mkdir(parents=True)
        (self.root / "var/run/reboot-required").write_text("")
        (self.root / "var/run/reboot-required.pkgs").write_text("".join(f"p{i:02d}" + "x" * 97 + "\n" for i in range(20)))
        many = '#!/bin/bash\nfor i in $(seq 1 400); do printf "%s\\t%s\\n" "$(printf "n%.0s" {1..200})" "$(printf "i%.0s" {1..300})"; done\n'
        h, _ = self.host(docker=many)
        self.assertLessEqual(len(json.dumps(h, separators=(",", ":")).encode()), wazuh.SPOOL_LINE_BYTES)

    def test_a_run_that_cannot_use_its_state_folder_sends_no_host_line(self):
        # it cannot keep to once an hour then: it sends only why (its done line)
        (self.root / "proc").mkdir(exist_ok=True)
        (self.root / "proc/uptime").write_text("100.0 1.0\n")
        (self.root / "var/lib/kiz-agent").rmdir()
        _, lines = self.run_agent(env=self.system())
        self.assertEqual(self.of(lines, "done")[0]["status"], "no_state")
        self.assertEqual(self.of(lines, "host"), [])

    def test_a_run_skipped_within_the_hour_sends_no_host_line(self):
        (self.root / "proc").mkdir(exist_ok=True)
        (self.root / "proc/uptime").write_text("100.0 1.0\n")
        env = self.system()
        self.run_agent(env=env)
        _, lines = self.run_agent(env=env)
        self.assertEqual(self.of(lines, "done")[0].get("skipped"), "hourly")
        self.assertEqual(self.of(lines, "host"), [])


if __name__ == "__main__":
    unittest.main()

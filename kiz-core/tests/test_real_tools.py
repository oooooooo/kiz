"""The real tools, where the other tests use stand-ins: Betterleaks as the target's line installs it (the release asset
pinned in versions.env, checked against its sha256) run by the installed kiz agent, and Trivy (TRIVY_IMAGE) judging
the OS package list the kiz agent sends. They need the network (github.com, Trivy's database) and Docker: without
them they fail (tests.tools), never skip."""

import base64
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from kiz_core.findings import build
from kiz_core import findings as store

from tests.test_agent_os import OsChain
from tests.test_kiz_agent import AGENT
from tests import test_kiz_cli   # the module, not its test classes: they would run twice
from tests.tools import needs

REPO = Path(__file__).resolve().parents[2]
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "kiz-dev"


def pinned(key):
    for line in (REPO / "versions.env").read_text().splitlines():
        if line.startswith(key + "="):
            return line.split("=", 1)[1]
    raise KeyError(key)


def unavailable(test, why):
    test.fail(f"{why}: this test checked nothing (it needs github.com, Trivy's database and Docker)")


class RealBetterleaksTest(unittest.TestCase):
    """The installed kiz agent with the real Betterleaks: a secret value is found, and only where it is and its keyed
    hash leave the server."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        for d in ("srv", "var/www", "home", "tmp"):
            (self.root / d).mkdir(parents=True)
        self.root.chmod(0o755)

    def install(self):
        """the part of the target's line that puts the kiz agent and Betterleaks there (scripts/wazuh-agent-setup.sh)"""
        gz = lambda p: base64.b64encode(subprocess.run(["gzip", "-9nc", str(p)], capture_output=True, check=True).stdout).decode()
        env = {"PATH": os.environ["PATH"], "TMPDIR": str(self.root / "tmp"), "KIZ_OWNER_UID": str(os.getuid()),
               "BETTERLEAKS_VERSION": pinned("BETTERLEAKS_VERSION"),
               "BETTERLEAKS_SHA256_LINUX_X64": pinned("BETTERLEAKS_SHA256_LINUX_X64"),
               "BETTERLEAKS_SHA256_LINUX_ARM64": pinned("BETTERLEAKS_SHA256_LINUX_ARM64"),
               "KIZ_AGENT_GZ": gz(AGENT), "KIZ_BL_CONFIG_GZ": gz(REPO / "config" / "betterleaks.toml")}
        r = subprocess.run(["bash", "-c", 'set -e; source "$1"; kiz_agent_install "$2"', "-",
                            str(REPO / "scripts" / "wazuh-agent-setup.sh"), str(self.root)],
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300, env=env)
        return r

    def run_installed(self):
        """one run of the installed copy (its KIZ_SUMS filled in by the line); the steps only root can take (a
        network namespace, the app owner's uid) are replaced, as tests.test_kiz_agent.AgentRun does"""
        script = ('source "$1"; R="$2"\n'
                  'kiz_isolate() { local secs="$1"; shift 3; timeout -s KILL "$secs" env -i PATH="$PATH" "$@"; }\n'
                  'KIZ_AGENT_EVERY=0\nkiz_agent_main')
        [agent] = (self.root / "opt/kiz-agent/sets").glob("*/kiz-agent")   # the set kiz_agent_install made
        r = subprocess.run(["bash", "-c", script, "-", str(agent), str(self.root)],
                           capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300,
                           env={"PATH": os.environ["PATH"], "TMPDIR": str(self.root / "tmp")})
        self.assertEqual(r.stderr, "")
        return [json.loads(l) for l in r.stdout.splitlines()]

    def test_the_real_betterleaks_finds_a_secret_and_only_its_place_and_keyed_hash_are_sent(self):
        r = self.install()
        if "could not install Betterleaks" in r.stderr or r.returncode:
            unavailable(self, f"Betterleaks could not be installed from github.com: {r.stderr.strip()[:300]}")
        self.assertEqual(len(list((self.root / "opt/kiz-agent/sets").glob("*/betterleaks"))), 1)
        # a GitHub token of the form Betterleaks' rules find (made here: none is in the repository)
        value = "ghp" + "_" + "".join("aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3hJ5"[i] for i in range(36))
        app = self.root / "srv/shop"
        app.mkdir()
        (app / "Gemfile.lock").write_text("GEM\n  specs:\n")
        (app / "config.rb").write_text(f'TOKEN = "{value}"\n')
        lines = self.run_installed()
        done = next(l for l in lines if l.get("type") == "done")
        self.assertEqual(done["status"], "ok", done)                      # the hashes of what it runs matched
        secrets = [l for l in lines if l.get("type") == "secrets"]
        found = [f for l in secrets for f in l.get("found", [])]
        self.assertEqual(len(found), 1, secrets)
        self.assertEqual(base64.b64decode(found[0]["f64"]).decode(), "config.rb")
        self.assertRegex(found[0]["h"], r"^[0-9a-f]{32}$")
        everything = json.dumps(lines)
        self.assertNotIn(value, everything)
        self.assertNotIn(base64.b64encode(value.encode()).decode(), everything)


class RealTrivyOsTest(OsChain):
    """web01's OS package list (Ubuntu 22.04, tests.test_agent_os's), sent by the kiz agent and judged by the pinned
    Trivy, gives the cards a rootfs scan of the whole package database gives."""

    def setUp(self):
        super().setUp()
        if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
            unavailable(self, "Docker is not running here")
        self.image = pinned("TRIVY_IMAGE")
        cache = CACHE / "trivy"
        cache.mkdir(parents=True, exist_ok=True)
        # Trivy as the scan container runs it, in the pinned image; its database kept between runs
        trivy = Path(self.scan_env["PATH"].split(":")[0]) / "trivy"
        trivy.write_text(f'''#!/usr/bin/env python3
import os, subprocess, sys
args = sys.argv[1:]
with open(os.environ["FAKE_TRIVY_LOG"], "a") as log:
    import json; log.write(json.dumps(args) + "\\n")
if "--cache-dir" in args:
    i = args.index("--cache-dir"); args[i + 1] = "/cache/trivy"
d = os.environ["KIZ_AGENT_SCAN_DIR"]
sys.exit(subprocess.run(["docker", "run", "--rm", "--network", "host", "--user", f"{{os.getuid()}}:{{os.getgid()}}",
                         "-e", "HOME=/tmp", "-v", f"{{d}}:{{d}}", "-v", "{cache}:/cache",
                         "{self.image}", *args]).returncode)
''')
        # the whole database, as dpkg writes it (descriptions, conffiles): what a PC scan reads
        self.status = (self.root / "var/lib/dpkg/status").read_text()

    def whole_database_cards(self):
        """the cards of Trivy's rootfs scan of this machine's whole package database (a PC scan's input)"""
        work = Path(self.tmp.name) / "whole"
        for f in ("etc/os-release", "etc/lsb-release", "etc/debian_version", "var/lib/dpkg/status"):
            src = self.root / f
            if src.is_file():
                (work / f).parent.mkdir(parents=True, exist_ok=True)
                (work / f).write_text(src.read_text())
        out = Path(self.tmp.name) / "whole.json"
        r = subprocess.run(["docker", "run", "--rm", "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}",
                            "-e", "HOME=/tmp", "-v", f"{work}:/w:ro", "-v", f"{Path(self.tmp.name)}:/o",
                            "-v", f"{CACHE / 'trivy'}:/cache", self.image, "rootfs", "--quiet", "--scanners", "vuln",
                            "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--skip-version-check", "--disable-telemetry",
                            "--cache-dir", "/cache/trivy", "--list-all-pkgs", "--format", "json", "-o", "/o/whole.json", "/w"],
                           capture_output=True, text=True, timeout=900)
        if r.returncode:
            unavailable(self, f"the pinned Trivy could not run: {r.stderr.strip()[-300:]}")
        report = json.loads(out.read_text())
        return report, sorted(f["id"] for f in build.vuln_findings(report, "web01", "サーバ", "", None))

    def test_the_pinned_trivy_judges_the_list_the_kiz_agent_sends_as_it_judges_the_whole_database(self):
        report, whole = self.whole_database_cards()
        self.run_and_keep()
        self.sync()
        r = self.scan()
        self.sync()
        self.assertEqual(self.os_asset()["osState"], "scanned", r.stderr[-500:])
        self.assertTrue(whole, "openssl 3.0.2-0ubuntu1.10 of Ubuntu 22.04 has vulnerabilities with a fix")
        self.assertEqual(sorted(f["id"] for f in self.os_cards("vuln")), whole)
        packages = build.os_packages(report)[0]
        self.assertEqual(self.os_asset()["packages"], packages)
        self.assertTrue({"openssl", "libssl3"} <= {p[0] for p in packages}, packages)


class RealTrivyTellsThePcScansOsTest(unittest.TestCase):
    """What the PC's ./kiz scan <ssh-host> sends of a target's /etc: the pinned Trivy tells each OS by it (os-release
    alone told no Debian and no Amazon Linux, so their servers showed no OS vulnerability)."""

    def setUp(self):
        test_kiz_cli.ScanHostSendsTheFilesTrivyTellsTheOsByTest.setUp(self)
        if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
            unavailable(self, "Docker is not running here")
        self.image = pinned("TRIVY_IMAGE")

    bundle = test_kiz_cli.ScanHostSendsTheFilesTrivyTellsTheOsByTest.bundle
    scan_os = test_kiz_cli.ScanHostSendsTheFilesTrivyTellsTheOsByTest.scan_os
    BETTERLEAKS = test_kiz_cli.ScanHostSendsTheFilesTrivyTellsTheOsByTest.BETTERLEAKS
    CONNECTED = test_kiz_cli.ScanHostSendsTheFilesTrivyTellsTheOsByTest.CONNECTED

    def os_trivy_tells(self):
        rootfs = self.bundle() / "rootfs"
        # the OS is told before any package is read: no database needed (--scanners secret reads no vulnerability)
        r = subprocess.run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                            "-v", f"{rootfs}:/r:ro", self.image, "rootfs", "--quiet", "--scanners", "secret",
                            "--skip-version-check", "--disable-telemetry", "--format", "json", "/r"],
                           capture_output=True, text=True, timeout=300)
        if r.returncode:
            unavailable(self, f"the pinned Trivy could not run: {r.stderr.strip()[-300:]}")
        return (json.loads(r.stdout).get("Metadata") or {}).get("OS")

    def test_the_pinned_trivy_tells_each_os_by_what_the_pc_scan_sends(self):
        for os_name, family in {"debian": "debian", "ubuntu": "ubuntu", "amazon": "amazon", "rocky": "rocky"}.items():
            with self.subTest(os_name):
                self.scan_os(os_name)
                self.assertEqual((self.os_trivy_tells() or {}).get("Family"), family)


class RealGitHistoryTest(unittest.TestCase):
    """A secret card's steps for the git history, run as the user runs them on a clone of the app's repository, with
    the git filter-repo at GIT_FILTER_REPO_VERSION: the value is gone from what the server holds. It needs uvx or pipx
    and PyPI."""

    # starts like a git filter-repo prefix (without literal: a regular expression), and has its replacement mark in it
    # (without a mark of its own at the end, the part before it would be replaced, also where it is not the value)
    VALUE = "regex:AKIAIOSFODNN7EXAMPLE==>x$"
    BEFORE_MARK = "regex:AKIAIOSFODNN7EXAMPLE"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        run = ["uvx", "--quiet", "--from"] if shutil.which("uvx") else ["pipx", "run", "--spec"] if shutil.which("pipx") else None
        if run is None:
            unavailable(self, "neither uvx nor pipx is here")
        bin_ = self.root / "bin"
        bin_.mkdir()
        # git filter-repo runs git-filter-repo from PATH; the card's own install step is not run (it installs for the user)
        (bin_ / "git-filter-repo").write_text(
            f'#!/bin/sh\nexec {" ".join(run)} "git-filter-repo=={pinned("GIT_FILTER_REPO_VERSION")}" git-filter-repo "$@"\n')
        # the user writes the value as the step says, in the editor
        (bin_ / "editor").write_text(f"#!/bin/sh\nprintf '%s\\n' 'literal:{self.VALUE}==>***REMOVED***' > \"$1\"\n")
        for f in bin_.iterdir():
            f.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "EDITOR": str(bin_ / "editor"),
                    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "a",
                    "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.com"}

    def git(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, capture_output=True, text=True, check=True).stdout

    def steps(self, file="config/x.rb", **repo):
        rep = [{"RuleID": "aws-access-token", "File": f"/scan/src/bot/{file}", "StartLine": 1, "Secret": "REDACTED"}]
        base = "/srv/mono/apps/bot" if repo else "/srv/bot"
        return [s["cmd"] for s in build.secret_findings(rep, "app01", "サーバ", base, "bot", **repo)[0]["steps"]]

    def repository(self, file="config/x.rb", commit_the_value=True):
        """the app's repository on its server (origin) and the user's clone of it; the app is a folder of it"""
        self.git(self.root, "init", "-q", "--bare", "--initial-branch=main", "origin.git")
        self.git(self.root, "clone", "-q", "origin.git", "work")
        app = self.root / "work" / "apps" / "bot"
        (app / file).parent.mkdir(parents=True, exist_ok=True)
        (app / "README").write_text(f"bot: {self.BEFORE_MARK} is a sample\n")
        (app / file).write_text(f'key = "{self.VALUE}"\n')
        self.git(app, "add", "README", *(["--", f":(literal){file}"] if commit_the_value else []))
        self.git(app, "commit", "-qm", f"add {self.VALUE}")   # pasted in the message too
        if commit_the_value:   # the card's earlier step: the value out of the code, pushed
            (app / file).write_text('key = ENV["KEY"]\n')
            self.git(app, "commit", "-qam", "from the environment")
        self.git(app, "push", "-q", "origin", "HEAD")
        return app

    def run_step(self, cwd, cmd):
        return subprocess.run(["bash", "-c", cmd], cwd=cwd, env=self.env, capture_output=True, text=True)

    def test_the_steps_take_the_value_out_of_what_the_server_holds(self):
        app = self.repository()
        # another branch and a tag that reach the value, and a pull request's ref, which GitHub turns down a push to,
        # ref by ref (an update hook): the rest of the push goes through
        self.git(app, "push", "-q", "origin", "HEAD~1:refs/heads/old", "HEAD~1:refs/tags/v1", "HEAD~1:refs/pull/1/head")
        hook = self.root / "origin.git" / "hooks" / "update"
        hook.write_text('#!/bin/sh\ncase "$1" in refs/pull/*) echo "deny updating a hidden ref" >&2; exit 1;; esac\n')
        hook.chmod(0o755)
        # origin is fetched from a read-only mirror and pushed to the repository itself: the rewrite must go there
        self.git(self.root, "clone", "-q", "--mirror", "origin.git", "mirror.git")
        self.git(app, "remote", "set-url", "origin", str(self.root / "mirror.git"))
        self.git(app, "remote", "set-url", "--push", "origin", str(self.root / "origin.git"))
        cmds = self.steps()
        found = self.run_step(app, cmds[3])
        self.assertEqual(found.returncode, 0, found.stderr)
        self.assertEqual(len(found.stdout.splitlines()), 2)   # the file is in the history: go on
        self.assertEqual(cmds[4], "pipx install git-filter-repo")   # not run: it installs for the user
        # one shell, as the user types the steps one after another (cd carries on)
        clone, edit, rewrite, push, rm = cmds[5:10]
        done = self.run_step(app, f"set -e\n{clone}\n{edit}\n{rewrite}\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        clean = self.root / "work-history-clean"   # named after the repository's folder
        values = clean / ".git" / "kiz-secret-values.txt"
        self.assertEqual(values.stat().st_mode & 0o777, 0o600)   # only the user reads it
        pushed = self.run_step(clean, push)
        # turned down, as GitHub does: only the pull request's ref
        rejected = [line for line in pushed.stderr.splitlines() if line.startswith(" ! ")]
        self.assertEqual(len(rejected), 1, pushed.stderr)
        self.assertIn("refs/pull/1/head", rejected[0])
        self.assertTrue((clean / ".git" / "kiz-secret-values.txt").exists())   # kept until the push is checked
        self.assertEqual(self.run_step(clean, rm).returncode, 0)
        self.assertFalse((clean / ".git" / "kiz-secret-values.txt").exists())
        # what the server holds: no branch or tag reaches the value, none was lost, no clone's refs pushed to it
        origin = self.root / "origin.git"
        refs = self.git(origin, "for-each-ref", "--format=%(refname)").split()
        self.assertEqual(sorted(refs), ["refs/heads/main", "refs/heads/old", "refs/pull/1/head", "refs/tags/v1"])
        history = self.git(origin, "log", "--branches", "--tags", "-p")
        self.assertNotIn(self.VALUE, history)
        self.assertIn("***REMOVED***", history)
        self.assertIn('ENV["KEY"]', history)   # the rest of the file is kept
        self.assertIn(f"{self.BEFORE_MARK} is a sample", history)   # and what only looks like a part of the value
        self.assertIn("add ***REMOVED***", history)   # the commit's message
        self.git(self.root, "clone", "-q", "origin.git", "new")
        self.assertNotIn(self.VALUE, self.git(self.root / "new", "log", "--all", "-p"))

    def known_repository(self):
        """the app is apps/bot of the repository /srv/mono on the server, its origin git@github.com:acme/mono.git; the
        user's clone has that URL, which git takes to the test's origin"""
        app = self.repository()
        self.git(app, "config", "remote.origin.url", "git@github.com:acme/mono.git")
        self.git(app, "config", f"url.{self.root / 'origin.git'}.insteadOf", "git@github.com:acme/mono.git")
        return self.steps(repo="/srv/mono", remote="https://github.com/acme/mono")[3]

    def test_a_check_for_a_known_repository_runs_from_anywhere_in_its_clone(self):
        cmd = self.known_repository()
        elsewhere = self.root / "work" / "docs"   # another folder of the clone
        elsewhere.mkdir()
        found = self.run_step(elsewhere, cmd)
        self.assertEqual(found.returncode, 0, found.stderr)
        self.assertEqual(len(found.stdout.splitlines()), 2)   # the two commits of the file, nothing else

    @needs("zsh", "install zsh (apt install zsh); macOS starts it as the shell")
    def test_a_check_runs_in_zsh_as_macos_starts_it(self):
        # no interactive comments, as zsh starts on macOS: the line has no "#"
        cmd = self.known_repository()
        found = subprocess.run(["zsh", "-f", "-c", cmd], cwd=self.root / "work", env=self.env, capture_output=True, text=True)
        self.assertEqual((found.returncode, len(found.stdout.splitlines())), (0, 2), found.stderr)

    def test_a_block_pasted_at_once_checks_each_line_from_where_it_was_pasted(self):
        # a card for two places: a line from the repository's top, then one from the app's folder, pasted together
        # in the app's folder: the first line's cd must not move the second (CodeRabbit, PR #82)
        top_line = self.known_repository()
        app_line = self.steps()[3]
        self.assertTrue(app_line.startswith(": '/srv/bot ' app01 && git fetch"), app_line)
        found = self.run_step(self.root / "work" / "apps" / "bot", f"{top_line}\n{app_line}")
        self.assertEqual((found.returncode, len(found.stdout.splitlines())), (0, 4), found.stdout + found.stderr)

    def test_a_clone_with_two_origin_urls_is_checked_against_the_one_git_fetches_from(self):
        # git fetches from the first url; git config --get gives the last
        cmd = self.known_repository()
        self.git(self.root / "work", "config", "--add", "remote.origin.url", "https://github.com/acme/other.git")
        found = self.run_step(self.root / "work", cmd)
        self.assertEqual((found.returncode, len(found.stdout.splitlines())), (0, 2), found.stdout + found.stderr)

    def test_a_check_pasted_in_a_clone_of_another_repository_says_so_and_looks_at_nothing(self):
        cmd = self.known_repository()
        other = self.root / "other"
        self.git(self.root, "clone", "-q", "origin.git", "other")
        self.git(other, "config", "remote.origin.url", "https://github.com/acme/other.git")
        found = self.run_step(other, cmd)
        self.assertEqual(found.returncode, 0, found.stderr)
        self.assertEqual(found.stdout, "https://github.com/acme/mono の clone で実行します（ここの origin: https://github.com/acme/other）\n")

    def test_a_file_never_committed_shows_nothing(self):
        app = self.repository(commit_the_value=False)
        found = self.run_step(app, self.steps()[3])
        self.assertEqual((found.returncode, found.stdout), (0, ""), found.stderr)

    def test_a_file_committed_on_a_branch_the_clone_has_not_fetched_is_found(self):
        app = self.repository(commit_the_value=False)
        # the user's clone follows one branch only (git clone --single-branch)
        self.git(app, "config", "remote.origin.fetch", "+refs/heads/main:refs/remotes/origin/main")
        # someone else pushed it on another branch after the user's clone was made
        self.git(self.root, "clone", "-q", "origin.git", "other")
        other = self.root / "other" / "apps" / "bot" / "config"
        other.mkdir(parents=True)
        (other / "x.rb").write_text(f'key = "{self.VALUE}"\n')
        self.git(other, "checkout", "-qb", "feature")
        self.git(other, "add", "x.rb")
        self.git(other, "commit", "-qm", "key")
        self.git(other, "push", "-q", "origin", "feature")
        found = self.run_step(app, self.steps()[3])
        self.assertEqual(len(found.stdout.splitlines()), 1, found.stderr)

    def test_a_file_named_like_git_pathspec_magic_is_found(self):
        app = self.repository(file=":x.rb")
        found = self.run_step(app, self.steps(":x.rb")[3])
        self.assertEqual(len(found.stdout.splitlines()), 2, found.stderr)


class PinnedWazuhCertsGeneratorTest(unittest.TestCase):
    """./kiz install makes Wazuh's certificates only with the generator wazuh-docker names at WAZUH_DOCKER_COMMIT
    (scripts/install-certs.sh): a pin that names another stops every new kiz server at 4/8 (2026-12-26, 0.0.4
    pinned while wazuh-docker v4.14.10 names 0.0.5). Docker runs the pin's digest, not its tag: a digest of another
    version under the right tag would make the CA and admin keys with that other generator."""

    def shell(self, function, arg):
        # the rule the scripts use, not a second one written here
        lib = {"wazuh_certs_generator": "wazuh-docker.sh", "wazuh_certs_generator_pin": "wazuh-docker.sh",
               "docker_hub_digest": "docker-hub.sh"}[function]
        r = subprocess.run(["bash", "-c", f'source "scripts/lib/{lib}" && {function} "$1"', "_", arg],
                           cwd=REPO, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.removesuffix("\n")   # as $(...) reads it in the scripts: only the newline goes

    def test_a_new_kiz_server_gets_the_generator_the_pinned_wazuh_docker_names(self):
        import urllib.request
        url = (f"https://raw.githubusercontent.com/wazuh/wazuh-docker/{pinned('WAZUH_DOCKER_COMMIT')}"
               "/single-node/generate-indexer-certs.yml")
        try:
            with urllib.request.urlopen(url, timeout=30) as r:  # nosec B310 - a fixed https URL
                text = r.read()
        except OSError as e:
            unavailable(self, f"could not read {url}: {e}")
        with tempfile.TemporaryDirectory() as tmp:
            yml = Path(tmp) / "generate-indexer-certs.yml"
            yml.write_bytes(text)
            official = self.shell("wazuh_certs_generator", str(yml))
        self.assertEqual(official, self.pin().split("@", 1)[0])

    def pin(self):
        # as ./kiz install reads it: one line, in the form it accepts
        pin = self.shell("wazuh_certs_generator_pin", str(REPO / "versions.env"))
        self.assertTrue(pin, "./kiz install accepts no WAZUH_CERTS_GENERATOR_IMAGE in versions.env")
        return pin

    def test_the_pinned_digest_is_the_one_docker_hub_serves_for_the_pinned_tag(self):
        tag, digest = self.pin().split("@", 1)
        now = self.shell("docker_hub_digest", tag)
        if not now:
            unavailable(self, f"Docker Hub named no digest for {tag}")
        # another digest: the pin's is another version's, or Wazuh pushed the tag again (./kiz update --dry-run then
        # names it moved): look at what the tag holds now before pinning anything
        self.assertEqual(digest, now)

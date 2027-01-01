"""./dev — the developers' command (replaces just). Runs on macOS bash 3.2 and Linux."""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from tests.tools import missing, needs

REPO = Path(__file__).resolve().parents[2]

# scripts/dev-ec2.sh stand-in: `status` says whether the dev EC2 runs ($EC2_STATE), `ssh` keeps what it got
DEV_EC2 = r"""#!/usr/bin/env bash
here="$(cd "$(dirname "$0")/.." && pwd)"
echo "dev-ec2.sh $*" >> "$here/calls.log"
case "$1" in
  status) [[ "${EC2_STATE:-none}" == none ]] && exit 1; echo "| state | ${EC2_STATE} |" ;;
  ssh) cat > "$here/sent.tar"; exit "${SSH_RC:-0}" ;;
esac
"""

# what ./dev mutate says of changes no test notices (mutation/run.py, mutation/shell.py), and of a file it could not
# check, as the weekly run's issue reads it
MUTATE_SAYS = """mutate kiz_core/x.py: with tests.test_x
mutate kiz_core/x.py: 2 not noticed in the 2 functions changed since refs/kiz/weekly-base (x_f, x_g)
--- survived: kiz_core.x.x_f__mutmut_1
-    return a < b
+    return a <= b
--- no test runs it: kiz_core.x.x_g__mutmut_1
-    return 1
+    return 2
mutate kiz_core/x.py: 5 changes: 3 noticed by a test, 1 not noticed, 1 run by no test, 0 timed out, 0 other
mutate scripts/a.sh: with 2 tests
--- survived: run, line 7
-  [[ $x == 1 ]]
+  [[ $x != 1 ]]
mutate scripts/a.sh: 4 changes: 3 noticed by a test, 1 not noticed, 0 timed out, 0 other
"""
MUTATE_FAILS = ("mutate: the tests do not pass before any change:\nFAIL: test_x (a test's own output: KEEP-OUT)\n"
                "mutate kiz_core/x.py: mutmut did not finish checking 1 changes of what changed: kiz_core.x.x_f__mutmut_2 (not checked)\n")
# what ./dev fuzz says of a target an input broke (fuzz/run.py): the exception's message holds the input
FUZZ_SAYS = """fuzz: reached by the change: config (kiz_core/config.py)
fuzz config: BROKEN (Atheris exit 1)
    | Traceback (most recent call last):
    |   File "/tmp/kiz-ci.x/kiz/kiz-core/fuzz/fuzz_config.py", line 12, in one
    |     config.parse(data)
    |   File "/tmp/kiz-ci.x/kiz/kiz-core/kiz_core/config.py", line 40, in parse
    |     raise ValueError(f"bad {text!r}")
    | ValueError: bad 'TOKEN-FROM-THE-INPUT'
  raised: ValueError
  where: fuzz/fuzz_config.py:12 in one → kiz_core/config.py:40 in parse
  the input: $KIZ_FUZZ_CRASHES/kiz-fuzz-crashes-t/config/crash-1
  once fixed, keep it so every ./dev test replays it: cp $KIZ_FUZZ_CRASHES/kiz-fuzz-crashes-t/config/crash-1 kiz-core/fuzz/crashes/config/
"""

LOGGING_TOOL = '#!/usr/bin/env bash\necho "{name} $*" >> "$(dirname "$0")/../calls.log"\nexit "${{FAIL_{var}:-0}}"\n'


class DevCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "bin").mkdir()
        shutil.copy(REPO / "dev", self.root / "dev")
        self._exe(self.root / "scripts" / "dev-ec2.sh", DEV_EC2)
        for tool in ("python3", "node", "shellcheck", "betterleaks", "ssh", "pnpm"):
            self._exe(self.root / "bin" / tool, LOGGING_TOOL.format(name=tool, var=tool.upper()))
        # betterleaks at the version versions.env pins: ./dev leaks uses this machine's one only then
        bl = self.root / "bin" / "betterleaks"
        bl.write_text(bl.read_text().replace("#!/usr/bin/env bash\n", '#!/usr/bin/env bash\n'
                                             '[[ "$1" == --version ]] && { echo "betterleaks version 1.9.0"; exit 0; }\n', 1))
        sc = self.root / "bin" / "shellcheck"
        sc.write_text(sc.read_text().replace("#!/usr/bin/env bash\n", '#!/usr/bin/env bash\n'
                                             '[[ "$1" == --version ]] && { printf "ShellCheck\\nversion: 0.12.0\\n"; exit 0; }\n', 1))
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\nSHELLCHECK_VERSION=0.12.0\n")
        # ./kiz self-scan stand-in (used when the scan runs on this machine)
        self._exe(self.root / "kiz", '#!/usr/bin/env bash\necho "kiz $*" >> "$(dirname "$0")/calls.log"\ncat >/dev/null\n'
                                     'exit "${KIZ_RC:-0}"\n')
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        (self.root / "a.txt").write_text("tracked\n")
        subprocess.run(["git", "-C", str(self.root), "add", "a.txt"], check=True)
        # only these tools on PATH (no docker unless a test adds one)
        system = Path(self.tmp.name) / "system"
        system.mkdir()
        for tool in ("bash", "env", "git", "tar", "sed", "grep", "cat", "chmod", "dirname", "rm", "mktemp", "find", "sort", "mkdir", "tr", "mv", "date", "tee", "sleep", "id"):
            (system / tool).symlink_to(shutil.which(tool))
        self.env = {**os.environ, "PATH": f"{self.root / 'bin'}:{system}"}
        # ./dev weekly's state and units, and the lock ./dev ci shares with it: this test's own
        self.env["XDG_STATE_HOME"] = str(Path(self.tmp.name) / "state")
        self.env["XDG_CONFIG_HOME"] = str(Path(self.tmp.name) / "config")
        self.env["TMPDIR"] = str(Path(self.tmp.name) / "clones")   # where ./dev makes its clones: this test's own
        Path(self.env["TMPDIR"]).mkdir()
        for k in ("KIZ_SERVER", "EC2_STATE", "SSH_RC", "KIZ_MUTATE_CACHE", "KIZ_DEV_LOCKED"):
            self.env.pop(k, None)

    def _exe(self, path, text):
        path.write_text(text)
        path.chmod(0o755)

    def dev(self, *args, cwd=None, **env):
        return subprocess.run([str(self.root / "dev"), *args], capture_output=True, text=True,
                              env={**self.env, **env}, cwd=cwd or tempfile.gettempdir(), timeout=60)

    def dev_seen(self, *args, **env):
        """./dev as the developer's terminal shows it: stdout and stderr in the order they were written."""
        return subprocess.run([str(self.root / "dev"), *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, env={**self.env, **env}, cwd=tempfile.gettempdir(), timeout=60)

    def head(self):
        return subprocess.run(["git", "-C", str(self.root), "rev-parse", "--short", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()

    def calls(self):
        log = self.root / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_plain_dev_lists_the_commands(self):
        r = self.dev()
        self.assertEqual(r.returncode, 0, r.stderr)
        for word in ("./dev test", "./dev ci", "./dev ci mac", "./dev vulns", "./dev leaks", "./dev hooks", "./dev outdated",
                     "./dev fuzz", "./dev mutate", "./dev weekly", "./dev weekly install | uninstall",
                     "./dev ec2 start", "./dev ec2 tunnel"):
            self.assertIn(word, r.stdout)
        self.assertNotIn("just", r.stdout)
        self.assertIn("./dev lightsail deploy", r.stdout)

    def test_outdated_checks_the_developers_tools_too(self):
        # update-dry-run.sh: 10 when newer releases exist (what was asked, so not a failure), 1 when one could not be checked
        self._exe(self.root / "scripts" / "update-dry-run.sh",
                  '#!/usr/bin/env bash\necho "update-dry-run.sh $*" >> "$(dirname "$0")/../calls.log"\nexit "${DRY_RC:-0}"\n')
        for rc, want in (("10", 0), ("0", 0), ("1", 1)):
            with self.subTest(rc=rc):
                r = self.dev("outdated", DRY_RC=rc)
                self.assertEqual(r.returncode, want, r.stderr)
        self.assertEqual(self.calls(), ["update-dry-run.sh --dev"] * 3)

    def test_unknown_commands_show_usage(self):
        for args in (("nope",), ("ec2",), ("ec2", "nope"), ("ec2", "sync")):   # sync: now in update
            r = self.dev(*args)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn("usage: ./dev", r.stderr, args)

    def test_ec2_commands_go_to_the_dev_ec2_script(self):
        for args, want in {("ec2", "start"): "dev-ec2.sh start", ("ec2", "update"): "dev-ec2.sh update",
                           ("ec2", "allow-agent", "203.0.113.9", "app01"): "dev-ec2.sh allow-agent 203.0.113.9 app01"}.items():
            (self.root / "calls.log").unlink(missing_ok=True)
            r = self.dev(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self.calls(), [want])

    def test_the_tests_make_files_only_their_owner_may_write_even_under_a_group_umask(self):
        # a systemd user service (./dev weekly's timer) starts with umask 0002 (USERGROUPS_ENAB): the tests' made-up
        # root folders came out group-writable, which kiz's agent setup rightly refuses, so the tests failed there only
        (self.root / "kiz-core").mkdir()
        (self.root / "infra").mkdir()
        self._exe(self.root / "bin" / "python3", '#!/usr/bin/env bash\necho "python3 umask $(umask)" >> "$(dirname "$0")/../calls.log"\n')
        r = subprocess.run([str(self.root / "dev"), "test"], capture_output=True, text=True, env=self.env,
                           cwd=tempfile.gettempdir(), timeout=60, preexec_fn=lambda: os.umask(0o002))
        self.assertEqual(r.returncode, 0, r.stderr)
        umasks = {c for c in self.calls() if c.startswith("python3 umask")}
        self.assertEqual(umasks, {"python3 umask 0022"})

    SC_IMAGE = "koalaman/shellcheck:v0.12.0@sha256:" + "c" * 64

    def test_shellcheck_runs_this_machines_one_only_at_the_version_versions_env_pins(self):
        # Homebrew moved shellcheck to 0.12.0 (2026-12-30), whose new rule stopped every ./dev ci: the version is
        # pinned like betterleaks's, and another version here runs the pinned image instead
        (self.root / "kiz-core").mkdir()
        (self.root / "infra").mkdir()
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\nSHELLCHECK_VERSION=0.12.0\n"
                                                f"SHELLCHECK_IMAGE={self.SC_IMAGE}\n")
        self._exe(self.root / "bin" / "docker", self.DOCKER_ARGS)
        for said, local in (("version: 0.12.0", True), ("version: 0.13.0", False), ("version: 0.12.01", False),
                            ("", False), (None, False)):
            with self.subTest(said=said):
                sc = self.root / "bin" / "shellcheck"
                sc.unlink(missing_ok=True)
                if said is not None:   # None: no shellcheck on this machine
                    self._exe(sc, '#!/usr/bin/env bash\n'
                              f'[[ "$1" == --version ]] && {{ printf "ShellCheck - shell script analysis tool\\n{said}\\n"; exit 0; }}\n'
                              'echo "shellcheck $*" >> "$(dirname "$0")/../calls.log"\n')
                (self.root / "calls.log").unlink(missing_ok=True)
                (self.root / "runs.log").unlink(missing_ok=True)
                r = self.dev("test")
                self.assertEqual(r.returncode, 0, r.stderr)
                here = [c for c in self.calls() if c.startswith("shellcheck -x kiz dev scripts/")]
                runs = [run for run in self.docker_runs() if self.SC_IMAGE in run]
                self.assertEqual((bool(here), bool(runs)), (local, not local), r.stderr)
                if runs:
                    [run] = runs
                    self.assertEqual(run[run.index("--network") + 1], "none")
                    self.assertEqual(run[run.index(self.SC_IMAGE) + 1:run.index(self.SC_IMAGE) + 4], ["-x", "kiz", "dev"])
                    self.assertEqual(self.mounts(run), [f"{self.root}:/mnt:ro"])
                    self.assertEqual(run[run.index("-w") + 1], "/mnt")
                    self.assertEqual(run[run.index("--user") + 1], f"{os.getuid()}:{os.getgid()}")   # not root

    def test_shellcheck_without_a_pinned_image_or_docker_runs_nothing_and_says_so(self):
        (self.root / "kiz-core").mkdir()
        (self.root / "infra").mkdir()
        (self.root / "bin" / "shellcheck").unlink()
        for versions, docker, said in (
                (f"SHELLCHECK_VERSION=0.12.0\nSHELLCHECK_IMAGE=koalaman/shellcheck:v0.12.0\n", True,
                 "SHELLCHECK_IMAGE in versions.env must be"),                       # a tag may move: by digest
                (f"SHELLCHECK_VERSION=0.13.0\nSHELLCHECK_IMAGE={self.SC_IMAGE}\n", True,
                 "SHELLCHECK_IMAGE in versions.env must be"),                       # not the version pinned
                (f"SHELLCHECK_VERSION=0.12.0\nSHELLCHECK_IMAGE={self.SC_IMAGE}\n", False,
                 "shellcheck 0.12.0")):                                            # no Docker: how to get it
            with self.subTest(versions=versions, docker=docker):
                (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\n" + versions)
                (self.root / "bin" / "docker").unlink(missing_ok=True)
                if docker:
                    self._exe(self.root / "bin" / "docker", self.DOCKER_ARGS)
                (self.root / "runs.log").unlink(missing_ok=True)
                r = self.dev("test")
                self.assertNotEqual(r.returncode, 0, r.stderr)
                self.assertIn(said, r.stderr)
                self.assertEqual([run for run in self.docker_runs() if "shellcheck" in " ".join(run)], [])

    def test_test_runs_every_check(self):
        (self.root / "kiz-core").mkdir()
        (self.root / "infra").mkdir()
        r = self.dev("test")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = "\n".join(self.calls())
        self.assertIn("python3 -m tests.parallel", calls)   # every test class in its own process, several at once
        self.assertIn("node --test", calls)
        self.assertIn("shellcheck -x kiz dev scripts/", calls)            # ./dev itself too
        self.assertIn("betterleaks git --config .betterleaks.toml", calls)
        for check in ("pnpm install --frozen-lockfile", "pnpm exec biome ci .", "pnpm exec tsc --noEmit",
                      "pnpm exec vitest run", "pnpm audit --audit-level high",
                      "pnpm exec cdk synth --quiet"):   # infra/ (CDK), like CI: the app itself starts too
            self.assertIn(check, calls)

    def test_test_checks_the_workflows_and_kiz_cores_code_at_the_pinned_versions(self):
        # zizmor: GitHub Actions (./kiz update runs what GitHub hands out); Bandit: risky Python in kiz-core
        (self.root / "kiz-core").mkdir()
        (self.root / "infra").mkdir()
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\nSHELLCHECK_VERSION=0.12.0\nZIZMOR_VERSION=1.31.1\nBANDIT_VERSION=1.9.4\n")
        self._exe(self.root / "kiz", f'#!/usr/bin/env bash\necho "kiz $*" >> {self.root / "calls.log"}\ncat >/dev/null\n')
        self._exe(self.root / "bin" / "uvx", LOGGING_TOOL.format(name="uvx", var="UVX"))
        r = self.dev("test")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("uvx --quiet zizmor==1.31.1 --offline .github/workflows", self.calls())
        self.assertIn("uvx --quiet bandit==1.9.4 -q -r kiz-core/kiz_core", self.calls())
        self.assertNotEqual(self.dev("test", FAIL_UVX="1").returncode, 0)        # a finding fails the run

    def test_without_uvx_or_pipx_the_lint_is_skipped_and_said_so(self):
        (self.root / "kiz-core").mkdir()
        (self.root / "infra").mkdir()
        r = self.dev("test")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("zizmor and Bandit: skipped", r.stderr)

    def test_githubs_ci_runs_dev_ci_and_no_check_of_its_own(self):
        # a check written in both places went out of step while GitHub's CI was off (2026-11-23 to 2027-01)
        ci = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        self.assertEqual(re.findall(r"^ *(?:- )?run: (.*\./dev .*)$", ci, re.M), ["./dev ci"])
        for tool in ("tests.parallel", "shellcheck", "zizmor==", "bandit==", "trivy", "betterleaks", "vitest", "docker build"):
            self.assertNotIn(tool, ci)
        versions = (REPO / "versions.env").read_text()
        self.assertRegex(versions, r"\nZIZMOR_VERSION=\d+\.\d+\.\d+\n")
        self.assertRegex(versions, r"\nBANDIT_VERSION=\d+\.\d+\.\d+\n")

    def test_githubs_ci_gives_a_pull_request_nothing_to_write_or_read_secrets_with(self):
        # anyone's pull request runs its own code there
        ci = (REPO / ".github" / "workflows" / "ci.yml").read_text()
        self.assertRegex(ci, r"\npermissions:\n  contents: read\n")
        self.assertEqual(ci.count("permissions:"), 1)
        self.assertNotIn("pull_request_target", ci)
        self.assertNotIn("secrets.", ci)
        self.assertEqual(ci.count("github.token"), 1)      # zizmor asks GitHub about the actions (gh auth token)
        self.assertIn("persist-credentials: false", ci)
        self.assertIn("runs-on: ubuntu-", ci)              # never a machine of the developer's
        for used in re.findall(r"uses: (\S+)", ci):
            self.assertRegex(used, r"@[0-9a-f]{40}$")      # a tag can be moved; a commit cannot

    def test_test_runs_the_property_tests_with_the_pinned_hypothesis(self):
        (self.root / "kiz-core").mkdir()
        (self.root / "infra").mkdir()
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\nSHELLCHECK_VERSION=0.12.0\nHYPOTHESIS_VERSION=6.170.27\n")
        self._exe(self.root / "bin" / "uv", LOGGING_TOOL.format(name="uv", var="UV"))
        r = self.dev("test")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("uv run --no-project --quiet --python 3.14 --with hypothesis==6.170.27 "
                      "python -m unittest discover -s pbt -t .", self.calls())
        self.assertNotIn("fuzz.run", "\n".join(self.calls()))   # fuzzing is ./dev weekly's during the beta (2026-12-29)
        self.assertNotEqual(self.dev("test", FAIL_UV="1").returncode, 0)        # a property that fails fails the run

    def test_without_uv_the_property_tests_are_skipped_and_said_so(self):
        (self.root / "kiz-core").mkdir()
        (self.root / "infra").mkdir()
        r = self.dev("test")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("property tests (Hypothesis): skipped", r.stderr)

    def test_fuzz_and_mutate_go_to_kiz_cores_runners(self):
        (self.root / "kiz-core").mkdir()
        for args, want in ((("fuzz", "--all", "--seconds", "5"), "python3 -m fuzz.run --all --seconds 5"),
                           (("fuzz",), "python3 -m fuzz.run"),
                           (("mutate", "kiz-core/kiz_core/wazuh.py"), "python3 -m mutation.run kiz-core/kiz_core/wazuh.py"),
                           (("mutate", "--base", "refs/x"), "python3 -m mutation.run --base refs/x")):
            with self.subTest(args=args):
                (self.root / "calls.log").unlink(missing_ok=True)
                r = self.dev(*args)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.calls(), [want])
        self.assertNotEqual(self.dev("fuzz", FAIL_PYTHON3="1").returncode, 0)

    def ci_repo(self):
        """The repository as committed: ./dev, the stand-ins, kiz-core/ and infra/, and probe.txt ("committed").
        Its python3 says where it ran and what probe.txt held there."""
        for d in ("kiz-core", "infra"):
            (self.root / d).mkdir(exist_ok=True)
            (self.root / d / ".keep").write_text("")
        (self.root / "probe.txt").write_text("committed\n")
        # what the weekly issue reads: its own code, and the code a change no test notices is in
        (self.root / "kiz-core" / "mutation").mkdir()
        for f in ("__init__.py", "run.py", "weekly.py"):
            shutil.copy(REPO / "kiz-core" / "mutation" / f, self.root / "kiz-core" / "mutation" / f)
        (self.root / "kiz-core" / "tests").mkdir(exist_ok=True)
        for f in ("__init__.py", "machine.py"):   # mutation/run.py takes the free memory from it
            shutil.copy(REPO / "kiz-core" / "tests" / f, self.root / "kiz-core" / "tests" / f)
        (self.root / "kiz-core" / "kiz_core").mkdir()
        (self.root / "kiz-core" / "kiz_core" / "x.py").write_text(
            "def g():\n    return 1\n\n\ndef f(a, b):\n    if a:\n        return 1\n    return a < b\n")
        (self.root / "mutate-says.txt").write_text(MUTATE_SAYS)
        (self.root / "mutate-fails.txt").write_text(MUTATE_FAILS)
        (self.root / "fuzz-says.txt").write_text(FUZZ_SAYS)
        self._exe(self.root / "bin" / "python3", '#!/usr/bin/env bash\n'
                  'echo "python3 $* @ $PWD probe=$(cat ../probe.txt 2>/dev/null)" >> "$(dirname "$0")/../calls.log"\n'
                  '[[ -z "${KIZ_DEV_CI:-}" ]] || echo "python3 saw KIZ_DEV_CI" >> "$(dirname "$0")/../calls.log"\n'
                  # a process a test leaves behind (the real tests.parallel hands it no fd 9, as python does)
                  '[[ -z "${LEAVE:-}" ]] || { [[ "$*" != "-m tests."* ]] || exec 9>&-; sleep 30 </dev/null >/dev/null 2>&1 & }\n'
                  '[[ "$*" != "-m tests."* ]] || while [[ -n "${HOLD_TESTS:-}" && -e "$HOLD_TESTS" ]]; do sleep 0.1; done\n'
                  '[[ "$*" != "-m tests."* ]] || env | grep "^KIZ_CI" >> "$(dirname "$0")/../calls.log" || true\n'
                  f'[[ "$*" != "-m mutation.weekly"* ]] || exec {sys.executable} "$@"\n'   # the weekly issue: the real one
                  'if [[ "$*" == "-m mutation.run"* ]]; then\n'
                  '  { echo "mutation cache=${KIZ_MUTATE_CACHE:-}"\n'
                  '    echo "mutation base=$(git rev-parse "${@: -1}")"; } >> "$(dirname "$0")/../calls.log"\n'
                  f'  [[ "${{MUTATE_RC:-0}}" != 3 ]] || cat {self.root / "mutate-says.txt"}\n'
                  f'  [[ "${{MUTATE_RC:-0}}" != 1 ]] || cat {self.root / "mutate-fails.txt"} >&2\n'
                  '  echo "mutate stand-in: its own last word" >&2\n'
                  '  exit "${MUTATE_RC:-0}"\n'
                  'fi\n'
                  'if [[ "$*" == "-m fuzz.run"* ]]; then\n'
                  '  { echo "fuzz crashes=${KIZ_FUZZ_CRASHES:-}"\n'
                  '    echo "fuzz base=$(git rev-parse "${@: -1}" 2>/dev/null)"; } >> "$(dirname "$0")/../calls.log"\n'
                  '  [[ -z "${KIZ_FUZZ_CRASHES:-}" || -d "$KIZ_FUZZ_CRASHES" ]] || exit 9\n'   # fuzz/run.py makes its folder in it
                  '  while [[ -n "${HOLD:-}" && -e "$HOLD" ]]; do sleep 0.1; done\n'
                  f'  [[ "${{FUZZ_RC:-0}}" != 1 ]] || {{ mkdir -p "$KIZ_FUZZ_CRASHES/kiz-fuzz-crashes-t/config"; '
                  'echo TOKEN-FROM-THE-INPUT > "$KIZ_FUZZ_CRASHES/kiz-fuzz-crashes-t/config/crash-1"; '
                  f'sed "s#\\$KIZ_FUZZ_CRASHES#$KIZ_FUZZ_CRASHES#g" {self.root / "fuzz-says.txt"} >&2; }}\n'
                  '  exit "${FUZZ_RC:-0}"\n'
                  'fi\n'
                  'exit "${FAIL_PYTHON3:-0}"\n')
        # its last word, as the real self-scan's, is about failing: ./dev ci's verdict has to come after it
        self._exe(self.root / "kiz", f'#!/usr/bin/env bash\necho "kiz $*" >> {self.root / "calls.log"}\ncat >/dev/null\n'
                  'echo "kiz self-scan stand-in: fails only on its own parts" >&2\n')
        self._exe(self.root / "bin" / "uvx", '#!/usr/bin/env bash\n'   # says whether it got a GitHub token
                  'echo "uvx $*${GH_TOKEN:+ (with a GitHub token)}" >> "$(dirname "$0")/../calls.log"\n')
        self._exe(self.root / "bin" / "uv", '#!/usr/bin/env bash\n'   # says whether it ran in ./dev ci's mode
                  'echo "uv $*${KIZ_DEV_CI:+ (ci)}" >> "$(dirname "$0")/../calls.log"\nexit "${FAIL_UV:-0}"\n')
        # gh: a token for zizmor; the weekly issue's label and issue, kept with the body it was given
        self._exe(self.root / "bin" / "gh", '#!/usr/bin/env bash\n[[ "$*" == "auth token" ]] && { echo gho_stand_in; exit; }\n'
                  'echo "gh $*" >> "$(dirname "$0")/../calls.log"\n'
                  'if [[ "$1 $2" == "label create" ]]; then exit "${GH_LABEL_RC:-0}"; fi\n'
                  'if [[ "$1 $2" == "issue create" ]]; then\n'
                  '  [[ "${GH_ISSUE_RC:-0}" == 0 ]] || { echo "error connecting to api.github.com" >&2; exit 1; }\n'
                  '  while (( $# )); do [[ "$1" == --body-file ]] && cat "$2" > "$(dirname "$0")/../issue-body.md"; shift; done\n'
                  '  echo https://github.com/example/kiz/issues/7\n'
                  'fi\n')
        self._exe(self.root / "bin" / "docker", '#!/usr/bin/env bash\n[[ "$*" == "context inspect"* ]] && '
                  '{ echo unix:///var/run/docker.sock; exit; }\necho "docker $*" >> "$(dirname "$0")/../calls.log"\n')
        (self.root / "versions.env").write_text("ZIZMOR_VERSION=1.31.1\nBANDIT_VERSION=1.9.4\nBETTERLEAKS_VERSION=1.9.0\n"
                                                "HYPOTHESIS_VERSION=6.170.27\nSHELLCHECK_VERSION=0.12.0\n")
        git = ["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        (self.root / ".gitignore").write_text("calls.log\nruns.log\nissue-body.md\n")
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-qm", "ci"], check=True)
        return git

    def ci_runs(self):
        return [c for c in self.calls() if c.startswith(("python3 -m tests.", "python3 -m unittest")) and " @ " in c]

    def test_ci_checks_what_is_committed_in_a_fresh_clone_and_removes_it(self):
        # instead of GitHub's CI (its cost): the checks run on a clone of the commit, not on this folder, so what
        # only this folder has (an uncommitted change, a stale local branch, generated files) cannot make them pass
        self.ci_repo()
        (self.root / "probe.txt").write_text("not committed\n")
        head = subprocess.run(["git", "-C", str(self.root), "rev-parse", "--short", "HEAD"], capture_output=True,
                              text=True).stdout.strip()
        r = self.dev("ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        [run] = self.ci_runs()
        self.assertIn("-m tests.parallel", run)
        where = Path(run.split(" @ ")[1].split(" probe=")[0])
        self.assertNotEqual(where.parent, self.root)
        self.assertTrue(run.endswith("probe=committed"), run)          # the commit, not this folder
        self.assertFalse(where.parent.exists())                         # the clone is removed
        # the very last line of what the developer sees says it passed and which commit, after the tools' own words
        self.assertEqual(r.stdout.splitlines()[-1], f"dev ci: SUCCESS: {head} ci")
        seen = self.dev_seen("ci")
        self.assertEqual(seen.returncode, 0, seen.stdout)
        self.assertIn("stand-in: fails only on its own parts", seen.stdout)
        self.assertEqual(seen.stdout.splitlines()[-1], f"dev ci: SUCCESS: {head} ci")
        self.assertEqual(seen.stdout.count("SUCCESS"), 1)
        self.assertNotIn("./dev hooks", r.stderr)                       # not about the clone's own hooks
        # ./dev ci's own setting does not reach the unit tests: those of ./dev run it as a developer would
        self.assertNotIn("python3 saw KIZ_DEV_CI", self.calls())
        # (infra's vitest: only when infra changed since main, test_ci_runs_infras_vitest_only_when_...)
        for check in ("node --test", "shellcheck -x kiz dev scripts/", "pnpm exec cdk synth --quiet",
                      "uvx --quiet zizmor==", "uvx --quiet bandit==", "kiz self-scan"):
            self.assertIn(check, "\n".join(self.calls()))              # every check of ./dev test

    def test_ci_runs_infras_vitest_only_when_infra_or_versions_env_changed_since_main(self):
        # the user's choice (2026-12-30, A): its 49 tests took 6.4 of ./dev ci's 16 minutes, and 2 of the last 30
        # merges changed what they read. Its other checks are quick and stay (pnpm audit reads advisories that change)
        git = self.ci_repo()
        subprocess.run([*git, "update-ref", "refs/remotes/origin/main", "HEAD"], check=True)
        def ci(what):
            (self.root / "calls.log").unlink(missing_ok=True)
            r = self.dev("ci")
            self.assertEqual(r.returncode, 0, r.stderr)
            calls = "\n".join(self.calls())
            self.assertIn("pnpm audit --audit-level high", calls, what)
            self.assertIn("pnpm exec cdk synth --quiet", calls, what)
            return "pnpm exec vitest run" in calls, r.stdout
        (self.root / "probe.txt").write_text("a test only\n")
        subprocess.run([*git, "commit", "-qam", "tests only"], check=True)
        ran, out = ci("tests only")
        self.assertFalse(ran)
        self.assertIn("dev ci: infra/ and versions.env are as on main: infra's vitest skipped", out)
        for path in ("infra/.keep", "versions.env"):
            with self.subTest(path=path):
                subprocess.run([*git, "reset", "-q", "--hard", "refs/remotes/origin/main"], check=True)
                with open(self.root / path, "a") as f:
                    f.write("# changed\n")
                subprocess.run([*git, "add", path], check=True)
                subprocess.run([*git, "commit", "-qm", f"changes {path}"], check=True)
                self.assertEqual(ci(path)[0], True)
        # the commit is main itself (GitHub's CI on main, a new repository's first commit): nothing to compare with
        subprocess.run([*git, "reset", "-q", "--hard", "refs/remotes/origin/main"], check=True)
        self.assertEqual(ci("main itself")[0], True)
        # no main to compare with: every check, as before
        subprocess.run([*git, "reset", "-q", "--hard", "refs/remotes/origin/main"], check=True)
        subprocess.run([*git, "update-ref", "-d", "refs/remotes/origin/main"], check=True)
        subprocess.run([*git, "branch", "-M", "work"], check=True)
        self.assertEqual(ci("no main")[0], True)

    def test_infra_reads_nothing_outside_infra_but_versions_env(self):
        # ./dev ci skips infra's vitest when neither changed: a file the infra code reads elsewhere must join them
        read = set()
        for f in (REPO / "infra").rglob("*.ts"):
            if "node_modules" in f.parts or "cdk.out" in f.parts:
                continue
            for m in re.finditer(r"""new URL\(\s*["'](\.\./[^"']+)["']""", f.read_text()):
                target = (f.parent / m[1]).resolve()
                if not target.is_relative_to(REPO / "infra"):
                    read.add(target.relative_to(REPO).as_posix())
        self.assertEqual(read, {"versions.env"})

    def test_ci_runs_the_tests_but_neither_fuzz_nor_mutation_during_the_beta(self):
        # the user's choice (2026-12-29): during the beta, fuzz and mutation run once a week (./dev weekly), not
        # before each merge
        git = self.ci_repo()
        subprocess.run([*git, "update-ref", "refs/remotes/origin/main", "HEAD"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "on main"], check=True)
        r = self.dev("ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[-1], f"dev ci: SUCCESS: {self.head()} on main")
        calls = "\n".join(self.calls())
        self.assertNotIn("fuzz.run", calls)
        self.assertNotIn("mutation.run", calls)
        self.assertIn("-m tests.parallel", calls)
        [pbt] = [c for c in self.calls() if c.startswith("uv run")]
        self.assertTrue(pbt.endswith("(ci)"), pbt)                        # derandomized: no merge fails by chance
        for check in ("node --test", "shellcheck -x kiz dev scripts/", "kiz self-scan"):
            self.assertIn(check, calls)
        self.assertNotEqual(self.dev("ci", FAIL_UV="1").returncode, 0)
        # no main to compare with is no failure any more: nothing compares with it
        subprocess.run([*git, "update-ref", "-d", "refs/remotes/origin/main"], check=True)
        subprocess.run([*git, "branch", "-M", "work"], check=True)
        r = self.dev("ci")
        self.assertEqual(r.returncode, 0, r.stderr)

    # ./dev weekly: during the beta (the user's choice, 2026-12-29), fuzz and mutation of what main gained in a week

    def github(self, git):
        """A GitHub stand-in as this folder's origin, its main this HEAD, fetched."""
        bare = Path(self.tmp.name) / "github.git"
        subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
        subprocess.run([*git, "remote", "add", "origin", str(bare)], check=True)
        subprocess.run([*git, "push", "-q", "origin", "HEAD:refs/heads/main"], check=True)
        subprocess.run([*git, "fetch", "-q", "origin"], check=True)
        return bare

    def rev(self, git, ref="HEAD"):
        return subprocess.run([*git, "rev-parse", ref], capture_output=True, text=True, check=True).stdout.strip()

    def state(self):
        return Path(self.env["XDG_STATE_HOME"]) / "kiz-dev"

    def week_on_github(self, git):
        """origin/main last checked by ./dev weekly (stored), then two merges on GitHub this folder has not fetched; this
        folder stays on the commit before, with an uncommitted change. Returns (the stored base, GitHub's main)."""
        self.github(git)
        before = self.rev(git)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "merged first this week"], check=True)
        (self.root / "probe.txt").write_text("merged this week\n")
        subprocess.run([*git, "commit", "-qam", "merged this week"], check=True)
        subprocess.run([*git, "push", "-q", "origin", "HEAD:refs/heads/main"], check=True)
        after = self.rev(git)
        subprocess.run([*git, "reset", "-q", "--hard", before], check=True)
        subprocess.run([*git, "update-ref", "refs/remotes/origin/main", before], check=True)
        (self.root / "probe.txt").write_text("not committed\n")
        self.state().mkdir(parents=True, exist_ok=True)
        (self.state() / "weekly-base").write_text(before + "\n")
        return before, after

    def weekly_runs(self, tool):
        return [c for c in self.calls() if c.startswith(f"python3 -m {tool}.run")]

    def clone_of(self, run):
        return Path(run.split(" @ ")[1].split(" probe=")[0]).parent

    def reports(self):
        return sorted((self.state() / "weekly").glob("*.txt"), key=lambda f: f.stat().st_mtime)

    def test_weekly_fuzzes_and_mutates_what_main_gained_since_the_last_weekly_run(self):
        git = self.ci_repo()
        before, after = self.week_on_github(git)
        branch = subprocess.run([*git, "branch", "--show-current"], capture_output=True, text=True).stdout
        r = self.dev("weekly", MUTATE_RC="3")
        self.assertEqual(r.returncode, 3, r.stderr)   # as ./dev mutate: a change no test notices is left
        [fuzz] = self.weekly_runs("fuzz")
        [mutate] = self.weekly_runs("mutation")
        for run, tool in ((fuzz, "fuzz"), (mutate, "mutation")):
            # GitHub's main, fetched now, on a fresh clone: not this folder's checkout nor its stale origin/main
            self.assertTrue(run.startswith(f"python3 -m {tool}.run --base refs/kiz/weekly-base @ "), run)
            self.assertTrue(run.endswith("probe=merged this week"), run)
            self.assertFalse(self.clone_of(run).exists())         # the clone is removed
            self.assertIn(f"{tool} base={before}", self.calls())   # since the main the last weekly run checked
        self.assertIn(f"mutation cache={self.root}/mutants", self.calls())   # mutmut's results of this folder
        self.assertIn(f"fuzz crashes={self.state()}/weekly", self.calls())   # an input that breaks a target: kept
        self.assertNotIn("python3 -m tests.", "\n".join(self.calls()))      # ./dev ci runs the tests
        # this folder is as it was: its branch, its commit, its uncommitted change
        self.assertEqual(self.rev(git), before)
        self.assertEqual(subprocess.run([*git, "branch", "--show-current"], capture_output=True, text=True).stdout, branch)
        self.assertEqual((self.root / "probe.txt").read_text(), "not committed\n")
        # the report: outside the repository, the commits of the week and all the tools said
        [report] = self.reports()
        self.assertRegex(report.name, rf"^\d{{4}}-\d{{2}}-\d{{2}}-{after[:7]}\.txt$")
        text = report.read_text()
        self.assertIn("merged first this week", text)
        self.assertIn("merged this week", text)
        self.assertNotIn(" ci\n", text)                                     # the commit checked last week
        self.assertIn("--- survived: kiz_core.x.x_f__mutmut_1", text)
        self.assertIn("--- no test runs it: kiz_core.x.x_g__mutmut_1", text)
        self.assertIn("mutate stand-in: its own last word", text)          # stderr too
        self.assertIn(str(report), r.stdout.splitlines()[-1])
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), after)   # next week starts here
        # nothing new since: nothing runs, no report, and that is no failure
        (self.root / "calls.log").unlink()
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("nothing to check", r.stdout)
        self.assertEqual(self.weekly_runs("fuzz") + self.weekly_runs("mutation"), [])
        self.assertEqual(self.reports(), [report])
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), after)

    def gh_calls(self):
        return [c for c in self.calls() if c.startswith("gh ")]

    def test_weekly_files_one_issue_with_everything_it_found(self):
        # the user's choice (2026-12-29): what a weekly run finds goes to a GitHub issue, to fix in a later
        # conversation that cannot read this PC's report: the issue stands alone
        git = self.ci_repo()
        before, after = self.week_on_github(git)
        r = self.dev("weekly", FUZZ_RC="1", MUTATE_RC="3")
        self.assertEqual(r.returncode, 1, r.stdout)   # a fuzz target broke
        label, issue = self.gh_calls()
        self.assertEqual(label.split(" --")[0], "gh label create weekly-check")   # made when missing, kept when there
        self.assertIn("--force", label)
        self.assertTrue(issue.startswith("gh issue create --label weekly-check --title "), issue)
        title = issue.split(" --title ")[1].split(" --body-file ")[0]
        today = subprocess.run(["date", "+%F"], capture_output=True, text=True).stdout.strip()
        self.assertIn(today, title)
        self.assertIn(f"{before[:7]}..{after[:7]}", title)
        self.assertIn("3 changes no test notices", title)
        self.assertIn("1 fuzz target broke", title)
        body = (self.root / "issue-body.md").read_text()
        [report] = self.reports()
        self.assertIn(str(report), body)                              # where the whole report is
        self.assertIn("merged this week", body)                       # the commits checked
        # each change no test notices: file, function, line, before and after
        self.assertIn("kiz-core/kiz_core/x.py", body)
        self.assertRegex(body, r"`f`, line 8\b")
        self.assertIn("-    return a < b\n+    return a <= b", body)
        self.assertRegex(body, r"`g`, line 2\b.*no test runs it")
        self.assertIn("-    return 1\n+    return 2", body)
        self.assertIn("scripts/a.sh", body)
        self.assertRegex(body, r"`run`, line 7\b")
        self.assertIn("-  [[ $x == 1 ]]\n+  [[ $x != 1 ]]", body)
        # each fuzz target that broke: where, which exception, and where its input is kept, but not the input
        self.assertIn("config", body)
        self.assertIn("ValueError", body)
        self.assertIn("kiz_core/config.py:40", body)
        self.assertIn(f"{self.state()}/weekly/kiz-fuzz-crashes-t/config/crash-1", body)
        self.assertIn("kiz-core/fuzz/crashes/config/", body)
        self.assertNotIn("TOKEN-FROM-THE-INPUT", body)
        self.assertNotIn("/tmp/kiz-ci.x", body)                        # the clone's folder, gone: not a place to look
        self.assertIn("https://github.com/example/kiz/issues/7", r.stderr.splitlines()[-1])
        self.assertIn("https://github.com/example/kiz/issues/7", report.read_text())

    def test_weekly_issue_says_what_could_not_be_checked(self):
        git = self.ci_repo()
        self.week_on_github(git)
        r = self.dev("weekly", MUTATE_RC="1")
        self.assertEqual(r.returncode, 1, r.stdout)
        [issue] = [c for c in self.gh_calls() if c.startswith("gh issue create")]
        self.assertIn("not all checked", issue)
        body = (self.root / "issue-body.md").read_text()
        self.assertIn("mutmut did not finish checking 1 changes of what changed", body)
        self.assertIn("mutate: the tests do not pass before any change", body)
        self.assertNotIn("KEEP-OUT", body)                               # only the tools' own words of what failed
        self.assertNotIn("mutate stand-in: its own last word", body)

    def test_weekly_files_no_issue_when_it_found_nothing_or_could_not_start(self):
        git = self.ci_repo()
        self.week_on_github(git)
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.gh_calls(), [])
        shutil.rmtree(Path(self.tmp.name) / "github.git")
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "later"], check=True)
        r = self.dev("weekly", MUTATE_RC="3")
        self.assertEqual(r.returncode, 1)   # fetch failed: nothing checked, nothing to file
        self.assertEqual(self.gh_calls(), [])

    def test_weekly_keeps_what_it_found_when_the_issue_cannot_be_filed(self):
        # offline, or gh not signed in: the week is checked (and filed) again next time, and it can be filed by hand
        git = self.ci_repo()
        before, after = self.week_on_github(git)
        for env in ({"GH_ISSUE_RC": "1"}, {"GH_LABEL_RC": "1"}):
            with self.subTest(env=env):
                (self.root / "calls.log").unlink(missing_ok=True)
                r = self.dev("weekly", MUTATE_RC="3", **env)
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertEqual((self.state() / "weekly-base").read_text().strip(), before)
                report = self.reports()[-1]
                self.assertIn("kiz_core.x.x_f__mutmut_1", report.read_text())
                said = r.stderr.splitlines()[-1]
                self.assertTrue(said.startswith("dev weekly: FAILURE"), r.stderr)
                hand = [l for l in r.stderr.splitlines() if "gh issue create" in l]
                self.assertEqual(len(hand), 1, r.stderr)
                body_file = hand[0].split("--body-file ")[1].split()[0]
                self.assertIn("kiz_core/x.py", Path(body_file).read_text())
                self.assertTrue(Path(body_file).is_relative_to(self.state()))   # kept with the report
        r = self.dev("weekly", MUTATE_RC="3")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), after)

    def test_weekly_issue_takes_only_what_the_tools_say_of_themselves(self):
        # a fuzz input shows in the exception's message, which may run over lines; a test's output may say anything:
        # neither goes to a public issue
        git = self.ci_repo()
        self.week_on_github(git)
        (self.root / "fuzz-says.txt").write_text(
            "fuzz config: BROKEN (Atheris exit 1)\n"
            "    | Traceback (most recent call last):\n"
            '    |   File "/tmp/kiz-ci.x/kiz/kiz-core/kiz_core/config.py", line 40, in parse\n'
            "    | StopIteration: FROM-THE-INPUT-1\n"
            "    | ValueError FROM-THE-INPUT-2\n"
            '    |   File "x", line 1, in FROM_THE_INPUT_3\n'
            '    |   File "/x/kiz-core/FROM-THE-INPUT-4 a.py", line 1, in f\n'
            "    |   the input: FROM-THE-INPUT-5\n"
            "    | fuzz config: FROM-THE-INPUT-6\n"
            "  raised: StopIteration\n"
            "  where: kiz_core/config.py:40 in parse\n"
            "  the input: $KIZ_FUZZ_CRASHES/kiz-fuzz-crashes-t/config/crash 1\n"
            "fuzz otlp_gateway: the corpus has links (kiz-core/fuzz/corpus/otlp_gateway/a): remove them\n")
        (self.root / "mutate-fails.txt").write_text(
            "mutate: the tests do not pass before any change:\n"
            "AssertionError: TEST-OUTPUT did not finish checking\n"
            "mutate kiz_core/x.py: mutmut did not finish checking 1 changes of what changed: kiz_core.x.x_f__mutmut_2 (not checked)\n")
        r = self.dev("weekly", FUZZ_RC="1", MUTATE_RC="1")
        self.assertEqual(r.returncode, 1, r.stdout)
        body = (self.root / "issue-body.md").read_text()
        for word in ("FROM-THE-INPUT", "FROM_THE_INPUT", "TEST-OUTPUT"):
            self.assertNotIn(word, body)
        self.assertIn("`StopIteration`", body)
        self.assertIn("`kiz-core/kiz_core/config.py:40` in `parse`", body)
        self.assertIn("fuzz otlp_gateway: the corpus has links", body)           # a target that could not run
        self.assertIn("mutmut did not finish checking 1 changes", body)
        crash = f"{self.state()}/weekly/kiz-fuzz-crashes-t/config/crash 1"
        self.assertIn(f"cp '{crash}' kiz-core/fuzz/crashes/config/", body)      # a command that runs as written

    def test_weekly_files_no_issue_when_fuzz_and_mutation_could_not_run_here(self):
        # uv missing: nothing was checked, so there is nothing for a later conversation to fix in kiz
        git = self.ci_repo()
        before, _ = self.week_on_github(git)
        (self.root / "fuzz-says.txt").write_text("fuzz: uv is not installed, so Atheris cannot run (https://docs.astral.sh/uv/)\n")
        (self.root / "mutate-fails.txt").write_text(
            "mutate: uv is not installed, so mutmut cannot run (https://docs.astral.sh/uv/)\n")
        r = self.dev("weekly", FUZZ_RC="1", MUTATE_RC="1")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual(self.gh_calls(), [])
        self.assertIn("could not run here", r.stderr)
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), before)

    def test_weekly_issue_names_every_line_a_change_may_be_on(self):
        git = self.ci_repo()
        self.week_on_github(git)
        (self.root / "kiz-core" / "kiz_core" / "x.py").write_text(
            "def f(a, b):\n    if a:\n        return a < b\n    else:\n        return a < b\n\n\nclass C:\n    def m(self):\n"
            "        return 1\n")
        subprocess.run([*git, "commit", "-qam", "same line twice"], check=True)
        subprocess.run([*git, "push", "-q", "-f", "origin", "HEAD:refs/heads/main"], check=True)
        (self.root / "mutate-says.txt").write_text(
            "mutate kiz_core/x.py: with tests.test_x\n--- survived: kiz_core.x.x_f__mutmut_1\n-        return a < b\n+        return a <= b\n"
            "--- survived: kiz_core.x.xǁCǁm__mutmut_1\n-        return 1\n+        return 2\n")
        r = self.dev("weekly", MUTATE_RC="3")
        self.assertEqual(r.returncode, 3, r.stderr)
        body = (self.root / "issue-body.md").read_text()
        self.assertRegex(body, r"`f`, line 3 or 5\b")
        self.assertRegex(body, r"`C.m`, line 10\b")

    def test_weekly_issue_body_fits_githubs_limit(self):
        git = self.ci_repo()
        self.week_on_github(git)
        many = "".join(f"--- survived: run, line {i}\n-  [[ $x == {i} ]]\n+  [[ $x != {i} ]]\n" for i in range(1, 3001))
        (self.root / "mutate-says.txt").write_text("mutate scripts/a.sh: with 2 tests\n" + many)
        r = self.dev("weekly", MUTATE_RC="3")
        self.assertEqual(r.returncode, 3, r.stderr)
        body = (self.root / "issue-body.md").read_text()
        self.assertLessEqual(len(body), 65536)
        self.assertIn("`run`, line 1: survived", body)
        self.assertRegex(body, r"\d+ more not shown here")
        self.assertIn(str(self.reports()[-1]), body.rsplit("not shown here", 1)[1])
        # the commits count too: a subject as long as the limit leaves the findings' count and the report
        subprocess.run([*git, "switch", "-q", "--discard-changes", "--detach", "refs/remotes/origin/main"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x" * 70000], check=True)
        subprocess.run([*git, "push", "-q", "origin", "HEAD:refs/heads/main"], check=True)
        r = self.dev("weekly", MUTATE_RC="3")
        self.assertEqual(r.returncode, 3, r.stderr)
        body = (self.root / "issue-body.md").read_text()
        self.assertLessEqual(len(body), 65536)
        self.assertIn(str(self.reports()[-1]), body.rsplit("not shown here", 1)[1])

    def test_weekly_issue_cut_at_githubs_limit_still_says_what_broke_and_what_was_not_checked(self):
        # issue #120: 590 changes filled the body, and the short sections after them were cut
        git = self.ci_repo()
        self.week_on_github(git)
        many = "".join(f"--- survived: run, line {i}\n-  [[ $x == {i} ]]\n+  [[ $x != {i} ]]\n" for i in range(1, 3001))
        (self.root / "mutate-fails.txt").write_text(
            "mutate scripts/a.sh: with 2 tests\n" + many +
            "mutate kiz_core/x.py: mutmut did not finish checking 1 changes of what changed: kiz_core.x.x_f__mutmut_2 (not checked)\n")
        r = self.dev("weekly", FUZZ_RC="1", MUTATE_RC="1")
        self.assertEqual(r.returncode, 1, r.stdout)
        body = (self.root / "issue-body.md").read_text()
        self.assertLessEqual(len(body), 65536)
        self.assertRegex(body, r"\d+ more not shown here")
        self.assertIn("fuzz target `config`: `ValueError`", body)
        self.assertIn("mutmut did not finish checking 1 changes", body)
        self.assertLess(body.index("## Not checked"), body.index("## Changes no test notices"))

    def test_weekly_that_finds_nothing_succeeds_and_moves_its_base_on(self):
        git = self.ci_repo()
        _, after = self.week_on_github(git)
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), after)
        self.assertIn("dev weekly: SUCCESS", r.stdout.splitlines()[-1])

    def test_weekly_keeps_its_base_when_a_target_broke_or_the_mutation_could_not_check(self):
        # the same week is checked again next time: a broken target stays in the report until it is fixed, and
        # what could not be checked is not taken as checked
        git = self.ci_repo()
        before, _ = self.week_on_github(git)
        for env, word in (({"FUZZ_RC": "1"}, "BROKEN"), ({"FUZZ_RC": "2"}, "FAILURE"), ({"MUTATE_RC": "1"}, "FAILURE"),
                          ({"MUTATE_RC": "2"}, "FAILURE"), ({"FUZZ_RC": "1", "MUTATE_RC": "3"}, "kiz_core.x.x_f__mutmut_1")):
            with self.subTest(env=env):
                (self.root / "calls.log").unlink(missing_ok=True)
                r = self.dev("weekly", **env)
                self.assertEqual(r.returncode, 1, r.stdout)
                [fuzz] = self.weekly_runs("fuzz")                        # both run whatever the other found
                self.assertEqual(len(self.weekly_runs("mutation")), 1)
                self.assertFalse(self.clone_of(fuzz).exists())
                self.assertEqual((self.state() / "weekly-base").read_text().strip(), before)
                report = self.reports()[-1]
                self.assertIn(word, report.read_text())
                self.assertIn("mutate stand-in: its own last word", report.read_text())
                self.assertTrue(r.stderr.splitlines()[-1].startswith("dev weekly: FAILURE"), r.stderr)
                self.assertIn(str(report), r.stderr.splitlines()[-1])

    def stopped(self, command, during, sig, whole_group, **env):
        """./dev <command>, stopped by sig while <during> (a tool and its first arguments) runs: (exit status, all it
        said, in order). whole_group: as systemd and Ctrl-C do; else only ./dev gets it, as with kill <pid>."""
        tool, _, args = during.partition(" ")
        held = Path(self.tmp.name) / "held"
        held.unlink(missing_ok=True)
        real = self.root / "bin" / tool
        before = real.read_text()
        self._exe(real.with_name(f"{tool}.before"), before)
        self._exe(real, f'#!/usr/bin/env bash\n[[ "$*" == "{args}"* ]] || exec "$0.before" "$@"\n: > "{held}.new" && mv "{held}.new" "{held}"\n'
                  f'while [[ -e "{held}" ]]; do sleep 0.1; done\n')
        # ./dev test's own runs start with SIGINT ignored, which bash would pass on: a terminal's does not
        p = subprocess.Popen([str(self.root / "dev"), command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, env={**self.env, **env}, cwd=tempfile.gettempdir(), start_new_session=True,
                             preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        try:
            end = time.monotonic() + 30
            while not held.exists():
                self.assertIsNone(p.poll(), f"./dev {command} ended before {during} ran")
                self.assertLess(time.monotonic(), end, f"{during} never ran")
                time.sleep(0.05)
            if whole_group:
                os.killpg(p.pid, sig)
            else:
                p.send_signal(sig)
                time.sleep(0.3)
                held.unlink()   # what it ran ends by itself, some time later
            out, _ = p.communicate(timeout=30)
        finally:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            real.write_text(before)
        return p.returncode, out

    def test_weekly_that_was_stopped_never_says_it_succeeded(self):
        # 2026-12-30: stopped 8 minutes in, its report ended "SUCCESS: ... a test notices every change"
        git = self.ci_repo()
        before, _ = self.week_on_github(git)
        for during, env in (("python3 -m fuzz.run", {}), ("python3 -m mutation.run", {}),
                            ("gh issue create", {"MUTATE_RC": "3"})):   # while it files what it found
            for sig, whole_group in ((signal.SIGTERM, True), (signal.SIGTERM, False), (signal.SIGINT, True)):
                with self.subTest(during=during, sig=sig.name, whole_group=whole_group):
                    status, seen = self.stopped("weekly", during, sig, whole_group, **env)
                    self.assertNotEqual(status, 0)
                    [report] = self.reports()
                    for text in (seen, report.read_text()):
                        self.assertNotIn("SUCCESS", text)
                        self.assertNotIn("no test notices the changes listed above", text)
                        self.assertTrue(text.splitlines()[-1].startswith("dev weekly: FAILURE: "), text)
                    self.assertIn("FAILURE: stopped before its end", report.read_text().splitlines()[-1])
                    self.assertIn(str(report), seen.splitlines()[-1])
                    self.assertEqual((self.state() / "weekly-base").read_text().strip(), before)   # checked again
                    self.assertEqual(list(Path(self.env["TMPDIR"]).glob("kiz-ci.*")), [])          # the clone is removed

    def test_ci_that_was_stopped_never_says_it_succeeded(self):
        self.ci_repo()
        for sig, whole_group in ((signal.SIGTERM, True), (signal.SIGTERM, False), (signal.SIGINT, True)):
            with self.subTest(sig=sig.name, whole_group=whole_group):
                status, seen = self.stopped("ci", "uv", sig, whole_group)
                self.assertNotEqual(status, 0)
                self.assertNotIn("SUCCESS", seen)
                # its own last word: ./dev test, not stopped with it, may still say something below
                said = [line for line in seen.splitlines() if line.startswith("dev ci: ")]
                self.assertRegex(said[-1], r"^dev ci: FAILURE: .* \(stopped before its end")
                self.assertEqual(list(Path(self.env["TMPDIR"]).glob("kiz-ci.*")), [])

    def test_weekly_first_run_starts_from_main_as_it_was_a_week_ago(self):
        # main a week ago, not a commit of a branch merged since (--first-parent)
        git = self.ci_repo()
        def at(days):
            return {**os.environ, "GIT_COMMITTER_DATE": f"@{int(time.time()) - days * 86400}"}
        subprocess.run([*git, "commit", "-q", "--amend", "--no-edit"], check=True, env=at(20))
        week_ago = self.rev(git)
        subprocess.run([*git, "switch", "-q", "-c", "branch"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "on a branch ten days ago"], check=True, env=at(10))
        subprocess.run([*git, "switch", "-q", "-"], check=True)
        subprocess.run([*git, "merge", "-q", "--no-ff", "-m", "merged three days ago", "branch"], check=True, env=at(3))
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "today"], check=True)
        self.github(git)
        # a first run that broke: the next one starts from the same main, not from the week before it
        r = self.dev("weekly", FUZZ_RC="1")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), week_ago)
        (self.root / "calls.log").unlink()
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"mutation base={week_ago}", self.calls())
        self.assertIn(f"fuzz base={week_ago}", self.calls())
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), self.rev(git))

    def test_weekly_keeps_the_main_checked_last_when_the_new_one_cannot_be_written_or_the_clone_removed(self):
        git = self.ci_repo()
        before, _ = self.week_on_github(git)
        (self.state() / "weekly-base.new").mkdir()   # where the new one is written first: cannot be
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), before)
        self.assertTrue(r.stderr.splitlines()[-1].startswith("dev weekly: FAILURE"), r.stderr)
        (self.state() / "weekly-base.new").rmdir()
        # the clone cannot be removed (a test left a folder read only): the run says it failed, so it does not move on
        self._exe(self.root / "bin" / "rm", '#!/usr/bin/env bash\nexit 1\n')
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("the clone could not be removed", r.stderr)
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), before)

    def test_weekly_keeps_its_state_in_the_home_folder_without_xdg_state_home_and_starts_a_young_main_at_its_root(self):
        git = self.ci_repo()
        self.github(git)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "today"], check=True)
        subprocess.run([*git, "push", "-q", "origin", "HEAD:refs/heads/main"], check=True)
        home = Path(self.tmp.name) / "home"
        env = {k: v for k, v in self.env.items() if k != "XDG_STATE_HOME"}
        r = subprocess.run([str(self.root / "dev"), "weekly"], capture_output=True, text=True, timeout=60,
                           env={**env, "HOME": str(home)}, cwd=tempfile.gettempdir())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((home / ".local/state/kiz-dev/weekly-base").read_text().strip(), self.rev(git))
        # main is younger than a week here: from its first commit
        self.assertIn(f"mutation base={self.rev(git, 'HEAD~1')}", self.calls())

    def test_weekly_stops_when_main_cannot_be_fetched_or_no_longer_holds_its_base(self):
        git = self.ci_repo()
        before, _ = self.week_on_github(git)
        shutil.rmtree(Path(self.tmp.name) / "github.git")
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 1)
        self.assertIn("dev weekly: git fetch origin failed", r.stderr)
        self.assertEqual(self.weekly_runs("fuzz") + self.weekly_runs("mutation"), [])
        self.assertEqual((self.state() / "weekly-base").read_text().strip(), before)
        # GitHub's main rewritten (a force push), or the file spoilt: what changed since is not known, and a run from
        # another base would check another week
        subprocess.run([*git, "remote", "remove", "origin"], check=True)
        self.github(git)   # a GitHub stand-in again
        elsewhere = subprocess.run([*git, "commit-tree", "-m", "not on main", "HEAD^{tree}"], capture_output=True,
                                   text=True, check=True).stdout.strip()
        for stored in (elsewhere, "not a commit", "0" * 40):
            with self.subTest(stored=stored):
                (self.state() / "weekly-base").write_text(stored + "\n")
                r = self.dev("weekly")
                self.assertEqual(r.returncode, 1)
                self.assertTrue(r.stderr.startswith("dev weekly: the main checked last"), r.stderr)
                self.assertIn(str(self.state() / "weekly-base"), r.stderr)
                self.assertEqual(self.weekly_runs("fuzz") + self.weekly_runs("mutation"), [])
                self.assertEqual((self.state() / "weekly-base").read_text(), stored + "\n")
        # the command it gives starts the next run from main as it is now, even when this folder's reflog of
        # origin/main still holds the history main had before it was rewritten
        ten_days_ago = {**os.environ, "GIT_COMMITTER_DATE": f"{int(time.time()) - 10 * 86400} +0000"}
        head = self.rev(git, "origin/main")
        subprocess.run([*git, "update-ref", "refs/remotes/origin/main", elsewhere], check=True, env=ten_days_ago)
        subprocess.run([*git, "update-ref", "refs/remotes/origin/main", head], check=True)
        (self.state() / "weekly-base").write_text(elsewhere + "\n")
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 1)
        subprocess.run(["bash", "-c", r.stderr.splitlines()[-1].strip()], check=True)
        r = self.dev("weekly")
        self.assertNotIn("the main checked last", r.stderr)
        self.assertEqual(r.returncode, 0, r.stderr)

    def wait_for(self, what, seconds=30):
        end = time.time() + seconds
        while not what():
            self.assertLess(time.time(), end, "waited too long")
            time.sleep(0.1)

    @unittest.skipUnless(sys.platform == "linux", "Linux only: ./dev ci mac runs this module on macOS, which has no flock (./dev waits for nothing there)")
    @needs("flock", "install util-linux")
    def test_weekly_and_ci_wait_for_each_other(self):
        # two heavy runs at once time out where one alone does not: the weekly run waits for a ./dev ci, and a
        # ./dev ci started during the weekly run waits for it, saying so
        (Path(self.tmp.name) / "system" / "flock").symlink_to(shutil.which("flock"))
        git = self.ci_repo()
        self.assertFalse(self.state().exists())
        r = self.dev("ci", LEAVE="1")   # no state folder yet: ./dev ci makes it for its lock
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("waiting", r.stderr)
        self.week_on_github(git)
        # what a test of that ./dev ci left running does not hold the lock
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("waiting", r.stderr)
        subprocess.run([*git, "switch", "-q", "--discard-changes", "--detach", "refs/remotes/origin/main"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "the week after"], check=True)
        subprocess.run([*git, "push", "-q", "origin", "HEAD:refs/heads/main"], check=True)
        lock = self.state() / "heavy.lock"
        held = subprocess.Popen(["flock", "-s", str(lock), "sleep", "60"], start_new_session=True)   # its sleep too
        try:
            self.wait_for(lock.exists)
            # a weekly run waits for a ./dev ci (here: an earlier commit's, which holds the lock shared)
            out = Path(self.tmp.name) / "weekly.out"
            with open(out, "w") as f:
                (self.root / "calls.log").unlink()
                weekly = subprocess.Popen([str(self.root / "dev"), "weekly"], stdout=f, stderr=subprocess.STDOUT,
                                          env=self.env, cwd=tempfile.gettempdir())
                self.wait_for(lambda: "dev weekly: waiting until" in out.read_text())
                time.sleep(1)
                self.assertEqual(self.weekly_runs("fuzz"), [])
                os.killpg(held.pid, 9)
                held.wait()
                self.assertEqual(weekly.wait(timeout=60), 0, out.read_text())
        finally:
            if held.poll() is None:
                os.killpg(held.pid, 9)
                held.wait()
        # a ./dev ci waits for a weekly run, all through it (here: while its fuzz runs)
        subprocess.run([*git, "switch", "-q", "--discard-changes", "--detach", "refs/remotes/origin/main"], check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "next week"], check=True)
        subprocess.run([*git, "push", "-q", "origin", "HEAD:refs/heads/main"], check=True)
        hold = Path(self.tmp.name) / "hold"
        hold.write_text("")
        (self.root / "calls.log").unlink()
        weekly = subprocess.Popen([str(self.root / "dev"), "weekly"], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, env={**self.env, "HOLD": str(hold)}, cwd=tempfile.gettempdir())
        try:
            self.wait_for(lambda: self.weekly_runs("fuzz"))
            out = Path(self.tmp.name) / "ci.out"
            with open(out, "w") as f:
                ci = subprocess.Popen([str(self.root / "dev"), "ci"], stdout=f, stderr=subprocess.STDOUT, env=self.env,
                                      cwd=tempfile.gettempdir())
                self.wait_for(lambda: "dev ci: waiting until" in out.read_text())
                time.sleep(1)
                self.assertNotIn("tests.parallel", "\n".join(self.calls()))
                hold.unlink()
                self.assertEqual(weekly.wait(timeout=60), 0)
                self.assertEqual(ci.wait(timeout=60), 0, out.read_text())
            self.assertIn("tests.parallel", "\n".join(self.calls()))
        finally:
            hold.unlink(missing_ok=True)
            weekly.kill()
            weekly.wait()
        # what the weekly run's fuzz or mutation left running does not hold the lock either
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "a week later"], check=True)
        subprocess.run([*git, "push", "-q", "origin", "HEAD:refs/heads/main"], check=True)
        r = self.dev("weekly", LEAVE="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.dev("ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("waiting", r.stderr)

    @unittest.skipUnless(sys.platform == "linux", "Linux only: ./dev ci mac runs this module on macOS, which has no flock (./dev waits for nothing there)")
    @needs("flock", "install util-linux")
    def test_test_fuzz_mutate_and_ci_run_one_at_a_time(self):
        # each takes most of the PC (2027-01-01: load average over 31): the second waits, saying so, and the
        # ./dev test that ./dev ci runs inside does not wait for its own ./dev ci
        (Path(self.tmp.name) / "system" / "flock").symlink_to(shutil.which("flock"))
        self.ci_repo()
        r = self.dev("ci")   # ends: its ./dev test did not wait for it
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("waiting", r.stderr)
        ran = {"test": "tests.parallel", "fuzz": "fuzz.run", "mutate": "mutation.run", "ci": "tests.parallel"}
        for command, started in ran.items():
            with self.subTest(command=command):
                held = subprocess.Popen(["flock", str(self.state() / "heavy.lock"), "sleep", "60"], start_new_session=True)
                try:
                    self.wait_for(lambda: subprocess.run(["flock", "-n", str(self.state() / "heavy.lock"), "true"]).returncode)
                    (self.root / "calls.log").write_text("")
                    out = Path(self.tmp.name) / f"{command}.out"
                    with open(out, "w") as f:
                        p = subprocess.Popen([str(self.root / "dev"), command], stdout=f, stderr=subprocess.STDOUT,
                                             env=self.env, cwd=tempfile.gettempdir())
                        self.wait_for(lambda: f"dev {command}: waiting until" in out.read_text())
                        time.sleep(0.5)
                        self.assertNotIn(started, "\n".join(self.calls()))
                        os.killpg(held.pid, 9)
                        held.wait()
                        self.assertEqual(p.wait(timeout=60), 0, out.read_text())
                    self.assertIn(started, "\n".join(self.calls()))
                finally:
                    if held.poll() is None:
                        os.killpg(held.pid, 9)
                        held.wait()
        # held all through the run, and not by what a test leaves running after it
        hold = Path(self.tmp.name) / "hold"
        hold.write_text("")
        (self.root / "calls.log").write_text("")
        fuzz = subprocess.Popen([str(self.root / "dev"), "fuzz"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={**self.env, "HOLD": str(hold)}, cwd=tempfile.gettempdir())
        try:
            self.wait_for(lambda: "fuzz.run" in "\n".join(self.calls()))
            self.assertNotEqual(subprocess.run(["flock", "-n", str(self.state() / "heavy.lock"), "true"]).returncode, 0)
        finally:
            hold.unlink()
            fuzz.wait(timeout=30)
        # only ./dev itself killed: the tests it started go on, and still hold the lock until they end
        for command in ("test", "ci"):
            with self.subTest(killed=command):
                hold.write_text("")
                (self.root / "calls.log").write_text("")
                test = subprocess.Popen([str(self.root / "dev"), command], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, env={**self.env, "HOLD_TESTS": str(hold)},
                                        cwd=tempfile.gettempdir())
                try:
                    self.wait_for(lambda: "tests.parallel" in "\n".join(self.calls()))
                    test.kill()
                    test.wait(timeout=30)
                    self.assertNotEqual(
                        subprocess.run(["flock", "-n", str(self.state() / "heavy.lock"), "true"]).returncode, 0)
                finally:
                    hold.unlink()
                self.wait_for(
                    lambda: subprocess.run(["flock", "-n", str(self.state() / "heavy.lock"), "true"]).returncode == 0)
        # inside a ./dev ci of an earlier commit, which holds the lock shared and sets only KIZ_DEV_CI: no wait for it
        held = subprocess.Popen(["flock", "-s", str(self.state() / "heavy.lock"), "sleep", "60"], start_new_session=True)
        try:
            self.wait_for(lambda: subprocess.run(["flock", "-n", str(self.state() / "heavy.lock"), "true"]).returncode)
            r = self.dev("test", KIZ_DEV_CI="1")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("waiting", r.stderr)
        finally:
            os.killpg(held.pid, 9)
            held.wait()
        r = self.dev("test", LEAVE="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(subprocess.run(["flock", "-n", str(self.state() / "heavy.lock"), "true"]).returncode, 0)

    @unittest.skipUnless(sys.platform == "linux", "Linux only: ./dev ci mac runs this module on macOS, which has no flock (./dev waits for nothing there)")
    @needs("flock", "install util-linux")
    def test_what_git_leaves_running_does_not_hold_the_lock(self):
        # git fetch may start its maintenance in the background (gc --auto), past ./dev weekly's end
        (Path(self.tmp.name) / "system" / "flock").symlink_to(shutil.which("flock"))
        real = shutil.which("git")
        self._exe(self.root / "bin" / "git", f'#!/usr/bin/env bash\n[[ "$1" == fetch || "$1" == clone ]] && '
                  '{ sleep 30 </dev/null >/dev/null 2>&1 & }\n'
                  f'exec {real} "$@"\n')
        git = self.ci_repo()
        self.week_on_github(git)
        r = self.dev("weekly")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.dev("ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("waiting", r.stderr)
        r = self.dev("weekly")   # nothing new: it still fetched, and left its git behind
        self.assertNotIn("waiting", r.stderr)
        r = self.dev("ci")
        self.assertNotIn("waiting", r.stderr)

    def test_weekly_install_runs_it_weekly_from_this_folder_with_a_user_timer(self):
        self._exe(self.root / "bin" / "systemctl", LOGGING_TOOL.format(name="systemctl", var="SYSTEMCTL"))
        path = f"{self.env['PATH']}:/mnt/c/Program Files/x%y"   # WSL hands Windows' folders over, spaces and all
        r = self.dev("weekly", "install", PATH=path)
        self.assertEqual(r.returncode, 0, r.stderr)
        units = Path(self.env["XDG_CONFIG_HOME"]) / "systemd" / "user"
        service = (units / "kiz-dev-weekly.service").read_text()
        timer = (units / "kiz-dev-weekly.timer").read_text()
        self.assertIn("Type=oneshot\n", service)
        self.assertIn(f"WorkingDirectory={self.root}\n", service)
        self.assertIn(f'ExecStart="{self.root}/dev" weekly\n', service)
        self.assertIn('Environment="PATH=' + path.replace("%", "%%") + '"\n', service)   # the tools found as here
        # the state (the main checked last, the lock ./dev ci shares) as this shell finds it
        self.assertIn(f'Environment="XDG_STATE_HOME={self.env["XDG_STATE_HOME"]}"\n', service)
        self.assertIn("SuccessExitStatus=3\n", service)   # a change no test notices is in the report, no failure
        self.assertIn("OnCalendar=weekly\n", timer)
        self.assertIn("Persistent=true\n", timer)          # a week the PC was off runs at its next start
        self.assertIn("[Install]\nWantedBy=timers.target\n", timer)
        self.assertEqual(self.calls(), ["systemctl --user daemon-reload",
                                        "systemctl --user enable --now kiz-dev-weekly.timer"])
        # again: the same units, enabled again
        r = self.dev("weekly", "install", PATH=path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((units / "kiz-dev-weekly.service").read_text(), service)
        # uninstall: stopped, and the units gone
        (self.root / "calls.log").unlink()
        r = self.dev("weekly", "uninstall")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls(), ["systemctl --user disable --now kiz-dev-weekly.timer",
                                        "systemctl --user daemon-reload"])
        self.assertEqual(list(units.iterdir()), [])
        # systemctl failing is said, in its own words
        self._exe(self.root / "bin" / "systemctl", '#!/usr/bin/env bash\n'
                  'echo "System has not been booted with systemd as init system (PID 1). Can\'t operate." >&2\nexit 1\n')
        r = self.dev("weekly", "install")
        self.assertEqual(r.returncode, 1)
        self.assertIn("System has not been booted with systemd", r.stderr)
        self.assertIn("dev weekly: the timer could not be started", r.stderr)

    def test_weekly_install_writes_to_the_home_folder_without_xdg_config_home(self):
        self._exe(self.root / "bin" / "systemctl", LOGGING_TOOL.format(name="systemctl", var="SYSTEMCTL"))
        home = Path(self.tmp.name) / "home"
        env = {k: v for k, v in self.env.items() if k not in ("XDG_CONFIG_HOME", "XDG_STATE_HOME")}
        r = subprocess.run([str(self.root / "dev"), "weekly", "install"], capture_output=True, text=True, timeout=60,
                           env={**env, "HOME": str(home)}, cwd=tempfile.gettempdir())
        self.assertEqual(r.returncode, 0, r.stderr)
        service = (home / ".config/systemd/user/kiz-dev-weekly.service").read_text()
        self.assertIn(f'Environment="XDG_STATE_HOME={home}/.local/state"\n', service)

    def test_weekly_install_refuses_a_worktree(self):
        # a worktree goes away (an agent's, say): the timer would run a folder that is no more
        git = self.ci_repo()
        self._exe(self.root / "bin" / "systemctl", LOGGING_TOOL.format(name="systemctl", var="SYSTEMCTL"))
        tree = Path(self.tmp.name) / "tree"
        subprocess.run([*git, "worktree", "add", "-q", str(tree)], check=True)
        r = subprocess.run([str(tree / "dev"), "weekly", "install"], capture_output=True, text=True, timeout=60,
                           env=self.env, cwd=tempfile.gettempdir())
        self.assertEqual(r.returncode, 1)
        self.assertIn("dev weekly: install it from the main checkout", r.stderr)
        self.assertIn(str(self.root), r.stderr)
        self.assertFalse((Path(self.env["XDG_CONFIG_HOME"]) / "systemd").exists())
        self.assertEqual(self.calls(), [])

    @unittest.skipUnless(sys.platform == "linux", "Linux only: ./dev ci mac runs this module on macOS, which has no systemd (the weekly timer is a systemd user timer)")
    @needs("systemd-analyze", "systemd (Linux)")
    def test_weekly_install_writes_units_systemd_accepts(self):
        self._exe(self.root / "bin" / "systemctl", LOGGING_TOOL.format(name="systemctl", var="SYSTEMCTL"))
        r = self.dev("weekly", "install", PATH=f"{self.env['PATH']}:/mnt/c/Program Files/x%y")
        self.assertEqual(r.returncode, 0, r.stderr)
        units = Path(self.env["XDG_CONFIG_HOME"]) / "systemd" / "user"
        v = subprocess.run(["systemd-analyze", "--user", "verify", str(units / "kiz-dev-weekly.timer"),
                            str(units / "kiz-dev-weekly.service")], capture_output=True, text=True, timeout=60)
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        self.assertNotIn("kiz-dev-weekly", v.stdout + v.stderr)   # nothing said of the units (a sandbox may say more)
        shown = subprocess.run(["systemd-analyze", "calendar", "weekly"], capture_output=True, text=True)
        self.assertIn("Mon", shown.stdout)

    def test_weekly_usage(self):
        for args in (("weekly", "nope"), ("weekly", "install", "x")):
            r = self.dev(*args)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn("usage: ./dev weekly", r.stderr)

    def test_ci_fails_when_a_check_cannot_run_here(self):
        # a check skipped is not a check passed: ./dev test says "skipped" and goes on, ./dev ci stops
        self.ci_repo()
        for tool, word in (("uvx", "zizmor"), ("docker", "vulnerab"), ("uv", "property tests")):
            with self.subTest(tool=tool):
                (self.root / "bin" / tool).rename(self.root / "bin" / f"{tool}.off")
                try:
                    r = self.dev("ci")
                finally:
                    (self.root / "bin" / f"{tool}.off").rename(self.root / "bin" / tool)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn(word, r.stderr)
                self.assertNotIn("SUCCESS", r.stdout)

    def test_ci_asks_github_about_the_actions_as_the_ci_did(self):
        # zizmor online: known-vulnerable action versions and pinned commits that are not in the action's repository
        self.ci_repo()
        r = self.dev("ci")
        self.assertEqual(r.returncode, 0, r.stderr)
        [zizmor] = [c for c in self.calls() if "zizmor==" in c]
        self.assertNotIn("--offline", zizmor)
        self.assertIn("(with a GitHub token)", zizmor)
        [bandit] = [c for c in self.calls() if "bandit==" in c]
        self.assertNotIn("GitHub token", bandit)                        # only zizmor gets it
        (self.root / "bin" / "gh").unlink()                             # no gh signed in: not checked, so not passed
        r = self.dev("ci")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("gh auth login", r.stderr)

    def test_ci_keeps_a_token_the_developer_exported_from_the_branchs_code(self):
        # the branch's tests and the tools other than zizmor run without the developer's GitHub token
        names = ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
        seen = "".join(f'${{{n}:+ ({n}=${n})}}' for n in names)
        self.ci_repo()
        git = ["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        dev = (self.root / "dev").read_text()   # the branch's ./dev says what it was started with
        self._exe(self.root / "dev", dev.replace("\nset -euo", f'\necho "branch dev $*{seen}" >> {self.root / "calls.log"}\nset -euo', 1))
        for tool in ("python3", "uvx"):          # the branch's tests, and zizmor and Bandit
            self._exe(self.root / "bin" / tool, f'#!/usr/bin/env bash\necho "{tool} $*{seen}" >> "$(dirname "$0")/../calls.log"\n')
        subprocess.run([*git, "commit", "-qam", "say what it saw"], check=True)
        r = self.dev("ci", **{n: f"exported_{n}" for n in names})
        self.assertEqual(r.returncode, 0, r.stderr)
        branch = [c for c in self.calls() if c.startswith(("branch dev test", "python3 -m unittest", "python3 -m tests.parallel")) or "bandit==" in c]
        self.assertEqual(len(branch), 3, self.calls())
        for c in branch:
            self.assertNotIn("TOKEN=", c)
        [zizmor] = [c for c in self.calls() if "zizmor==" in c]
        self.assertTrue(zizmor.endswith(" (GH_TOKEN=gho_stand_in)"), zizmor)   # gh's, and nothing exported

    def test_ci_scans_the_commits_own_image_even_when_the_dev_ec2_runs(self):
        # the dev EC2 builds kiz-core from its own copy of kiz, another commit: ./dev ci builds the one it checks
        self.ci_repo()
        r = self.dev("ci", EC2_STATE="running")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz self-scan", self.calls())
        self.assertFalse([c for c in self.calls() if c.startswith("dev-ec2.sh ssh")])

    def test_ci_runs_in_the_clone_whatever_cdpath_says(self):
        # CDPATH naming this folder would send "cd kiz-core" here, to its uncommitted files
        self.ci_repo()
        (self.root / "probe.txt").write_text("not committed\n")
        r = self.dev("ci", CDPATH=str(self.root))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.ci_runs()[0].endswith("probe=committed"), self.ci_runs())

    def test_ci_says_passed_only_once_the_clone_is_gone(self):
        self.ci_repo()
        self._exe(self.root / "bin" / "python3", '#!/usr/bin/env bash\n'   # a test that leaves a folder it cannot remove
                  'mkdir -p ../stuck && : > ../stuck/f && chmod 500 ../stuck\n'
                  'echo "python3 $* @ $PWD" >> "$(dirname "$0")/../calls.log"\n')
        tmpdir = Path(self.tmp.name) / "a b;c\\d"                       # the copied command must quote the folder
        tmpdir.mkdir()
        r = self.dev("ci", TMPDIR=str(tmpdir))
        where = Path(self.ci_runs()[0].split(" @ ")[1]).parent        # the clone
        self.addCleanup(shutil.rmtree, where.parent, ignore_errors=True)   # with the folder ./dev ci made for it
        self.addCleanup(subprocess.run, ["chmod", "-R", "u+w", str(where.parent)], capture_output=True)  # if left
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("SUCCESS", r.stdout)
        # what is left, and the command that removes it by hand
        [cmd] = re.findall(r"removed: (.+) \(a test left", r.stderr)
        self.assertEqual(where.parent.parent, tmpdir)
        subprocess.run(["bash", "-c", cmd], check=True, cwd=self.tmp.name)
        self.assertTrue(tmpdir.exists())
        self.assertFalse(where.parent.exists())
        self.assertEqual(r.stderr.splitlines()[-1], f"dev ci: FAILURE: {self.head()} ci (see above)")

    def test_ci_of_a_branch_checks_that_branch(self):
        git = self.ci_repo()
        subprocess.run([*git, "switch", "-qc", "other"], check=True)
        (self.root / "probe.txt").write_text("other\n")
        subprocess.run([*git, "commit", "-qam", "other"], check=True)
        subprocess.run([*git, "switch", "-q", "-"], check=True)
        r = self.dev("ci", "other")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.ci_runs()[0].endswith("probe=other"), self.ci_runs())
        r = self.dev("ci", "no-such-branch")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no-such-branch", r.stderr)

    def test_ci_of_a_commit_on_no_branch_checks_it(self):
        # a clone brings branches and tags only: a commit another ref points to (a PR's, a stash's) is fetched too
        git = self.ci_repo()
        (self.root / "probe.txt").write_text("elsewhere\n")
        commit = subprocess.run([*git, "stash", "create"], capture_output=True, text=True, check=True).stdout.strip()
        subprocess.run([*git, "update-ref", "refs/pull/1/head", commit], check=True)
        r = self.dev("ci", "refs/pull/1/head")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.ci_runs()[0].endswith("probe=elsewhere"), self.ci_runs())

    def test_ci_fails_when_a_check_fails_and_still_removes_the_clone(self):
        self.ci_repo()
        r = self.dev("ci", FAIL_PYTHON3="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("SUCCESS", r.stdout)
        self.assertEqual(r.stderr.splitlines()[-1], f"dev ci: FAILURE: {self.head()} ci (see above)")
        where = Path(self.ci_runs()[0].split(" @ ")[1].split(" probe=")[0])
        self.assertFalse(where.parent.exists())
        seen = self.dev_seen("ci", FAIL_PYTHON3="1")
        self.assertNotEqual(seen.returncode, 0)
        self.assertEqual(seen.stdout.splitlines()[-1], f"dev ci: FAILURE: {self.head()} ci (see above)")

    def test_ci_says_failure_last_when_the_clone_cannot_be_made(self):
        # ./dev ci stops before any check (git cannot clone): still the verdict last, and no clone folder left behind
        self.ci_repo()
        real = shutil.which("git")
        self._exe(self.root / "bin" / "git", f'#!/usr/bin/env bash\n[[ "$1" == clone ]] && '
                  '{ echo "fatal: stand-in clone failure" >&2; exit 128; }\n'
                  f'exec {real} "$@"\n')
        tmpdir = Path(self.tmp.name) / "tmp"
        tmpdir.mkdir()
        seen = self.dev_seen("ci", TMPDIR=str(tmpdir))
        self.assertNotEqual(seen.returncode, 0)
        self.assertIn("stand-in clone failure", seen.stdout)
        self.assertEqual(seen.stdout.splitlines()[-1], f"dev ci: FAILURE: {self.head()} ci (see above)")
        self.assertEqual(list(tmpdir.iterdir()), [])

    def test_ci_mac_runs_dev_s_tests_with_bash_3_2_in_a_fresh_clone(self):
        # what GitHub's dev-on-macos job did: ./dev under macOS's /bin/bash 3.2 (a developer runs it on the Mac)
        self.ci_repo()
        mac = Path(self.tmp.name) / "macbin"
        mac.mkdir()
        self._exe(mac / "bash", f'#!{shutil.which("bash")}\n[[ "${{1:-}}" == --version ]] && '
                                '{ echo "GNU bash, version 3.2.57(1)-release (arm64-apple-darwin24)"; exit; }\n'
                                f'exec {shutil.which("bash")} "$@"\n')
        r = self.dev("ci", "mac", DEV_MAC_BASH=str(mac / "bash"))
        self.assertEqual(r.returncode, 0, r.stderr)
        [run] = self.ci_runs()
        self.assertIn("-m unittest tests.test_dev_cli", run)
        self.assertTrue(run.endswith("probe=committed"), run)
        self.assertTrue(r.stdout.splitlines()[-1].startswith("dev ci: SUCCESS: "), r.stdout)
        self.assertNotIn("node --test", "\n".join(self.calls()))      # only what the macOS job ran
        self._exe(mac / "bash5", f'#!{shutil.which("bash")}\necho "GNU bash, version 5.2.21(1)-release"\n')
        r = self.dev("ci", "mac", DEV_MAC_BASH=str(mac / "bash5"))      # not the Mac's /bin/bash 3.2
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("macOS", r.stderr)
        r = self.dev("ci", "mac", DEV_MAC_BASH="bash")                  # a name: PATH would pick some bash
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("full path", r.stderr)

    def test_test_stops_at_the_first_failure(self):
        (self.root / "kiz-core").mkdir()
        r = self.dev("test", FAIL_PYTHON3="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("node", "\n".join(self.calls()))

    def test_vulns_runs_on_the_dev_ec2_never_on_production(self):
        # .kiz-server is production: kiz's own code must not be sent there
        (self.root / ".kiz-server").write_text("ubuntu@prod\n")
        r = self.dev("vulns", EC2_STATE="running", KIZ_SERVER="ubuntu@prod2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("dev-ec2.sh ssh cd ~/kiz && ./kiz self-scan", self.calls())
        self.assertNotIn("ssh", [c.split()[0] for c in self.calls()])   # no plain ssh to .kiz-server
        files = subprocess.run(["tar", "-tf", str(self.root / "sent.tar")], capture_output=True, text=True).stdout
        self.assertEqual(files.split(), ["a.txt"])                       # only the tracked files

    def test_vulns_works_while_a_tracked_file_is_deleted_but_not_committed(self):
        # tar failed on it ("Cannot stat"), so the whole scan failed
        (self.root / "gone.txt").write_text("x\n")
        subprocess.run(["git", "-C", str(self.root), "add", "gone.txt"], check=True)
        (self.root / "gone.txt").unlink()
        for ec2 in ("running", "none"):
            if ec2 == "none":
                self._docker("unix:///var/run/docker.sock")
            r = self.dev("vulns", EC2_STATE=ec2)
            self.assertEqual(r.returncode, 0, r.stderr)
        files = subprocess.run(["tar", "-tf", str(self.root / "sent.tar")], capture_output=True, text=True).stdout
        self.assertEqual(files.split(), ["a.txt"])

    def test_vulns_fails_when_the_dev_ec2_cannot_be_reached(self):
        r = self.dev("vulns", EC2_STATE="running", SSH_RC="255")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("skipped", r.stderr)

    def _docker(self, host):
        # `docker context inspect` answers where the current context sends its commands
        self._exe(self.root / "bin" / "docker", f'#!/usr/bin/env bash\n[[ "$*" == "context inspect"* ]] && echo "{host}"\nexit 0\n')

    def test_vulns_runs_here_when_docker_is_here(self):
        self._docker("unix:///var/run/docker.sock")
        r = self.dev("vulns")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("kiz self-scan", self.calls())

    def test_vulns_refuses_a_docker_that_points_to_another_machine(self):
        # DOCKER_HOST or a Docker context may point at production: the build and scan would run there
        for env, host in (({}, "ssh://ubuntu@prod"), ({"DOCKER_HOST": "ssh://ubuntu@prod"}, "unix:///var/run/docker.sock"),
                          ({"DOCKER_HOST": "tcp://10.0.0.5:2376"}, "unix:///var/run/docker.sock"),
                          # DOCKER_CONTEXT wins over DOCKER_HOST in Docker itself
                          ({"DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONTEXT": "prod"}, "ssh://ubuntu@prod")):
            self._docker(host)
            r = self.dev("vulns", **env)
            self.assertNotEqual(r.returncode, 0, env)
            self.assertNotIn("kiz self-scan", self.calls(), env)
            self.assertIn("another machine", r.stderr, env)

    def test_plain_dev_works_from_another_folder(self):
        r = subprocess.run(["kiz/dev"], capture_output=True, text=True, env=self.env, cwd=self.root.parent, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("./dev test", r.stdout)

    def test_vulns_says_it_skipped_without_docker_and_without_the_dev_ec2(self):
        r = self.dev("vulns", EC2_STATE="stopped")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("skipped", r.stderr)
        self.assertIn("./dev ec2 start", r.stderr)                      # what to do to run it

    DOCKER_ARGS = ('#!/usr/bin/env bash\n[[ "$*" == "context inspect"* ]] && { echo unix:///var/run/docker.sock; exit; }\n'
                   'echo "docker $*" >> "$(dirname "$0")/../calls.log"\n'
                   '[[ "$1" == run ]] && { printf "%s\\n" "$@"; echo "--end--"; } >> "$(dirname "$0")/../runs.log"\n'
                   'exit 0\n')

    def leaks_in_docker(self):
        (self.root / "bin" / "betterleaks").unlink()
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\n" + "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + "\n")
        self._exe(self.root / "bin" / "docker", self.DOCKER_ARGS)

    def docker_runs(self):
        """Each `docker run` as its list of arguments (one per line: a path with spaces stays one argument)."""
        log = self.root / "runs.log"
        runs, cur = [], []
        for line in (log.read_text().splitlines() if log.exists() else []):
            if line == "--end--":
                runs.append(cur); cur = []
            else:
                cur.append(line)
        return runs

    @staticmethod
    def mounts(run):
        return [run[i + 1] for i, a in enumerate(run) if a == "-v"]

    def run_dev(self, where, *args, **env):
        (self.root / "runs.log").unlink(missing_ok=True)
        return subprocess.run([str(where / "dev"), *args], capture_output=True, text=True, env={**self.env, **env},
                              cwd=tempfile.gettempdir(), timeout=60)

    def test_leaks_uses_this_machines_betterleaks_only_at_the_version_versions_env_pins(self):
        # Homebrew moved betterleaks to 2.0.3 (2026-12-30), which has no --pre-commit: every commit stopped. Like
        # ./dev vulns with trivy: this machine's one only at exactly the pinned version, else the pinned image
        self.leaks_in_docker()
        for said, local in (("betterleaks version 1.9.0", True), ("1.9.0", True), ("2.0.3", False),
                            ("betterleaks version 1.9.01", False), ("", False)):
            with self.subTest(said=said):
                self._exe(self.root / "bin" / "betterleaks", '#!/usr/bin/env bash\n'
                          f'[[ "$1" == --version ]] && {{ echo "{said}"; exit 0; }}\n'
                          'echo "betterleaks $*" >> "$(dirname "$0")/../calls.log"\n')
                (self.root / "calls.log").unlink(missing_ok=True)
                (self.root / "runs.log").unlink(missing_ok=True)   # each case's own docker run, not the case before's
                r = self.dev("leaks", "--staged")
                self.assertEqual(r.returncode, 0, r.stderr)
                here = [c for c in self.calls() if c.startswith("betterleaks")]
                self.assertEqual(bool(here), local, r.stderr)
                self.assertEqual(bool(self.docker_runs()), not local, r.stderr)

    def test_leaks_uses_the_betterleaks_image_when_betterleaks_is_not_installed(self):
        self.leaks_in_docker()
        r = self.dev("leaks")
        self.assertEqual(r.returncode, 0, r.stderr)
        [run] = self.docker_runs()
        self.assertIn("ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64, run)   # versions.env's, by digest
        self.assertIn("none", run[run.index("--network") + 1])
        # the checkout at its own path, read only, and nothing else (its .git is inside it)
        self.assertEqual(self.mounts(run), [f"{self.root}:{self.root}:ro"])
        self.assertEqual(run[run.index("-w") + 1], str(self.root))

    def test_leaks_in_docker_without_a_pinned_betterleaks_image_runs_nothing(self):
        # a moved tag would run another image over this repository's history
        from tests.test_images_pinned import BETTERLEAKS_REFUSED
        self.leaks_in_docker()
        for case, line in BETTERLEAKS_REFUSED.items():
            with self.subTest(case):
                (self.root / "calls.log").unlink(missing_ok=True)
                (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\n" + line)
                r = self.dev("leaks")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("BETTERLEAKS_IMAGE", r.stderr)
                self.assertIn("git checkout -- versions.env", r.stderr)   # in this checkout, not on kiz server
                self.assertNotIn("./kiz update", r.stderr)
                calls = (self.root / "calls.log").read_text() if (self.root / "calls.log").exists() else ""
                self.assertNotIn("docker run", calls)
                self.assertNotIn("docker pull", calls)

    def worktree(self, folder="wt"):
        """A second working folder of the same repository (git worktree), with ./dev and versions.env in it."""
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "commit", "-qm", "a"], check=True)
        wt = Path(self.tmp.name) / folder
        subprocess.run(["git", "-C", str(self.root), "worktree", "add", "-q", "-b", "wt-branch", str(wt)], check=True,
                       capture_output=True)   # a branch name of its own: the folder's name may not be one
        shutil.copy(self.root / "dev", wt / "dev")
        shutil.copy(self.root / "versions.env", wt / "versions.env")
        return wt

    def test_leaks_in_a_worktree_gives_betterleaks_gits_own_folder_too(self):
        # a worktree's .git is a file naming <the repository's .git>/worktrees/<name>: without that folder the
        # container's Betterleaks could not read git, exited 1 and stopped every commit and push there (2026-11-15)
        self.leaks_in_docker()
        wt = self.worktree()
        common = str(self.root / ".git")
        gitdir = str(self.root / ".git" / "worktrees" / "wt")
        # as git hands the hooks: GIT_DIR, and the index of git commit -a or git commit <file> (worktree's gitdir)
        cases = {"push": {}, "commit": {"GIT_DIR": gitdir, "GIT_INDEX_FILE": f"{gitdir}/index.lock"},
                 "commit <file>": {"GIT_DIR": gitdir, "GIT_INDEX_FILE": f"{gitdir}/next-index-1.lock"}}
        for case, env in cases.items():
            with self.subTest(case=case):
                if "GIT_INDEX_FILE" in env:
                    shutil.copy(Path(gitdir) / "index", env["GIT_INDEX_FILE"])
                r = self.run_dev(wt, "leaks", *(["--staged"] if env else []), **env)
                self.assertEqual(r.returncode, 0, r.stderr)
                [run] = self.docker_runs()
                self.assertIn(f"{wt}:{wt}:ro", self.mounts(run))
                self.assertIn(f"{common}:{common}:ro", self.mounts(run))   # where .git points: read only
                self.assertEqual(run[run.index("-w") + 1], str(wt))
                if "GIT_INDEX_FILE" in env:
                    self.assertIn(f"{env['GIT_INDEX_FILE']}:/kiz-index:ro", self.mounts(run))

    def test_leaks_in_a_worktree_written_with_relative_paths(self):
        # git 2.48's worktree.useRelativePaths writes "gitdir: ../kiz/.git/worktrees/wt": it resolves only from the
        # worktree's own path, so the worktree is mounted at that path (not at /repo)
        self.leaks_in_docker()
        wt = self.worktree()
        (wt / ".git").write_text("gitdir: ../kiz/.git/worktrees/wt\n")
        (self.root / ".git" / "worktrees" / "wt" / "gitdir").write_text("../../../../wt/.git\n")
        r = self.run_dev(wt, "leaks")
        self.assertEqual(r.returncode, 0, r.stderr)
        [run] = self.docker_runs()
        self.assertEqual(sorted(self.mounts(run)), sorted([f"{wt}:{wt}:ro", f"{self.root / '.git'}:{self.root / '.git'}:ro"]))

    def test_leaks_with_gits_folder_kept_apart_gives_it_too(self):
        # git init --separate-git-dir: .git is a file, though not a worktree
        self.leaks_in_docker()
        apart = Path(self.tmp.name) / "apart"
        repo = Path(self.tmp.name) / "repo"
        subprocess.run(["git", "init", "-q", "--separate-git-dir", str(apart), str(repo)], check=True)
        shutil.copy(self.root / "dev", repo / "dev")
        shutil.copy(self.root / "versions.env", repo / "versions.env")
        r = self.run_dev(repo, "leaks")
        self.assertEqual(r.returncode, 0, r.stderr)
        [run] = self.docker_runs()
        self.assertEqual(sorted(self.mounts(run)), sorted([f"{repo}:{repo}:ro", f"{apart}:{apart}:ro"]))

    def test_leaks_in_a_folder_docker_cannot_mount_says_why(self):
        # docker run -v takes "src:dst:ro": a ":" in a path splits it elsewhere (a space is fine)
        self.leaks_in_docker()
        wt = self.worktree("w t")
        r = self.run_dev(wt, "leaks")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"{wt}:{wt}:ro", self.mounts(self.docker_runs()[0]))
        bad = Path(self.tmp.name) / "a:b"
        subprocess.run(["git", "-C", str(self.root), "worktree", "add", "-q", "-b", "bad-branch", str(bad)], check=True,
                       capture_output=True)
        shutil.copy(self.root / "dev", bad / "dev")
        shutil.copy(self.root / "versions.env", bad / "versions.env")
        r = self.run_dev(bad, "leaks")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('":"', r.stderr)
        self.assertEqual(self.docker_runs(), [])

    def test_leaks_in_a_real_worktree_with_the_real_betterleaks_stops_a_secret_and_passes_the_rest(self):
        # the pinned Betterleaks image: pulled when it is not here yet; no Docker, or no pull, is a failure
        image = "".join(re.findall(r"^BETTERLEAKS_IMAGE=(\S+)$", (REPO / "versions.env").read_text(), re.M))
        if shutil.which("docker") is None or subprocess.run(["docker", "info"], capture_output=True).returncode:
            missing(self, "Docker", "install Docker and start it")
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
            pulled = subprocess.run(["docker", "pull", "-q", image], capture_output=True, text=True, timeout=600)
            if pulled.returncode:
                missing(self, f"the pinned Betterleaks image {image}", f"docker pull failed: {pulled.stderr.strip()[-300:]}")
        # the real container reads git through the mounts: a commit and a push of nothing pass, a secret is stopped
        repo = Path(self.tmp.name) / "real"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        for f in ("dev", "versions.env", ".betterleaks.toml"):
            shutil.copy(REPO / f, repo / f)
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run([*git, "-C", str(repo), "add", "-A"], check=True)
        subprocess.run([*git, "-C", str(repo), "commit", "-qm", "a"], check=True)
        wt = Path(self.tmp.name) / "real-wt"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-q", str(wt)], check=True, capture_output=True)
        env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_INDEX_FILE")}
        env["PATH"] = ":".join(p for p in env["PATH"].split(":") if not (Path(p) / "betterleaks").exists())

        def leaks(*args):
            return subprocess.run([str(wt / "dev"), "leaks", *args], capture_output=True, text=True, env=env, timeout=300)
        r = leaks()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)                 # a push of nothing passes
        token = "ghp_" + "".join(__import__("secrets").choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789")
                                 for _ in range(36))
        (wt / "config.py").write_text(f'TOKEN = "{token}"\n')
        subprocess.run([*git, "-C", str(wt), "add", "config.py"], check=True)
        r = leaks("--staged")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)              # staged in the worktree: stopped
        subprocess.run([*git, "-C", str(wt), "commit", "-qm", "b", "--no-verify"], check=True)
        r = leaks()
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)              # committed on its branch: stopped

    def test_leaks_refuses_a_docker_on_another_machine(self):
        # the bind mount would read that machine's folder, not this checkout, and pass
        (self.root / "bin" / "betterleaks").unlink()
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\n" + "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + "\n")
        self._docker("ssh://ubuntu@prod")
        r = self.dev("leaks")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("another machine", r.stderr)

    def test_leaks_without_betterleaks_or_docker_says_how_to_install_it(self):
        (self.root / "bin" / "betterleaks").unlink()
        r = self.dev("leaks")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("brew install betterleaks", r.stderr)

    def _fresh_try(self):
        # each name on its own: unstage and delete the files the previous one left (on macOS, .ENV would write
        # into the earlier .env, one file there), and forget the earlier calls
        subprocess.run(["git", "-C", str(self.root), "reset", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.root), "clean", "-qfdx", "-e", "bin", "-e", "scripts", "-e", "dev",
                        "-e", "kiz", "-e", "versions.env"], check=True)
        (self.root / "calls.log").unlink(missing_ok=True)

    def _stage(self, name, text="x\n"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        subprocess.run(["git", "-C", str(self.root), "add", "-f", name], check=True)

    def test_hooks_installs_the_hooks_of_lefthook_yml_with_lefthook(self):
        self._exe(self.root / "bin" / "lefthook", LOGGING_TOOL.format(name="lefthook", var="LEFTHOOK"))
        r = self.dev("hooks")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("lefthook install", self.calls())

    def test_hooks_replaces_the_hook_the_earlier_dev_hooks_wrote(self):
        # Lefthook would keep it as pre-commit.old and run it too: the old one stops without betterleaks
        self._exe(self.root / "bin" / "lefthook", LOGGING_TOOL.format(name="lefthook", var="LEFTHOOK"))
        old = self.root / ".git" / "hooks" / "pre-commit"
        old.write_text("#!/usr/bin/env bash\n# kiz: refuse commits that contain secrets (installed by ./dev hooks).\n")
        r = self.dev("hooks")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(old.exists())

    def test_hooks_keeps_the_earlier_hook_when_lefthook_cannot_install(self):
        # without it, nothing would stop a commit with secrets on this machine
        self._exe(self.root / "bin" / "lefthook", LOGGING_TOOL.format(name="lefthook", var="LEFTHOOK"))
        old = self.root / ".git" / "hooks" / "pre-commit"
        text = "#!/usr/bin/env bash\n# kiz: refuse commits that contain secrets (installed by ./dev hooks).\n"
        old.write_text(text)
        r = self.dev("hooks", FAIL_LEFTHOOK="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(old.read_text(), text)
        self.assertIn("lefthook install", r.stderr)

    def test_hooks_keeps_the_developers_own_hook_over_one_an_interrupted_run_set_aside(self):
        self._exe(self.root / "bin" / "lefthook", LOGGING_TOOL.format(name="lefthook", var="LEFTHOOK"))
        hooks = self.root / ".git" / "hooks"
        (hooks / "pre-commit.kiz-earlier").write_text("# kiz (installed by ./dev hooks).\n")
        (hooks / "pre-commit").write_text("#!/usr/bin/env bash\necho mine\n")
        r = self.dev("hooks", FAIL_LEFTHOOK="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((hooks / "pre-commit").read_text(), "#!/usr/bin/env bash\necho mine\n")

    def test_hooks_puts_the_earlier_hook_back_over_a_half_written_one_when_lefthook_fails(self):
        # lefthook does not remove a hook it failed to write: it may skip the secret scan
        self._exe(self.root / "bin" / "lefthook", '#!/usr/bin/env bash\n'
                  'printf "#!/bin/sh\\n# half" > "$(git rev-parse --git-path hooks)/pre-commit"\nexit 1\n')
        old = self.root / ".git" / "hooks" / "pre-commit"
        text = "#!/usr/bin/env bash\n# kiz: refuse commits that contain secrets (installed by ./dev hooks).\n"
        old.write_text(text)
        r = self.dev("hooks", cwd=str(self.root))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(old.read_text(), text)

    def test_hooks_puts_back_the_hook_an_interrupted_run_set_aside_when_lefthook_fails(self):
        # the only hook there was: an earlier ./dev hooks set it aside and was stopped (Ctrl+C)
        self._exe(self.root / "bin" / "lefthook", LOGGING_TOOL.format(name="lefthook", var="LEFTHOOK"))
        hooks = self.root / ".git" / "hooks"
        text = "# kiz (installed by ./dev hooks).\n"
        (hooks / "pre-commit.kiz-earlier").write_text(text)
        r = self.dev("hooks", FAIL_LEFTHOOK="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((hooks / "pre-commit").read_text(), text)

    def test_hooks_keeps_a_hook_of_the_developers_own(self):
        self._exe(self.root / "bin" / "lefthook", LOGGING_TOOL.format(name="lefthook", var="LEFTHOOK"))
        own = self.root / ".git" / "hooks" / "pre-commit"
        own.write_text("#!/usr/bin/env bash\necho mine\n")
        self.dev("hooks")
        self.assertEqual(own.read_text(), "#!/usr/bin/env bash\necho mine\n")

    def test_hooks_without_lefthook_says_how_to_install_it(self):
        r = self.dev("hooks")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("brew install lefthook", r.stderr)
        self.assertIn("./dev hooks", r.stderr)

    def test_lefthook_yml_checks_commits_and_pushes_for_secrets(self):
        conf = (REPO / "lefthook.yml").read_text()
        pre_commit, _, pre_push = conf.partition("pre-push:")
        self.assertIn("pre-commit:", pre_commit)
        self.assertIn("run: ./dev leaks --staged", pre_commit)
        self.assertIn("run: ./dev leaks", pre_push)
        self.assertNotIn("--staged", pre_push)                          # a push: every commit

    def test_leaks_staged_scans_only_the_staged_changes(self):
        self._stage("b.txt")
        r = self.dev("leaks", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)
        [call] = [c for c in self.calls() if c.startswith("betterleaks")]
        self.assertIn("git --pre-commit --staged", call)
        self.assertIn("--config .betterleaks.toml", call)

    def test_leaks_staged_uses_the_betterleaks_image_when_betterleaks_is_not_installed(self):
        (self.root / "bin" / "betterleaks").unlink()
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\n" + "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + "\n")
        self._exe(self.root / "bin" / "docker",
                  '#!/usr/bin/env bash\n[[ "$*" == "context inspect"* ]] && { echo unix:///var/run/docker.sock; exit; }\n'
                  'echo "docker $*" >> "$(dirname "$0")/../calls.log"\n')
        r = self.dev("leaks", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)
        [call] = [c for c in self.calls() if c.startswith("docker run")]
        self.assertIn("git --pre-commit --staged", call)
        self.assertIn("--network none", call)

    def test_leaks_staged_in_docker_reads_the_index_git_commit_hands_the_hook(self):
        # git commit -a and git commit <file> stage into another index (GIT_INDEX_FILE): the default one may be
        # clean while the commit holds a secret (CodeRabbit, PR #2)
        (self.root / "bin" / "betterleaks").unlink()
        (self.root / "versions.env").write_text("BETTERLEAKS_VERSION=1.9.0\n" + "BETTERLEAKS_IMAGE=ghcr.io/betterleaks/betterleaks:v1.9.0@sha256:" + "b" * 64 + "\n")
        self._exe(self.root / "bin" / "docker",
                  '#!/usr/bin/env bash\n[[ "$*" == "context inspect"* ]] && { echo unix:///var/run/docker.sock; exit; }\n'
                  'echo "docker $*" >> "$(dirname "$0")/../calls.log"\n')
        index = self.root / ".git" / "next-index-1.lock"
        shutil.copy(self.root / ".git" / "index", index)
        for given in (str(index), ".git/next-index-1.lock"):                # git may hand it relative to the top
            with self.subTest(given=given):
                (self.root / "calls.log").unlink(missing_ok=True)
                r = self.dev("leaks", "--staged", GIT_INDEX_FILE=given)
                self.assertEqual(r.returncode, 0, r.stderr)
                [call] = [c for c in self.calls() if c.startswith("docker run")]
                self.assertIn(f"-v {index}:/kiz-index:ro", call)
                self.assertIn("-e GIT_INDEX_FILE=/kiz-index", call)
        (self.root / "calls.log").unlink(missing_ok=True)
        self.dev("leaks", "--staged")
        [call] = [c for c in self.calls() if c.startswith("docker run")]
        self.assertNotIn("GIT_INDEX_FILE", call)

    def test_leaks_staged_refuses_files_that_hold_secrets_by_their_name(self):
        for name in (".env", ".env.prod", "config/kiz.toml", "keys/id_ed25519", "id_rsa", "tls/server.key",
                     "tls/server.pem", "a.p12", "b.pfx", ".aws/credentials", "x/.npmrc", ".netrc",
                     # any case (macOS folders do not tell .ENV from .env), and more kinds
                     ".ENV", "ID_RSA", "a/Server.PEM", "terraform.tfstate.backup", "prod.tfvars", "x/credentials",
                     ".pgpass", "k.ppk", ".docker/config.json", ".htpasswd", "kubeconfig"):
            with self.subTest(name=name):
                self._fresh_try()
                self._stage(name)
                r = self.dev("leaks", "--staged")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(name, r.stderr)                           # which file
                self.assertIn(f"git restore --staged {name}", r.stderr) # what to do
                self.assertFalse([c for c in self.calls() if c.startswith("betterleaks")])

    def test_leaks_staged_stops_when_git_cannot_list_the_staged_files(self):
        # a broken index must not pass as "no secret files"
        (self.root / ".git" / "index").write_bytes(b"broken")
        r = self.dev("leaks", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("could not list", r.stderr)
        self.assertFalse([c for c in self.calls() if c.startswith("betterleaks")])

    def _git_config(self, *args):
        subprocess.run(["git", "-C", str(self.root), "config", *args], check=True)

    def test_leaks_staged_refuses_the_committers_own_email_address(self):
        # the address is read from git's settings, never written in the repository
        self._git_config("user.email", "Dev.Person@Example.invalid")
        self._stage("docs/x.md", "contact: dev.person@example.invalid\n")
        r = self.dev("leaks", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("docs/x.md", r.stderr)                          # where
        self.assertIn("your own e-mail address", r.stderr)            # what
        self.assertIn("git restore --staged docs/x.md", r.stderr)     # what to do
        self.assertFalse([c for c in self.calls() if c.startswith("betterleaks")])

    def test_leaks_staged_refuses_the_private_words_in_git_config(self):
        self._git_config("--add", "kiz.private", "acme-corp")
        self._git_config("--add", "kiz.private", "secret-project")
        self._stage("a/b.py", "# for Secret-Project\n")
        r = self.dev("leaks", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("a/b.py", r.stderr)
        self.assertIn("kiz.private", r.stderr)                        # where the word comes from
        self.assertNotIn("Secret-Project", r.stderr)                   # not repeated where logs may keep it

    def test_leaks_staged_takes_a_private_word_as_given(self):
        # spaces kept, * not expanded to the file names of the folder
        self._git_config("--add", "kiz.private", "acme corp")
        self._git_config("--add", "kiz.private", "*")
        self._stage("a.md", "acme and corp apart\n")
        r = self.dev("leaks", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)
        self._stage("b.md", "by Acme Corp\n")
        r = self.dev("leaks", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("b.md", r.stderr)

    def test_leaks_staged_lets_other_addresses_and_words_through(self):
        self._git_config("user.email", "dev.person@example.invalid")
        self._git_config("--add", "kiz.private", "acme-corp")
        self._stage("docs/x.md", "contact: someone@example.invalid, acme\n")
        r = self.dev("leaks", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_leaks_staged_looks_only_at_the_files_being_committed(self):
        # an address already committed (a file left as it is) does not stop every later commit
        self._git_config("user.email", "dev.person@example.invalid")
        self._stage("old.md", "dev.person@example.invalid\n")
        subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "x", "--no-verify"], check=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
        self._stage("new.md", "fine\n")
        r = self.dev("leaks", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_leaks_staged_refuses_a_link_turned_into_a_secret_file(self):
        # a tracked symbolic link replaced by a file is a type change (T), not a modification
        link = self.root / "cfg"
        link.symlink_to("a.txt")
        subprocess.run(["git", "-C", str(self.root), "add", "cfg"], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "x", "--no-verify"], check=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
        self._git_config("--add", "kiz.private", "acme-corp")
        link.unlink()
        link.write_text("acme-corp\n")
        subprocess.run(["git", "-C", str(self.root), "add", "cfg"], check=True)
        r = self.dev("leaks", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cfg", r.stderr)

    def test_leaks_staged_reads_file_names_literally(self):
        # a file named like a git pathspec (":(exclude)…") must not shrink what is looked at
        self._git_config("--add", "kiz.private", "acme-corp")
        self._stage(":(exclude)a.md", "x\n")
        self._stage("a.md", "acme-corp\n")
        r = self.dev("leaks", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("a.md", r.stderr)

    def test_leaks_staged_stops_when_git_cannot_read_the_private_words(self):
        self._stage("a.md", "x\n")
        (self.root / ".git" / "config").write_text((self.root / ".git" / "config").read_text() + "[broken\n")
        r = self.dev("leaks", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse([c for c in self.calls() if c.startswith("betterleaks")])

    def test_leaks_staged_lets_examples_and_public_keys_through(self):
        for name in (".env.example", "config/kiz.toml.example", "keys/id_ed25519.pub", "docs/keys.md", "prod.tfvars.EXAMPLE"):
            with self.subTest(name=name):
                self._fresh_try()
                self._stage(name)
                r = self.dev("leaks", "--staged")
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_leaks_staged_does_not_refuse_the_removal_of_a_secret_file(self):
        self._stage(".env")
        subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "x", "--no-verify"], check=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
        subprocess.run(["git", "-C", str(self.root), "rm", "-q", "--cached", ".env"], check=True)
        r = self.dev("leaks", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)

    # docker stand-in for Trivy: logs its arguments, and the files of what is mounted at /src
    DOCKER_TRIVY = ('#!/usr/bin/env bash\n[[ "$*" == "context inspect"* ]] && { echo unix:///var/run/docker.sock; exit; }\n'
                    'log="$(dirname "$0")/../calls.log"; echo "docker $*" >> "$log"\n'
                    'for a in "$@"; do case "$a" in *:/src:ro) (cd "${a%:/src:ro}" && find . -type f | sort | sed "s/^/src /") >> "$log" ;; esac; done\n'
                    'exit "${FAIL_TRIVY:-0}"\n')

    def _trivy_setup(self):
        (self.root / "versions.env").write_text("TRIVY_IMAGE=aquasec/trivy:0.76.1@sha256:7777777777777777777777777777777777777777777777777777777777777777\n")
        self._exe(self.root / "bin" / "docker", self.DOCKER_TRIVY)

    def test_vulns_staged_scans_what_is_about_to_be_committed_with_trivy(self):
        self._trivy_setup()
        self._stage("infra/package.json", "{}\n")
        (self.root / "infra" / "not-staged.txt").write_text("x\n")    # in the folder, not in the commit
        r = self.dev("vulns", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)
        [call] = [c for c in self.calls() if c.startswith("docker run")]
        self.assertIn("aquasec/trivy:0.76.1", call)                     # the version in versions.env
        self.assertIn("fs", call.split())
        self.assertIn("--exit-code 1", call)
        self.assertIn("--severity HIGH,CRITICAL", call)
        self.assertIn("vuln,misconfig", call)
        self.assertIn("--config /dev/null", call)                       # no trivy.yaml from the checkout
        files = [c for c in self.calls() if c.startswith("src ")]
        self.assertIn("src ./infra/package.json", files)
        self.assertIn("src ./a.txt", files)
        self.assertNotIn("src ./infra/not-staged.txt", files)

    def test_vulns_staged_scans_a_staged_file_marked_skip_worktree(self):
        self._trivy_setup()
        self._stage("infra/package.json", "{}\n")
        subprocess.run(["git", "-C", str(self.root), "update-index", "--skip-worktree", "infra/package.json"], check=True)
        r = self.dev("vulns", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)
        files = [c for c in self.calls() if c.startswith("src ")]
        self.assertIn("src ./infra/package.json", files)

    def test_vulns_head_scans_the_last_commit(self):
        self._trivy_setup()
        self._stage("b.txt")
        subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "x", "--no-verify"], check=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
        self._stage("c.txt")                                             # staged after the commit: not pushed
        r = self.dev("vulns", "--head")
        self.assertEqual(r.returncode, 0, r.stderr)
        files = [c for c in self.calls() if c.startswith("src ")]
        self.assertIn("src ./b.txt", files)
        self.assertNotIn("src ./c.txt", files)

    def test_vulns_head_scans_a_file_marked_export_ignore(self):
        # git archive leaves export-ignore files out: such a lock file would be pushed unchecked
        self._trivy_setup()
        self._stage(".gitattributes", "infra/package.json export-ignore\n")
        self._stage("infra/package.json", "{}\n")
        subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "x", "--no-verify"], check=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
        r = self.dev("vulns", "--head")
        self.assertEqual(r.returncode, 0, r.stderr)
        files = [c for c in self.calls() if c.startswith("src ")]
        self.assertIn("src ./infra/package.json", files)

    def test_vulns_staged_stops_the_commit_when_trivy_finds_something(self):
        self._trivy_setup()
        r = self.dev("vulns", "--staged", FAIL_TRIVY="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./dev vulns --staged", r.stderr)                 # how to see it again

    def test_vulns_staged_runs_the_trivy_image_pinned_by_digest(self):
        self._trivy_setup()
        r = self.dev("vulns", "--staged")
        runs = [c for c in self.calls() if c.startswith("docker run")]
        self.assertTrue(runs, r.stderr)
        for c in runs:
            self.assertIn("aquasec/trivy:0.76.1@sha256:" + "7" * 64, c)
        for bad in ("aquasec/trivy:0.76.1",                              # a tag can be moved
                    "aquasec/trivy:0.69.5@sha256:" + "7" * 64):          # tampered with (CVE-2026-33634)
            (self.root / "versions.env").write_text(f"TRIVY_IMAGE={bad}\n")
            (self.root / "calls.log").unlink(missing_ok=True)
            r = self.dev("vulns", "--staged")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("TRIVY_IMAGE", r.stderr)
            self.assertFalse([c for c in self.calls() if c.startswith("docker run")])

    def test_vulns_staged_uses_trivy_here_only_at_the_pinned_version(self):
        (self.root / "versions.env").write_text("TRIVY_IMAGE=aquasec/trivy:0.76.1@sha256:7777777777777777777777777777777777777777777777777777777777777777\n")
        self._exe(self.root / "bin" / "trivy", '#!/usr/bin/env bash\n[[ "$1" == --version ]] && { echo "Version: ${TV:-0.76.1}"; exit; }\n'
                  'echo "trivy $*" >> "$(dirname "$0")/../calls.log"\n')
        self._exe(self.root / "bin" / "docker", self.DOCKER_TRIVY)
        r = self.dev("vulns", "--staged")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue([c for c in self.calls() if c.startswith("trivy fs")])
        self.assertFalse([c for c in self.calls() if c.startswith("docker run")])
        (self.root / "calls.log").unlink()
        r = self.dev("vulns", "--staged", TV="0.76.10")                 # another version that starts the same
        self.assertFalse([c for c in self.calls() if c.startswith("trivy fs")])
        r = self.dev("vulns", "--staged", TV="0.69.4")                  # another version (this one was tampered with)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse([c for c in self.calls() if c.startswith("trivy fs")])
        self.assertTrue([c for c in self.calls() if c.startswith("docker run")])

    def test_vulns_staged_without_trivy_or_docker_stops_and_says_what_to_install(self):
        (self.root / "versions.env").write_text("TRIVY_IMAGE=aquasec/trivy:0.76.1@sha256:7777777777777777777777777777777777777777777777777777777777777777\n")
        r = self.dev("vulns", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Docker", r.stderr)
        self.assertIn("0.76.1", r.stderr)

    def test_vulns_staged_refuses_a_docker_on_another_machine(self):
        (self.root / "versions.env").write_text("TRIVY_IMAGE=aquasec/trivy:0.76.1@sha256:7777777777777777777777777777777777777777777777777777777777777777\n")
        self._docker("ssh://ubuntu@prod")
        r = self.dev("vulns", "--staged")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("another machine", r.stderr)

    def test_lefthook_yml_runs_trivy_before_commits_and_pushes(self):
        conf = (REPO / "lefthook.yml").read_text()
        pre_commit, _, pre_push = conf.partition("pre-push:")
        self.assertIn("run: ./dev vulns --staged", pre_commit)
        self.assertIn("run: ./dev vulns --head", pre_push)

    def test_test_says_when_the_hooks_are_not_installed(self):
        r = self.dev("test")
        self.assertIn("./dev hooks", r.stderr)


class DevEc2TunnelTest(unittest.TestCase):
    """./dev ec2 tunnel must not take 5490, which `ssh kiz` (production) uses."""

    def test_tunnel_uses_other_local_ports_than_production(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "bin").mkdir()
            shutil.copy(REPO / "scripts" / "dev-ec2.sh", root / "scripts" / "dev-ec2.sh")
            for name, body in {"aws": 'case "$*" in *PublicIpAddress*) echo 203.0.113.5 ;; *describe-vpcs*) echo vpc-1 ;; '
                                      '*describe-instances*) printf "i-0abc\\tvpc-1\\t1\\n" ;; esac\n',
                               "ssh": f'echo "ssh $*" > {root / "ssh.log"}\n'}.items():
                (root / "bin" / name).write_text("#!/usr/bin/env bash\n" + body)
                (root / "bin" / name).chmod(0o755)
            env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "KIZ_NO_BROWSER": "1"}
            r = subprocess.run([str(root / "scripts" / "dev-ec2.sh"), "tunnel"], capture_output=True, text=True,
                               env=env, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            ssh = (root / "ssh.log").read_text()
            self.assertIn("-L 127.0.0.1:15490:127.0.0.1:5490", ssh)
            self.assertNotIn(" 5490:", ssh)
            self.assertIn("http://localhost:15490", r.stderr)


class DevEc2CreateTest(unittest.TestCase):
    """./dev ec2 start with no development EC2 yet: it asks, then creates one (there is no ./dev ec2 create).
    What the new instance runs as root on its first boot, and what is left on failure."""

    AWS = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$(dirname "$0")/../aws.log"
case "$*" in
  *run-instances*) echo i-1 ;;
  *PublicIpAddress*) echo 203.0.113.5 ;;
  *RootDeviceName*) printf '/dev/sda1\tstopped\n' ;;
  *BlockDeviceMappings*) echo vol-0aa ;;
  *describe-volumes*) printf '64\t%s\t1\n' "${EXISTING:-i-new}" ;;
  *describe-instances*) if [[ -n "${EXISTING:-}" ]]; then printf '%s\tvpc-1\t1\n' "$EXISTING"; fi ;;
  *get-caller-identity*) echo 123456789012 ;;
  *describe-addresses*) [[ -n "${EIP_FAIL:-}" ]] && { echo "An error occurred (UnauthorizedOperation)" >&2; exit 254; }
                        if [[ "$*" == *Name=tag:managed-by,Values=kiz* ]]; then printf '%b' "${EIP:-}"; fi ;;
  *allocate-address*) [[ -n "${ALLOC_FAIL:-}" ]] && { echo "An error occurred (AddressLimitExceeded)" >&2; exit 254; }
                      echo eipalloc-new ;;
  *associate-address*) if [[ -n "${ASSOC_FAIL:-}" ]]; then echo "An error occurred (Resource.AlreadyAssociated)" >&2; exit 254; fi ;;
  *create-key-pair*) [[ -n "${KEY_FAIL:-}" ]] && { echo "An error occurred" >&2; exit 254; }; echo KEYMATERIAL ;;
  *describe-vpcs*) echo vpc-1 ;;
  *IpPermissions*) echo "" ;;
  *describe-security-groups*) if [[ -n "${EXISTING:-}" ]]; then printf 'sg-1\tvpc-1\t1\n'; fi ;;
  *create-security-group*) echo sg-1 ;;
  *describe-subnets*) echo subnet-1 ;;
  *get-parameter*) echo ami-1 ;;
esac
"""

    def create(self, **env_more):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = self.root = Path(self.tmp.name)
        (root / "scripts").mkdir()
        (root / "bin").mkdir()
        (root / "home" / ".ssh").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "dev-ec2.sh", root / "scripts" / "dev-ec2.sh")
        if env_more.pop("EMPTY_KEY", None):
            (root / "home" / ".ssh" / "kiz-dev.pem").touch()
        for name, body in {"aws": self.AWS, "curl": "#!/usr/bin/env bash\necho 198.51.100.7\n"}.items():
            (root / "bin" / name).write_text(body)
            (root / "bin" / name).chmod(0o755)
        answer = env_more.pop("ANSWER", "yes\n")
        env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "HOME": str(root / "home"), **env_more}
        return subprocess.run([str(root / "scripts" / "dev-ec2.sh"), "start"], capture_output=True, text=True,
                              input=answer, env=env, timeout=30)

    def call(self, what):
        return next(l for l in (self.root / "aws.log").read_text().split("\n--region") if what in l)

    def test_start_says_where_and_what_it_creates_before_it_asks(self):
        r = self.create()
        self.assertEqual(r.returncode, 0, r.stderr)
        asked = r.stdout + r.stderr
        for said in ("123456789012", "ap-northeast-1", "t3.xlarge", "64 GB", "21:00 JST", 'Type "yes"'):
            self.assertIn(said, asked)
        self.assertIn("VolumeSize=64,", self.call("run-instances"))   # what it said is what it makes
        self.assertIn("run-instances", (self.root / "aws.log").read_text())

    def test_without_yes_nothing_is_created(self):
        # a wrong AWS_PROFILE or region would otherwise make a second t3.xlarge without a word
        for answer in ("no\n", "", "y\n"):
            with self.subTest(answer=answer):
                r = self.create(ANSWER=answer)
                self.assertNotEqual(r.returncode, 0)
                log = (self.root / "aws.log").read_text()
                for call in ("create-key-pair", "create-security-group", "run-instances", "authorize"):
                    self.assertNotIn(call, log)
                self.assertEqual(list((self.root / "home" / ".ssh").iterdir()), [])

    def test_an_existing_instance_is_started_without_a_question(self):
        r = self.create(EXISTING="i-0abc", ANSWER="")
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.root / "aws.log").read_text()
        self.assertIn("start-instances --instance-ids i-0abc", log)
        self.assertNotIn("run-instances", log)
        self.assertNotIn('Type "yes"', r.stdout + r.stderr)

    def calls(self):
        return (self.root / "aws.log").read_text().splitlines()

    def test_start_gives_the_instance_a_fixed_address_before_it_runs(self):
        # the agents keep the address they were set up with: a new public IP on every start cut them off (2026-11-15)
        r = self.create(EXISTING="i-0abc", ANSWER="")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        alloc = next(i for i, c in enumerate(calls) if "allocate-address" in c)
        assoc = next(i for i, c in enumerate(calls) if "associate-address" in c)
        start = next(i for i, c in enumerate(calls) if "start-instances" in c)
        self.assertLess(alloc, assoc)
        self.assertLess(assoc, start)
        self.assertRegex(calls[alloc], r"ResourceType=elastic-ip,Tags=\[[^\]]*\{Key=managed-by,Value=kiz\}")
        self.assertIn("--instance-id i-0abc --allocation-id eipalloc-new", calls[assoc])

    def test_kiz_s_own_address_is_made_once_and_kept(self):
        # only kiz's: an address someone else named kiz-dev, without kiz's mark, is not moved to the dev EC2
        # (AGENTS.md). The fake answers only a lookup for kiz's mark; the Name filter is checked below.
        r = self.create(EXISTING="i-0abc", ANSWER="", EIP="eipalloc-1\\ti-0abc\\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Name=tag:Name,Values=kiz-dev", next(c for c in self.calls() if "describe-addresses" in c))
        self.assertFalse([c for c in self.calls() if "allocate-address" in c or "associate-address" in c])

    def test_a_failed_lookup_allocates_nothing_and_says_which_permission(self):
        # read as "no address", it would allocate one more on every start, each billed
        r = self.create(EXISTING="i-0abc", ANSWER="", EIP_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse([c for c in self.calls() if "allocate-address" in c or "start-instances" in c])
        self.assertIn("ec2:DescribeAddresses", r.stderr)

    def test_an_address_aws_will_not_give_says_why_and_starts_nothing(self):
        r = self.create(EXISTING="i-0abc", ANSWER="", ALLOC_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        for said in ("5 Elastic IPs", "aws ec2 release-address", "ec2:AllocateAddress", "ec2:CreateTags"):
            self.assertIn(said, r.stderr)
        self.assertFalse([c for c in self.calls() if "start-instances" in c])

    def test_an_address_that_cannot_be_attached_says_it_stays(self):
        r = self.create(EXISTING="i-0abc", ANSWER="", ASSOC_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("another instance", r.stderr)
        self.assertIn("ec2:AssociateAddress", r.stderr)
        self.assertIn("stays", r.stderr)                     # allocated and billed: the next start uses it
        self.assertFalse([c for c in self.calls() if "start-instances" in c])

    def test_a_new_address_says_it_stays_if_what_follows_fails(self):
        # made before the key pair and the instance: a failure there leaves it allocated, billed
        r = self.create(KEY_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        calls = self.calls()
        self.assertLess(next(i for i, c in enumerate(calls) if "allocate-address" in c),
                        next(i for i, c in enumerate(calls) if "create-key-pair" in c))
        self.assertFalse([c for c in calls if "run-instances" in c])
        self.assertIn("It stays if a step below fails; the next ./dev ec2 start uses it again", r.stderr)

    def test_an_empty_key_file_stops_before_an_address_is_made(self):
        r = self.create(EMPTY_KEY="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse([c for c in self.calls() if "allocate-address" in c])

    def test_a_new_instance_whose_address_cannot_be_attached_says_it_runs_without(self):
        r = self.create(ASSOC_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./dev ec2 stop", r.stderr)

    def test_a_new_instance_is_not_launched_without_its_address(self):
        # launched first, a failed allocation would leave it running without a fixed IP
        r = self.create(ALLOC_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse([c for c in self.calls() if "run-instances" in c])

    def test_an_address_left_unattached_is_attached_again(self):
        r = self.create(EXISTING="i-0abc", ANSWER="", EIP="eipalloc-1\\tNone\\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse([c for c in self.calls() if "allocate-address" in c])
        self.assertIn("--instance-id i-0abc --allocation-id eipalloc-1",
                      next(c for c in self.calls() if "associate-address" in c))

    def test_a_new_instance_gets_the_address_too(self):
        r = self.create()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        run = next(i for i, c in enumerate(calls) if "run-instances" in c)
        assoc = next(i for i, c in enumerate(calls) if "associate-address" in c)
        self.assertLess(run, assoc)
        self.assertIn("--instance-id i-1 ", calls[assoc] + " ")
        self.assertIn("fixed public IP", r.stdout + r.stderr)   # said before the yes: it is billed while stopped too

    def test_there_is_no_create_command(self):
        r = subprocess.run([str(REPO / "scripts" / "dev-ec2.sh"), "create"], capture_output=True, text=True, timeout=30,
                           env={**os.environ, "PATH": "/usr/bin:/bin"})
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("create", (REPO / "dev").read_text().split("ec2)")[1].split("esac")[0])

    def user_data(self):
        return self.call("run-instances").split("--user-data ", 1)[1]

    def test_docker_comes_from_ubuntus_signed_packages_only(self):
        # Docker's install script would run as root, unsigned and unpinned (a supply-chain risk)
        r = self.create()
        self.assertEqual(r.returncode, 0, r.stderr)
        ud = self.user_data()
        self.assertNotIn("curl", ud)
        self.assertIn("DEBIAN_FRONTEND=noninteractive", ud)
        update, install = ud.index("apt-get -o DPkg::Lock::Timeout=600 update"), ud.index("install -y docker.io docker-compose-v2")
        self.assertLess(update, install)

    def test_the_nightly_stop_is_set_before_anything_that_can_fail(self):
        # a failed apt step (the dpkg lock on first boot) must not leave a t3.xlarge running all night
        ud = (self.create(), self.user_data())[1]
        self.assertLess(ud.index("/etc/cron.d/kiz-autostop"), ud.index("apt-get"))

    def test_every_created_resource_is_tagged_as_kiz_s(self):
        self.create()
        tagged = {"create-key-pair": ["key-pair"], "create-security-group": ["security-group"],
                  "authorize-security-group-ingress": ["security-group-rule"],
                  "run-instances": ["instance", "volume", "network-interface"]}
        for call, types in tagged.items():
            line = self.call(call)
            for t in types:
                with self.subTest(call=call, type=t):
                    self.assertRegex(line, rf"ResourceType={t},Tags=\[[^\]]*\{{Key=managed-by,Value=kiz\}}")

    def test_the_key_is_kept_only_for_the_owner(self):
        self.assertEqual(self.create().returncode, 0)
        key = self.root / "home" / ".ssh" / "kiz-dev.pem"
        self.assertEqual(key.read_text().strip(), "KEYMATERIAL")
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)

    def test_a_key_pair_that_was_not_made_leaves_no_file(self):
        r = self.create(KEY_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(list((self.root / "home" / ".ssh").iterdir()), [])
        self.assertIn("aws ec2 delete-key-pair --region ap-northeast-1 --key-name kiz-dev", r.stderr)   # if AWS made it

    def test_an_empty_key_file_from_an_earlier_run_is_not_trusted(self):
        r = self.create(EMPTY_KEY="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("rm ", r.stderr)
        self.assertNotIn("run-instances", (self.root / "aws.log").read_text())


class DevEc2AllowAgentTest(unittest.TestCase):
    """./dev ec2 allow-agent <ip> <name>: the agent ports of one server on the dev EC2, as production opens them."""

    # The inbound rules already there come from $RULES: "<rule id>\t<from>\t<to>\t<cidr>\t<description>\t<protocol>",
    # as `describe-security-group-rules --output text` prints the fields kiz asks for. MODIFY_FAIL=1: AWS refuses.
    AWS = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$(dirname "$0")/../aws.log"
case "$*" in
  *describe-security-group-rules*) printf '%b' "${RULES:-}" ;;
  *describe-vpcs*) echo vpc-1 ;;
  *describe-security-groups*) printf 'sg-1\tvpc-1\t1\n' ;;
  *modify-security-group-rules*) [[ -z "${MODIFY_FAIL:-}" ]] || { echo "An error occurred" >&2; exit 254; } ;;
esac
"""

    def allow(self, name="app01", ip="203.0.113.9", **env_more):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = self.root = Path(self.tmp.name)
        (root / "scripts").mkdir()
        (root / "bin").mkdir()
        shutil.copy(REPO / "scripts" / "dev-ec2.sh", root / "scripts" / "dev-ec2.sh")
        (root / "bin" / "aws").write_text(self.AWS)
        (root / "bin" / "aws").chmod(0o755)
        (root / "aws.log").touch()
        env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}", **env_more}
        return subprocess.run([str(root / "scripts" / "dev-ec2.sh"), "allow-agent", ip, name],
                              capture_output=True, text=True, env=env, timeout=30)

    def calls(self, what):
        return [l for l in (self.root / "aws.log").read_text().splitlines() if what in l]

    def test_a_new_server_gets_the_wazuh_events_port_and_the_zabbix_port_from_its_ip_only(self):
        # no 1515: each agent connects with the key kiz made for it, and kiz server takes no enrollment
        r = self.allow()
        self.assertEqual(r.returncode, 0, r.stderr)
        added = self.calls("authorize-security-group-ingress")
        self.assertEqual(len(added), 4, added)
        self.assertIn("FromPort=1514,ToPort=1514,IpRanges=[{CidrIp=203.0.113.9/32,Description=wazuh-agent app01}]",
                      added[0])
        self.assertIn("FromPort=10051,ToPort=10051,IpRanges=[{CidrIp=203.0.113.9/32,Description=zabbix-agent app01}]",
                      added[1])
        # the Collector's: kiz's CA (its certificate and its renewal) and the gateway (its values), docs/decisions.md 86.
        self.assertIn("FromPort=9000,ToPort=9000,IpRanges=[{CidrIp=203.0.113.9/32,Description=otel-ca app01}]", added[2])
        self.assertIn("FromPort=4318,ToPort=4318,IpRanges=[{CidrIp=203.0.113.9/32,Description=otel-agent app01}]", added[3])
        self.assertIn("1514/tcp", r.stderr)
        self.assertIn("9000/tcp", r.stderr)
        self.assertIn("4318/tcp", r.stderr)
        self.assertNotIn("1515", r.stderr)

    def test_a_server_whose_ports_are_all_open_changes_nothing(self):
        r = self.allow(RULES="sgr-1\t1514\t1514\t203.0.113.9/32\twazuh-agent app01\ttcp\n"
                             "sgr-2\t10051\t10051\t203.0.113.9/32\tzabbix-agent app01\ttcp\n"
                             "sgr-4\t9000\t9000\t203.0.113.9/32\totel-ca app01\ttcp\n"
                             "sgr-5\t4318\t4318\t203.0.113.9/32\totel-agent app01\ttcp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        for what in ("authorize-security-group-ingress", "revoke-security-group-ingress", "modify-security-group-rules"):
            self.assertEqual(self.calls(what), [], what)

    def test_a_server_let_in_before_gets_only_the_collector_s_ports(self):
        r = self.allow(RULES="sgr-1\t1514\t1514\t203.0.113.9/32\twazuh-agent app01\ttcp\n"
                             "sgr-2\t10051\t10051\t203.0.113.9/32\tzabbix-agent app01\ttcp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        added = self.calls("authorize-security-group-ingress")
        self.assertEqual(len(added), 2, added)
        self.assertIn("FromPort=9000,ToPort=9000", added[0])
        self.assertIn("FromPort=4318,ToPort=4318", added[1])
        self.assertEqual(self.calls("revoke-security-group-ingress"), [])

    def test_a_server_let_in_with_the_enrollment_port_keeps_its_rule_without_it(self):
        # rules from before 1515 was closed: narrowed in place (no moment without 1514)
        r = self.allow(RULES="sgr-1\t1514\t1515\t203.0.113.9/32\twazuh-agent app01\ttcp\n"
                             "sgr-2\t10051\t10051\t203.0.113.9/32\tzabbix-agent app01\ttcp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        changed = self.calls("modify-security-group-rules")
        self.assertEqual(len(changed), 1, changed)
        self.assertIn("SecurityGroupRuleId=sgr-1,SecurityGroupRule={IpProtocol=tcp,FromPort=1514,ToPort=1514,"
                      "CidrIpv4=203.0.113.9/32,Description=wazuh-agent app01}", changed[0])
        # only the Collector's ports are new (9000, 4318)
        self.assertEqual([c for c in self.calls("authorize-security-group-ingress") if "agent app01}" in c and
                          ("FromPort=1514" in c or "FromPort=10051" in c)], [])
        self.assertEqual(self.calls("revoke-security-group-ingress"), [])

    def test_the_old_ip_of_a_server_loses_its_rules_after_the_new_ones_are_in(self):
        r = self.allow(RULES="sgr-1\t1514\t1515\t198.51.100.4/32\twazuh-agent app01\ttcp\n"
                             "sgr-2\t10051\t10051\t198.51.100.4/32\tzabbix-agent app01\ttcp\n"
                             "sgr-3\t1514\t1514\t198.51.100.7/32\twazuh-agent app02\ttcp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        log = (self.root / "aws.log").read_text().splitlines()
        revoked = self.calls("revoke-security-group-ingress")
        self.assertEqual(len(revoked), 2, revoked)
        self.assertIn("--security-group-rule-ids sgr-1", revoked[0])
        self.assertIn("--security-group-rule-ids sgr-2", revoked[1])
        added = self.calls("authorize-security-group-ingress")
        self.assertLess(log.index(added[0]), log.index(revoked[0]))      # the new one first: never cut off
        self.assertNotIn("sgr-3", " ".join(revoked))                     # another server's rule stays

    def test_a_user_at_host_ssh_name_is_taken(self):
        # ./kiz scan takes ubuntu@app01 and prints this command with it
        r = self.allow(name="ubuntu@app01")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Description=wazuh-agent ubuntu@app01", self.calls("authorize-security-group-ingress")[0])

    def test_a_name_aws_cannot_take_is_refused_before_any_rule_changes(self):
        # a ' breaks the lookup, a , or } the rule: the old rule would be gone and no new one added
        for name in ("o'brien", "a,b", "a}b", "a b", ""):
            with self.subTest(name=name):
                r = self.allow(name=name, RULES="sgr-1\t1514\t1515\t198.51.100.4/32\twazuh-agent app01\ttcp\n")
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual((self.root / "aws.log").read_text(), "")

    def test_an_address_aws_cannot_take_is_refused_before_any_rule_changes(self):
        # AWS refuses 999.0.113.9 only after the server's working rule was revoked: its agents would be cut off
        for ip in ("999.0.113.9", "203.0.113.256", "203.0.113", "203.0.113.9/24", "0203.0.113.9"):
            with self.subTest(ip=ip):
                r = self.allow(ip=ip, RULES="sgr-1\t1514\t1515\t198.51.100.4/32\twazuh-agent app01\ttcp\n")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("not an IPv4 address", r.stderr)
                self.assertEqual((self.root / "aws.log").read_text(), "")


# AWS CLI stand-in. The stack exists when $STACK_STATUS is set; its parameters come from $P_<name>.
AWS = r"""#!/usr/bin/env bash
echo "aws $*" >> "$KIZ_TEST_LOG"
case "$*" in
  *"sts get-caller-identity"*) echo 123456789012 ;;
  *"describe-stacks"*StackStatus*)
    [[ -n "${STACK_STATUS:-}" ]] || { echo "An error occurred (ValidationError) when calling the DescribeStacks operation: Stack with id kiz-lightsail does not exist" >&2; exit 254; }
    [[ "${STACK_STATUS}" == denied ]] && { echo "An error occurred (AccessDenied): not allowed" >&2; exit 254; }
    echo "$STACK_STATUS" ;;
  *"describe-stacks"*BackupPublicKey*) [[ "${P_BackupPublicKey-}" == FAIL ]] && { echo "An error occurred (Throttling)" >&2; exit 254; }
    echo "${P_BackupPublicKey-ssh-ed25519 AAAAspare}" ;;
  *"describe-stacks"*SshCidrs*) echo "${P_SshCidrs:-}" ;;
  *"describe-stacks"*AgentCidrs*) echo "${P_AgentCidrs:-}" ;;
  *"describe-stacks"*Bundle*) echo "${P_Bundle:-large_3_0}" ;;
  *"describe-stacks"*Share*) echo "${P_Share:-off}" ;;
  *"describe-stacks"*Snapshots*) echo "${P_Snapshots:-on}" ;;
  *"describe-stacks"*StaticIpAddress*) echo 198.51.100.20 ;;
  *) echo "aws stub: unexpected: $*" >&2; exit 99 ;;
esac
"""

# pnpm stand-in: `exec cdk diff` prints $DIFF_OUT; everything is logged
PNPM = r"""#!/usr/bin/env bash
echo "pnpm $* (in $(basename "$PWD"))" >> "$KIZ_TEST_LOG"
[[ "$*" == "exec cdk diff"* ]] && printf '%b\n' "${DIFF_OUT:-Resources\n[+] AWS::Lightsail::Instance Instance}"
exit 0
"""


class DevLightsailTest(unittest.TestCase):
    """./dev lightsail deploy | allow-ip: the production Lightsail through CDK (scripts/dev-lightsail.sh)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "infra" / "node_modules").mkdir(parents=True)
        (self.root / "bin").mkdir()
        shutil.copy(REPO / "dev", self.root / "dev")
        shutil.copy(REPO / "scripts" / "dev-lightsail.sh", self.root / "scripts" / "dev-lightsail.sh")
        for name, body in {"aws": AWS, "pnpm": PNPM,
                           "curl": '#!/usr/bin/env bash\necho "curl $*" >> "$KIZ_TEST_LOG"\necho 203.0.113.7\n'}.items():
            (self.root / "bin" / name).write_text(body)
            (self.root / "bin" / name).chmod(0o755)
        self.key = Path(self.tmp.name) / "id_ed25519.pub"
        self.key.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@pc\n")
        # the spare key: its private key is kept away from this PC (decisions 48.)
        self.backup = Path(self.tmp.name) / "kiz-backup.pub"
        self.backup.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBACKUPBACKUPBACKUPBACKUPBACKUPBACKUPBACKUP0 spare\n")
        self.log = Path(self.tmp.name) / "calls.log"
        # not the developer's own HOME: a ~/.ssh/kiz-restore there would make ./dev refuse every deploy
        (Path(self.tmp.name) / "pc-home").mkdir()
        self.env = {**os.environ, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "KIZ_TEST_LOG": str(self.log),
                    "HOME": str(Path(self.tmp.name) / "pc-home"),
                    "KIZ_PUBLIC_KEY_FILE": str(self.key), "KIZ_BACKUP_KEY_FILE": str(self.backup), "AWS_PROFILE": "test"}
        for k in ("STACK_STATUS", "DIFF_OUT", "AWS_REGION", "KIZ_PROD_REGION"):
            self.env.pop(k, None)

    def dev(self, *args, answer="yes\n", **env):
        return subprocess.run([str(self.root / "dev"), "lightsail", *args], input=answer, capture_output=True,
                              text=True, env={**self.env, **env}, cwd=tempfile.gettempdir(), timeout=30)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def deploys(self):
        return [c for c in self.calls() if "cdk deploy" in c]

    def test_first_deploy_creates_8_gb_with_my_ip_and_my_key_after_asking(self):
        r = self.dev("deploy")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout + r.stderr
        for word in ("123456789012", "ap-northeast-1", "44 USD"):            # account, region, price
            self.assertIn(word, out)
        [deploy] = self.deploys()
        self.assertIn("(in infra)", deploy)
        self.assertIn("kiz-lightsail", deploy)
        self.assertIn("--parameters Bundle=large_3_0", deploy)
        self.assertIn("--parameters SshCidrs=203.0.113.7/32", deploy)
        self.assertIn("--parameters PublicKey=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ", deploy)
        self.assertNotIn("me@pc", deploy)                                     # the comment is not sent
        self.assertIn("--parameters BackupPublicKey=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBACKUPBACKUPBACKUPBACKUPBACKUPBACKUPBACKUP0 ", deploy)
        self.assertNotIn("spare", deploy)
        self.assertIn("--require-approval never", deploy)                     # ./dev asked already
        # docs/decisions.md 47.: the console's browser SSH is no way in, so it is not promised as one
        self.assertIn("SSH only from this PC (203.0.113.7/32)", out)
        self.assertNotIn("Lightsail console", out)
        # what to do next: ~/.ssh/config with the static IP, then ssh kiz
        self.assertIn("HostName 198.51.100.20", r.stdout)
        self.assertIn("LocalForward 127.0.0.1:5490 127.0.0.1:5490", r.stdout)
        self.assertIn("ssh kiz", r.stdout)
        # when this PC's key is lost: the spare private key, back in a file only its owner reads (ssh refuses
        # one others can read)
        # and only that key: ssh-agent and ~/.ssh/config could let the developer's key in instead, and a password
        # would not show whether the key works
        self.assertIn("ssh -F none -o IdentityAgent=none -o PreferredAuthentications=publickey"
                      " -i ~/.ssh/kiz-restore ubuntu@198.51.100.20", r.stdout)
        # on a new PC too, where ~/.ssh is not there yet
        # and a paste stopped halfway leaves nothing behind
        self.assertIn("(mkdir -p ~/.ssh && chmod 700 ~/.ssh && rm -f ~/.ssh/kiz-restore && umask 077"
                      " && trap 'rm -f ~/.ssh/kiz-restore' INT HUP TERM && cat > ~/.ssh/kiz-restore)", r.stdout)
        self.assertNotIn("Set      BackupPublicKey", out)                  # keys are not listed, as PublicKey

    def test_nothing_is_deployed_without_yes(self):
        r = self.dev("deploy", answer="no\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.deploys(), [])
        [diff] = [c for c in self.calls() if "cdk diff" in c]               # the diff was shown first,
        self.assertIn("--no-change-set", diff)                               # without writing a change set to AWS

    def test_sizes(self):
        for size, bundle, price in (("16", "xlarge_3_0", "84 USD"), ("32", "2xlarge_3_0", "164 USD")):
            self.log.unlink(missing_ok=True)
            r = self.dev("deploy", "--size", size)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(price, r.stdout + r.stderr)
            self.assertIn(f"Bundle={bundle}", self.deploys()[0])
        r = self.dev("deploy", "--size", "12")
        self.assertEqual(r.returncode, 2)
        self.assertIn("8, 16 or 32", r.stderr)

    def test_snapshots_are_on_unless_turned_off(self):
        r = self.dev("deploy")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--parameters Snapshots=on", self.deploys()[0])
        self.assertIn("0.05 USD", r.stdout)                                 # what snapshots cost
        self.log.unlink()
        r = self.dev("deploy", "--snapshots", "off", STACK_STATUS="UPDATE_COMPLETE")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--parameters Snapshots=off", self.deploys()[0])     # can be changed later too
        self.assertNotIn("0.05 USD", r.stdout)
        r = self.dev("deploy", "--snapshots", "maybe")
        self.assertEqual(r.returncode, 2)

    def test_a_change_that_replaces_the_instance_is_refused(self):
        r = self.dev("deploy", STACK_STATUS="UPDATE_COMPLETE",
                     DIFF_OUT="Resources\n[~] AWS::Lightsail::Instance Instance replace\n └─ [~] BlueprintId (requires replacement)")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("replace", r.stderr)
        self.assertEqual(self.deploys(), [])

    def test_removing_the_instance_or_its_ip_from_the_stack_is_refused(self):
        for diff in ("Resources\n[-] AWS::Lightsail::StaticIp StaticIp destroy",
                     "Resources\n[~] AWS::Lightsail::Instance Instance\n └─ [~] UserData (may cause replacement)"):
            r = self.dev("deploy", STACK_STATUS="UPDATE_COMPLETE", DIFF_OUT=diff)
            self.assertNotEqual(r.returncode, 0, diff)
            self.assertEqual(self.deploys(), [], diff)

    def test_the_word_replace_in_a_description_is_not_a_replacement(self):
        r = self.dev("deploy", DIFF_OUT="Parameters\n[+] Parameter Bundle Bundle: {\"Description\":\"changing it replaces the instance\"}")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.deploys()), 1)

    def test_an_existing_stack_keeps_its_size_key_and_allowed_ips(self):
        r = self.dev("deploy", STACK_STATUS="UPDATE_COMPLETE")
        self.assertEqual(r.returncode, 0, r.stderr)
        [deploy] = self.deploys()
        for name in ("Bundle", "PublicKey", "BackupPublicKey", "SshCidrs", "AgentCidrs", "Snapshots"):
            self.assertNotIn(f"{name}=", deploy)                           # the previous values are kept

    def test_a_stack_made_before_the_spare_key_is_refused_before_anything_is_asked(self):
        # CloudFormation would stop at the deploy (BackupPublicKey has no value), after the yes; and its server has
        # no spare key, so the lost-key advice would be false there
        for args in (("deploy",), ("allow-ip", "add", "ssh", "me")):
            with self.subTest(args=args):
                r = self.dev(*args, STACK_STATUS="UPDATE_COMPLETE", P_BackupPublicKey="", P_SshCidrs="198.51.100.1/32")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("was created before the spare key", r.stderr)
                self.assertNotIn("cdk diff", " ".join(self.calls()))
                self.assertEqual(self.deploys(), [])

    def test_a_spare_private_key_still_on_this_pc_is_refused(self):
        # decisions 48.: the spare private key is kept off the PC, or one stolen PC holds both keys
        private = Path(str(self.backup)[:-4])
        private.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n")
        r = self.dev("deploy")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"{private} is still on this PC", r.stderr)
        self.assertNotIn("BEGIN OPENSSH", r.stdout + r.stderr)
        self.assertEqual(self.deploys(), [])

    def test_a_developer_key_cut_short_is_refused(self):
        self.key.write_text("ssh-ed25519 AAAA\n")
        r = self.dev("deploy")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"{self.key} does not look like one SSH public key", r.stderr)
        self.assertEqual(self.deploys(), [])

    def test_allow_ip_list_of_a_stack_made_before_the_spare_key_does_not_say_only_these(self):
        # its port 22 still takes Lightsail's browser SSH (the template before docs/decisions.md 47.)
        r = self.dev("allow-ip", "list", STACK_STATUS="UPDATE_COMPLETE", P_SshCidrs="203.0.113.7/32",
                     P_AgentCidrs="", P_BackupPublicKey="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("203.0.113.7/32", r.stdout)
        self.assertNotIn("only these", r.stdout)
        self.assertIn("Lightsail console's browser SSH", r.stdout)

    def test_a_restored_spare_private_key_left_on_this_pc_is_refused(self):
        # docs/guide.md's lost-key steps put it back as ~/.ssh/kiz-restore: forgotten there, one PC holds both keys
        home = Path(self.tmp.name) / "home"
        (home / ".ssh").mkdir(parents=True)
        (home / ".ssh" / "kiz-restore").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n")
        r = self.dev("deploy", HOME=str(home))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"{home}/.ssh/kiz-restore is still on this PC", r.stderr)
        self.assertEqual(self.deploys(), [])

    def test_allow_ip_list_stops_when_aws_cannot_say_which_keys_the_stack_has(self):
        r = self.dev("allow-ip", "list", STACK_STATUS="UPDATE_COMPLETE", P_SshCidrs="203.0.113.7/32", P_AgentCidrs="",
                     P_BackupPublicKey="FAIL")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("browser SSH", r.stdout)

    def test_an_aws_error_is_not_taken_for_a_stack_made_before_the_spare_key(self):
        # an expired token must not tell the developer to make the production server again
        for args in (("deploy",), ("allow-ip", "add", "ssh", "198.51.100.9")):
            with self.subTest(args=args):
                self.log.unlink(missing_ok=True)
                r = self.dev(*args, STACK_STATUS="UPDATE_COMPLETE", P_SshCidrs="203.0.113.7/32", P_AgentCidrs="",
                             P_BackupPublicKey="FAIL")
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("created before the spare key", r.stderr)
                self.assertIn("could not read", r.stderr)
                self.assertEqual(self.deploys(), [])

    def test_a_spare_key_file_that_is_not_a_pub_file_is_refused(self):
        other = Path(self.tmp.name) / "kiz-backup"
        other.write_text(self.backup.read_text())
        r = self.dev("deploy", KIZ_BACKUP_KEY_FILE=str(other))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("must end in .pub", r.stderr)
        self.assertEqual(self.deploys(), [])

    def test_a_first_deploy_without_a_spare_key_says_how_to_make_one_and_creates_nothing(self):
        # Lightsail's browser SSH and default key are no way in (decisions 47., 48.): a lost key would lock it
        self.backup.unlink()
        r = self.dev("deploy")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"no spare public key at {self.backup}", r.stderr)
        self.assertIn(f"ssh-keygen -t ed25519 -f {str(self.backup)[:-4]}", r.stderr)
        self.assertIn("off this PC", r.stderr)
        self.assertEqual(self.deploys(), [])

    def test_a_key_file_with_a_cut_key_and_then_a_whole_one_without_a_last_newline_is_refused(self):
        # wc -l counts it as one line and ssh-keygen -l reads the whole second key, but only the first, cut short,
        # would go to kiz server: sshd would ignore its line. A comment line is a second line too.
        for var, good in (("KIZ_PUBLIC_KEY_FILE", self.key), ("KIZ_BACKUP_KEY_FILE", self.backup)):
            kind, key = good.read_text().split()[:2]
            for text in (f"{kind} AAAA\n{kind} {key}", f"# mine\n{kind} {key}\n"):
                with self.subTest(file=var, text=text):
                    self.log.unlink(missing_ok=True)
                    path = Path(self.tmp.name) / f"bad-{var}.pub"
                    path.write_text(text)
                    r = self.dev("deploy", **{var: str(path)})
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn(f"{path} does not look like one SSH public key", r.stderr)
                    self.assertEqual(self.deploys(), [])

    def test_a_key_file_as_an_editor_or_a_password_manager_may_leave_it_is_taken(self):
        # no last newline, blank lines around it, Windows line ends (a paste on WSL), with or without a comment
        for var, param, good in (("KIZ_PUBLIC_KEY_FILE", "PublicKey", self.key),
                                 ("KIZ_BACKUP_KEY_FILE", "BackupPublicKey", self.backup)):
            kind, key = good.read_text().split()[:2]
            for text in ("{k}", "{k}\n\n", "\n{k}\n", "{k}\r\n", "{k} me@pc\r\n"):
                with self.subTest(file=var, text=text):
                    self.log.unlink(missing_ok=True)
                    path = Path(self.tmp.name) / f"ok-{var}.pub"
                    path.write_bytes(text.format(k=f"{kind} {key}").encode())
                    r = self.dev("deploy", **{var: str(path)})
                    self.assertEqual(r.returncode, 0, r.stderr)
                    [deploy] = self.deploys()
                    sent = re.search(rf"--parameters {param}=(.*?) (--parameters|\(in )", deploy)
                    self.assertEqual(sent and sent.group(1), f"{kind} {key}")

    def test_a_spare_key_that_is_the_same_key_or_not_a_key_is_refused(self):
        ed25519 = self.key.read_text().split()[1]
        for text, said in ((self.key.read_text(), "is the same key as"),
                           ("ssh-ed25519 AAAA' ; rm -rf / ; '\n", "does not look like one SSH public key"),
                           ("two\nlines\n", "does not look like one SSH public key"),
                           # cut short, or the wrong type: sshd would ignore the line, and the spare key would
                           # not open kiz server the day it is needed
                           ("ssh-ed25519 AAAA\n", "does not look like one SSH public key"),
                           (f"ssh-rsa {ed25519}\n", "does not look like one SSH public key")):
            with self.subTest(text=text):
                self.backup.write_text(text)
                r = self.dev("deploy")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(f"{self.backup} {said}", r.stderr)
                self.assertEqual(self.deploys(), [])

    def test_an_existing_stack_cannot_change_size(self):
        r = self.dev("deploy", "--size", "16", STACK_STATUS="UPDATE_COMPLETE", P_Bundle="large_3_0")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("size", r.stderr)
        self.assertEqual(self.deploys(), [])

    def test_aws_errors_are_not_taken_for_a_missing_stack(self):
        r = self.dev("deploy", STACK_STATUS="denied")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("AccessDenied", r.stderr)
        self.assertEqual(self.deploys(), [])

    def test_a_public_key_that_could_break_the_launch_script_is_refused(self):
        self.key.write_text("ssh-ed25519 AAAA' ; reboot ; '\n")
        r = self.dev("deploy")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("public key", r.stderr)
        self.assertEqual([c for c in self.calls() if "cdk" in c], [])

    def test_allow_ip_adds_and_removes(self):
        r = self.dev("allow-ip", "add", "agent", "192.0.2.10", STACK_STATUS="UPDATE_COMPLETE",
                     P_SshCidrs="203.0.113.7/32", P_AgentCidrs="192.0.2.9/32")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--parameters AgentCidrs=192.0.2.9/32,192.0.2.10/32", self.deploys()[0])
        self.assertNotIn("SshCidrs=", self.deploys()[0])
        self.log.unlink()
        r = self.dev("allow-ip", "remove", "agent", "192.0.2.9", STACK_STATUS="UPDATE_COMPLETE",
                     P_SshCidrs="203.0.113.7/32", P_AgentCidrs="192.0.2.9/32,192.0.2.10/32")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--parameters AgentCidrs=192.0.2.10/32", self.deploys()[0])

    def test_allow_ip_add_me_uses_my_current_ip(self):
        r = self.dev("allow-ip", "add", "ssh", "me", STACK_STATUS="UPDATE_COMPLETE", P_SshCidrs="198.51.100.1/32")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--parameters SshCidrs=198.51.100.1/32,203.0.113.7/32", self.deploys()[0])

    def test_allow_ip_refuses_to_remove_the_last_ssh_ip_and_bad_ips(self):
        r = self.dev("allow-ip", "remove", "ssh", "203.0.113.7", STACK_STATUS="UPDATE_COMPLETE", P_SshCidrs="203.0.113.7/32")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("last", r.stderr)
        for bad in ("0.0.0.0", "203.0.113.300", "203.0.113.7/24", "-x", "a,b"):
            r = self.dev("allow-ip", "add", "agent", bad, STACK_STATUS="UPDATE_COMPLETE")
            self.assertEqual(r.returncode, 2, bad)
        self.assertEqual(self.deploys(), [])

    def test_allow_ip_list(self):
        r = self.dev("allow-ip", "list", STACK_STATUS="UPDATE_COMPLETE", P_SshCidrs="203.0.113.7/32", P_AgentCidrs="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("203.0.113.7/32", r.stdout)
        self.assertNotIn("browser SSH", r.stdout)       # docs/decisions.md 47.: only these IPs may SSH in
        self.assertIn("SSH     203.0.113.7/32   (only these, with the keys ./dev lightsail deploy put there)", r.stdout)
        self.assertEqual(self.deploys(), [])

    def test_allow_ip_needs_the_stack(self):
        r = self.dev("allow-ip", "add", "ssh", "me")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./dev lightsail deploy", r.stderr)

    def test_share_is_not_a_lightsail_command_any_more(self):
        # sharing goes out through a Cloudflare Tunnel (./kiz share): no port to open on Lightsail
        r = self.dev("share", "on", STACK_STATUS="UPDATE_COMPLETE")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(self.deploys(), [])

    def test_unknown_subcommands_show_usage(self):
        for args in ((), ("nope",), ("allow-ip",), ("allow-ip", "add", "web", "192.0.2.1")):
            r = self.dev(*args)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn("usage: ./dev lightsail", r.stderr, args)


class DevEc2UpdateTest(unittest.TestCase):
    """./dev ec2 update: this checkout to the dev EC2, then ./kiz update there, from one command on this PC."""

    def run_it(self, *args, env_file=0, update_rc=0, **env_more):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "bin").mkdir()
            shutil.copy(REPO / "scripts" / "dev-ec2.sh", root / "scripts" / "dev-ec2.sh")
            log = root / "calls.log"
            # ssh: `test -f kiz/.env` answers env_file (0 there, 1 not, 255 ssh failed); ./kiz update answers update_rc
            for name, body in {"aws": f'echo "aws $*" >> {log}\n'
                                      'case "$*" in *PublicIpAddress*) echo 203.0.113.5 ;; '
                                      '*describe-security-group-rules*) printf "%b" "${RULES:-}" ;; '
                                      '*describe-vpcs*) echo vpc-1 ;; '
                                      '*describe-security-groups*) printf "sg-1\\tvpc-1\\t1\\n" ;; '
                                      '*describe-instances*) printf "i-0abc\\tvpc-1\\t1\\n" ;; '
                                      '*modify-security-group-rules*) [[ -z "${MODIFY_FAIL:-}" ]] || exit 254 ;; '
                                      '*) echo i-0abc ;; esac\n',
                               "rsync": f'echo "rsync $*" >> {log}\n',
                               "ssh": f'echo "ssh $*" >> {log}\n'
                                      f'case "$*" in *"test -f kiz/.env"*) exit {env_file} ;; *"./kiz update"*) exit {update_rc} ;; esac\n'}.items():
                (root / "bin" / name).write_text("#!/usr/bin/env bash\n" + body)
                (root / "bin" / name).chmod(0o755)
            env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}", **env_more}
            r = subprocess.run([str(root / "scripts" / "dev-ec2.sh"), *args], capture_output=True, text=True,
                               env=env, timeout=30)
            return r, (log.read_text().splitlines() if log.exists() else [])

    def test_the_code_goes_first_then_kiz_update_runs_there(self):
        r, calls = self.run_it("update")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = [c for c in calls if not c.startswith("aws ")]
        self.assertTrue(calls[0].startswith("rsync "), calls)
        self.assertIn("ubuntu@203.0.113.5:kiz/", calls[0])
        self.assertIn("cd ~/kiz && ./kiz update", calls[-1])

    OLD_RULES = ("sgr-1\t1514\t1515\t203.0.113.9/32\twazuh-agent app01\ttcp\n"
                 "sgr-2\t1514\t1514\t198.51.100.4/32\twazuh-agent app02\ttcp\n"
                 "sgr-3\t10051\t10051\t203.0.113.9/32\tzabbix-agent app01\ttcp\n")

    def test_the_servers_let_in_before_lose_the_enrollment_port(self):
        # kiz server takes no enrollment any more: the security group stops letting anyone reach 1515
        r, calls = self.run_it("update", RULES=self.OLD_RULES)
        self.assertEqual(r.returncode, 0, r.stderr)
        changed = [c for c in calls if "modify-security-group-rules" in c]
        self.assertEqual(len(changed), 1, changed)
        self.assertIn("SecurityGroupRuleId=sgr-1,SecurityGroupRule={IpProtocol=tcp,FromPort=1514,ToPort=1514,"
                      "CidrIpv4=203.0.113.9/32,Description=wazuh-agent app01}", changed[0])
        again, calls = self.run_it("update", RULES=self.OLD_RULES.replace("1514\t1515", "1514\t1514"))
        self.assertEqual([c for c in calls if "modify-security-group-rules" in c], [])

    def test_a_rule_kiz_did_not_make_is_left_and_named(self):
        r, calls = self.run_it("update", RULES="sgr-9\t1514\t1515\t0.0.0.0/0\tmine\ttcp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([c for c in calls if "modify-security-group-rules" in c], [])
        self.assertIn("sgr-9", r.stderr)
        self.assertIn("1515", r.stderr)

    def test_a_rule_without_ports_is_named_when_it_lets_everything_in_and_never_stops_the_update(self):
        # all traffic (protocol -1) has no ports: AWS gives -1; text it cannot read is no number to compare
        r, calls = self.run_it("update", RULES="sgr-8\t-1\t-1\t0.0.0.0/0\tall\t-1\nsgr-7\tNone\tNone\tNone\tNone\ttcp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("sgr-8", r.stderr)
        self.assertNotIn("sgr-7", r.stderr)
        self.assertIn("cd ~/kiz && ./kiz update", calls[-1])

    def test_a_rule_of_another_protocol_is_not_turned_into_tcp(self):
        r, calls = self.run_it("update", RULES="sgr-6\t1514\t1515\t203.0.113.9/32\twazuh-agent app01\tudp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([c for c in calls if "modify-security-group-rules" in c], [])
        self.assertIn("sgr-6", r.stderr)

    def test_a_rule_aws_did_not_narrow_is_named_and_the_update_goes_on(self):
        # the manager no longer takes enrollment: the rule is a second guard, not a reason to stop
        r, calls = self.run_it("update", RULES=self.OLD_RULES, MODIFY_FAIL="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("sgr-1", r.stderr)
        self.assertIn("./dev ec2 update", r.stderr)
        self.assertIn("cd ~/kiz && ./kiz update", calls[-1])

    def test_a_failed_kiz_update_is_the_command_s_failure(self):
        r, _ = self.run_it("update", update_rc=3)
        self.assertEqual(r.returncode, 3)

    def test_before_kiz_server_is_installed_it_says_how_to_install(self):
        # ./kiz update needs .env, which ./kiz install makes (it asks for the Teams URL and sudo: not over this ssh)
        r, calls = self.run_it("update", env_file=1)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("./kiz update", " ".join(calls))
        self.assertIn("./dev ec2 ssh", r.stderr)
        self.assertIn("cd ~/kiz && ./kiz install", r.stderr)

    def test_when_ssh_cannot_ask_it_stops_without_updating(self):
        r, calls = self.run_it("update", env_file=255)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("./kiz update", " ".join(calls))

    def test_sync_is_gone(self):
        r, calls = self.run_it("sync")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(calls, [])
        self.assertIn("update", r.stdout + r.stderr)


# AWS CLI stand-in for what ./dev ec2 looks up. Each lookup prints the text `--output text` gives for the fields
# dev-ec2.sh asks for: $INSTANCES "<id>\t<vpc>\t<1 with managed-by=kiz, else 0>" per instance named kiz-dev, $SGS the same for
# the security groups named kiz-dev, $EIPS "<allocation id>\t<instance|None>\t<association|None>" per address
# carrying both of kiz's tags, $SSH_CIDRS the addresses SSH is open to. <WHAT>_FAIL=1: AWS refuses that lookup.
# Only the dev EC2 i-0abc has the public IP 203.0.113.5.
EC2_AWS = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$(dirname "$0")/../calls.log"
refuse() { echo "An error occurred (UnauthorizedOperation) when calling the $1 operation" >&2; exit 254; }
case "$*" in
  *run-instances*) echo i-new ;;
  *RootDeviceName*) printf '%b' "${ROOT_ROW-/dev/sda1\tstopped\n}" ;;
  *BlockDeviceMappings*) printf '%b' "${ROOT_VOL-vol-0aa\n}" ;;
  *describe-volumes-modifications*)   # one state per call, from MOD_STATES; the last one stays
    n="$(dirname "$0")/../mod.count"; i=$(( $(cat "$n" 2>/dev/null || echo 0) + 1 )); echo "$i" > "$n"
    states=(${MOD_STATES-optimizing}); (( i <= ${#states[@]} )) || i=${#states[@]}; s="${states[i-1]}"
    [[ "$s" == *:* ]] && printf '%s\t%s\n' "${s%%:*}" "${s#*:}" || printf '%s\t64\n' "$s" ;;
  *describe-volumes*) printf '%b' "${VOL_ROW-40\ti-0abc\t1\n}" ;;
  *modify-volume*) [[ -z "${MODIFY_FAIL:-}" ]] || { echo "An error occurred (VolumeModificationRateExceeded) when calling the ModifyVolume operation" >&2; exit 254; } ;;
  *PublicIpAddress*) if [[ "$*" == *"--instance-ids i-0abc "* ]]; then echo 203.0.113.5; else echo 192.0.2.66; fi ;;
  *describe-vpcs*) [[ -z "${VPC_FAIL:-}" ]] || refuse DescribeVpcs; echo "${VPC-vpc-1}" ;;
  *describe-instances*) [[ -z "${INSTANCES_FAIL:-}" ]] || refuse DescribeInstances; printf '%b' "${INSTANCES-}" ;;
  *IpPermissions*) echo "${SSH_CIDRS:-}" ;;
  *describe-security-groups*) [[ -z "${SG_FAIL:-}" ]] || refuse DescribeSecurityGroups; printf '%b' "${SGS-}" ;;
  *describe-security-group-rules*) printf '%b' "${RULES:-}" ;;
  *describe-addresses*) if [[ "$*" == *Name=tag:managed-by,Values=kiz* ]]; then printf '%b' "${EIPS-}"; fi ;;
  *allocate-address*) echo eipalloc-new ;;
  *get-caller-identity*) echo 123456789012 ;;
  *create-key-pair*) echo KEYMATERIAL ;;
  *create-security-group*) echo sg-new ;;
  *describe-subnets*) echo subnet-1 ;;
  *get-parameter*) echo ami-1 ;;
esac
"""


class DevEc2OwnResourcesTest(unittest.TestCase):
    """./dev ec2 start | allow-agent | update change only what kiz made for the dev EC2: its Name, managed-by=kiz and
    the default VPC, not the name alone. Someone who names an instance kiz-dev in the same account must not get
    kiz's fixed IP (the target servers' agents send there) or SSH from the developer's IP."""

    KIZ = "i-0abc\tvpc-1\t1\n"
    SG = "sg-1\tvpc-1\t1\n"
    # unattached: a check that came after attaching it would show as an associate-address call
    EIP = "eipalloc-1\tNone\tNone\n"
    CHANGES = ("allocate-address", "associate-address", "disassociate-address", "release-address",
               "authorize-security-group-ingress", "revoke-security-group-ingress", "modify-security-group-rules",
               "start-instances", "stop-instances", "create-", "run-instances", "modify-volume")

    def dev(self, *args, answer="", **env_more):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = self.root = Path(self.tmp.name)
        (root / "scripts").mkdir()
        (root / "bin").mkdir()
        (root / "home" / ".ssh").mkdir(parents=True)
        shutil.copy(REPO / "dev", root / "dev")
        shutil.copy(REPO / "scripts" / "dev-ec2.sh", root / "scripts" / "dev-ec2.sh")
        log = root / "calls.log"
        log.touch()
        for name, body in {"aws": EC2_AWS,
                           "curl": '#!/usr/bin/env bash\n[[ -z "${CURL_FAIL:-}" ]] || exit 7\n'
                                   'echo "${CURL_BODY-198.51.100.7}"\n',
                           "rsync": f'#!/usr/bin/env bash\necho "rsync $*" >> {log}\n',
                           "ssh": f'#!/usr/bin/env bash\necho "ssh $*" >> {log}\n'}.items():
            (root / "bin" / name).write_text(body)
            (root / "bin" / name).chmod(0o755)
        env = {**os.environ, "PATH": f"{root / 'bin'}:{os.environ['PATH']}", "HOME": str(root / "home"),
               "INSTANCES": self.KIZ, "SGS": self.SG, "EIPS": self.EIP, "KIZ_DEV_DISK_SLEEP": "0", **env_more}
        return subprocess.run([str(root / "dev"), "ec2", *args], capture_output=True, text=True, input=answer,
                              env=env, timeout=30)

    def calls(self, what=""):
        return [c for c in (self.root / "calls.log").read_text().splitlines() if what in c]

    def assert_nothing_changed(self):
        for what in self.CHANGES:
            self.assertEqual(self.calls(what), [], what)
        self.assertEqual(self.calls("rsync"), [])
        self.assertEqual(self.calls("ssh "), [])

    # the normal case: the real dev EC2's instance, security group and address all carry kiz's tags in the default
    # VPC (read with describe-instances / -security-groups / -addresses on 2026-11-25)

    def test_start_attaches_kiz_s_address_and_opens_ssh_on_kiz_s_instance_and_group(self):
        r = self.dev("start")
        self.assertEqual(r.returncode, 0, r.stderr)
        [attach] = self.calls("associate-address")
        self.assertIn("--instance-id i-0abc --allocation-id eipalloc-1", attach)
        self.assertIn("--no-allow-reassociation", attach)     # taken by another between the check and here: stop
        self.assertIn("--group-id sg-1 ", self.calls("authorize-security-group-ingress")[0])
        self.assertIn("--instance-ids i-0abc", self.calls("start-instances")[0])

    def test_kiz_s_lookups_ask_aws_for_the_tag_and_the_vpc_too(self):
        # the stand-in prints them whatever is asked: the real AWS gives only the fields in --query
        self.assertEqual(self.dev("start").returncode, 0)
        for what, name in (("describe-instances --filters", "Name=tag:Name,Values=kiz-dev"),
                           ("describe-security-groups --filters", "Name=group-name,Values=kiz-dev")):
            [lookup] = self.calls(what)
            self.assertIn(name, lookup)
            self.assertIn("managed-by", lookup)
            self.assertIn("VpcId", lookup)

    # the disk: Wazuh's vulnerability detection unpacks its 9.5 GB database at every start, which filled the 40 GB
    # disk (2026-11-27). start grows the root disk of kiz's instance to 64 GB; Ubuntu takes the new space at boot.

    def test_start_grows_a_smaller_disk_before_the_instance_starts(self):
        r = self.dev("start", MOD_STATES="modifying modifying optimizing")
        self.assertEqual(r.returncode, 0, r.stderr)
        [grow] = self.calls("modify-volume")
        self.assertIn("--volume-id vol-0aa --size 64", grow)
        log = self.calls()
        # the new size reaches this boot only once AWS says "optimizing": asked until then, then started
        waits = [l for l in log if "describe-volumes-modifications" in l]
        self.assertEqual(len(waits), 3)
        self.assertTrue(all("--volume-ids vol-0aa" in w for w in waits))
        self.assertLess(log.index(waits[-1]), log.index(self.calls("start-instances")[0]))
        # after every lookup and the other changes: a step that stops above leaves the disk as it was
        self.assertLess(log.index(self.calls("authorize-security-group-ingress")[0]), log.index(grow))
        self.assertIn("40 GB to 64 GB", r.stderr)
        self.assertIn("this boot", r.stderr)
        [mapping] = self.calls("BlockDeviceMappings")
        self.assertIn("--instance-ids i-0abc", mapping)                    # kiz's instance's own disk
        self.assertIn("DeviceName=='/dev/sda1'", mapping)                  # the one it boots from
        [size] = [l for l in log if "describe-volumes " in l and "modifications" not in l]
        self.assertIn("--volume-ids vol-0aa", size)

    def test_the_disk_it_boots_from_is_the_one_grown(self):
        # RootDeviceName says which: not /dev/sda1 by habit (a data disk may be named so)
        r = self.dev("start", ROOT_ROW="/dev/xvda\tstopped\n", ROOT_VOL="vol-0cc\n", VOL_ROW="40\ti-0abc\t1\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("DeviceName=='/dev/xvda'", self.calls("BlockDeviceMappings")[0])
        self.assertIn("--volume-id vol-0cc --size 64", self.calls("modify-volume")[0])

    def test_a_running_instance_is_told_to_boot_again_for_the_new_size(self):
        r = self.dev("start", ROOT_ROW="/dev/sda1\trunning\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.calls("modify-volume")), 1)
        self.assertIn("./dev ec2 stop, then ./dev ec2 start", r.stderr)
        self.assertNotIn("this boot", r.stderr)

    def test_a_disk_of_64_gb_or_more_is_left_as_it_is(self):
        for size in ("64", "100"):                                         # never made smaller
            with self.subTest(size):
                r = self.dev("start", VOL_ROW=size + "\ti-0abc\t1\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.calls("modify-volume"), [])
                self.assertEqual(len(self.calls("start-instances")), 1)

    def test_a_disk_aws_answers_of_another_form_for_or_not_kiz_s_changes_nothing(self):
        # no address either: own_ip comes after, so a stop here leaves no address allocated, billed
        for env in ({"ROOT_ROW": "\n"}, {"ROOT_ROW": "None\tstopped\n"}, {"ROOT_ROW": "/dev/sda1\tstopped\n/dev/sdb\tx\n"},
                    {"ROOT_VOL": "\n"}, {"ROOT_VOL": "vol-0aa\nvol-0bb\n"}, {"ROOT_VOL": "snap-1\n"},
                    {"VOL_ROW": "None\ti-0abc\t1\n"}, {"VOL_ROW": "\n"}, {"VOL_ROW": "0\ti-0abc\t1\n"},
                    {"VOL_ROW": "08\ti-0abc\t1\n"}, {"VOL_ROW": "40\ti-0abc\t1\n40\ti-0abc\t1\n"},
                    {"VOL_ROW": "40\ti-0other\t1\n"},                   # attached to another instance
                    {"VOL_ROW": "40\ti-0abc\t0\n"}):                    # no managed-by=kiz on the disk
            with self.subTest(env=env):
                r = self.dev("start", EIPS="", **env)
                self.assertNotEqual(r.returncode, 0)
                self.assert_nothing_changed()
                self.assertIn("nothing was changed", r.stderr)

    def test_another_change_s_state_is_not_taken_for_the_growth(self):
        # an earlier change (of IOPS, or to another size) that AWS says is completed
        r = self.dev("start", MOD_STATES="completed:40", KIZ_DEV_DISK_WAIT="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("not grown the disk vol-0aa yet", r.stderr)
        self.assertNotIn("Grew the disk", r.stderr)

    def test_a_growth_accepted_by_an_earlier_start_is_waited_for(self):
        # that start stopped before the change ended: AWS refuses a second one, the first one still counts
        r = self.dev("start", MODIFY_FAIL="1", MOD_STATES="modifying optimizing")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len([l for l in self.calls() if "describe-volumes-modifications" in l]), 2)
        self.assertIn("Grew the disk from 40 GB to 64 GB", r.stderr)

    def test_a_disk_aws_does_not_grow_still_starts_and_says_so(self):
        for env, said in (({"MODIFY_FAIL": "1", "MOD_STATES": "None:None"}, "VolumeModificationRateExceeded"),
                          ({"MOD_STATES": "failed"}, "could not grow"),
                          ({"MOD_STATES": "modifying", "KIZ_DEV_DISK_WAIT": "3"}, "not grown the disk vol-0aa yet")):
            with self.subTest(env=env):
                r = self.dev("start", **env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(len(self.calls("modify-volume")), 1)
                self.assertEqual(len(self.calls("start-instances")), 1)   # on the disk it has
                self.assertIn(said, r.stderr)
                self.assertIn("40 GB", r.stderr)

    # an instance named kiz-dev that kiz did not make

    def test_an_instance_only_named_kiz_dev_gets_no_address_and_no_ssh(self):
        r = self.dev("start", INSTANCES="i-0bad\tvpc-1\t0\n")      # no "yes": nothing is created either
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("i-0bad", r.stderr)
        self.assertIn("managed-by=kiz", r.stderr)
        self.assertIn('Type "yes"', r.stdout)                          # none of kiz's: start offers to make one

    def test_kiz_s_tag_is_asked_as_a_number_and_an_answer_of_another_form_stops(self):
        # a tag's value may hold a tab or a newline: as text it could make a row of its own
        self.assertEqual(self.dev("start").returncode, 0)
        for what in ("describe-instances --filters", "describe-security-groups --filters"):
            [lookup] = self.calls(what)
            self.assertIn("length(Tags[?Key==`managed-by` && Value==`kiz`] || `[]`)", lookup)
        for env in ({"INSTANCES": "i-0abc\tvpc-1\tkiz\n"}, {"INSTANCES": "i-0abc\tvpc-1\n"},
                    {"INSTANCES": "kiz\tvpc-1\t1\n"}, {"SGS": "sg-1\tvpc-1\tkiz\n"}, {"SGS": "x\tvpc-1\t1\n"}):
            with self.subTest(env=env):
                r = self.dev("start", **env)
                self.assertNotEqual(r.returncode, 0)
                self.assert_nothing_changed()
                self.assertIn("unexpected form", r.stderr)

    def test_after_yes_kiz_s_address_goes_to_the_new_instance_and_not_to_the_one_only_named_kiz_dev(self):
        r = self.dev("start", answer="yes\n", INSTANCES="i-0bad\tvpc-1\t0\n", SGS="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("i-0bad", r.stderr)
        [attach] = self.calls("associate-address")
        self.assertIn("--instance-id i-new --allocation-id eipalloc-1", attach)
        self.assertNotIn("i-0bad", " ".join(self.calls("start-instances") + self.calls("security-group-ingress")))

    def test_the_dev_ec2_as_it_is_now_starts_as_before(self):
        # the real one (read with describe-instances / -security-groups / -addresses on 2026-11-25): all of kiz's
        # tags in the default VPC, the address on it, SSH open to this PC
        # and its 40 GB disk (2026-11-27): grown, then started
        r = self.dev("start", EIPS="eipalloc-1\ti-0abc\teipassoc-1\n", SSH_CIDRS="198.51.100.7/32")
        self.assertEqual(r.returncode, 0, r.stderr)
        want = {"start-instances": ["--region ap-northeast-1 ec2 start-instances --instance-ids i-0abc"],
                "modify-volume": ["--region ap-northeast-1 ec2 modify-volume --volume-id vol-0aa --size 64"]}
        for what in self.CHANGES:
            self.assertEqual(self.calls(what), want.get(what, []), what)
        self.assertIn("Running at 203.0.113.5", r.stderr)

    def test_kiz_s_instance_is_started_and_the_one_only_named_kiz_dev_is_left(self):
        r = self.dev("start", INSTANCES="i-0bad\tvpc-1\t0\n" + self.KIZ)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.calls("start-instances")), 1)
        self.assertIn("--instance-ids i-0abc", self.calls("start-instances")[0])
        self.assertNotIn("i-0bad", " ".join(self.calls("associate-address") + self.calls("start-instances")))
        self.assertIn("i-0bad", r.stderr)                               # said, so the developer can look at it

    def test_two_kiz_instances_stop_start_before_any_change_and_are_named(self):
        r = self.dev("start", INSTANCES=self.KIZ + "i-0bad\tvpc-1\t1\n", KIZ_DEV_REGION="us-east-1")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("aws ec2 describe-instances --region us-east-1 --instance-ids i-0abc i-0bad", r.stderr)

    def test_an_instance_with_kiz_s_tags_in_another_vpc_is_not_kiz_s(self):
        # kiz makes the dev EC2 in the default VPC only
        r = self.dev("start", INSTANCES="i-0ffe\tvpc-2\t1\n" + self.KIZ)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("i-0ffe", " ".join(self.calls("associate-address") + self.calls("start-instances")))
        self.assertIn("i-0ffe", r.stderr)
        r = self.dev("start", INSTANCES="i-0ffe\tvpc-2\t1\n")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()

    def test_a_failed_instance_lookup_is_said_and_never_read_as_none(self):
        # read as "none", start would offer to make a second dev EC2
        r = self.dev("start", answer="yes\n", INSTANCES_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertNotIn('Type "yes"', r.stdout)
        self.assertIn("could not look up", r.stderr)
        self.assertIn("ec2:DescribeInstances", r.stderr)

    def test_a_failed_vpc_lookup_changes_nothing(self):
        for answer in ("", "yes\n"):
            with self.subTest(answer=answer):
                r = self.dev("start", answer=answer, VPC_FAIL="1", INSTANCES="" if answer else self.KIZ)
                self.assertNotEqual(r.returncode, 0)
                self.assert_nothing_changed()
                self.assertIn("ec2:DescribeVpcs", r.stderr)

    def test_without_a_default_vpc_nothing_is_changed(self):
        r = self.dev("start", VPC="None")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("no default VPC", r.stderr)

    # the security group

    def test_a_same_named_group_in_another_vpc_is_not_opened(self):
        r = self.dev("start", SGS="sg-0bad\tvpc-2\t1\n" + self.SG)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--group-id sg-1 ", self.calls("authorize-security-group-ingress")[0])
        self.assertNotIn("sg-0bad", " ".join(self.calls("security-group-ingress")))

    def test_a_group_kiz_did_not_tag_stops_start_before_the_address_moves(self):
        r = self.dev("start", SGS="sg-0bad\tvpc-1\t0\n")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("aws ec2 describe-security-groups --region ap-northeast-1 --group-ids sg-0bad", r.stderr)

    def test_two_kiz_groups_stop_start_and_are_named(self):
        # AWS keeps group names unique in a VPC: this guards against reading its answer wrong
        r = self.dev("start", SGS=self.SG + "sg-2\tvpc-1\t1\n")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("aws ec2 describe-security-groups --region ap-northeast-1 --group-ids sg-1 sg-2", r.stderr)

    def test_no_kiz_group_stops_start_before_the_address_moves(self):
        r = self.dev("start", SGS="")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("security group kiz-dev", r.stderr)

    def test_a_failed_group_lookup_is_said_and_changes_nothing(self):
        r = self.dev("start", SG_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("could not look up", r.stderr)
        self.assertIn("ec2:DescribeSecurityGroups", r.stderr)

    def test_a_group_kiz_did_not_tag_stops_a_new_dev_ec2_before_anything_is_made(self):
        # kiz cannot make its own group under the same name in that VPC
        r = self.dev("start", answer="yes\n", INSTANCES="", SGS="sg-0bad\tvpc-1\t0\n", EIPS="")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("sg-0bad", r.stderr)
        self.assertEqual(list((self.root / "home" / ".ssh").iterdir()), [])

    def test_a_new_dev_ec2_gets_a_new_group_when_kiz_has_none(self):
        r = self.dev("start", answer="yes\n", INSTANCES="", SGS="sg-0bad\tvpc-2\t1\n", EIPS="")
        self.assertEqual(r.returncode, 0, r.stderr)
        [created] = self.calls("create-security-group")
        self.assertIn("--vpc-id vpc-1", created)
        self.assertIn("Groups=sg-new,", self.calls("run-instances")[0])
        self.assertIn("--group-id sg-new ", self.calls("authorize-security-group-ingress")[0])

    def test_an_unknown_public_ip_of_this_pc_changes_nothing(self):
        r = self.dev("start", CURL_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("your public IP", r.stderr)
        for body in ("", "not-an-ip", "2001:db8::1", "999.1.1.1", "198.51.100.07"):
            with self.subTest(body=body):
                r = self.dev("start", CURL_BODY=body)
                self.assertNotEqual(r.returncode, 0)
                self.assert_nothing_changed()
                self.assertIn("your public IP", r.stderr)

    # the fixed IP

    def test_two_kiz_addresses_stop_start_and_are_named(self):
        r = self.dev("start", EIPS=self.EIP + "eipalloc-2\tNone\tNone\n")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("aws ec2 describe-addresses --region ap-northeast-1 --allocation-ids eipalloc-1 eipalloc-2",
                      r.stderr)

    def test_kiz_s_address_on_another_instance_is_not_taken_back_silently(self):
        r = self.dev("start", EIPS="eipalloc-1\ti-0bad\teipassoc-9\n")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        for said in ("i-0bad", "i-0abc",
                     "aws ec2 disassociate-address --region ap-northeast-1 --association-id eipassoc-9"):
            self.assertIn(said, r.stderr)

    def test_kiz_s_address_on_a_network_interface_of_no_instance_is_not_taken(self):
        r = self.dev("start", EIPS="eipalloc-1\tNone\teipassoc-7\n")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("aws ec2 disassociate-address --region ap-northeast-1 --association-id eipassoc-7", r.stderr)

    def test_kiz_s_address_on_another_instance_is_not_given_to_a_new_dev_ec2(self):
        r = self.dev("start", answer="yes\n", INSTANCES="", SGS="", EIPS="eipalloc-1\ti-0bad\teipassoc-9\n")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("i-0bad", r.stderr)

    # allow-agent: the agent ports go to kiz's group only

    def test_allow_agent_opens_kiz_s_group_and_not_a_same_named_one_in_another_vpc(self):
        r = self.dev("allow-agent", "203.0.113.9", "app01", SGS="sg-0bad\tvpc-2\t1\n" + self.SG)
        self.assertEqual(r.returncode, 0, r.stderr)
        added = self.calls("authorize-security-group-ingress")
        self.assertEqual(len(added), 4, added)   # Wazuh, Zabbix, kiz's CA, the Collector's gateway
        for call in added:
            self.assertIn("--group-id sg-1 ", call)

    def test_allow_agent_opens_no_group_kiz_did_not_tag(self):
        r = self.dev("allow-agent", "203.0.113.9", "app01", SGS="sg-0bad\tvpc-1\t0\n")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("sg-0bad", r.stderr)

    def test_allow_agent_without_the_default_vpc_opens_nothing(self):
        for env in ({"VPC_FAIL": "1"}, {"VPC": "None"}):
            with self.subTest(env=env):
                r = self.dev("allow-agent", "203.0.113.9", "app01", **env)
                self.assertNotEqual(r.returncode, 0)
                self.assert_nothing_changed()

    def test_allow_agent_says_a_failed_lookup_apart_from_no_group(self):
        failed = self.dev("allow-agent", "203.0.113.9", "app01", SG_FAIL="1")
        self.assertNotEqual(failed.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("could not look up", failed.stderr)
        none = self.dev("allow-agent", "203.0.113.9", "app01", SGS="")
        self.assertNotEqual(none.returncode, 0)
        self.assert_nothing_changed()
        self.assertNotIn("could not look up", none.stderr)
        self.assertIn("security group kiz-dev", none.stderr)

    # update: the code goes to kiz's instance only, and only kiz's group is narrowed

    def test_update_sends_the_code_to_kiz_s_instance_only(self):
        for instances in ("i-0bad\tvpc-1\t0\n", self.KIZ + "i-0bad\tvpc-1\t1\n", "i-0ffe\tvpc-2\t1\n"):
            with self.subTest(instances=instances):
                r = self.dev("update", INSTANCES=instances)
                self.assertNotEqual(r.returncode, 0)
                self.assert_nothing_changed()

    def test_update_reaches_kiz_s_instance_among_one_only_named_kiz_dev(self):
        r = self.dev("update", INSTANCES="i-0bad\tvpc-1\t0\n" + self.KIZ)
        self.assertEqual(r.returncode, 0, r.stderr)
        [ip] = self.calls("PublicIpAddress")
        self.assertIn("--instance-ids i-0abc ", ip)
        self.assertIn("ubuntu@203.0.113.5:kiz/", self.calls("rsync")[0])
        self.assertIn("ubuntu@203.0.113.5 ", self.calls("ssh ")[-1])

    def test_update_without_a_kiz_group_goes_on_and_narrows_nothing(self):
        # the group is only for 1515 there, a second guard (kiz server's Wazuh no longer listens there)
        r = self.dev("update", SGS="sg-0bad\tvpc-2\t1\n",
                     RULES="sgr-1\t1514\t1515\t203.0.113.9/32\twazuh-agent app01\ttcp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls("security-group-rules"), [])
        self.assertIn("ubuntu@203.0.113.5:kiz/", self.calls("rsync")[0])

    def test_update_narrows_the_rules_of_kiz_s_group_only(self):
        r = self.dev("update", SGS="sg-0bad\tvpc-2\t1\n" + self.SG,
                     RULES="sgr-1\t1514\t1515\t203.0.113.9/32\twazuh-agent app01\ttcp\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Name=group-id,Values=sg-1", self.calls("describe-security-group-rules")[0])
        self.assertIn("--group-id sg-1 ", self.calls("modify-security-group-rules")[0])
        self.assertIn("ubuntu@203.0.113.5:kiz/", self.calls("rsync")[0])

    def test_update_stops_before_copying_when_the_group_cannot_be_looked_up(self):
        r = self.dev("update", SG_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assert_nothing_changed()
        self.assertIn("could not look up", r.stderr)

    # stop, status, ssh, tunnel, ip: the same instance lookup

    def test_the_other_commands_act_on_kiz_s_instance_only(self):
        bad = {"only named kiz-dev": {"INSTANCES": "i-0bad\tvpc-1\t0\n"},
               "two of kiz's": {"INSTANCES": self.KIZ + "i-0bad\tvpc-1\t1\n"},
               "failed lookup": {"INSTANCES_FAIL": "1"}}
        for cmd in ("stop", "status", "ssh", "tunnel", "ip"):
            for case, env in bad.items():
                with self.subTest(cmd=cmd, case=case):
                    r = self.dev(cmd, KIZ_NO_BROWSER="1", **env)
                    self.assertNotEqual(r.returncode, 0)
                    self.assert_nothing_changed()
                    self.assertEqual(self.calls("PublicIpAddress"), [])
            with self.subTest(cmd=cmd, case="kiz's among others"):
                r = self.dev(cmd, KIZ_NO_BROWSER="1", INSTANCES="i-0bad\tvpc-1\t0\n" + self.KIZ)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("i-0bad", " ".join(self.calls("--instance-ids")))
                if cmd == "stop":
                    self.assertEqual(self.calls("stop-instances"),
                                     ["--region ap-northeast-1 ec2 stop-instances --instance-ids i-0abc"])
                if cmd == "ip":
                    self.assertEqual(r.stdout.strip(), "203.0.113.5")
                if cmd in ("ssh", "tunnel"):
                    self.assertIn("ubuntu@203.0.113.5", self.calls("ssh ")[0])


class DevEc2SyncExcludesTest(unittest.TestCase):
    def test_secrets_and_server_names_never_go_to_the_dev_ec2(self):
        # .env holds the secrets; the folder lists of kiz before 2026-11-15 hold server names, and a PC may have them
        script = (Path(__file__).resolve().parents[2] / "scripts" / "dev-ec2.sh").read_text()
        rsync = script[script.index("rsync -az --delete"):script.index('"$target:kiz/"')]
        for path in (".env", "'.env.*'", "config/kiz.toml", "'config/scan-local.txt*'", "config/.scan-local.lock",
                     "config/scan-hosts/", "config/scan-aws/"):
            self.assertIn(f"--exclude {path} ", rsync, path)

    def test_the_files_kiz_server_makes_for_its_containers_stay_there(self):
        # --delete would remove the settings the running Wazuh mounts: a restart before ./kiz update would fail
        script = (Path(__file__).resolve().parents[2] / "scripts" / "dev-ec2.sh").read_text()
        rsync = script[script.index("rsync -az --delete"):script.index('"$target:kiz/"')]
        for path in ("'compose/*.generated.*'", "config/.wazuh-agents.lock"):
            self.assertIn(f"--exclude {path} ", rsync, path)


if __name__ == "__main__":
    unittest.main()


class DevVulnsRealTrivyTest(unittest.TestCase):
    """./dev vulns --staged with the real Trivy (TRIVY_IMAGE) and the real Docker: the one exception kiz makes (the
    test target's Dockerfile runs as root: systemd is its first process, kiz-core/tests/test_otel_agent_setup.py)
    holds for that file and that rule only, and the checkout cannot add exceptions of its own."""

    TEST_TARGET = "kiz-core/tests/fixtures/otel-target/Dockerfile"

    _exe = DevCliTest._exe
    _stage = DevCliTest._stage

    def setUp(self):
        DevCliTest.setUp(self)   # the same stand-in checkout of kiz, with git and only the tools it lists
        if not shutil.which("docker"):
            self.fail("docker is not installed: this test checked nothing")
        (Path(self.tmp.name) / "system" / "docker").symlink_to(shutil.which("docker"))
        (self.root / "versions.env").write_text((REPO / "versions.env").read_text())
        self._stage("versions.env", (REPO / "versions.env").read_text())
        self._stage(self.TEST_TARGET, (REPO / self.TEST_TARGET).read_text())
        self.kiz_core = (REPO / "kiz-core" / "Dockerfile").read_text()
        self.assertIn("\nUSER 10001:10001\n", self.kiz_core)

    def vulns(self):
        return subprocess.run([str(self.root / "dev"), "vulns", "--staged"], capture_output=True, text=True,
                              env=self.env, cwd=tempfile.gettempdir(), timeout=600)

    def without_user(self):
        return self.kiz_core.replace("\nUSER 10001:10001\n", "\n")

    def test_the_test_target_s_dockerfile_passes_and_kiz_core_s_still_must_drop_root(self):
        self._stage("kiz-core/Dockerfile", self.kiz_core)
        r = self.vulns()
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr[-2000:])
        self._stage("kiz-core/Dockerfile", self.without_user())
        r = self.vulns()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz-core/Dockerfile (dockerfile)", r.stdout)
        self.assertIn("DS-0002", r.stdout)
        self.assertNotIn(f"{self.TEST_TARGET} (dockerfile)", r.stdout)

    def test_the_same_dockerfile_anywhere_else_is_stopped(self):
        self._stage("compose/other/Dockerfile", (REPO / self.TEST_TARGET).read_text())
        r = self.vulns()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("compose/other/Dockerfile (dockerfile)", r.stdout)

    def test_exception_files_a_commit_adds_change_nothing(self):
        self._stage("kiz-core/Dockerfile", self.without_user())
        self._stage(".trivyignore", "AVD-DS-0002\nDS-0002\n")
        self._stage(".trivyignore.yaml", "misconfigurations:\n  - id: AVD-DS-0002\n")
        self._stage("trivy.yaml", "misconfiguration:\n  skip-files: [kiz-core/Dockerfile]\n")
        r = self.vulns()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz-core/Dockerfile (dockerfile)", r.stdout)


class TrivyExceptionsTest(unittest.TestCase):
    def test_dev_and_kiz_self_scan_leave_out_the_same(self):
        """./dev vulns (the commit's check) and ./kiz self-scan (kiz's own files, on kiz server too) each carry the
        exceptions (./dev sources nothing): the two stay the same."""
        def body(name):
            text = (REPO / name).read_text()
            start = text.index("kiz_trivy_exceptions() {")
            return text[start:text.index("\n}\n", start)]
        self.assertEqual(body("dev"), body("kiz"))
        self.assertIn('--ignorefile /img/exceptions.yaml /src', (REPO / "kiz").read_text())

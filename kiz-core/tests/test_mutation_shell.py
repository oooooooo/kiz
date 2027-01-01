"""mutation/shell.py, what ./dev mutate runs for a bash script of scripts/: universalmutator (pinned) makes each
small change kiz's rules (mutation/bash.rules) allow, and each change runs the quick tests that name the script, in
a copy of this checkout (uv and the pinned universalmutator are needed: without them the test fails, never skips)."""

import contextlib
import hashlib
import io
import re
import shutil
import time
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mutation import run, shell

KIZ_CORE = Path(__file__).resolve().parents[1]
REPO = KIZ_CORE.parent
# fast tests that notice some changes of scripts/lib/crowdsec.sh and miss others: the 13 tests_for takes (./kiz scan's
# among them) made each run below about 7 minutes; which tests are taken is WhichTestsTest's to check
FAST = list(shell.FUZZ_TESTS)


def fast_tests(script, slow=False):
    return FAST


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def setUpModule():
    """Not this machine's memory: ./dev mutate waits up to 30 minutes for it, and a test run is stopped after 15."""
    patch = mock.patch.object(run.machine, "free_mb", return_value=None)
    patch.start()
    unittest.addModuleCleanup(patch.stop)


class WhichScriptTest(unittest.TestCase):
    def test_a_bash_script_of_scripts_is_taken_from_the_repo_or_from_kiz_core(self):
        self.assertEqual(shell.script_of("scripts/lib/crowdsec.sh"), "scripts/lib/crowdsec.sh")   # shellcheck shell=bash
        self.assertEqual(shell.script_of("scripts/kiz-agent"), "scripts/kiz-agent")   # no .sh, a bash shebang
        self.assertEqual(shell.script_of("../scripts/lib/crowdsec.sh"), "scripts/lib/crowdsec.sh")   # from kiz-core

    def test_a_file_that_is_not_a_bash_script_of_scripts_is_said(self):
        for path in ("scripts/crowdsec-items.txt", "scripts/nope.sh", "kiz", "compose/step-ca/start.sh", "scripts",
                     "scripts/../kiz", "../kiz"):
            with self.subTest(path=path):
                with self.assertRaisesRegex(SystemExit, "not a bash script of scripts/"):
                    shell.script_of(path)

    def test_a_link_and_a_sh_script_under_scripts_are_said(self):
        with tempfile.TemporaryDirectory() as d:   # a repo of its own: ./dev test runs tests side by side
            d = Path(d)
            (d / "scripts").mkdir()
            (d / "scripts/plain.sh").write_text("#!/bin/sh\necho hi\n")
            (d / "scripts/bash.sh").write_text("#!/usr/bin/env bash\necho hi\n")
            (d / "scripts/link.sh").symlink_to(d / "scripts/bash.sh")
            with mock.patch.object(shell, "REPO", d):
                self.assertEqual(shell.script_of("scripts/bash.sh"), "scripts/bash.sh")
                for f in ("plain.sh", "link.sh"):
                    with self.subTest(file=f), self.assertRaisesRegex(SystemExit, "not a bash script of scripts/"):
                        shell.script_of(f"scripts/{f}")

    def test_dev_mutate_sends_a_script_here_and_a_kiz_core_file_to_mutmut(self):
        for argv in (["scripts/lib/crowdsec.sh"], ["--slow", "scripts/lib/crowdsec.sh"]):
            with self.subTest(argv=argv), mock.patch.object(shell, "main", return_value=7) as sh:
                self.assertEqual(run.main(argv), 7)
                sh.assert_called_once_with(argv)
        with mock.patch.object(shell, "main") as sh, self.assertRaisesRegex(SystemExit, "not a file of kiz-core"):
            run.main(["kiz-core/kiz_core/nope.py"])
        sh.assert_not_called()


class WhichTestsTest(unittest.TestCase):
    def test_the_test_functions_that_name_the_script_or_a_script_that_sources_it_and_the_fuzz_tests(self):
        quick = shell.tests_for("scripts/lib/crowdsec.sh")
        # scan-host.sh sources lib/crowdsec.sh: a class whose setUp copies scan-host.sh runs it in each test
        self.assertIn("tests.test_kiz_cli.ScanHostSaysWhatItCannotCheckTest", quick)
        self.assertIn("tests.test_fuzz_run.WhichTargetsRunTest."
                      "test_a_change_to_a_shell_script_runs_the_targets_that_name_it", quick)   # names it
        # fuzz_crowdsec_scan.py names scripts/lib/crowdsec.sh in REACHES: its targets' tests break with the script
        self.assertIn("tests.test_fuzz_shell_targets", quick)
        self.assertIn("tests.test_fuzz_corpus.FuzzCorpusTest.test_every_kept_input_goes_through_its_target", quick)
        # a function of a class that names it only there is run alone, not the class; a test file that starts a
        # container for each test is not run
        self.assertNotIn("tests.test_kiz_cli.KizCliTest", quick)
        self.assertFalse(any(t.startswith("tests.test_crowdsec_agent_setup") for t in quick))

    def test_the_mutation_tests_themselves_are_never_run_for_a_change(self):
        for slow in (False, True):
            with self.subTest(slow=slow):   # they name the script, and would run ./dev mutate for every change
                self.assertFalse([t for t in shell.tests_for("scripts/lib/crowdsec.sh", slow)
                                  if t.startswith("tests.test_mutation")])

    def test_a_name_inside_a_longer_name_is_not_the_script(self):
        quick = shell.tests_for("scripts/kiz-agent")
        self.assertFalse([t for t in quick if t.startswith("tests.test_agent_apps.")])   # names only kiz-agent-apps

    def test_slow_adds_the_test_files_that_name_the_script_anywhere(self):
        slow = shell.tests_for("scripts/crowdsec-agent-setup.sh", slow=True)
        self.assertIn("tests.test_crowdsec_agent_setup", slow)   # its SCRIPT names the line at the top
        self.assertNotIn("tests.test_crowdsec_agent_setup", shell.tests_for("scripts/crowdsec-agent-setup.sh"))

    def test_a_script_no_test_names_gets_no_fuzz_tests_by_chance(self):
        self.assertEqual(shell.tests_for("scripts/nothing-names-me.sh"), [])


class WhichTestClassesTest(unittest.TestCase):
    """A test class that copies the script in setUp (and names it only there) tests it in every method: the full
    run of 2026-12-19 picked only methods that name the script, so access-hint.sh, install-certs.sh,
    update-old-images.sh and dev-lightsail.sh got no test, and remove.sh or scan.sh none of their own."""

    def test_a_class_that_names_the_script_outside_its_methods_is_taken_whole(self):
        for script, cls in (("scripts/access-hint.sh", "tests.test_kiz_cli.AccessHintTest"),
                            ("scripts/install-certs.sh", "tests.test_kiz_cli.InstallCertsTest"),
                            ("scripts/dev-lightsail.sh", "tests.test_dev_cli.DevLightsailTest")):
            with self.subTest(script=script):
                self.assertIn(cls, shell.tests_for(script))

    def test_a_subclass_of_a_class_taken_whole_is_taken_too(self):
        tests = shell.tests_for("scripts/install-host-agent.sh")
        self.assertIn("tests.test_kiz_cli.InstallHostAgentTest", tests)
        self.assertIn("tests.test_kiz_cli.InstallHostAgentColorTest", tests)

    def test_a_class_that_is_not_a_test_class_is_not_taken(self):
        # test_otel_agent_setup.KizServer is a helper that names agent-key.sh: unittest stops on it ("not a test")
        self.assertNotIn("tests.test_otel_agent_setup.KizServer", shell.tests_for("scripts/agent-key.sh"))

    def test_a_class_that_writes_a_stand_in_for_the_script_is_not_taken_whole(self):
        # WazuhUpgradeTest writes a fake install-certs.sh (and chmods it on the next line): it does not run the script
        tests = shell.tests_for("scripts/install-certs.sh")
        self.assertNotIn("tests.test_kiz_cli.WazuhUpgradeTest", tests)
        self.assertIn("tests.test_kiz_cli.InstallCertsTest", tests)

    def test_a_method_of_a_class_taken_whole_is_not_listed_again(self):
        tests = shell.tests_for("scripts/access-hint.sh")
        self.assertEqual([t for t in tests if t.startswith("tests.test_kiz_cli.AccessHintTest.")], [])


class WhichChangesTest(unittest.TestCase):
    ORIGINAL = ["#!/usr/bin/env bash", "f() {", "  # a == b", '  [[ "$1" == x ]] || return 1', "}", 'echo "$x"']

    def test_a_change_to_a_comment_or_one_bash_cannot_read_is_not_run(self):
        comment = self.ORIGINAL[:2] + ["  # a != b"] + self.ORIGINAL[3:]
        broken = self.ORIGINAL[:3] + ['  [[ "$1" == x ]] || { return 1'] + self.ORIGINAL[4:]   # never closed
        good = self.ORIGINAL[:3] + ['  [[ "$1" != x ]] || return 1'] + self.ORIGINAL[4:]
        self.assertEqual(shell.why_not_run(self.ORIGINAL, comment), "comment")
        self.assertEqual(shell.why_not_run(self.ORIGINAL, broken), "not bash")
        self.assertEqual(shell.why_not_run(self.ORIGINAL, self.ORIGINAL), "no change")
        self.assertIsNone(shell.why_not_run(self.ORIGINAL, good))

    def test_a_change_is_shown_with_the_function_it_is_in(self):
        self.assertEqual(shell.function_at(self.ORIGINAL, 3), "f")
        self.assertEqual(shell.function_at(self.ORIGINAL, 5), "the top level")   # after the function ended
        self.assertEqual(shell.function_at(["function g {", "  x", "}"], 1), "g")
        self.assertEqual(shell.function_at(["kiz_cs_put() (", "  x", ")"], 1), "kiz_cs_put")


class BeforeAnyChangeTest(unittest.TestCase):
    def test_tests_that_fail_before_any_change_stop_the_run_and_are_said(self):
        failed = subprocess.CompletedProcess([], 1, "", "FAIL: test_x (tests.test_y.Z)\n")
        made, mkdtemp = [], tempfile.mkdtemp   # its own copy: other tests make copies at the same time in ./dev test
        with mock.patch.object(shell, "_run_tests", return_value=(failed, 1.0)), \
                mock.patch.object(shell, "_mutants", return_value=[]), \
                mock.patch.object(shell.tempfile, "mkdtemp",
                                  side_effect=lambda **kw: made.append(mkdtemp(**kw)) or made[-1]):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(shell.main(["scripts/lib/crowdsec.sh"]), 1)
        said = err.getvalue()
        self.assertIn("the tests do not pass before any change", said)
        self.assertEqual(len(made), 1)
        self.assertFalse(Path(made[0]).exists())     # its copy is gone
        self.assertIn("FAIL: test_x", said)


    def test_no_change_made_is_a_failure_not_nothing_found(self):
        ok = subprocess.CompletedProcess([], 0, "", "OK\n")
        with mock.patch.object(shell, "_run_tests", return_value=(ok, 1.0)), \
                mock.patch.object(shell.subprocess, "run", wraps=subprocess.run) as calls, \
                mock.patch.object(shell.run, "_pin", return_value="0.0.0-none"):
            with self.assertRaisesRegex(SystemExit, "universalmutator made no change"), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                shell.main(["scripts/lib/crowdsec.sh"])
        self.assertNotIn("changes:", out.getvalue())
        argv = next(c.args[0] for c in calls.call_args_list if "mutate" in c.args[0])
        self.assertIn("universalmutator==0.0.0-none", argv)               # the pin of versions.env
        self.assertEqual(argv[argv.index("--only") + 1], str(KIZ_CORE / "mutation" / "bash.rules"))
        self.assertFalse(Path(argv[argv.index("--mutantDir") + 1]).is_relative_to(REPO))


class TimeoutTest(unittest.TestCase):
    def test_a_test_that_runs_too_long_is_stopped_with_what_it_started(self):
        with tempfile.TemporaryDirectory() as d:
            tests = Path(d) / "kiz-core" / "tests"
            tests.mkdir(parents=True)
            (tests / "__init__.py").write_text("")
            pidfile = Path(d) / "pid"
            (tests / "test_slow.py").write_text(
                "import subprocess, time, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_x(self):\n"
                f"        p = subprocess.Popen(['sleep', '60']); open({str(pidfile)!r}, 'w').write(str(p.pid))\n"
                "        time.sleep(60)\n")
            start = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                shell._run_tests(Path(d), ["tests.test_slow"], timeout=3)
            self.assertLess(time.monotonic() - start, 20)   # not held by what the test started
            pid = int(pidfile.read_text())
            time.sleep(0.5)
            alive = Path(f"/proc/{pid}").exists() and "Z" not in Path(f"/proc/{pid}/stat").read_text().split()[2]
            self.assertFalse(alive, "the sleep the test started is still running")


class RealUniversalmutatorTest(unittest.TestCase):
    def test_the_changes_no_test_notices_are_shown_with_their_function_and_counted_and_nothing_here_changes(self):
        script = REPO / "scripts/lib/crowdsec.sh"
        status = subprocess.run(["git", "status", "--porcelain"], cwd=REPO, capture_output=True, text=True).stdout
        was = digest(script)
        tmp = Path(tempfile.mkdtemp())   # its own temporary folder: other tests make copies at the same time
        self.addCleanup(shutil.rmtree, tmp, True)
        out, err = io.StringIO(), io.StringIO()   # ./dev mutate scripts/... is shell.main (DevCliTest: passed on)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(tempfile, "tempdir", str(tmp)), mock.patch.object(shell, "tests_for", fast_tests):
            rc = shell.main(["scripts/lib/crowdsec.sh"])
        r = subprocess.CompletedProcess([], rc, out.getvalue(), err.getvalue())
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
        self.assertRegex(r.stdout, r"mutate scripts/lib/crowdsec.sh: with \d+ tests")
        summary = r.stdout.strip().splitlines()[-1]
        m = re.match(r"^mutate scripts/lib/crowdsec.sh: (\d+) changes: (\d+) noticed by a test, "
                                   r"(\d+) not noticed, (\d+) timed out, 0 other$", summary)
        self.assertTrue(m, summary)
        n, killed, survived, timed = map(int, m.groups())
        self.assertGreater(n, 10)
        self.assertGreater(killed, 0)
        self.assertEqual(n, killed + survived + timed)
        self.assertRegex(r.stdout, r"mutate scripts/lib/crowdsec.sh: \d+ more not run: \d+ in a comment, "
                                   r"\d+ bash cannot read")
        self.assertEqual(r.stdout.count("--- survived: "), min(survived, shell.SHOWN))
        lines = script.read_text(encoding="utf-8").splitlines()
        for fn, no, old, new in re.findall(r"--- survived: (\S+), line (\d+)\n-(.*)\n\+(.*)", r.stdout):
            with self.subTest(line=no):   # each shown with its function, its line (from 1), and the line it changed
                self.assertEqual(lines[int(no) - 1], old)
                self.assertNotEqual(old, new)
                self.assertEqual(fn, shell.function_at(lines, int(no) - 1))
                self.assertTrue(fn.startswith("crowdsec_"), fn)
        self.assertEqual(list(tmp.iterdir()), [])   # its copies are gone
        self.assertEqual(digest(script), was)        # and the script here is the one it started with
        self.assertEqual(subprocess.run(["git", "status", "--porcelain"], cwd=REPO, capture_output=True,
                                        text=True).stdout, status)   # and nothing else here changed


class CopyHasThisHistoryTest(unittest.TestCase):
    """Tests that read a file from git failed in ./dev mutate's copy before any change, so the scripts they test could
    not be measured at all."""

    def test_a_copy_reads_a_commit_and_this_checkout_is_not_changed(self):
        status = subprocess.run(["git", "status", "--porcelain"], cwd=REPO, capture_output=True, text=True).stdout
        with tempfile.TemporaryDirectory() as d:
            run._checkout_files(Path(d))
            r = subprocess.run(["git", "-C", d, "show", "HEAD:scripts/agent-key.sh"], capture_output=True,
                               text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("agent-key", r.stdout)
            # the copy's git is its own: what a test does to it does not reach this checkout's refs or index
            self.assertNotEqual(subprocess.run(["git", "-C", d, "rev-parse", "--git-dir"], capture_output=True,
                                               text=True).stdout.strip(), str(REPO / ".git"))
        self.assertEqual(subprocess.run(["git", "status", "--porcelain"], cwd=REPO, capture_output=True,
                                        text=True).stdout, status)

    def test_the_agent_key_tests_pass_in_a_copy(self):
        tests = [t for t in shell.tests_for("scripts/agent-key.sh") if "otel_agent_key_cli" in t]
        self.assertTrue(tests)
        with tempfile.TemporaryDirectory() as d:
            run._checkout_files(Path(d))
            r, _ = shell._run_tests(Path(d), tests)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2000:])


class ScriptWithNoDotTest(unittest.TestCase):
    """universalmutator takes the part after the last dot of the whole path as the file's ending: for scripts/kiz-agent
    (no dot) that was the path itself, and it stopped with FileNotFoundError."""

    def test_changes_of_a_script_with_no_dot_in_its_path(self):
        where = Path(tempfile.mkdtemp(prefix="kiz-mutate-test-"))
        try:
            (where / "w0" / "scripts").mkdir(parents=True)
            (where / "w0" / "scripts" / "nodot").write_text('#!/usr/bin/env bash\nif [[ "$1" == a ]]; then exit 1; fi\n')
            made = shell._mutants(where, "scripts/nodot")
            self.assertTrue(made)
            texts = {m.read_text() for m in made}
            self.assertIn('#!/usr/bin/env bash\nif [[ "$1" != a ]]; then exit 1; fi\n', texts)
        finally:
            shutil.rmtree(where)


class OnlyTheChangedLinesTest(unittest.TestCase):
    """./dev mutate with no file gives a script its lines changed since origin/main: only their changes run."""
    def run_lines(self, lines):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.object(shell, "SHOWN", 0), \
                mock.patch.object(shell, "tests_for", fast_tests):   # what changed shows every change left
            rc = shell.main(["scripts/lib/crowdsec.sh"], lines=lines)
        return rc, out.getvalue()

    def test_the_changes_of_one_line_only(self):
        rc, out = self.run_lines({21})   # [[ "$1" == "$want" ]]
        self.assertIn("the changes of the 1 lines changed since origin/main only", out)
        n = int(re.search(r": (\d+) changes:", out.strip().splitlines()[-1]).group(1))
        self.assertGreater(n, 0)
        self.assertLess(n, 15)   # the whole file makes 15
        self.assertEqual([int(x) for x in re.findall(r"^--- survived: \S+, line (\d+)$", out, re.M)],
                         [21] * len(re.findall(r"^--- survived:", out, re.M)))
        left = int(re.search(r"(\d+) not noticed", out.strip().splitlines()[-1]).group(1))
        self.assertEqual(len(re.findall(r"^--- survived:", out, re.M)), left)
        self.assertNotIn("... and", out)
        self.assertEqual(rc, 3 if "--- survived:" in out else 0)   # 3: left (./dev ci lists them), 1: not checked

    def test_every_change_left_in_what_changed_is_shown(self):
        # tests that notice nothing: each change of the lines survives, and each is shown though SHOWN is 0
        passing = (subprocess.CompletedProcess([], 0, "", ""), 0.1)
        with mock.patch.object(shell, "_run_tests", return_value=passing):
            rc, out = self.run_lines({21, 22})
        left = int(re.search(r"(\d+) not noticed", out.strip().splitlines()[-1]).group(1))
        self.assertGreater(left, 1)
        self.assertEqual(len(re.findall(r"^--- survived:", out, re.M)), left)
        self.assertNotIn("... and", out)
        self.assertEqual(rc, 3)

    def test_a_changed_script_no_test_names_is_left_not_unchecked(self):
        with mock.patch.object(shell, "tests_for", return_value=[]), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(shell.main(["scripts/lib/crowdsec.sh"], lines={3}), 3)
            self.assertEqual(shell.main(["scripts/lib/crowdsec.sh"], lines=set()), 0)   # lines only taken away
            self.assertEqual(shell.main(["scripts/lib/crowdsec.sh"]), 1)               # a whole script

    def test_no_changed_line_runs_no_change(self):
        rc, out = self.run_lines(set())
        self.assertRegex(out.strip().splitlines()[-1], r": 0 changes: 0 noticed by a test, 0 not noticed")
        self.assertEqual(rc, 0)

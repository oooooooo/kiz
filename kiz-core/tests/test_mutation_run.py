"""mutation/run.py, what ./dev mutate runs: mutmut over one file of kiz_core with the tests that import it, in a
copy of this checkout (uv and the pinned mutmut and pytest are needed: without them the test fails, never skips)."""

import contextlib
import io
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mutation import run

KIZ_CORE = Path(__file__).resolve().parents[1]
REPO = KIZ_CORE.parent


def setUpModule():
    """Not this machine's memory: ./dev mutate waits up to 30 minutes for it, and a test run is stopped after 15."""
    patch = mock.patch.object(run.machine, "free_mb", return_value=None)
    patch.start()
    unittest.addModuleCleanup(patch.stop)


def copies():
    """./dev mutate's working copies in the temporary folder (each removed when it ends)."""
    return set(Path(tempfile.gettempdir()).glob("kiz-mutate-*"))


class WhichTestsTest(unittest.TestCase):
    def test_the_tests_that_import_the_module_in_any_form(self):
        self.assertIn("tests/test_ports.py", run.tests_for("kiz_core.ports"))          # from kiz_core import ports
        self.assertIn("tests/test_share_access.py", run.tests_for("kiz_core.dashboard.access"))   # from kiz_core.dashboard import access
        self.assertNotIn("tests/test_otlp_gateway.py", run.tests_for("kiz_core.wazuh"))   # nothing it imports does

    def test_the_pbt_tests_that_import_it_too(self):
        # a change only a PBT notices is noticed: the Hypothesis tests of pbt/ run with the unit tests
        self.assertIn("pbt/test_properties.py", run.tests_for("kiz_core.config"))
        self.assertNotIn("pbt/test_properties.py", run.tests_for("kiz_core.wazuh_retention"))

    def test_a_file_outside_kiz_core_is_said(self):
        for path in ("scripts/kiz-agent", "kiz-core/tests/test_ports.py", "kiz-core/kiz_core/nope.py"):
            with self.subTest(path=path):
                with self.assertRaisesRegex(SystemExit, "not a file of kiz-core/kiz_core/"):
                    run.module_of(path)
        self.assertEqual(run.module_of("kiz-core/kiz_core/dashboard/access.py"), "kiz_core.dashboard.access")
        self.assertEqual(run.module_of("kiz_core/findings/__init__.py"), "kiz_core.findings")


class WhichTestsReachTest(unittest.TestCase):
    """A test that imports a module which imports this one runs it too: the full run of 2026-12-19 found no test for
    notify/slack.py (test_channels.py takes it from notify's CHANNEL_TYPES) and findings/cvss.py (build.py uses it)."""

    def test_the_tests_of_the_modules_that_import_it(self):
        self.assertIn("tests/test_channels.py", run.tests_for("kiz_core.notify.slack"))
        self.assertIn("tests/test_findings.py", run.tests_for("kiz_core.findings.cvss"))

    def test_a_test_that_reaches_it_by_no_import_is_not_taken(self):
        self.assertNotIn("tests/test_otlp_gateway.py", run.tests_for("kiz_core.findings.cvss"))


class KeptResultsAndChangesSinceMainTest(unittest.TestCase):
    """mutmut's results kept in mutants/<module>/ (here a folder of the test's), and ./dev mutate with no file: in a
    copy of this checkout whose origin/main is its HEAD, one function of wazuh_retention.py gets a line no test
    checks."""
    FILE = "kiz-core/kiz_core/wazuh_retention.py"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        self.cache = Path(self.tmp.name) / "cache"
        run._checkout_files(self.repo)
        # the file's own tests only: the others that import it (through __main__) took mutmut 8 minutes a run, and
        # which tests are taken is WhichTestsTest's to check
        for t in run.tests_for("kiz_core.wazuh_retention"):
            if t != "tests/test_wazuh_retention.py":
                (self.repo / "kiz-core" / t).unlink()
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "refs/remotes/origin/main", "HEAD"], check=True)
        # what this checkout changed (this branch's own work) counts as origin/main's here
        subprocess.run(["git", "-C", str(self.repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "commit", "-q", "--allow-empty", "-m", "base"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "update-ref", "refs/remotes/origin/main", "HEAD"], check=True)

    def mutate(self, *args):
        import os
        tmp = Path(self.tmp.name) / "tmp"
        tmp.mkdir(exist_ok=True)
        env = {**os.environ, "KIZ_MUTATE_CACHE": str(self.cache), "TMPDIR": str(tmp)}
        return subprocess.run(["python3", "-m", "mutation.run", *args], cwd=self.repo / "kiz-core", env=env,
                              capture_output=True, text=True, timeout=1800)

    def test_the_results_are_kept_and_only_the_changed_function_is_shown(self):
        other = self.cache / "kiz_core.other" / "kiz-key.json"   # another file's kept results stay as they were
        other.parent.mkdir(parents=True)
        other.write_text("kept")
        first = self.mutate(self.FILE)
        self.assertEqual(first.returncode, 0, first.stdout[-2000:] + first.stderr[-2000:])
        self.assertEqual(re.findall(r"^mutate kiz_core/wazuh_retention.py: with (.*)$", first.stdout, re.M),
                         ["tests/test_wazuh_retention.py"])
        summary = first.stdout.strip().splitlines()[-1]
        m = re.match(r"^mutate kiz_core/wazuh_retention.py: (\d+) changes: (\d+) noticed by a test, (\d+) not noticed",
                     summary)
        self.assertTrue(m, summary)
        n, killed, survived = map(int, m.groups())
        self.assertGreater(n, 10)
        self.assertGreater(killed, 0)
        # a whole file: the first SHOWN of its changes left, each with the line it changed
        self.assertEqual(first.stdout.count("--- survived: "), min(survived, run.SHOWN))
        if survived:
            self.assertRegex(first.stdout, r"--- survived: \S+\n-.+\n\+.+")
        self.assertNotIn("left out", first.stdout)   # every test of the file ran as it does in ./dev test
        self.assertEqual(list((Path(self.tmp.name) / "tmp").glob("kiz-mutate-*")), [])   # its copy is gone
        kept = self.cache / "kiz_core.wazuh_retention"
        self.assertTrue((kept / "mutants").is_dir())
        self.assertTrue((kept / "kiz-key.json").is_file())
        self.assertFalse((self.repo / "mutants").exists())   # KIZ_MUTATE_CACHE moved it
        self.assertFalse((self.repo / "kiz-core" / "mutants").exists())
        self.assertEqual(other.read_text(), "kept")

        none = self.mutate()   # nothing changed since origin/main
        self.assertEqual(none.returncode, 0, none.stdout[-2000:] + none.stderr[-2000:])
        self.assertIn("no file of kiz-core/kiz_core/ or bash script of scripts/ changed since origin/main", none.stdout)

        src = self.repo / self.FILE
        text = src.read_text()
        old = '    """KIZ_WAZUH_KEEP_DAYS: a whole number of days, at least 1."""\n'
        self.assertEqual(text.count(old), 1)
        spare = ", ".join(str(n) for n in range(1, 46))   # more changes no test notices than run.SHOWN
        src.write_text(text.replace(old, old + f"    spare = [{spare}]   # no test checks it\n")
                       # a function only a PBT checks, and one no test runs
                       + "\n\ndef twice(n):\n    return n * 2\n\n\ndef unused(n):\n    return n + 1\n")
        (self.repo / "kiz-core" / "pbt" / "test_twice.py").write_text(
            "import unittest\n\nfrom hypothesis import given\nfrom hypothesis import strategies as st\n\n"
            "from kiz_core import wazuh_retention\n\n\nclass TwiceTest(unittest.TestCase):\n"
            "    @given(st.integers())\n    def test_twice_is_the_number_added_to_itself(self, n):\n"
            "        self.assertEqual(wazuh_retention.twice(n), n + n)\n")
        second = self.mutate()
        # left in what changed: said with exit 3 (./dev ci lists them and goes on), not 1 (it could not tell)
        self.assertEqual(second.returncode, 3, second.stdout[-2000:] + second.stderr[-2000:])
        shown = re.findall(r"^--- survived: (\S+)$", second.stdout, re.M)
        self.assertGreater(len(shown), run.SHOWN)                  # every one, not the first 40
        self.assertNotIn("... and", second.stdout)
        self.assertTrue(all("x_keep_days_from__mutmut_" in s for s in shown), shown)   # twice: the PBT noticed
        self.assertIn("+    spare = [2, 2, 3", second.stdout)
        # a changed function no test runs is said too, with what each change does, not counted as nothing found
        self.assertRegex(second.stdout, r"(?m)^--- no test runs it: \S+x_unused__mutmut_\d+\n-.*n \+ 1\n\+")
        self.assertIn(f"{len(shown) + len(re.findall('--- no test runs it', second.stdout))} not noticed in the 3 "
                      "functions changed since origin/main (x_keep_days_from, x_twice, x_unused)", second.stdout)
        # the other functions' results came from the kept ones: the summary counts every change of the file
        n_second = int(re.search(r": (\d+) changes:", second.stdout.strip().splitlines()[-1]).group(1))
        self.assertGreater(n_second, n)

        # --base: what changed since another commit (./dev ci's clone: its origin/main is the folder's main)
        git = ["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run([*git, "update-ref", "refs/kiz/before", "HEAD"], check=True)
        subprocess.run([*git, "add", "-A"], check=True)
        subprocess.run([*git, "commit", "-qm", "change"], check=True)
        subprocess.run([*git, "update-ref", "refs/remotes/origin/main", "HEAD"], check=True)
        self.assertIn("changed since origin/main", self.mutate().stdout)
        third = self.mutate("--base", "refs/kiz/before")
        self.assertEqual(third.returncode, 3, third.stdout[-2000:] + third.stderr[-2000:])
        self.assertIn("not noticed in the 3 functions changed since refs/kiz/before", third.stdout)
        self.assertEqual(self.mutate("--base", "refs/kiz/nope").returncode, 1)

    def test_kept_results_of_other_tests_are_not_used(self):
        self.cache.mkdir()
        (self.cache / "kiz_core.wazuh_retention" / "mutants").mkdir(parents=True)
        (self.cache / "kiz_core.wazuh_retention" / "kiz-key.json").write_text(
            '{"key": {"mutmut": "0", "pytest": "0", "python": "0", "tests": []}, "deselect": ["x"]}')
        self.assertIsNone(run._restore(Path(self.tmp.name) / "w", "kiz_core.wazuh_retention",
                                       run._key(["tests/test_wazuh_retention.py"])))


class OverallTest(unittest.TestCase):
    """./dev mutate with no file, over several files: a file it could not check wins over one with changes left."""

    def test_could_not_check_then_left_then_none(self):
        self.assertEqual(run.overall([0, 3, 1]), 1)
        self.assertEqual(run.overall([3, 0]), 3)
        self.assertEqual(run.overall([0, 0]), 0)
        self.assertEqual(run.overall([2, 3]), 2)


class ChangedSinceTest(unittest.TestCase):
    """./dev mutate with no file or with --base: what each file gives, and the whole run's exit status."""

    def run_files(self, codes):
        from mutation import diff, shell
        files = list(codes)
        seen = []

        def one(name):
            seen.append(name)
            return codes[name]
        with mock.patch.object(diff, "base", return_value="b"), \
                mock.patch.object(diff, "changed_files", return_value=files), \
                mock.patch.object(diff, "changed_lines", return_value={1}), \
                mock.patch.object(diff, "functions_at", return_value={"x_f"}), \
                mock.patch.object(shell, "is_script", return_value=True), \
                mock.patch.object(shell, "main", side_effect=lambda argv, **_: one(argv[0])), \
                mock.patch.object(run, "mutate_file", side_effect=lambda f, *_, **__: one(f)), \
                mock.patch.object(Path, "read_text", return_value=""), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = run.main(["--base", "refs/kiz/x"])
        self.assertEqual(seen, files)   # every file is checked, whatever an earlier one gave
        return rc

    def test_python_and_bash_files_together(self):
        py, sh = "kiz-core/kiz_core/a.py", "scripts/b.sh"
        self.assertEqual(self.run_files({py: 3, sh: 1}), 1)
        self.assertEqual(self.run_files({py: 1, sh: 3}), 1)
        self.assertEqual(self.run_files({py: 3, sh: 0}), 3)
        self.assertEqual(self.run_files({py: 0, sh: 0}), 0)

    def test_base_takes_one_ref(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(run.main(["--base"]), 2)
            self.assertEqual(run.main(["--base", "a", "b"]), 2)

    def test_a_change_mutmut_did_not_finish_checking_fails_and_is_named(self):
        # mutmut's states, from a run of mutmut on what changed (x_f) and on the rest of the file (x_g)
        states = ("    kiz_core.ports.x_f__mutmut_1: killed\n    kiz_core.ports.x_f__mutmut_2: not checked\n"
                  "    kiz_core.ports.x_g__mutmut_1: not checked\n")
        rc, out, err = self.run_on_states(states, {"x_f"})
        self.assertEqual(rc, 1, out + err)
        self.assertIn("did not finish checking 1 changes of what changed: kiz_core.ports.x_f__mutmut_2 (not checked)", err)
        rc, out, err = self.run_on_states(states.replace("x_f__mutmut_2: not checked", "x_f__mutmut_2: killed"), {"x_f"})
        self.assertEqual(rc, 0, out + err)   # the rest of the file is not what changed

    def test_each_kind_not_noticed_is_shown_with_its_change_and_counted_once(self):
        states = ("    kiz_core.ports.x_f__mutmut_1: survived\n    kiz_core.ports.x_f__mutmut_2: no tests\n"
                  "    kiz_core.ports.x_f__mutmut_3: suspicious\n    kiz_core.ports.x_f__mutmut_4: killed\n")
        rc, out, err = self.run_on_states(states, {"x_f"})
        self.assertEqual(rc, 3, out + err)
        self.assertIn("3 not noticed in the 1 functions changed", out)
        for head in ("survived", "no test runs it", "survived, slowly"):
            self.assertRegex(out, rf"(?m)^--- {head}: kiz_core.ports.x_f__mutmut_\d\n-old\n\+new$")
        self.assertIn("4 changes: 1 noticed by a test, 1 not noticed, 1 run by no test, 0 timed out, 1 other", out)

    def run_on_states(self, states, changed):
        """mutate_file with mutmut's run, results and show stood in for."""
        def mutmut(where, *args):
            out = {"results": states, "show": "--- a\n+++ b\n-old\n+new\n"}.get(args[0], "")
            return subprocess.CompletedProcess(args, 0, out, "")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(run, "_mutmut", side_effect=mutmut), mock.patch.object(run, "_copy"), \
                mock.patch.object(run, "_restore", return_value=[]), mock.patch.object(run, "_keep"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = run.mutate_file("kiz_core/ports.py", changed)
        return rc, out.getvalue(), err.getvalue()

    def test_a_changed_file_no_test_imports_is_left_not_unchecked(self):
        with mock.patch.object(run, "tests_for", return_value=[]), contextlib.redirect_stderr(io.StringIO()), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run.mutate_file("kiz_core/ports.py", {"x_f"}), 3)
            self.assertEqual(run.mutate_file("kiz_core/ports.py", set()), 0)   # only a constant changed
            self.assertEqual(run.mutate_file("kiz_core/ports.py"), 1)          # a whole file: nothing checks it


class TestsThatKeepFailingTest(unittest.TestCase):
    """When the tests fail under mutmut in every try, the names of the failing tests are said (the full run of
    2026-12-19 stopped on findings/__init__.py after 30 minutes and did not say which)."""

    def test_each_failing_test_is_named(self):
        import contextlib
        import io
        from unittest import mock
        tries = iter(range(10))

        def mutmut(where, *args):
            i = next(tries)
            return subprocess.CompletedProcess(args, 1, f"failed to collect stats\nFAILED tests/test_x.py::T::t{i}\n", "")

        err = io.StringIO()
        with mock.patch.object(run, "tests_for", return_value=["tests/test_x.py"]), \
                mock.patch.object(run, "_copy"), mock.patch.object(run, "_config"), \
                mock.patch.object(run, "_mutmut", side_effect=mutmut), \
                mock.patch.object(run, "_baseline_fails", return_value=False), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run.main(["kiz-core/kiz_core/events.py"]), 1)
        for i in range(4):
            self.assertIn(f"tests/test_x.py::T::t{i}", err.getvalue())


class LoadTest(unittest.TestCase):
    """mutmut took every CPU and the memory the developer's other work needed: it was killed at the limit of 10 GB
    that all of it shares (2027-01-01)."""

    def run_it(self, cpus, free):
        """What mutmut was asked, and how ./dev mutate slept, with so many CPUs and these free MB, one a look."""
        asked, slept, err = [], [], io.StringIO()
        looks = iter(free)

        def mutmut(where, *args):
            asked.append(args)
            return subprocess.CompletedProcess(args, 1, "", "stand-in")
        with mock.patch.object(run, "tests_for", return_value=["tests/test_x.py"]), \
                mock.patch.object(run, "_copy"), mock.patch.object(run, "_config"), \
                mock.patch.object(run, "_restore", return_value=None), \
                mock.patch.object(run, "_mutmut", side_effect=mutmut), \
                mock.patch.object(run.os, "cpu_count", return_value=cpus), \
                mock.patch.object(run.machine, "free_mb", side_effect=lambda: next(looks)), \
                mock.patch.object(run.time, "sleep", side_effect=slept.append), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = run.main(["kiz-core/kiz_core/events.py"])
        return rc, asked, slept, err.getvalue()

    def test_it_runs_eight_changes_at_once_at_most_and_fewer_with_fewer_cpus(self):
        for cpus, want in ((28, "8"), (8, "8"), (4, "4"), (None, "2")):
            with self.subTest(cpus=cpus):
                _, asked, _, _ = self.run_it(cpus, [9000])
                self.assertEqual(asked[0][:3], ("run", "--max-children", want))

    def test_with_too_little_memory_it_waits_and_says_so_once(self):
        rc, asked, slept, err = self.run_it(28, [1000, 2000, 3071, 3072])
        self.assertEqual(len(slept), 3)
        self.assertEqual(err.count("waiting"), 1)
        self.assertIn("1000 MB", err)
        self.assertEqual(len(asked), 1)

    def test_when_the_memory_does_not_come_back_it_stops_unchecked(self):
        import itertools
        rc, asked, slept, err = self.run_it(28, itertools.repeat(1000))
        self.assertEqual(rc, 1)   # not checked, never "nothing found"
        self.assertEqual(asked, [])
        self.assertEqual(sum(slept), 1800)
        self.assertIn("not checked", err)

    def test_a_bash_script_waits_for_memory_too(self):
        from mutation import shell
        err = io.StringIO()
        with mock.patch.object(run.machine, "free_mb", return_value=1000), mock.patch.object(run.time, "sleep"), \
                mock.patch.object(run, "_checkout_files") as copied, contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(shell.main(["scripts/lib/crowdsec.sh"]), 1)
        copied.assert_not_called()
        self.assertIn("not checked", err.getvalue())

    def test_where_the_free_memory_cannot_be_read_it_runs(self):
        _, asked, slept, _ = self.run_it(28, [None])
        self.assertEqual((len(asked), slept), (1, []))

    def test_the_command_runs_at_a_lower_priority(self):
        got = subprocess.run(["python3", "-c", "import os, runpy, sys, atexit\n"
                              "atexit.register(lambda: print('nice', os.nice(0)))\n"
                              "sys.argv = ['run', '--base']\nrunpy.run_module('mutation.run', run_name='__main__')"],
                             cwd=KIZ_CORE, capture_output=True, text=True, timeout=60)
        before = int(subprocess.run(["nice"], capture_output=True, text=True, check=True).stdout)
        self.assertIn(f"nice {min(before + 10, 19)}", got.stdout, got.stderr)


class TestsMutmutCanRunTest(unittest.TestCase):
    def test_no_test_patches_a_functions_defaults(self):
        """Under mutmut a function is a stand-in that calls the real one with its own defaults, so a patched
        __defaults__ does nothing there: the test fails (CardTest, 2026-12-21) or waits its full time."""
        found = []
        for d in ("tests", "pbt", "fuzz"):
            for p in (KIZ_CORE / d).rglob("*.py"):
                if p.name == Path(__file__).name:
                    continue
                for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                    if "__defaults__" in line:
                        found.append(f"{p.relative_to(KIZ_CORE)}:{n}")
        self.assertEqual(found, [], "pass the value as an argument instead (server.Source(findings_dir=...), wazuh.run(send_timeout=...))")

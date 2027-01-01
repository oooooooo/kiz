"""./dev test runs the unit tests through tests/parallel.py: one process per test class, several at once. A developer
sees every test run once, each failure with its traceback, and an exit status that is not 0 when any test failed."""

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent

PASSING = '''
import unittest

class Alpha(unittest.TestCase):
    def test_one(self): print("ALPHA-SAYS-HELLO")
    def test_two(self): pass

class Beta(unittest.TestCase):
    def test_three(self): pass

    @unittest.skip("not here")
    def test_skipped(self): pass
'''

FAILING = '''
import unittest

class Gamma(unittest.TestCase):
    def test_passes(self): pass
    def test_fails(self): self.assertEqual(1, 2, "gamma's own message")

class Delta(unittest.TestCase):
    def test_errors(self): raise RuntimeError("delta broke")
'''


class ParallelRunnerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "tests").mkdir()
        (self.root / "tests" / "__init__.py").write_text("")
        for f in ("parallel.py", "machine.py", "containers.py"):
            shutil.copy(HERE / f, self.root / "tests" / f)
        # no Docker for the runs made here: their look for abandoned containers would meet tests/test_machine.py's
        (self.root / "nodocker").mkdir()
        (self.root / "nodocker" / "docker").write_text("#!/bin/sh\nexit 1\n")
        (self.root / "nodocker" / "docker").chmod(0o755)
        path = mock.patch.dict(os.environ, {"PATH": f"{self.root / 'nodocker'}:{os.environ['PATH']}"})
        path.start()
        self.addCleanup(path.stop)

    def module(self, name, text):
        (self.root / "tests" / f"{name}.py").write_text(textwrap.dedent(text))

    def run_it(self, **env):
        # not the settings of the ./dev test that runs this one (a memory floor there would make these run one by one)
        mine = {k: v for k, v in os.environ.items() if not k.startswith("KIZ_TEST_")}
        return subprocess.run([sys.executable, "-m", "tests.parallel"], capture_output=True, text=True,
                              cwd=self.root, env={**mine, **env}, timeout=120)

    def ran(self, r):
        # the summary's: a failed class's own output, shown above it, has its own "Ran" line
        m = re.findall(r"^Ran (\d+) tests? in .*\(\d+ runs", r.stdout + r.stderr, re.M)
        self.assertEqual(len(m), 1, r.stdout + r.stderr)
        return int(m[0])

    def test_all_passing_says_ok_and_counts_every_test_once(self):
        self.module("test_a", PASSING)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.ran(r), 4)                   # as unittest discover counts them, the skipped one too
        self.assertRegex(r.stdout + r.stderr, r"(?m)^OK \(skipped=1\)$")

    def test_a_failure_and_an_error_fail_the_run_and_show_where_and_why(self):
        self.module("test_a", PASSING)
        self.module("test_b", FAILING)
        r = self.run_it()
        out = r.stdout + r.stderr
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.ran(r), 7)
        self.assertRegex(out, r"(?m)^FAILED \(failures=1, errors=1, skipped=1\)$")
        self.assertIn("test_fails", out)
        self.assertIn("gamma's own message", out)          # the traceback, not only the name
        self.assertIn("delta broke", out)
        self.assertNotIn("ALPHA-SAYS-HELLO", out)          # the classes that passed stay quiet

    def test_a_module_that_cannot_be_imported_fails_the_run(self):
        self.module("test_a", PASSING)
        self.module("test_broken", "import no_such_module_here\n")
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no_such_module_here", r.stdout + r.stderr)

    def test_a_test_that_stops_its_process_fails_the_run(self):
        # os._exit, a crash: no "Ran" line comes back, which is no pass
        self.module("test_a", PASSING)
        self.module("test_exit", "import os, unittest\nclass E(unittest.TestCase):\n    def test_x(self): os._exit(0)\n")
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("tests.test_exit.E", r.stdout + r.stderr)

    def test_no_tests_found_is_not_a_pass(self):
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)

    RENDEZVOUS = """
import os, time, unittest
from pathlib import Path
D = Path(os.environ["MEET"])

class Meet{i}(unittest.TestCase):
    def test_x(self):
        (D / "{i}").touch()
        end = time.monotonic() + 20
        while time.monotonic() < end and len(list(D.iterdir())) < 2:   # the other class is running too
            time.sleep(0.05)
        self.assertEqual(len(list(D.iterdir())), 2)
"""

    def test_classes_run_at_the_same_time(self):
        # two classes that each wait for the other: one after another, the first would give up
        self.module("test_meet", "".join(self.RENDEZVOUS.format(i=i) for i in (0, 1)))
        meet = self.root / "meet"
        meet.mkdir()
        r = self.run_it(KIZ_TEST_JOBS="2", MEET=str(meet))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.ran(r), 2)

    def test_one_job_runs_one_class_at_a_time(self):
        self.module("test_meet", "".join(self.RENDEZVOUS.format(i=i).replace("20", "2") for i in (0, 1)))
        meet = self.root / "meet"
        meet.mkdir()
        r = self.run_it(KIZ_TEST_JOBS="1", MEET=str(meet))
        self.assertNotEqual(r.returncode, 0)          # the first one waited alone

    def test_a_number_of_jobs_that_is_not_a_number_is_refused(self):
        self.module("test_a", PASSING)
        for jobs in ("x", "0", "-2", "²", " 2"):
            with self.subTest(jobs):
                r = self.run_it(KIZ_TEST_JOBS=jobs)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("KIZ_TEST_JOBS", r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_a_process_a_test_leaves_behind_does_not_hang_the_run(self):
        # it holds the class's output open after the class ended: the class is stopped and named, the rest goes on
        self.module("test_a", PASSING)
        self.module("test_leak", "import subprocess, unittest\nclass Leak(unittest.TestCase):\n"
                                 "    def test_x(self): subprocess.Popen(['sleep', '60'])\n")
        start = time.monotonic()
        r = self.run_it(KIZ_TEST_CLASS_TIMEOUT="3")
        self.assertLess(time.monotonic() - start, 30)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("tests.test_leak.Leak", r.stderr)
        self.assertIn("did not end within 3 s", r.stderr)
        self.assertEqual(self.ran(r), 5)   # its test ran; the class is still not passed

    def test_without_process_cpu_count_the_cpus_are_counted(self):
        # Python 3.12 (Ubuntu 24.04's) has os.cpu_count only
        self.module("test_a", PASSING)
        (self.root / "sitecustomize.py").write_text("import os\ndel os.process_cpu_count\n")
        r = self.run_it(PYTHONPATH=str(self.root))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.ran(r), 4)

    def test_a_result_line_a_test_prints_is_not_taken_for_unittest_s(self):
        self.module("test_a", PASSING)
        self.module("test_liar", "import sys, unittest\nclass Liar(unittest.TestCase):\n"
                                 "    def test_x(self):\n        print('Ran 99 tests in 0.1s')\n        print('\\nOK')\n"
                                 "        raise RuntimeError('liar broke')\n")
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.ran(r), 5)
        self.assertIn("liar broke", r.stdout + r.stderr)

    def test_a_class_whose_setup_fails_fails_the_run(self):
        self.module("test_setup", "import unittest\nclass S(unittest.TestCase):\n"
                                  "    @classmethod\n    def setUpClass(cls): raise RuntimeError('setup broke')\n"
                                  "    def test_x(self): pass\n")
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("setup broke", r.stdout + r.stderr)

    def test_an_unexpected_success_fails_the_run_and_is_counted(self):
        self.module("test_u", "import unittest\nclass U(unittest.TestCase):\n"
                              "    @unittest.expectedFailure\n    def test_x(self): pass\n")
        r = self.run_it()
        self.assertNotEqual(r.returncode, 0)
        self.assertRegex(r.stdout + r.stderr, r"(?m)^FAILED \(unexpected successes=1\)$")

    def test_a_class_that_asks_for_it_runs_each_test_in_its_own_process_at_the_same_time(self):
        # each test of the class waits for the other: in one process, one after another, the first would give up
        meet = self.root / "meet"
        meet.mkdir()
        self.module("test_meet", """
import os, time, unittest
from pathlib import Path
D = Path(os.environ["MEET"])

class Both(unittest.TestCase):
    PARALLEL_EACH_TEST = True
    def wait(self, i):
        (D / i).touch()
        end = time.monotonic() + 20
        while time.monotonic() < end and len(list(D.iterdir())) < 2:
            time.sleep(0.05)
        self.assertEqual(len(list(D.iterdir())), 2)
    def test_one(self): self.wait("1")
    def test_two(self): self.wait("2")
""")
        r = self.run_it(KIZ_TEST_JOBS="2", MEET=str(meet))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.ran(r), 2)
        self.assertIn("(2 runs", r.stderr)   # the class counts once per test

    GROUPED = """
import os, time, unittest
from pathlib import Path
D = Path(os.environ["MEET"])

def start():   # never called: its words alone make the classes that use it start containers
    import subprocess
    subprocess.run(["docker", "run", "-d", "--name", "kiz-never", "x"])

class Heavy{i}(unittest.TestCase):
    def test_x(self):
        if False:
            start()
        me = D / "{i}"
        me.touch()
        seen = 0
        end = time.monotonic() + 3
        while time.monotonic() < end:
            seen = max(seen, len(list(D.iterdir())))
            time.sleep(0.05)
        me.unlink()
        (D.parent / "seen").open("a").write(f"{{seen}}\\n")
"""

    def test_classes_that_start_containers_run_no_more_at_once_than_the_limit(self):
        # three classes that use a function that starts a container, two at a time, with jobs for all three: found
        # from their source, with no mark to write
        meet = self.root / "meet"
        meet.mkdir()
        self.module("test_heavy", "".join(self.GROUPED.format(i=i) for i in range(3)))
        r = self.run_it(KIZ_TEST_JOBS="3", MEET=str(meet), KIZ_TEST_CONTAINERS="2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        seen = [int(x) for x in (self.root / "seen").read_text().split()]
        self.assertEqual(len(seen), 3)
        self.assertEqual(max(seen), 2)   # two at once, never three

    ORDERED = """
import os, unittest
from pathlib import Path

class {name}(unittest.TestCase):
    def test_x(self):
        with open(os.environ["ORDER"], "a") as f:
            f.write("{name}\\n")
"""

    def test_the_longest_classes_by_the_recorded_times_run_first(self):
        for name in ("Short", "Long", "Unknown"):
            self.module(f"test_{name.lower()}", self.ORDERED.format(name=name))
        # Unknown is not in the file: it counts as the average (5 s), between Long and Short
        (self.root / "tests" / "durations.json").write_text(
            '{"tests.test_short.Short": 1, "tests.test_long.Long": 9}')
        order = self.root / "order"
        r = self.run_it(KIZ_TEST_JOBS="1", ORDER=str(order))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(order.read_text().split(), ["Long", "Unknown", "Short"])

    def test_store_durations_writes_each_runs_seconds(self):
        self.module("test_a", PASSING)
        self.module("test_b", "import time, unittest\nclass Slow(unittest.TestCase):\n"
                              "    PARALLEL_EACH_TEST = True\n"
                              "    def test_x(self): time.sleep(1)\n    def test_y(self): pass\n")
        r = subprocess.run([sys.executable, "-m", "tests.parallel", "--store-durations"], capture_output=True,
                           text=True, cwd=self.root, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        import json
        got = json.loads((self.root / "tests" / "durations.json").read_text())
        self.assertEqual(set(got), {"tests.test_a.Alpha", "tests.test_a.Beta", "tests.test_b.Slow.test_x",
                                    "tests.test_b.Slow.test_y"})
        self.assertGreaterEqual(got["tests.test_b.Slow.test_x"], 1)
        self.assertLess(got["tests.test_b.Slow.test_y"], got["tests.test_b.Slow.test_x"])
        # a failing run keeps the times it had: they are not a run's to change
        self.module("test_c", "import unittest\nclass Bad(unittest.TestCase):\n    def test_x(self): self.fail()\n")
        before = (self.root / "tests" / "durations.json").read_text()
        r = subprocess.run([sys.executable, "-m", "tests.parallel", "--store-durations"], capture_output=True,
                           text=True, cwd=self.root, timeout=120)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.root / "tests" / "durations.json").read_text(), before)

    def test_with_too_little_free_memory_it_waits_then_runs_one_at_a_time_and_says_so(self):
        # free memory always under the floor: one class at a time, never none (it would wait for ever)
        self.module("test_meet", "".join(self.RENDEZVOUS.format(i=i).replace("20", "2") for i in (0, 1)))
        meet = self.root / "meet"
        meet.mkdir()
        r = self.run_it(KIZ_TEST_JOBS="2", MEET=str(meet), KIZ_TEST_MEMORY_FLOOR_MB="99999999")
        self.assertNotEqual(r.returncode, 0)          # the first one waited alone, as with one job
        self.assertEqual(self.ran(r), 2)
        self.assertIn("free memory", r.stderr)

    def test_stopped_halfway_it_stops_its_tests_and_removes_their_containers_only(self):
        # ./dev test stopped (Ctrl+C, a closed terminal, a stopped background task): 17 containers stayed up for an
        # hour and held every inotify instance of the PC, and the next run's systemd containers could not start
        # (2027-01-01). The stand-in docker knows one container of this run's label and one of another's
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(sig=sig.name):
                bin_, log, up = self.root / "bin", self.root / "docker.log", self.root / "up"
                bin_.mkdir(exist_ok=True)
                log.write_text("")
                up.unlink(missing_ok=True)
                (bin_ / "docker").write_text(
                    '#!/usr/bin/env bash\necho "$*" >> "$DOCKER_LOG"\n'
                    '[[ "$1" == ps && -e "$UP" ]] && printf "mine %s\\nother 1:1\\n" "$(cat "$UP")"; exit 0\n')
                (bin_ / "docker").chmod(0o755)
                self.module("test_long", """
import os, time, unittest
class Long(unittest.TestCase):
    def test_x(self):
        with open(os.environ["PIDS"], "w") as f:
            f.write(str(os.getpid()))
        with open(os.environ["UP"] + ".new", "w") as f:
            f.write(os.environ["KIZ_TEST_OWNER"])
        os.rename(os.environ["UP"] + ".new", os.environ["UP"])
        time.sleep(60)
""")
                env = {k: v for k, v in os.environ.items() if not k.startswith("KIZ_TEST_")}
                p = subprocess.Popen([sys.executable, "-m", "tests.parallel"], cwd=self.root, text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env={**env, "PATH": f"{bin_}:{os.environ['PATH']}", "DOCKER_LOG": str(log),
                                          "UP": str(up), "PIDS": str(self.root / "pid")},
                                     # as from a terminal: a shell's background job ignores SIGINT, and hands that on
                                     preexec_fn=lambda sig=sig: signal.signal(sig, signal.SIG_DFL))
                try:
                    end = time.monotonic() + 30
                    while not up.exists():
                        self.assertLess(time.monotonic(), end, "the test did not start")
                        time.sleep(0.05)
                    log.write_text("")
                    p.send_signal(sig)
                    _, err = p.communicate(timeout=30)
                finally:
                    p.kill()
                    p.communicate()
                self.assertEqual(p.returncode, 128 + sig, err)
                self.assertIn("stopped", err)
                removed = [line for line in log.read_text().splitlines() if line.startswith("rm ")]
                self.assertEqual(removed, ["rm -f -v mine"])
                pid = int((self.root / "pid").read_text())
                end = time.monotonic() + 10   # the test's own process is gone too
                while Path(f"/proc/{pid}").exists() and time.monotonic() < end:
                    time.sleep(0.05)
                self.assertRaises(ProcessLookupError, os.kill, pid, 0)

    def test_a_test_that_starts_while_the_run_is_stopped_does_not_stay(self):
        # a worker between starting its test and noting it: the stop waits for it, and no test starts after the stop
        sys.path.insert(0, str(HERE.parent))
        self.addCleanup(sys.path.remove, str(HERE.parent))
        import threading
        import tests.parallel as p
        real, started, go = subprocess.Popen, threading.Event(), threading.Event()
        made = []

        def popen(*args, **kwargs):
            made.append(real(["sleep", "60"], **kwargs))
            started.set()
            go.wait(10)
            return made[-1]

        class Exit(BaseException):
            pass
        with mock.patch.object(p.subprocess, "Popen", popen), mock.patch.object(p.os, "_exit", side_effect=Exit), \
                mock.patch.object(p.containers, "remove"), mock.patch.object(p, "_starting", threading.Lock()), \
                mock.patch.object(p, "_stopping", False), mock.patch.object(p, "_running", set()):
            worker = threading.Thread(target=lambda: p._run(("x", ["tests.x.X.test_x"], None)), daemon=True)
            worker.start()
            self.assertTrue(started.wait(10))
            threading.Timer(0.5, go.set).start()
            with self.assertRaises(Exit):
                p._stop(signal.SIGTERM, None)
            self.addCleanup(made[0].kill)
            self.assertEqual(made[0].wait(timeout=10), -signal.SIGKILL)
            late = threading.Thread(target=lambda: p._run(("y", ["tests.x.X.test_y"], None)), daemon=True)
            late.start()
            late.join(1)
            self.assertEqual(len(made), 1)

    def test_a_memory_floor_that_is_not_a_number_is_refused(self):
        self.module("test_a", PASSING)
        r = self.run_it(KIZ_TEST_MEMORY_FLOOR_MB="lots")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("KIZ_TEST_MEMORY_FLOOR_MB", r.stderr)

    def test_a_durations_file_of_another_shape_is_left_aside(self):
        # the order is a guess: a file kiz did not write that way runs the tests all the same
        for text in ('{"tests.test_a.Alpha": null}', "[]", '{"tests.test_a.Alpha": "long"}'):
            with self.subTest(text=text):
                self.module("test_a", PASSING)
                (self.root / "tests" / "durations.json").write_text(text)
                r = self.run_it()
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.ran(r), 4)

    def test_a_run_that_could_not_start_fails_and_the_others_still_run(self):
        # the runner's own failure (no file descriptors left for Popen): a failed run, not a pass with 0 tests, and
        # the group's place it took is given back (one container at a time: the next one would wait for ever)
        sys.path.insert(0, str(HERE.parent))
        self.addCleanup(sys.path.remove, str(HERE.parent))
        import tests.parallel as p
        real = p._run

        def run(item):
            if item[0] == "a":
                raise OSError(24, "Too many open files")
            return real(item)
        runs = [("a", ["tests.test_x.X.test_a"], "containers"), ("b", ["tests.test_x.X.test_b"], "containers")]
        self.module("test_x", "import unittest\nclass X(unittest.TestCase):\n"
                              "    def test_a(self): pass\n    def test_b(self): pass\n")
        cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, cwd)
        with mock.patch.object(p, "_run", run), mock.patch.dict(p.GROUPS, {"containers": 1}):
            results = p._schedule(runs, jobs=2, floor=0)
        got = {r[0]: r for r in results}
        self.assertEqual(set(got), {"a", "b"})
        self.assertFalse(got["a"][1])
        self.assertIn("Too many open files", got["a"][4])
        self.assertTrue(got["b"][1], got["b"][4])

    def test_a_class_whose_containers_go_away_at_once_or_that_starts_none_is_not_held_back(self):
        # docker run --rm (gone when it ends) and docker given only in strings: three at once with a limit of two
        meet = self.root / "meet"
        meet.mkdir()
        self.module("test_light", "".join(self.GROUPED.format(i=i) for i in range(3)).replace('"-d"', '"--rm"'))
        r = self.run_it(KIZ_TEST_JOBS="3", MEET=str(meet), KIZ_TEST_CONTAINERS="2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(max(int(x) for x in (self.root / "seen").read_text().split()), 3)

    def test_containers_are_found_through_a_parent_class_and_an_async_helper(self):
        self.module("test_base", """
import subprocess, unittest

async def start():
    subprocess.run(["docker", "run", "-d", "x"])

class Base(unittest.TestCase):
    def setUp(self):
        if False:
            subprocess.run(["docker", "compose", "up", "-d"])

class UsesAsync(unittest.TestCase):
    def test_x(self):
        if False:
            start()
""")
        self.module("test_child", "from tests.test_base import Base\n\nclass Child(Base):\n    def test_x(self): pass\n")
        sys.path.insert(0, str(self.root))
        self.addCleanup(sys.path.remove, str(self.root))
        cwd = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, cwd)
        for m in [m for m in sys.modules if m == "tests" or m.startswith("tests.")]:   # this folder's tests package
            self.addCleanup(sys.modules.__setitem__, m, sys.modules.pop(m))
        import importlib
        p = importlib.import_module("tests.parallel")
        groups = {name: group for name, _, group in p.units(unittest.defaultTestLoader.discover("tests", top_level_dir="."))}
        self.assertEqual(groups["tests.test_child.Child"], "containers")
        self.assertEqual(groups["tests.test_base.UsesAsync"], "containers")

    def test_a_class_whose_source_cannot_be_read_starts_no_container(self):
        # a class whose module is not loaded (inspect cannot find its file): no answer is "no", not a stopped run
        sys.path.insert(0, str(HERE.parent))
        self.addCleanup(sys.path.remove, str(HERE.parent))
        import tests.parallel as p
        made = type("Made", (unittest.TestCase,), {"test_x": lambda self: None})
        made.__module__ = "no.such.module"
        self.assertFalse(p._uses_containers(made))

    def test_the_classes_of_kiz_core_that_start_containers_are_found(self):
        # every class that starts a container that stays (docker run -d, docker compose up), without a mark: the
        # lines' tests, step-ca and Alertmanager. Classes that only check docker's words through stand-ins are held
        # back too (they wait their turn, and start nothing)
        import importlib
        sys.path.insert(0, str(HERE.parent))
        self.addCleanup(sys.path.remove, str(HERE.parent))
        import tests.parallel as p
        suite = unittest.defaultTestLoader.discover(str(HERE), top_level_dir=str(HERE.parent))
        # tests.<module>.<class>, also for a class run test by test (tests.<module>.<class>.<test>)
        found = {".".join(name.split(".")[:3]) for name, _, group in p.units(suite) if group == "containers"}
        for cls in ("test_crowdsec_agent_setup.CrowdSecLineTest", "test_falco_agent_setup.FalcoLineTest",
                    "test_otel_agent_setup.OtelLineTest", "test_otel_agent_setup.OtelLineRefusesTest",
                    "test_otel_agent_setup.OtelLineAgainTest", "test_step_ca.StepCaTest", "test_step_ca.StepCaSetupTest",
                    "test_step_ca.StepCaThroughComposeTest", "test_step_ca.StepCaUpgradeThroughComposeTest",
                    "test_alertmanager_config.InhibitTest"):
            with self.subTest(cls=cls):
                self.assertIn(f"tests.{cls}", found)
        for cls in ("test_real_tools.RealTrivyOsTest", "test_metrics_rules", "test_parallel.ParallelRunnerTest"):
            with self.subTest(cls=cls):
                self.assertFalse([n for n in found if n.startswith(f"tests.{cls}")])
        # the classes whose tests each start their own container are split
        for mod, cls in (("tests.test_crowdsec_agent_setup", "CrowdSecLineTest"),
                         ("tests.test_falco_agent_setup", "FalcoLineTest")):
            self.assertTrue(getattr(importlib.import_module(mod), cls).PARALLEL_EACH_TEST)

    def test_each_test_discover_finds_is_the_one_its_process_runs(self):
        # the ids, not the whole class: a class with a test discover leaves out (a load_tests filter) runs as found
        self.module("test_a", PASSING + "\ndef load_tests(loader, tests, pattern):\n"
                    "    s = unittest.TestSuite()\n    s.addTest(Alpha('test_two'))\n    return s\n")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.ran(r), 1)

    def test_the_tests_of_kiz_core_are_the_ones_discover_finds(self):
        # the real suite: the runner leaves none out (compared by id, without running them)
        out = subprocess.run([sys.executable, "-c",
                              "import tests.parallel as p, unittest\n"
                              "print('\\n'.join(sorted(i for _, ids, _ in p.units(unittest.defaultTestLoader.discover('tests', top_level_dir='.')) for i in ids)))"],
                             capture_output=True, text=True, cwd=HERE.parent, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        def ids(suite):
            for t in suite:
                yield from ids(t) if isinstance(t, unittest.TestSuite) else [t.id()]
        want = sorted(ids(unittest.defaultTestLoader.discover(str(HERE), top_level_dir=str(HERE.parent))))
        self.assertEqual(out.stdout.split(), want)


if __name__ == "__main__":
    unittest.main()

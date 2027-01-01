"""tests/machine.py and tests/containers.py: how much memory ./dev's heavy commands may still take, and which
containers belong to which run of the tests."""

import os
import shutil
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from tests import containers, machine
from tests.test_real_tools import pinned

MB = 1024 * 1024


class FreeMemoryTest(unittest.TestCase):
    """The PC had 6 GB free while the group every Claude Code session shares had none left of its 10 GB
    (2027-01-01): what may still be taken is the least of both."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "proc/self").mkdir(parents=True)
        (self.root / "proc/meminfo").write_text("MemTotal: 16000000 kB\nMemAvailable:    6144000 kB\n")

    def group(self, path, limit, used=0, cache=0):
        d = self.root / "sys/fs/cgroup" / path
        d.mkdir(parents=True, exist_ok=True)
        (d / "memory.max").write_text(f"{limit}\n")
        (d / "memory.current").write_text(f"{used * MB}\n")
        (d / "memory.stat").write_text(f"anon {(used - cache) * MB}\ninactive_file {cache * MB}\nactive_file 0\n")

    def free(self, group="/user.slice/claude.slice/run-1.scope"):
        (self.root / "proc/self/cgroup").write_text(f"0::{group}\n")
        return machine.free_mb(self.root)

    def test_without_a_limit_it_is_the_machines(self):
        self.group("user.slice/claude.slice", "max")
        self.group("user.slice/claude.slice/run-1.scope", "max")
        self.assertEqual(self.free(), 6000)

    def test_the_limit_of_a_group_above_counts(self):
        self.group("user.slice/claude.slice", 10240 * MB, used=9240)
        self.group("user.slice/claude.slice/run-1.scope", "max", used=100)
        self.assertEqual(self.free(), 1000)

    def test_a_limit_on_the_top_group_counts(self):   # in a container the limited group is the top one seen
        self.group("", 10240 * MB, used=9240)
        self.assertEqual(self.free("/"), 1000)
        self.assertEqual(self.free("/inner"), 1000)

    def test_the_file_cache_counts_as_free(self):   # the kernel takes it back before it stops a program
        self.group("user.slice/claude.slice", 10240 * MB, used=10240, cache=4096)
        self.assertEqual(self.free(), 4096)

    def test_a_roomy_group_does_not_hide_a_full_machine(self):
        self.group("user.slice/claude.slice", 10240 * MB, used=240)
        self.assertEqual(self.free(), 6000)

    def test_where_nothing_can_be_read_it_is_not_known(self):   # macOS
        self.assertIsNone(machine.free_mb(self.root / "none"))

    def test_an_older_kernels_groups_are_left_aside(self):
        (self.root / "proc/self/cgroup").write_text("4:memory:/user.slice\n")
        self.assertEqual(machine.free_mb(self.root), 6000)


class OwnerTest(unittest.TestCase):
    def test_only_what_makes_a_container_or_a_network_gets_the_label(self):
        label = ["--label", f"kiz.test-run={containers.owner()}"]
        self.assertEqual(containers.labelled(["run", "-d", "x"]), ["run", *label, "-d", "x"])
        self.assertEqual(containers.labelled(["network", "create", "n"]), ["network", "create", *label, "n"])
        for args in (["rm", "-f", "run"], ["network", "rm", "n"], ["exec", "c", "run"]):
            self.assertEqual(containers.labelled(args), args)

    def test_the_run_that_started_this_test_is_the_owner(self):
        with mock.patch.dict(os.environ, {"KIZ_TEST_OWNER": "a:12:34"}):
            self.assertEqual(containers.owner(), "a:12:34")
        with mock.patch.dict(os.environ):
            os.environ.pop("KIZ_TEST_OWNER", None)
            self.assertRegex(containers.owner(), rf"^[0-9a-f]{{12}}:{os.getpid()}:[0-9]+$")


    def test_a_machine_without_an_id_of_its_own_removes_nothing(self):
        # an image not yet started has an empty /etc/machine-id, the same on every machine made from it
        for text in ("", "\n", "uninitialized\n"):
            with self.subTest(text=text), tempfile.NamedTemporaryFile("w") as f, \
                    mock.patch.object(containers, "MACHINE_ID", Path(f.name)):
                f.write(text)
                f.flush()
                self.assertEqual(containers.machine_id(), "")
                self.assertFalse(containers._ended(f"{containers.machine_id()}:1:1"))


class RemoveAbandonedTest(unittest.TestCase):
    """With the real Docker: what a run that was killed (no chance to clean up) left is removed by the next one."""

    def setUp(self):
        if not shutil.which("docker"):
            raise AssertionError("docker is not installed: this test checked nothing")

    def start(self, owner):
        name = f"kiz-owner-test-{uuid.uuid4().hex[:8]}"
        with mock.patch.dict(os.environ, {"KIZ_TEST_OWNER": owner}):
            for args in (["network", "create", name],
                         ["run", "-d", "--name", name, "--network", name, "--entrypoint", "sleep",
                          pinned("UBUNTU_TARGET_TEST_IMAGE"), "300"]):
                self.addCleanup(subprocess.run, ["docker", "rm", "-f", name] if args[0] == "run" else
                                ["docker", "network", "rm", name], capture_output=True)
                subprocess.run(["docker", *containers.labelled(args)], check=True, capture_output=True, timeout=180)
        return name

    def there(self, name):
        return [subprocess.run(["docker", *what, "inspect", name], capture_output=True).returncode == 0
                for what in (["container"], ["network"])]

    def test_a_dead_runs_are_removed_and_a_live_runs_and_others_stay(self):
        p = subprocess.Popen(["sleep", "60"])
        me = containers.machine_id()
        gone = f"{me}:{p.pid}:{containers.started(p.pid)}"
        p.kill()
        p.wait()
        # the same number as a process that runs now, but another process: numbers are used again
        dead, reused, live = self.start(gone), self.start(f"{me}:{os.getpid()}:1"), self.start(containers.owner())
        # a Docker used from several machines: whether another one's run goes on cannot be seen here
        elsewhere = self.start(gone.replace(me, "0" * 12))
        other = f"kiz-owner-test-{uuid.uuid4().hex[:8]}"   # no label: another checkout's, or not kiz's
        self.addCleanup(subprocess.run, ["docker", "rm", "-f", other], capture_output=True)
        subprocess.run(["docker", "run", "-d", "--name", other, "--entrypoint", "sleep",
                        pinned("UBUNTU_TARGET_TEST_IMAGE"), "300"], check=True, capture_output=True, timeout=180)
        containers.remove_abandoned()
        self.assertEqual(self.there(dead), [False, False])
        self.assertEqual(self.there(reused), [False, False])
        self.assertEqual(self.there(live), [True, True])
        self.assertEqual(self.there(elsewhere), [True, True])
        self.assertTrue(self.there(other)[0])

    def test_every_container_the_tests_start_has_the_label(self):
        # a docker run that stays, called past the helper that labels it, would be left behind again
        for f in sorted(Path(__file__).parent.glob("test_*.py")):
            if f.name in ("test_parallel.py", "test_machine.py"):   # text for made-up test files; this file
                continue
            with self.subTest(file=f.name):
                self.assertNotRegex(f.read_text(encoding="utf-8"), r'\["docker", "run", "-d"')

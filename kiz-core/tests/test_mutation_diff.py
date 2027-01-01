"""mutation/diff.py: what ./dev mutate with no file takes as changed since origin/main (files, lines, functions)."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mutation import diff

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]


class ChangedSinceMainTest(unittest.TestCase):
    """A repository with origin/main, a branch with a commit, a change not committed and a new file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        run = lambda *a: subprocess.run([*GIT, *a], cwd=self.root, check=True, capture_output=True)  # noqa: E731
        run("init", "-q", "-b", "main")
        (self.root / "a.py").write_text("one\ntwo\nthree\nfour\n")
        (self.root / "gone.py").write_text("x\n")
        (self.root / "same.py").write_text("x\n")
        run("add", ".")
        run("commit", "-q", "-m", "base")
        run("update-ref", "refs/remotes/origin/main", "HEAD")
        run("switch", "-q", "-c", "work")
        (self.root / "a.py").write_text("one\nTWO\nthree\nfour\n")          # committed on the branch: line 2
        (self.root / "gone.py").unlink()
        run("commit", "-q", "-am", "work")
        (self.root / "a.py").write_text("one\nTWO\nthree\nfour\nfive\n")    # not committed: line 5
        (self.root / "new.py").write_text("n1\nn2\n")                       # new, not added
        patch = mock.patch.object(diff, "REPO", self.root)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_the_branchs_and_the_checkouts_changes_and_new_files_but_not_deleted_or_untouched_ones(self):
        self.assertEqual(diff.changed_files(diff.base()), ["a.py", "new.py"])

    def test_the_lines_of_a_changed_file_as_it_is_now(self):
        self.assertEqual(diff.changed_lines("a.py", diff.base()), {2, 5})

    def test_every_line_of_a_new_file(self):
        self.assertEqual(diff.changed_lines("new.py", diff.base()), {1, 2})

    def test_no_line_of_an_untouched_file(self):
        self.assertEqual(diff.changed_lines("same.py", diff.base()), set())


class FunctionsAtTest(unittest.TestCase):
    SOURCE = '''import os

LIMIT = 3


@decorated
def first(x):
    return x


def second():
    pass


class Box:
    def put(self):
        return 1

    def take(self):
        return 2
'''

    def test_the_functions_and_methods_of_the_lines_by_mutmuts_names(self):
        self.assertEqual(diff.functions_at(self.SOURCE, {8}), {"x_first"})
        self.assertEqual(diff.functions_at(self.SOURCE, {6}), {"x_first"})          # its decorator
        self.assertEqual(diff.functions_at(self.SOURCE, {17, 20}), {"xǁBoxǁput", "xǁBoxǁtake"})
        self.assertEqual(diff.functions_at(self.SOURCE, {12}), {"x_second"})

    def test_a_line_outside_every_function_is_in_none(self):
        self.assertEqual(diff.functions_at(self.SOURCE, {1, 3, 4, 15}), set())


if __name__ == "__main__":
    unittest.main()

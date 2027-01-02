"""fuzz/run.py, what ./dev fuzz and ./dev ci run: which targets a change reaches (by what each target imports),
and the real Atheris over them (the user chose on 2026-12-18: every target on the first run, then only the ones
whose code changed; the inputs the fuzzer finds are kept in the repository)."""

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from fuzz import run

KIZ_CORE = Path(__file__).resolve().parents[1]
REPO = KIZ_CORE.parent
ALL = ["access", "agent_files", "config", "crowdsec_inputs", "crowdsec_scan", "crowdsec_target_name",
       "crowdsec_wazuh_block", "falco_wazuh_block", "kiz_agent_set", "metrics", "otel_inputs", "otlp_gateway",
       "remote_quote", "scan_install", "wazuh", "wazuh_from_pc", "wazuh_installed"]
VERSIONS = "ATHERIS_VERSION=3.1.0\nZIZMOR_VERSION=1.0.0\n"


class WhatEachTargetReachesTest(unittest.TestCase):
    def test_a_target_reaches_its_module_and_what_that_imports_of_kiz_core(self):
        files = run.kiz_files("wazuh")
        self.assertIn("kiz-core/kiz_core/wazuh.py", files)
        self.assertIn("kiz-core/fuzz/fuzz_wazuh.py", files)
        # wazuh.py imports kiz_core.sca (inside a function: still code the target may run)
        self.assertIn("kiz-core/kiz_core/sca.py", files)
        self.assertIn("kiz-core/kiz_core/__init__.py", files)   # a package's own file runs on its import
        self.assertNotIn("kiz-core/kiz_core/otlp_gateway.py", files)

    def test_the_gateway_target_reaches_the_shared_fake_connection(self):
        self.assertIn("kiz-core/fuzz/fakesock.py", run.kiz_files("otlp_gateway"))

    def test_a_target_of_a_shell_function_reaches_the_scripts_it_names(self):
        # the shell code is not imported: the target names it (REACHES), so a change to it runs the target
        self.assertIn("scripts/crowdsec-agent-setup.sh", run.kiz_files("crowdsec_inputs"))
        self.assertIn("scripts/crowdsec-agent-setup.sh", run.kiz_files("crowdsec_wazuh_block"))
        self.assertIn("scripts/lib/crowdsec.sh", run.kiz_files("crowdsec_scan"))
        self.assertIn("kiz-core/fuzz/shell.py", run.kiz_files("crowdsec_inputs"))
        self.assertNotIn("scripts/crowdsec-agent-setup.sh", run.kiz_files("wazuh"))


class WhichTargetsRunTest(unittest.TestCase):
    def names(self, changed, before=VERSIONS, now=VERSIONS):
        return run.chosen(changed, before, now)[0]

    def test_a_change_no_target_reaches_runs_none(self):
        self.assertEqual(self.names(["docs/decisions.md", "scripts/share.sh", "TODO.md"]), [])

    def test_a_change_to_a_shell_script_runs_the_targets_that_name_it(self):
        self.assertEqual(self.names(["scripts/crowdsec-agent-setup.sh"]),
                         ["crowdsec_inputs", "crowdsec_target_name", "crowdsec_wazuh_block"])
        self.assertEqual(self.names(["scripts/lib/crowdsec.sh"]), ["crowdsec_scan"])

    def test_a_change_in_a_module_runs_the_targets_that_reach_it(self):
        got = self.names(["kiz-core/kiz_core/otlp_gateway.py"])
        self.assertEqual(got, ["otlp_gateway"])
        # config.py imports kiz_core.i18n (the languages), metrics.py imports config
        got = self.names(["kiz-core/kiz_core/i18n.py"])
        self.assertIn("config", got)
        self.assertIn("metrics", got)

    def test_the_fuzz_tools_or_a_new_target_run_them_all(self):
        # the first run of all: the fuzz folder is new in that change
        for path in ("kiz-core/fuzz/harness.py", "kiz-core/fuzz/run.py", "kiz-core/fuzz/fuzz_wazuh.py"):
            with self.subTest(path=path):
                self.assertEqual(self.names([path]), ALL)
        self.assertEqual(self.names(["versions.env"], VERSIONS, VERSIONS.replace("3.1.0", "3.2.0")), ALL)

    def test_another_pin_in_versions_env_runs_none(self):
        self.assertEqual(self.names(["versions.env"], VERSIONS, VERSIONS.replace("1.0.0", "1.1.0")), [])

    def test_inputs_kept_for_a_target_run_that_target(self):
        self.assertEqual(self.names(["kiz-core/fuzz/corpus/metrics/0123abcd"]), ["metrics"])
        self.assertEqual(self.names(["kiz-core/fuzz/crashes/wazuh/crash-1"]), ["wazuh"])

    def test_versions_env_without_a_version_before_runs_them_all(self):
        self.assertEqual(self.names(["versions.env"], None, VERSIONS), ALL)

    def test_the_reason_is_said(self):
        self.assertIn("kiz-core/kiz_core/otlp_gateway.py", run.chosen(["kiz-core/kiz_core/otlp_gateway.py"], VERSIONS, VERSIONS)[1])


class KeptInputNameTest(unittest.TestCase):
    def test_an_input_is_kept_under_a_name_that_cannot_add_lines_to_the_report(self):
        # libFuzzer names an input crash-<sha1>; any other name (a line break, a space) is not printed as it is
        self.assertEqual(run.kept_name("crash-0a1b", 1), "crash-0a1b")
        self.assertEqual(run.kept_name("timeout-ff.x_1", 2), "timeout-ff.x_1")
        for odd in ("crash-1\nmutate: FORGED", "a b", "", ".", "..", "-x"):
            with self.subTest(name=odd):
                self.assertEqual(run.kept_name(odd, 3), "input-3")


class Copy:
    """kiz-core's fuzz folder and kiz_core in a folder of their own, with the scripts the shell targets run, to run
    the real ./dev fuzz there."""

    def __init__(self, test):
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "kiz-core").mkdir(parents=True)
        for d in ("fuzz", "kiz_core"):
            shutil.copytree(KIZ_CORE / d, self.root / "kiz-core" / d, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(REPO / "versions.env", self.root / "versions.env")
        shutil.copytree(REPO / "scripts", self.root / "scripts")
        self.crashes = Path(self.tmp.name) / "crashes-out"
        self.crashes.mkdir()

    def fuzz(self, *args):
        env = {**os.environ, "KIZ_FUZZ_CRASHES": str(self.crashes)}
        return subprocess.run(["python3", "-m", "fuzz.run", *args], cwd=self.root / "kiz-core", capture_output=True,
                              text=True, env=env, timeout=600)


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64"),
                     "Atheris is built for Linux x86_64 only: ./dev ci runs these on such a machine")
class RealFuzzTest(unittest.TestCase):
    """Atheris itself (uv and the pinned Atheris are needed: without them the test fails, never skips; on a machine
    Atheris has no build for, such as a Mac, ./dev fuzz cannot run, so neither do these)."""

    def test_every_target_runs_and_the_corpus_stays_as_it_was_without_keep(self):
        c = Copy(self)
        before = sorted(p.relative_to(c.root) for p in (c.root / "kiz-core/fuzz/corpus").rglob("*"))
        r = c.fuzz("--all", "--seconds", "2")
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
        for name in ALL:
            self.assertIn(f"fuzz {name}: ok", r.stdout)
        self.assertEqual(sorted(p.relative_to(c.root) for p in (c.root / "kiz-core/fuzz/corpus").rglob("*")), before)

    def test_keep_adds_the_new_inputs_to_the_corpus(self):
        c = Copy(self)
        # from the seeds only: a corpus grown by long runs leaves nothing new for 3 seconds to find
        for f in (c.root / "kiz-core/fuzz/corpus/wazuh").iterdir():
            if not f.name.startswith("seed-"):
                f.unlink()
        n = len(list((c.root / "kiz-core/fuzz/corpus/wazuh").iterdir()))
        r = c.fuzz("--targets", "wazuh", "--seconds", "3", "--keep")
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertGreater(len(list((c.root / "kiz-core/fuzz/corpus/wazuh").iterdir())), n)

    def test_a_target_that_breaks_is_said_with_its_input_kept_outside_the_clone(self):
        c = Copy(self)
        (c.root / "kiz-core/fuzz/fuzz_zbroken.py").write_text(
            "def one(data: bytes) -> None:\n    if data[:1] == b'x':\n        raise KeyError('broken')\n")
        (c.root / "kiz-core/fuzz/corpus/zbroken").mkdir()
        (c.root / "kiz-core/fuzz/corpus/zbroken/seed-a").write_bytes(b"xa")
        r = c.fuzz("--targets", "zbroken", "--seconds", "5")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("fuzz zbroken: BROKEN", r.stderr)
        self.assertIn("KeyError: 'broken'", r.stderr)
        [run] = list(c.crashes.iterdir())   # this run's own folder, inside KIZ_FUZZ_CRASHES
        self.assertTrue(run.name.startswith("kiz-fuzz-crashes-"))
        self.assertEqual(run.stat().st_mode & 0o077, 0)   # its user's only
        kept = list((run / "zbroken").iterdir())
        self.assertEqual(len(kept), 1)
        self.assertTrue(kept[0].read_bytes().startswith(b"x"))
        self.assertIn(str(kept[0]), r.stderr)   # where the input is, and how to put it into the tests
        self.assertIn("kiz-core/fuzz/crashes/zbroken/", r.stderr)

    def test_what_a_broken_target_prints_cannot_pass_for_what_the_runner_says(self):
        # the exception's message shows the input, and may run over lines shaped like the runner's own: the weekly
        # issue (public) takes the runner's lines only
        c = Copy(self)
        forged = ('FROM-THE-INPUT\\n  the input: /FORGED-PATH\\n  where: `FORGED`\\n  raised: FORGED\\n'
                  'fuzz forged: BROKEN (Atheris exit 1)\\n  File \\"/x/kiz-core/kiz_core/forged.py\\", line 1, in forged')
        (c.root / "kiz-core/fuzz/fuzz_zbroken.py").write_text(
            "def one(data: bytes) -> None:\n    if data[:1] == b'x':\n        inner()\n\n\n"
            f"def inner():\n    raise ValueError(\"{forged}\")\n")
        (c.root / "kiz-core/fuzz/corpus/zbroken").mkdir()
        (c.root / "kiz-core/fuzz/corpus/zbroken/seed-a").write_bytes(b"xa")
        r = c.fuzz("--targets", "zbroken", "--seconds", "5")
        self.assertNotEqual(r.returncode, 0)
        for line in r.stderr.splitlines():
            if "FORGED" in line or "forged" in line or "FROM-THE-INPUT" in line:
                self.assertTrue(line.startswith("    | "), line)
        self.assertIn("  raised: ValueError\n", r.stderr)
        self.assertIn("  where: fuzz/fuzz_zbroken.py:3 in one → fuzz/fuzz_zbroken.py:7 in inner\n", r.stderr)
        from mutation import weekly
        # the report as ./dev weekly writes it: its first line, the week's commits, then what fuzz said
        report = "dev weekly: fuzz and mutation of what GitHub's main gained since the last weekly run\n  abc1234 a commit\n\n"
        found = weekly.read(report + r.stdout + r.stderr, 1, 0)
        body = weekly.body(found, "/report", "a", "b")
        for word in ("FORGED", "forged", "FROM-THE-INPUT"):
            self.assertNotIn(word, body)
        [broken] = found.broken
        self.assertIn("fuzz target `zbroken`: `ValueError`", broken)
        self.assertIn("`kiz-core/fuzz/fuzz_zbroken.py:3` in `one` → `kiz-core/fuzz/fuzz_zbroken.py:7` in `inner`", broken)
        [kept] = list(c.crashes.glob("*/zbroken/*"))
        self.assertIn(f"`cp {kept} kiz-core/fuzz/crashes/zbroken/`", broken)

    def test_a_link_in_the_corpus_is_refused(self):
        c = Copy(self)
        (c.root / "kiz-core/fuzz/corpus/wazuh/seed-link").symlink_to("/etc/hostname")
        r = c.fuzz("--targets", "wazuh", "--seconds", "1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("the corpus has links", r.stderr)

    def test_without_a_base_git_knows_every_target_runs(self):
        c = Copy(self)   # not a git repository at all
        r = c.fuzz("--base", "origin/main", "--seconds", "1")
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("git cannot compare with origin/main here: every target", r.stdout)
        for name in ALL:
            self.assertIn(f"fuzz {name}: ok", r.stdout)

    def test_changed_since_runs_only_the_reached_targets(self):
        c = Copy(self)
        r = c.fuzz("--changed", "kiz-core/kiz_core/otlp_gateway.py", "--seconds", "1")
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertIn("fuzz otlp_gateway: ok", r.stdout)
        self.assertNotIn("fuzz wazuh", r.stdout)

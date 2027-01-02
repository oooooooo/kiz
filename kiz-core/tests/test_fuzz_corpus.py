"""kiz-core's fuzz targets (fuzz/fuzz_*.py), replayed without Atheris in every ./dev test: each input the fuzzer
kept (fuzz/corpus/<target>/) and each that once broke a target (fuzz/crashes/<target>/, kept after the fix) goes
through the target's one(data) again, which must raise nothing."""

import importlib
import logging
import unittest
from pathlib import Path

FUZZ = Path(__file__).resolve().parents[1] / "fuzz"


def targets() -> list[str]:
    return sorted(p.stem.removeprefix("fuzz_") for p in FUZZ.glob("fuzz_*.py"))


class FuzzCorpusTest(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)   # the targets' refusals are logged; here only exceptions count
        self.addCleanup(logging.disable, logging.NOTSET)

    def test_every_entry_point_has_a_target(self):
        self.assertEqual(targets(), ["access", "agent_files", "config", "crowdsec_inputs", "crowdsec_scan",
                                     "crowdsec_target_name", "crowdsec_wazuh_block", "falco_wazuh_block", "kiz_agent_set",
                                     "metrics", "otel_inputs", "otlp_gateway", "remote_quote", "scan_install", "wazuh", "wazuh_from_pc",
                                     "wazuh_installed"])

    def test_every_kept_input_goes_through_its_target(self):
        for name in targets():
            mod = importlib.import_module(f"fuzz.fuzz_{name}")   # imports without Atheris
            files = sorted((FUZZ / "corpus" / name).glob("*")) + sorted((FUZZ / "crashes" / name).glob("*"))
            self.assertTrue(any(f.name.startswith("seed-") for f in files), f"{name}: no seed input")
            for f in files:
                with self.subTest(target=name, input=f.name):
                    # a file of its own: a link would feed this machine's files to the target (the review)
                    self.assertTrue(f.is_file() and not f.is_symlink(), f"{f}: not a plain file")
                    mod.one(f.read_bytes())

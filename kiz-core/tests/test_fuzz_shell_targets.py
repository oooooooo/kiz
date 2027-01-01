"""The fuzz targets of shell functions (fuzz/fuzz_crowdsec_*.py): each runs the real function in bash and raises when
what it accepted breaks its rule. Here each is given a copy of its script with the check taken out, and must raise
on an input that the real script refuses (so the target catches what it is for), and stay quiet on the real one."""

import importlib
import shutil
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def target(name):
    return importlib.import_module(f"fuzz.fuzz_{name}")


class ShellTargetsCatchABrokenCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def broken(self, mod, old, new, attr="SCRIPT"):
        """A copy of the target's script with <old> replaced by <new>, used by the target until the test ends."""
        real = getattr(mod, attr)
        text = real.read_text()
        self.assertIn(old, text)
        copy = self.tmp / real.name
        copy.write_text(text.replace(old, new))
        setattr(mod, attr, copy)
        self.addCleanup(setattr, mod, attr, real)

    def test_inputs_a_list_line_that_leaves_the_folder(self):
        mod = target("crowdsec_inputs")
        bad = mod.encode(items="a" * 64 + " hub parsers/../../../etc/cron.d/x.yaml\n")
        mod.one(bad)                                    # the real check refuses it: nothing to say
        self.broken(mod, '&& "$path" =~ ^($seg/)*$seg$ && "$path" != *..* ]]', ']]')
        with self.assertRaises(AssertionError):
            mod.one(bad)

    def test_inputs_a_version_with_more_than_digits(self):
        mod = target("crowdsec_inputs")
        bad = mod.encode(version="1.8.2;id")
        mod.one(bad)
        self.broken(mod, r'[[ "$CROWDSEC_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]', "true")
        with self.assertRaises(AssertionError):
            mod.one(bad)

    def test_target_name_an_empty_name_of_this_machine(self):
        # hostname gives nothing here: the line must not take any name as this machine's
        mod = target("crowdsec_target_name")
        bad = mod.encode(want=".x", full="", short="")
        mod.one(bad)
        self.broken(mod, 'if [[ -z "$here" ]]; then', 'if false; then')
        with self.assertRaises(AssertionError):
            mod.one(bad)

    def test_target_name_a_line_name_ending_in_a_newline_is_that_name(self):
        # the script reads the line's name with $(...), which drops the last newlines: "app01\n" is app01 (found by
        # ./dev ci's fuzz on 2026-12-20, kept in crashes/crowdsec_target_name/)
        mod = target("crowdsec_target_name")
        mod.one(mod.encode(want="app01\n", full="app01", short="app01"))

    def test_wazuh_block_a_begin_mark_without_its_end(self):
        mod = target("crowdsec_wazuh_block")
        bad = b"<ossec_config/>\n<!-- kiz-crowdsec: begin -->\n<keep>the rest</keep>\n"
        mod.one(bad)
        self.broken(mod, "  kiz_cs_block_ok\n  tmp=", "  tmp=")
        with self.assertRaises(AssertionError):
            mod.one(bad)

    def test_scan_a_pin_with_more_than_hex(self):
        mod = target("crowdsec_scan")
        bad = mod.encode(name="CROWDSEC_HUB_COMMIT", value="a" * 40 + "\n;id")
        mod.one(bad)
        self.broken(mod, "^[0-9a-f]{40}$ ]]", "^[0-9a-f]{40} ]]")
        with self.assertRaises(AssertionError):
            mod.one(bad)

    def test_scan_a_stamp_that_is_not_this_kizs(self):
        mod = target("crowdsec_scan")
        bad = mod.encode(stamp="crowdsec 0.0.1")
        mod.one(bad)
        self.broken(mod, '[[ "$1" == "$want" ]]', '[[ "$1" == crowdsec* ]]')
        with self.assertRaises(AssertionError):
            mod.one(bad)


if __name__ == "__main__":
    unittest.main()

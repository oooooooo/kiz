"""The key of a target's agent, pasted where its line asks for it (OTel, Zabbix, Wazuh): the screen says at once that
the key came, no Enter is needed, and the key itself never shows."""
import base64
import os
import select
import signal
import subprocess
import tempfile
import termios
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OTEL = "eyJhbGciOiJFUzI1NiJ9." + "a1_-" * 150 + "." + "B" * 86
HEX = "0123456789abcdef" * 4
WAZUH = base64.b64encode(f"001 app01 any {HEX}".encode()).decode()
ASKS = (("otel-agent-setup.sh", "kiz_otel_ask_key", OTEL, "OTel key: "),
        ("zabbix-agent-setup.sh", "kiz_zabbix_ask_key /nonexistent app01", HEX, "Agent key: "),
        ("wazuh-agent-setup.sh", "kiz_wazuh_ask_key app01", WAZUH, "Wazuh key: "))
SAYS = "received. Working on it: this can take a minute or two"


class Asked:
    """One of the lines asking for its key on a terminal."""

    def __init__(self, case, script, ask):
        self.case = case
        self.main, self.tty = os.openpty()
        self.before = termios.tcgetattr(self.tty)
        self.out = tempfile.TemporaryFile()
        self.p = subprocess.Popen(["bash", "-c", f'source "$1"; {ask}', "-", str(REPO / "scripts" / script)],
                                  stdin=subprocess.DEVNULL, stdout=self.out, stderr=self.tty, start_new_session=True,
                                  # a test run in the background (&) starts with Ctrl-C ignored: bash could not trap it
                                  preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
                                  env={"PATH": os.environ["PATH"], "KIZ_TTY": os.ttyname(self.tty),
                                       "OTEL_HOSTNAME": "app01"})
        self.shown = ""
        case.addCleanup(self.close)

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        self.out.close()
        os.close(self.main)
        os.close(self.tty)

    def until(self, text, seconds=10.0):
        end = time.monotonic() + seconds
        while text not in self.shown:
            if not select.select([self.main], [], [], max(0, end - time.monotonic()))[0]:
                self.case.fail(f"{text!r} did not show in {seconds} s: {self.shown!r}")
            self.shown += os.read(self.main, 4096).decode()

    def type(self, text):
        os.write(self.main, text.encode())

    def key(self, seconds=10):
        self.p.wait(seconds)
        while select.select([self.main], [], [], 0.1)[0]:
            self.shown += os.read(self.main, 4096).decode()
        self.out.seek(0)
        return self.out.read().decode()


class KeyPasteTest(unittest.TestCase):
    def asked(self, script, ask, prompt):
        a = Asked(self, script, ask)
        a.until(prompt)
        return a

    def test_a_pasted_key_is_said_at_once_and_taken_without_enter(self):
        for script, ask, key, prompt in ASKS:
            with self.subTest(script=script):
                a = self.asked(script, ask, prompt)
                # nothing typed from the question on may show
                self.assertFalse(termios.tcgetattr(a.tty)[3] & termios.ECHO)
                a.type(key)
                a.until(SAYS, 1)
                self.assertEqual(a.key(), key)
                self.assertEqual(a.p.returncode, 0)
                self.assertNotIn(key[:12], a.shown)
                self.assertEqual(termios.tcgetattr(a.tty), a.before)   # the terminal as it was

    def test_it_waits_for_a_key_that_is_not_pasted_yet(self):
        for script, ask, key, prompt in ASKS:
            with self.subTest(script=script):
                a = self.asked(script, ask, prompt)
                time.sleep(2.5)   # the user copies it on the PC first: longer than one wait
                a.type(key)
                self.assertEqual(a.key(), key)
                self.assertNotIn("only part of a key", a.shown)

    def test_enter_after_the_key_works_too(self):
        for script, ask, key, prompt in ASKS:
            with self.subTest(script=script):
                a = self.asked(script, ask, prompt)
                a.type(key + "\n")
                self.assertEqual(a.key(), key)
                self.assertEqual(a.shown.count(SAYS), 1)

    def test_a_paste_that_comes_in_parts_is_one_key(self):
        for script, ask, key, prompt in ASKS:
            with self.subTest(script=script):
                for cut in (-1, len(key) // 2):   # a slow ssh connection stops for longer than the wait
                    with self.subTest(cut=cut):
                        a = self.asked(script, ask, prompt)
                        a.type(key[:cut])
                        a.until("only part of a key so far", 4)
                        time.sleep(1.5)
                        self.assertFalse(termios.tcgetattr(a.tty)[3] & termios.ECHO)   # the rest will not show
                        a.type(key[cut:])
                        self.assertEqual(a.key(), key)
                        self.assertEqual(a.shown.count("only part of a key"), 1)
                        self.assertNotIn(key[-12:], a.shown)

    def test_a_terminal_that_cannot_hide_the_key_is_not_asked_on(self):
        for script, ask, key, prompt in ASKS:
            for fails in ("-g", "-echo"):
                with self.subTest(script=script, fails=fails):
                    fake = f'stty() {{ [[ "$1" == {fails} ]] && return 1; command stty "$@"; }}; {ask}'
                    a = Asked(self, script, fake)
                    self.assertEqual(a.key(), "")
                    self.assertNotEqual(a.p.returncode, 0)
                    self.assertIn("cannot hide what is pasted", a.shown)
                    self.assertNotIn(prompt, a.shown)

    def test_enter_alone_is_not_said_to_be_a_key(self):
        for script, ask, key, prompt in ASKS:
            with self.subTest(script=script):
                a = self.asked(script, ask, prompt)
                a.type("\n")
                self.assertEqual(a.key(), "")
                self.assertNotIn(SAYS, a.shown)

    def test_ctrl_c_stops_it_and_the_terminal_shows_typing_again(self):
        for script, ask, key, prompt in ASKS:
            with self.subTest(script=script):
                a = self.asked(script, ask, prompt)
                os.killpg(a.p.pid, signal.SIGINT)   # what the terminal does on Ctrl-C
                a.key()
                self.assertNotEqual(a.p.returncode, 0)
                self.assertEqual(termios.tcgetattr(a.tty), a.before)

    def test_the_three_lines_read_it_with_the_same_code(self):
        bodies = set()
        for script, *_ in ASKS:
            text = (REPO / "scripts" / script).read_text()
            i = text.index("# kiz_read_key <tty>")
            bodies.add(text[i:text.index("\n)\n", i)])
        self.assertEqual(len(bodies), 1)


if __name__ == "__main__":
    unittest.main()

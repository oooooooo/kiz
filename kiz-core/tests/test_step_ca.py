"""kiz's CA for the target servers' Collectors (docs/decisions.md 86.): compose/step-ca/start.sh in the real step-ca
image (STEP_CA_IMAGE), and a target server stood in for by the real step CLI (STEP_CLI_IMAGE), as the line on a
target uses it. Needs Docker: without it the test fails, never skips."""

import json
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from tests.containers import LABEL, labelled, owner
from tests.test_real_tools import pinned

REPO = Path(__file__).resolve().parents[2]
CA_DIR = REPO / "compose" / "step-ca"
FIRST_CA = REPO / "kiz-core" / "tests" / "fixtures" / "old-kiz" / "first-ca"   # kiz's first CA, as it was
PASSWORD = "x" * 40   # made up; the CA takes any text


def free_port() -> int:
    """A port no other test holds: ./dev test runs test classes at once, and 9000 would be one for two."""
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def docker(*args, check=True, timeout=180, input=None):
    r = subprocess.run(["docker", *labelled(args)], capture_output=True, text=True, timeout=timeout, input=input)
    if check and r.returncode != 0:
        raise AssertionError(f"docker {' '.join(args[:3])}: {r.stdout[-2000:]} {r.stderr[-2000:]}")
    return r


def write_stand_ins(folder: Path):
    """wazuh.yml, what compose.yaml takes from the files left out here, and the run's label on the CA and its network
    (docker compose has no --label)."""
    (folder / "wazuh.yml").write_text("services:\n" + "".join(
        f"  {n}:\n    image: x\n" for n in ("wazuh.manager", "wazuh.indexer", "wazuh.dashboard")) +
        f'  step-ca:\n    labels:\n      {LABEL}: "{owner()}"\n'   # compose takes no --label
        f'networks:\n  kiz-ca:\n    labels:\n      {LABEL}: "{owner()}"\n'
        "volumes:\n  wazuh_logs:\n")


class StepCaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("docker"):
            raise AssertionError("docker is not installed: this test checked nothing")
        cls.id = uuid.uuid4().hex[:8]
        cls.net = f"kiz-ca-test-{cls.id}"
        cls.ca_vol = f"kiz-ca-test-ca-{cls.id}"
        cls.ca = f"kiz-ca-test-{cls.id}"
        cls.tmp = tempfile.mkdtemp()
        docker("network", "create", cls.net)
        cls.start_ca()

    @classmethod
    def start_ca(cls, password=PASSWORD):
        """As compose.yaml runs it: read-only, its script mounted, the password from .env in its environment."""
        docker("rm", "-f", cls.ca, check=False)
        env = ["-e", f"KIZ_CA_PASSWORD={password or ''}"]
        docker("run", "-d", "--name", cls.ca, "--network", cls.net, "--network-alias", "kiz-ca", "--read-only",
               "--tmpfs", "/tmp", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges:true", *env,
               "-v", f"{cls.ca_vol}:/home/step",
               "-v", f"{CA_DIR}:/kiz:ro", "--entrypoint", "/bin/bash", pinned("STEP_CA_IMAGE"), "/kiz/start.sh")

    @classmethod
    def wait_ready(cls):
        for _ in range(60):
            r = docker("exec", cls.ca, "step", "ca", "health", "--ca-url", "https://localhost:9000",
                       "--root", "/home/step/certs/root_ca.crt", check=False, timeout=30)
            if r.returncode == 0 and "ok" in r.stdout:
                return
            if docker("inspect", "-f", "{{.State.Running}}", cls.ca, check=False).stdout.strip() != "true":
                logs = docker("logs", cls.ca, check=False)
                raise AssertionError("the CA stopped: " + (logs.stdout + logs.stderr)[-2000:])
            time.sleep(1)
        raise AssertionError("the CA did not start: " + docker("logs", cls.ca, check=False).stderr[-2000:])

    @classmethod
    def tearDownClass(cls):
        docker("rm", "-f", cls.ca, check=False)
        docker("volume", "rm", "-f", cls.ca_vol, check=False)
        docker("network", "rm", cls.net, check=False)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.wait_ready()

    def token(self, name):
        """What ./kiz agent-key --copy otel <name> asks kiz server for (scripts/agent-key.sh)."""
        return docker("exec", self.ca, "/kiz/token.sh", name, check=False)

    def tls_file(self, name):
        return docker("run", "--rm", "-v", f"{self.ca_vol}:/ca:ro", "--entrypoint", "cat", pinned("STEP_CLI_IMAGE"),
                      f"/ca/kiz-otlp-tls/{name}").stdout

    def target(self, script, *args):
        """A target server: the step CLI, kiz's root as the line hands it over, the CA by its name kiz-ca."""
        root = docker("exec", self.ca, "cat", "/home/step/certs/root_ca.crt").stdout
        return docker("run", "--rm", "-i", "--network", self.net, "--entrypoint", "/bin/sh", pinned("STEP_CLI_IMAGE"),
                      "-c", 'cat > /tmp/root.crt; cd /tmp; ' + script, "sh", *args, input=root, check=False)

    def test_a_target_gets_a_seven_day_certificate_in_its_own_name_once_per_token(self):
        t = self.token("app01")
        self.assertEqual(t.returncode, 0, t.stderr)
        tok = t.stdout.strip()
        self.assertRegex(tok, r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
        r = self.target('step ca certificate app01 c k --token "$1" --ca-url https://kiz-ca:9000 --root root.crt '
                        '>/dev/null 2>&1 || exit 9; step certificate inspect c --format json; '
                        'step ca certificate app01 c2 k2 --token "$1" --ca-url https://kiz-ca:9000 --root root.crt '
                        '>/dev/null 2>&1; echo "again=$?"', tok)
        self.assertEqual(r.returncode, 0, r.stderr)
        body, again = r.stdout.rsplit("again=", 1)
        cert = json.loads(body)
        self.assertEqual(cert["subject"]["common_name"], ["app01"])
        self.assertEqual(cert["extensions"]["subject_alt_name"]["dns_names"], ["app01"])
        days = (time.mktime(time.strptime(cert["validity"]["end"], "%Y-%m-%dT%H:%M:%SZ")) -
                time.mktime(time.strptime(cert["validity"]["start"], "%Y-%m-%dT%H:%M:%SZ"))) / 86400
        self.assertAlmostEqual(days, 7, delta=0.01)
        self.assertNotEqual(again.strip(), "0")   # the same token a second time: refused

    def test_a_token_holds_for_15_minutes(self):
        import base64
        tok = self.token("app05").stdout.strip()
        claims = json.loads(base64.urlsafe_b64decode(tok.split(".")[1] + "=="))
        self.assertAlmostEqual(claims["exp"] - claims["nbf"], 900, delta=1)   # step rounds its times to seconds
        self.assertEqual((claims["sub"], claims["sans"]), ("app05", ["app05"]))

    def sign(self, name, tok):
        """The CA's own answer to a request for `name` with `tok`, sent as is (the step CLI checks the name itself
        before it asks, so it cannot show what the CA decides)."""
        return self.target(f'step certificate create {name} r.csr r.key --csr --no-password --insecure >/dev/null '
                           '2>&1 || exit 9; jq -n --rawfile csr r.csr --arg ott "$1" \'{csr: $csr, ott: $ott}\' > q.json; '
                           'curl -s --cacert root.crt -H "Content-Type: application/json" --data @q.json '
                           'https://kiz-ca:9000/1.0/sign', tok)

    def test_a_token_gives_no_other_name(self):
        r = self.sign("app02", self.token("app01").stdout.strip())
        self.assertEqual(r.returncode, 0, r.stderr)
        answer = json.loads(r.stdout)
        self.assertEqual(answer.get("status"), 403, r.stdout)
        self.assertIn("valid common name - got app02", answer.get("message", ""))
        self.assertEqual(json.loads(self.sign("app02b", self.token("app02b").stdout.strip()).stdout).get("crt", "")[:27],
                         "-----BEGIN CERTIFICATE-----")   # the same request in its own name is signed

    def test_the_ca_itself_refuses_kiz_s_own_names_and_addresses(self):
        """token.sh gives no token for them, but whoever has the CA's password makes tokens without it: the CA
        refuses those names itself, in any case, and every IP address (the gateway takes DNS names only)."""
        for bad in ("kiz-otlp", "KiZ-OtLp", "KIZ-CA", "kiz-server", "localhost", "10.0.0.5", "fd00::5"):
            with self.subTest(bad=bad):
                tok = docker("exec", self.ca, "step", "ca", "token", bad, "--provisioner", "kiz", "--password-file",
                             "/tmp/kiz-ca-password", "--ca-url", "https://localhost:9000", "--root",
                             "/home/step/certs/root_ca.crt").stdout.strip()
                r = self.sign(bad, tok)
                answer = json.loads(r.stdout)
                self.assertEqual(answer.get("status"), 403, r.stdout)
                self.assertIn("not allowed", answer.get("message", ""))

    def test_the_root_s_key_is_not_kept_with_the_ca(self):
        """The CA signs with its intermediate only: the root's key on the running CA, with the same password, would
        let whoever takes the CA make a new trusted intermediate."""
        ls = docker("run", "--rm", "-v", f"{self.ca_vol}:/ca:ro", "--entrypoint", "ls", pinned("STEP_CLI_IMAGE"),
                    "-A", "/ca/secrets").stdout.split()
        self.assertEqual(ls, ["intermediate_ca_key"])

    def test_a_target_renews_with_its_current_certificate(self):
        tok = self.token("app03").stdout.strip()
        r = self.target('step ca certificate app03 c k --token "$1" --ca-url https://kiz-ca:9000 --root root.crt '
                        '>/dev/null 2>&1 || exit 9; a=$(step certificate inspect c --format json | grep serial); '
                        'step ca renew c k --force --ca-url https://kiz-ca:9000 --root root.crt >/dev/null 2>&1 || exit 8; '
                        'b=$(step certificate inspect c --format json | grep serial); [ "$a" != "$b" ]', tok)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_token_script_gives_none_for_names_kiz_does_not_give(self):
        # an IP address: the CA would give an IP name, which the gateway does not take (it takes DNS names only)
        for bad in ("kiz-server", "kiz-otlp", "kiz-ca", "KIZ-SERVER", "Kiz-Ca", "localhost", "LocalHost", "-x", "a b",
                    "app;id", "a" * 129, "",
                    "10.0.0.1", "203.0.113.9"):
            t = self.token(bad)
            self.assertNotEqual(t.returncode, 0, bad)
            self.assertEqual(t.stdout.strip(), "", bad)

    def test_the_gateway_gets_a_certificate_named_kiz_otlp_from_the_same_root(self):
        crt, root = self.tls_file("crt"), self.tls_file("root_ca.crt")
        self.assertIn("BEGIN EC PRIVATE KEY", self.tls_file("key"))
        self.assertEqual(root, docker("exec", self.ca, "cat", "/home/step/certs/root_ca.crt").stdout)
        step = ["run", "--rm", "-v", f"{self.ca_vol}:/ca:ro", "--entrypoint", "step", pinned("STEP_CLI_IMAGE")]
        r = docker(*step, "certificate", "verify", "/ca/kiz-otlp-tls/crt", "--roots", "/ca/kiz-otlp-tls/root_ca.crt",
                   "--host", "kiz-otlp", check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = docker(*step, "certificate", "needs-renewal", "/ca/kiz-otlp-tls/crt", "--expires-in", "8000h", check=False)
        self.assertEqual(r.returncode, 1, r.stderr)   # 1: holds for longer than 8000 hours (0 would be: renew)
        # the key is the certificate's
        r = docker("run", "--rm", "-v", f"{self.ca_vol}:/ca:ro", "--entrypoint", "/bin/sh", pinned("STEP_CLI_IMAGE"),
                   "-c", "[ \"$(step crypto key public /ca/kiz-otlp-tls/key)\" = "
                         "\"$(step certificate key /ca/kiz-otlp-tls/crt)\" ]", check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertGreaterEqual(crt.count("BEGIN CERTIFICATE"), 2)   # with the intermediate: the Collectors trust the root

    def test_a_restart_keeps_the_ca_and_the_gateway_s_certificate(self):
        root, crt = self.tls_file("root_ca.crt"), self.tls_file("crt")
        self.start_ca()
        self.wait_ready()
        self.assertEqual(self.tls_file("root_ca.crt"), root)
        self.assertEqual(self.tls_file("crt"), crt)
        self.assertEqual(self.token("app04").returncode, 0)

    def test_a_token_used_before_a_restart_stays_used(self):
        tok = self.token("app06").stdout.strip()
        first = self.target('step ca certificate app06 c k --token "$1" --ca-url https://kiz-ca:9000 --root root.crt',
                            tok)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.start_ca()
        self.wait_ready()
        again = self.target('step ca certificate app06 c k --token "$1" --ca-url https://kiz-ca:9000 --root root.crt',
                            tok)
        self.assertNotEqual(again.returncode, 0)

    def test_a_password_other_than_the_ca_s_does_not_start_it_and_says_why(self):
        root = self.tls_file("root_ca.crt")
        try:
            self.start_ca(password="y" * 40)
            for _ in range(30):
                if docker("inspect", "-f", "{{.State.Running}}", self.ca).stdout.strip() != "true":
                    break
                time.sleep(1)
            self.assertNotEqual(docker("inspect", "-f", "{{.State.Running}}", self.ca).stdout.strip(), "true")
            logs = docker("logs", self.ca, check=False)
            self.assertIn("KIZ_CA_PASSWORD", logs.stdout + logs.stderr)
            self.assertNotIn("y" * 40, logs.stdout + logs.stderr)
        finally:
            self.start_ca()
            self.wait_ready()
        self.assertEqual(self.tls_file("root_ca.crt"), root)   # nothing of the CA was made again
        self.assertEqual(self.token("app07").returncode, 0)

    def test_a_gateway_certificate_kiz_s_root_did_not_sign_is_replaced(self):
        docker("run", "--rm", "-v", f"{self.ca_vol}:/ca", "--entrypoint", "/bin/sh", pinned("STEP_CLI_IMAGE"), "-c",
               "cd /tmp && step certificate create other r.crt r.key --profile root-ca --no-password --insecure && "
               "step certificate create kiz-otlp /ca/kiz-otlp-tls/crt /ca/kiz-otlp-tls/key --ca r.crt --ca-key r.key --no-password --insecure "
               "--force --not-after 8760h")
        self.start_ca()
        self.wait_ready()
        r = docker("run", "--rm", "-v", f"{self.ca_vol}:/ca:ro", "--entrypoint", "step", pinned("STEP_CLI_IMAGE"),
                   "certificate", "verify", "/ca/kiz-otlp-tls/crt", "--roots", "/ca/kiz-otlp-tls/root_ca.crt", "--host", "kiz-otlp", check=False)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_ca_whose_seven_days_were_not_set_gets_them_at_start(self):
        """Set up, but stopped before its certificates' length was set (or changed by hand): set again each start."""
        docker("run", "--rm", "-v", f"{self.ca_vol}:/home/step", "--entrypoint", "step", pinned("STEP_CLI_IMAGE"),
               "ca", "provisioner", "update", "kiz", "--ca-config", "/home/step/config/ca.json",
               "--x509-default-dur", "720h", "--x509-max-dur", "720h")
        self.start_ca()
        self.wait_ready()
        tok = self.token("app08").stdout.strip()
        r = self.target('step ca certificate app08 c k --token "$1" --ca-url https://kiz-ca:9000 --root root.crt '
                        '--not-after 720h >/dev/null 2>&1; echo "long=$?"; step ca certificate app08 c k --force '
                        '--token "$2" --ca-url https://kiz-ca:9000 --root root.crt >/dev/null 2>&1 || exit 9; '
                        'step certificate inspect c --format json', tok, self.token("app08").stdout.strip())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("long=1", r.stdout)   # 30 days refused
        cert = json.loads(r.stdout.split("\n", 1)[1])
        days = (time.mktime(time.strptime(cert["validity"]["end"], "%Y-%m-%dT%H:%M:%SZ")) -
                time.mktime(time.strptime(cert["validity"]["start"], "%Y-%m-%dT%H:%M:%SZ"))) / 86400
        self.assertAlmostEqual(days, 7, delta=0.01)

    def test_the_ca_s_settings_are_changed_in_a_copy_then_put_in_place(self):
        """Its settings file is set at every start: written in place, a stop halfway would leave it broken."""
        r = docker("exec", self.ca, "grep", "-c", "", "/kiz/start.sh")
        text = (CA_DIR / "start.sh").read_text()
        self.assertIn('--ca-config "$cfg.new"', text)
        self.assertIn('mv -f "$cfg.new" "$cfg"', text)
        self.assertEqual(r.returncode, 0)
        # and a start after it leaves no copy behind
        self.assertEqual(docker("exec", self.ca, "ls", "/home/step/config").stdout.split(),
                         ["ca.json", "defaults.json"])

    def test_a_gateway_key_that_is_not_its_certificate_s_is_replaced(self):
        """Stopped between writing the new key and the new certificate: the next start makes a matching pair."""
        docker("run", "--rm", "-v", f"{self.ca_vol}:/ca", "--entrypoint", "step", pinned("STEP_CLI_IMAGE"),
               "crypto", "keypair", "/tmp/p", "/ca/kiz-otlp-tls/key", "--kty", "EC", "--no-password", "--insecure",
               "--force")
        self.start_ca()
        self.wait_ready()
        r = docker("run", "--rm", "-v", f"{self.ca_vol}:/ca:ro", "--entrypoint", "/bin/sh", pinned("STEP_CLI_IMAGE"),
                   "-c", "[ \"$(step crypto key public /ca/kiz-otlp-tls/key)\" = "
                         "\"$(step certificate key /ca/kiz-otlp-tls/crt)\" ]", check=False)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_token_script_says_why_the_ca_gave_no_token(self):
        docker("exec", self.ca, "sh", "-c", "mv /tmp/kiz-ca-password /tmp/kiz-ca-password.away")
        try:
            t = self.token("app20")
        finally:
            docker("exec", self.ca, "sh", "-c", "mv /tmp/kiz-ca-password.away /tmp/kiz-ca-password")
        self.assertNotEqual(t.returncode, 0)
        self.assertEqual(t.stdout.strip(), "")
        self.assertIn("kiz: kiz's CA gave no token for app20:", t.stderr)
        self.assertIn("kiz-ca-password", t.stderr)   # step's own reason: the password file is not there

    def test_the_password_stays_out_of_the_log(self):
        logs = docker("logs", self.ca, check=False)
        self.assertNotIn(PASSWORD, logs.stdout + logs.stderr)

    def test_without_a_password_it_does_not_start_and_says_why(self):
        name = self.ca
        try:
            type(self).ca = f"{name}-nopw"
            self.start_ca(password=None)
            time.sleep(3)
            self.assertNotEqual(docker("inspect", "-f", "{{.State.Running}}", self.ca).stdout.strip(), "true")
            self.assertIn("KIZ_CA_PASSWORD", docker("logs", self.ca, check=False).stderr)
        finally:
            docker("rm", "-f", self.ca, check=False)
            type(self).ca = name


class StepCaSetupTest(unittest.TestCase):
    """The CA's first setup, stopped halfway (./kiz update starts it, then restarts it a few seconds later) or with
    its settings file lost: each test on a volume of its own."""

    def setUp(self):
        if not shutil.which("docker"):
            raise AssertionError("docker is not installed: this test checked nothing")
        self.id = uuid.uuid4().hex[:8]
        self.vol = f"kiz-ca-setup-{self.id}"
        self.name = f"kiz-ca-setup-{self.id}"
        self.addCleanup(docker, "volume", "rm", "-f", self.vol, check=False)
        self.addCleanup(docker, "rm", "-f", self.name, check=False)

    def in_volume(self, script):
        """A shell on the CA's volume, as root (a hand-made state that the CA's own user could not make)."""
        return docker("run", "--rm", "-u", "0", "-v", f"{self.vol}:/home/step", "--entrypoint", "/bin/sh",
                      pinned("STEP_CA_IMAGE"), "-c", script)

    def start(self):
        docker("rm", "-f", self.name, check=False)
        docker("run", "-d", "--name", self.name, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--cap-add",
               "NET_BIND_SERVICE", "-e", f"KIZ_CA_PASSWORD={PASSWORD}", "-v", f"{self.vol}:/home/step",
               "-v", f"{CA_DIR}:/kiz:ro", "--entrypoint", "/bin/bash", pinned("STEP_CA_IMAGE"), "/kiz/start.sh")

    def ready(self, seconds=60):
        for _ in range(seconds):
            r = docker("exec", self.name, "step", "ca", "health", "--ca-url", "https://localhost:9000", "--root",
                       "/home/step/certs/root_ca.crt", check=False, timeout=30)
            if r.returncode == 0 and "ok" in r.stdout:
                return True
            if docker("inspect", "-f", "{{.State.Running}}", self.name, check=False).stdout.strip() != "true":
                return False
            time.sleep(1)
        return False

    def logs(self):
        r = docker("logs", self.name, check=False)
        return r.stdout + r.stderr

    def test_a_setup_stopped_before_it_finished_is_done_again(self):
        # step ca init stopped halfway: some of its files in the setup's own folder, nothing in place
        self.in_volume("mkdir -p /home/step/.setup/secrets /home/step/.setup/certs && echo half > "
                       "/home/step/.setup/secrets/root_ca_key && chown -R 1000:1000 /home/step/.setup")
        self.start()
        self.assertTrue(self.ready(), self.logs())
        self.assertEqual(docker("exec", self.name, "ls", "-A", "/home/step").stdout.split(),
                         sorted(["certs", "config", "db", "kiz-otlp-tls", "secrets", "templates"]))
        self.assertEqual(docker("exec", self.name, "/kiz/token.sh", "app01", check=False).returncode, 0)

    def test_a_setup_stopped_while_its_files_were_put_in_place_is_finished(self):
        """Set up in full, then stopped after some of its folders were moved in: the next start moves the rest."""
        # a folder cannot be moved in: one of that name is in the way (made by root, not empty); config comes after it
        self.in_volume("mkdir -p /home/step/templates/x && chmod 555 /home/step/templates")
        self.start()
        for _ in range(60):
            if docker("inspect", "-f", "{{.State.Running}}", self.name, check=False).stdout.strip() != "true":
                break
            time.sleep(1)
        self.assertNotEqual(docker("inspect", "-f", "{{.State.Running}}", self.name).stdout.strip(), "true",
                            self.logs())
        root = self.in_volume("cat /home/step/certs/root_ca.crt").stdout   # moved in before the stop
        self.assertIn("BEGIN CERTIFICATE", root)
        self.in_volume("rm -rf /home/step/templates")
        self.start()
        self.assertTrue(self.ready(), self.logs())
        self.assertEqual(docker("exec", self.name, "cat", "/home/step/certs/root_ca.crt").stdout, root)   # the same CA
        self.assertEqual(docker("exec", self.name, "/kiz/token.sh", "app01", check=False).returncode, 0)
        self.assertNotIn(".setup", docker("exec", self.name, "ls", "-A", "/home/step").stdout.split())

    def test_a_ca_that_lost_its_settings_file_is_not_set_up_again(self):
        """Its keys are there, its ca.json is not (a restore that missed it): setting up again would put a new root
        in place of the one every target trusts."""
        self.start()
        self.assertTrue(self.ready(), self.logs())
        root = self.in_volume("cat /home/step/certs/root_ca.crt").stdout
        docker("rm", "-f", self.name)
        self.in_volume("rm /home/step/config/ca.json")
        self.start()
        self.assertFalse(self.ready(seconds=20))
        self.assertIn("config/ca.json", self.logs())
        self.assertIn("backup", self.logs())
        self.assertEqual(self.in_volume("cat /home/step/certs/root_ca.crt").stdout, root)


    def test_keys_or_certificates_without_their_settings_file_are_not_set_up_again(self):
        for left in ("secrets", "certs"):
            with self.subTest(left=left):
                self.in_volume(f"rm -rf /home/step/* /home/step/.setup; mkdir -p /home/step/{left} && echo kept > "
                               f"/home/step/{left}/kept && chown -R 1000:1000 /home/step")
                self.start()
                self.assertFalse(self.ready(seconds=15))
                self.assertIn("backup", self.logs())
                # no target trusts a CA that never finished: the commands that start it anew
                self.assertIn("docker volume rm kiz_kiz-ca", self.logs())
                self.assertIn("./kiz update", self.logs())
                self.assertEqual(self.in_volume(f"cat /home/step/{left}/kept").stdout, "kept\n")
                docker("rm", "-f", self.name, check=False)

    def test_a_ca_set_up_by_kiz_s_first_ca_is_kept_and_made_safe(self):
        """The CA as the first version of start.sh (FIRST_CA) set it up: the same root, and at the next start
        the root's key goes and the CA refuses kiz's own names."""
        old = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, old, True)
        old.chmod(0o755)   # the CA's user (1000) is not always the one who runs the tests
        shutil.copy(FIRST_CA / "start.sh", old / "start.sh")
        (old / "token.sh").write_text((CA_DIR / "token.sh").read_text())
        docker("run", "-d", "--name", self.name, "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--cap-add",
               "NET_BIND_SERVICE", "-e", f"KIZ_CA_PASSWORD={PASSWORD}", "-v", f"{self.vol}:/home/step",
               "-v", f"{old}:/kiz:ro", "--entrypoint", "/bin/bash", pinned("STEP_CA_IMAGE"), "/kiz/start.sh")
        self.assertTrue(self.ready(), self.logs())
        root = self.in_volume("cat /home/step/certs/root_ca.crt").stdout
        self.assertIn("root_ca_key", self.in_volume("ls /home/step/secrets").stdout)   # the first version kept it
        self.start()
        self.assertTrue(self.ready(), self.logs())
        self.assertEqual(self.in_volume("cat /home/step/certs/root_ca.crt").stdout, root)
        self.assertEqual(self.in_volume("ls -A /home/step/secrets").stdout.split(), ["intermediate_ca_key"])
        # the running CA refuses kiz's own names now (asked on its own network, as a target would)
        tok = docker("exec", self.name, "step", "ca", "token", "kiz-otlp", "--provisioner", "kiz", "--password-file",
                     "/tmp/kiz-ca-password", "--ca-url", "https://localhost:9000", "--root",
                     "/home/step/certs/root_ca.crt").stdout.strip()
        r = docker("run", "--rm", "-i", "--network", f"container:{self.name}", "--entrypoint", "/bin/sh",
                   pinned("STEP_CLI_IMAGE"), "-c", 'cat > /tmp/root.crt; cd /tmp; step certificate create kiz-otlp '
                   'r.csr r.key --csr --no-password --insecure >/dev/null 2>&1; jq -n --rawfile csr r.csr --arg ott '
                   '"$1" \'{csr: $csr, ott: $ott}\' > q.json; curl -s --cacert root.crt -H "Content-Type: '
                   'application/json" --data @q.json https://localhost:9000/1.0/sign', "sh", tok, input=root)
        self.assertIn("not allowed", r.stdout)
        self.assertEqual(docker("exec", self.name, "/kiz/token.sh", "app01", check=False).returncode, 0)


class StepCaThroughComposeTest(unittest.TestCase):
    """The CA as ./kiz install and ./kiz update start it: compose.yaml's step-ca service, by docker compose itself
    (a hand-made docker run missed that compose refuses some settings together, 2026-12-13). Only step-ca is
    started (--no-deps); the rest of compose.yaml is read as ./kiz reads it."""

    def test_compose_starts_the_ca_and_it_gives_a_token_and_hides_it_in_its_log(self):
        import re
        if not shutil.which("docker"):
            self.fail("docker is not installed: this test checked nothing")
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        text = (REPO / "compose.yaml").read_text()
        text = re.sub(r"^include:\n(?:[ #].*\n|\n)*?(?=^services:)", "", text, flags=re.M)
        (tmp / "compose.yaml").write_text(text)
        write_stand_ins(tmp)
        shutil.copytree(REPO / "compose" / "step-ca", tmp / "compose" / "step-ca")
        shutil.copy(REPO / "versions.env", tmp / "versions.env")
        (tmp / ".env").write_text("ZBX_DB_PASSWORD=x\nKIZ_ZABBIX_ADMIN_PASSWORD=x\nKIZ_ZABBIX_AGENT_PSK=" + "b" * 64 +
                                  "\nKIZ_ZABBIX_SELF_PSK=" + "a" * 64 + "\nPYTHON_IMAGE=x\nDISTROLESS_IMAGE=x\n"
                                  f"KIZ_CA_PASSWORD={PASSWORD}\nKIZ_CA_PORT={(port := free_port())}\n")
        project = f"kiz-ca-compose-{uuid.uuid4().hex[:8]}"
        compose = ["compose", "-p", project, "-f", "compose.yaml", "-f", "wazuh.yml", "--env-file", "versions.env",
                   "--env-file", ".env"]

        def run(*args, check=True, timeout=300):
            r = subprocess.run(["docker", *compose, *args], cwd=tmp, capture_output=True, text=True, timeout=timeout)
            if check and r.returncode != 0:
                raise AssertionError(f"docker compose {' '.join(args)}: {r.stdout[-2000:]} {r.stderr[-2000:]}")
            return r

        self.addCleanup(run, "down", "-v", check=False)
        run("up", "-d", "--no-deps", "step-ca")
        for _ in range(60):
            h = run("exec", "-T", "step-ca", "step", "ca", "health", "--ca-url", "https://localhost:9000",
                    "--root", "/home/step/certs/root_ca.crt", check=False, timeout=30)
            if h.returncode == 0:
                break
            time.sleep(1)
        self.assertEqual(h.returncode, 0, run("logs", "step-ca", check=False).stdout[-2000:])
        tok = run("exec", "-T", "step-ca", "/kiz/token.sh", "app01").stdout.strip()
        self.assertRegex(tok, r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
        # the line on a target goes on by itself once the pasted key is whole
        whole = ["bash", "-c", 'source "$1"; kiz_otel_key_whole "$2"', "-", str(REPO / "scripts" / "otel-agent-setup.sh")]
        self.assertEqual(subprocess.run([*whole, tok]).returncode, 0)
        self.assertNotEqual(subprocess.run([*whole, tok[:-1]]).returncode, 0)
        # step-ca 0.30.2 logs the token of some refused requests (here: a certificate longer than 7 days). Tried
        # 2026-12-13: that token could not be used again; it is hidden anyway, in case another version differs
        root = run("exec", "-T", "step-ca", "cat", "/home/step/certs/root_ca.crt").stdout
        # a target reaches the published port by the name kiz-ca, as the line on a target maps it
        r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "host", "--add-host", "kiz-ca:127.0.0.1",
                            "--entrypoint", "/bin/sh",
                            pinned("STEP_CLI_IMAGE"), "-c", 'cat > /tmp/r.crt; cd /tmp; step ca certificate app01 c k '
                            f'--token "$1" --ca-url https://kiz-ca:{port} --root r.crt --not-after 720h', "sh", tok],
                           input=root, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("more than the authorized maximum", r.stdout + r.stderr)   # refused by the CA, not unreached
        logs = run("logs", "step-ca", check=False)
        self.assertNotIn(tok.split(".")[2], logs.stdout + logs.stderr)   # its signature: the part that makes it usable
        self.assertNotIn(PASSWORD, logs.stdout + logs.stderr)
        inspect = subprocess.run(["docker", "inspect", f"{project}-step-ca-1"], capture_output=True, text=True,
                                 timeout=60).stdout
        self.assertIn('"ReadonlyRootfs": true', inspect)
        # the image's own health check (step ca health, by the name kiz-ca): ./kiz status shows it healthy
        for _ in range(120):
            health = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", f"{project}-step-ca-1"],
                                    capture_output=True, text=True, timeout=60).stdout.strip()
            if health != "starting":
                break
            time.sleep(1)
        self.assertEqual(health, "healthy")


class StepCaUpgradeThroughComposeTest(unittest.TestCase):
    """A kiz server updated from kiz's first CA (FIRST_CA): its compose.yaml and start.sh as they were, then this
    version's, on the same volume, as ./kiz update recreates the service. A target enrolled before renews after."""

    def files(self, tmp: Path, compose_yaml: Path, ca: Path):
        import re
        compose = re.sub(r"^include:\n(?:[ #].*\n|\n)*?(?=^services:)", "", compose_yaml.read_text(), flags=re.M)
        # the first version publishes 9000 fixed: another port here only, as tests run at once
        compose = compose.replace(":9000:9000", f":{self.port}:9000").replace(":4318:4318", f":{free_port()}:4318")
        (tmp / "compose.yaml").write_text(compose)
        (tmp / "compose" / "step-ca").mkdir(parents=True, exist_ok=True)
        for f in ("start.sh", "token.sh"):
            (tmp / "compose" / "step-ca" / f).write_text((ca / f).read_text())
            (tmp / "compose" / "step-ca" / f).chmod(0o755)   # as git checks them out

    def test_an_update_keeps_the_ca_its_targets_renew_and_its_ports_go_back_to_127_0_0_1(self):
        if not shutil.which("docker"):
            self.fail("docker is not installed: this test checked nothing")
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        self.port = free_port()
        write_stand_ins(tmp)
        shutil.copy(REPO / "versions.env", tmp / "versions.env")
        # a Linux kiz server: the agents' ports on all addresses (./kiz install)
        (tmp / ".env").write_text("ZBX_DB_PASSWORD=x\nKIZ_ZABBIX_ADMIN_PASSWORD=x\nKIZ_ZABBIX_AGENT_PSK=" + "b" * 64 +
                                  "\nKIZ_ZABBIX_SELF_PSK=" + "a" * 64 + "\nPYTHON_IMAGE=x\nDISTROLESS_IMAGE=x\n"
                                  f"KIZ_CA_PASSWORD={PASSWORD}\nKIZ_AGENT_LISTEN=0.0.0.0\nKIZ_CA_PORT={self.port}\n")
        project = f"kiz-ca-up-{uuid.uuid4().hex[:8]}"
        target_vol = f"{project}-target"
        compose = ["compose", "-p", project, "-f", "compose.yaml", "-f", "wazuh.yml", "--env-file", "versions.env",
                   "--env-file", ".env"]

        def run(*args, check=True):
            r = subprocess.run(["docker", *compose, *args], cwd=tmp, capture_output=True, text=True, timeout=300)
            if check and r.returncode != 0:
                raise AssertionError(f"docker compose {' '.join(args)}: {r.stdout[-2000:]} {r.stderr[-2000:]}")
            return r

        def healthy():
            for _ in range(60):
                if run("exec", "-T", "step-ca", "step", "ca", "health", "--ca-url", "https://localhost:9000",
                       "--root", "/home/step/certs/root_ca.crt", check=False).returncode == 0:
                    return True
                time.sleep(1)
            return False

        def target(script, *args, root=""):
            # as root: the target's files stay on a volume of their own between the two versions
            return subprocess.run(["docker", "run", "--rm", "-i", "-u", "0", "--network", "host", "--add-host",
                                   "kiz-ca:127.0.0.1", "-v", f"{target_vol}:/t", "--entrypoint", "/bin/sh",
                                   pinned("STEP_CLI_IMAGE"), "-c", "cd /t; " + script, "sh", *args],
                                  input=root, capture_output=True, text=True, timeout=120)

        self.addCleanup(subprocess.run, ["docker", "volume", "rm", "-f", target_vol], capture_output=True)
        self.addCleanup(run, "down", "-v", check=False)
        self.files(tmp, FIRST_CA / "compose.yaml", FIRST_CA)
        run("up", "-d", "--no-deps", "step-ca")
        self.assertTrue(healthy(), run("logs", "step-ca", check=False).stdout[-2000:])
        published = subprocess.run(["docker", "port", f"{project}-step-ca-1", "9000/tcp"], capture_output=True,
                                   text=True).stdout
        self.assertIn(f"0.0.0.0:{self.port}", published)   # the first version: on the agents' address
        root = run("exec", "-T", "step-ca", "cat", "/home/step/certs/root_ca.crt").stdout
        tok = run("exec", "-T", "step-ca", "/kiz/token.sh", "app01").stdout.strip()
        r = target(f'cat > root.crt; step ca certificate app01 c.crt c.key --token "$1" --ca-url https://kiz-ca:{self.port} '
                   '--root root.crt', tok, root=root)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        before = target("step certificate inspect c.crt --format json").stdout

        self.files(tmp, REPO / "compose.yaml", CA_DIR)   # this version, as ./kiz update puts it in place
        run("up", "-d", "--no-deps", "step-ca")
        self.assertTrue(healthy(), run("logs", "step-ca", check=False).stdout[-2000:])
        self.assertEqual(run("exec", "-T", "step-ca", "cat", "/home/step/certs/root_ca.crt").stdout, root)
        published = subprocess.run(["docker", "port", f"{project}-step-ca-1", "9000/tcp"], capture_output=True,
                                   text=True).stdout
        self.assertEqual(published.split(), [f"127.0.0.1:{self.port}"])   # not opened until KIZ_OTLP_LISTEN says so
        self.assertEqual(run("exec", "-T", "step-ca", "ls", "-A", "/home/step/secrets").stdout.split(),
                         ["intermediate_ca_key"])
        r = target(f"step ca renew c.crt c.key --force --ca-url https://kiz-ca:{self.port} --root root.crt")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        after = target("step certificate inspect c.crt --format json").stdout
        self.assertNotEqual(json.loads(after)["serial_number"], json.loads(before)["serial_number"])


if __name__ == "__main__":
    unittest.main()

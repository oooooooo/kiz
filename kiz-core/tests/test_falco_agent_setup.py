"""The line ./kiz scan <target> prints for Falco (scripts/falco-agent-setup.sh), run for real: on a target server stood
in for by an Ubuntu container with systemd as its first process (the Collector's test target), privileged, so that the
real Falco from download.falco.org runs its modern eBPF driver on this machine's kernel. The target's Wazuh agent is
stood in for by its settings file and a unit of the same name (the real agent's reading of the file is checked on a
real target: docs/decision-reasons.md 83.). Falco sees the whole kernel, every container of this machine too: each test
looks only for what its own uniquely named program did. Needs Docker, download.falco.org and a kernel with BTF:
without them the test fails, never skips."""

import json
import shutil
import time
import unittest
import uuid
from pathlib import Path

from tests.test_otel_agent_setup import target_image, versions
from tests.test_step_ca import docker

REPO = Path(__file__).resolve().parents[2]
SETUP = REPO / "scripts" / "falco-agent-setup.sh"
NAME = "app01"
EVENTS = "/var/lib/kiz-falco/events.json"
OLD_SETUP = REPO / "kiz-core/tests/fixtures/falco-in-var-log/falco-agent-setup.sh"   # the line as published first
# the Wazuh agent as the line sees one: its settings file and a running unit of its name
FAKE_WAZUH = r"""
set -e
mkdir -p /var/ossec/etc /var/ossec/bin
printf '<ossec_config>\n  <client>\n    <server><address>kizsrv</address></server>\n  </client>\n</ossec_config>\n' > /var/ossec/etc/ossec.conf
chmod 640 /var/ossec/etc/ossec.conf
cat > /etc/systemd/system/wazuh-agent.service <<'U'
[Service]
ExecStart=/bin/sleep infinity
U
systemctl daemon-reload
systemctl start wazuh-agent.service
"""


class Target:
    def __init__(self, image: str, hostname=NAME):
        if not shutil.which("docker"):
            raise AssertionError("docker is not installed: this test checked nothing")
        self.name = f"kiz-falco-test-target-{uuid.uuid4().hex[:8]}"
        docker("run", "-d", "--name", self.name, "--hostname", hostname, "--privileged", "--cgroupns=host",
               "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "-v", "/sys/kernel/btf:/sys/kernel/btf:ro",
               "--tmpfs", "/run", "--tmpfs", "/run/lock", image)
        for _ in range(60):
            state = self.sh("systemctl is-system-running", check=False).stdout.strip()
            if state in ("running", "degraded"):
                return
            time.sleep(1)
        raise AssertionError(f"systemd did not start in the target: {state}")

    def sh(self, cmd, check=True, input=None, timeout=300):
        return docker("exec", "-i", self.name, "bash", "-c", cmd, check=check, input=input, timeout=timeout)

    def line(self, check=True, setup=SETUP, **extra):
        """The line as ./kiz scan prints it (sudo env VAR=... bash -c "$(...)"), run as root here."""
        v = versions()
        env = {"FALCO_AGENT_NAME": NAME, "KIZ_TARGET_HOSTNAME": NAME,
               **{k: v[k] for k in ("FALCO_VERSION", "FALCO_SHA256_LINUX_X64", "FALCO_SHA256_LINUX_ARM64",
                                    "FALCO_INCUBATING_RULES_VERSION", "FALCO_INCUBATING_RULES_SHA256",
                                    "FALCO_SANDBOX_RULES_VERSION", "FALCO_SANDBOX_RULES_SHA256")}, **extra}
        args = ["exec", "-i"] + [x for k, val in env.items() for x in ("-e", f"{k}={val}")]
        return docker(*args, self.name, "bash", "-c", setup.read_text(), check=check, timeout=900)

    def events(self, program: str, wait=20) -> list[dict]:
        """Falco's events of one program (by its name), waiting for them up to <wait> seconds."""
        found = []
        for _ in range(wait):
            out = self.sh(f"cat {EVENTS}", check=False).stdout
            found = [e for e in (json.loads(x) for x in out.splitlines() if x.strip())
                     if e.get("output_fields", {}).get("proc.name") == program]
            if found:
                return found
            time.sleep(1)
        return found

    def close(self):
        docker("rm", "-f", self.name, check=False)


class FalcoLineTest(unittest.TestCase):
    PARALLEL_EACH_TEST = True   # each test starts its own container: tests.parallel runs them at once
    @classmethod
    def setUpClass(cls):
        cls.image = target_image()

    def setUp(self):
        self.target = Target(self.image)
        self.addCleanup(self.target.close)
        self.target.sh(FAKE_WAZUH)

    def test_the_line_runs_falco_and_a_read_of_etc_shadow_becomes_a_json_line_the_wazuh_agent_reads(self):
        r = self.target.line()
        self.assertIn("Falco runs on app01", r.stdout)
        self.assertEqual(self.target.sh("systemctl is-active kiz-falco.service", check=False).stdout.strip(), "active")
        self.assertEqual(self.target.sh("systemctl is-enabled kiz-falco.service", check=False).stdout.strip(), "enabled")
        # a person's program reads /etc/shadow: one JSON line, with the rule and the command
        prog = f"kizcat{uuid.uuid4().hex[:6]}"
        self.target.sh(f"cp /bin/cat /usr/local/bin/{prog} && {prog} /etc/shadow >/dev/null")
        found = self.target.events(prog)
        self.assertTrue(found, "no event of the read of /etc/shadow")
        self.assertEqual(found[0]["rule"], "Read sensitive file untrusted")
        self.assertEqual(found[0]["source"], "syscall")
        self.assertIn("/etc/shadow", found[0]["output"])
        # only root reads the events: they hold the commands people ran
        self.assertEqual(self.target.sh(f"stat -c '%U %a' {EVENTS} /var/lib/kiz-falco").stdout.split("\n")[:2],
                         ["root 600", "root 700"])
        # the Wazuh agent reads the file, as JSON, in a block of kiz's own
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        self.assertIn("<location>/var/lib/kiz-falco/events.json</location>", conf)
        self.assertIn("<log_format>json</log_format>", conf)
        self.assertIn("<server><address>kizsrv</address></server>", conf)   # the agent's own settings stay

    def test_a_containers_program_in_the_wazuh_agents_folder_is_still_told(self):
        # the exception is for the Wazuh agent's own programs on the host (container.id = host; on a real target the
        # agent's restart made no event, checked on EC2 2026-12-16 and with each final check). Here the target is
        # itself a container, so its programs are a container's: one at the Wazuh agent's path is still an event
        self.target.line()
        prog = f"wazuh-try{uuid.uuid4().hex[:6]}"
        self.target.sh(f"cp /bin/cat /var/ossec/bin/{prog} && /var/ossec/bin/{prog} /etc/shadow >/dev/null")
        self.assertTrue(self.target.events(prog), "a container's program at /var/ossec/bin/ was taken for the Wazuh agent")
        rules = self.target.sh("cat /opt/kiz-falco/rules.d/90-kiz_exceptions.yaml").stdout
        self.assertEqual(rules.count("(proc.exepath startswith /var/ossec/bin/ and container.id = host)"), 2)

    def test_a_write_by_a_packages_install_says_dpkg_by_its_path_and_a_persons_does_not(self):
        # kiz server's rules 100511-100517 keep a package's event without telling it, by the ancestors' real paths:
        # here the program that writes is two levels under dpkg, as the packages' scripts run them
        self.target.line()
        package, person = (f"kizcp{uuid.uuid4().hex[:6]}" for _ in range(2))
        self.target.sh(f"""set -e; cp /bin/cp /usr/local/bin/{package}; cp /bin/cp /usr/local/bin/{person}
            mkdir -p /tmp/p/DEBIAN; printf 'Package: kizp\\nVersion: 1\\nArchitecture: all\\nMaintainer: x\\nDescription: x\\n' > /tmp/p/DEBIAN/control
            printf '#!/bin/sh\\nsh -c "{package} /etc/hostname /etc/kiz-pkg; true"\\n' > /tmp/p/DEBIAN/postinst; chmod 755 /tmp/p/DEBIAN/postinst
            dpkg-deb -b /tmp/p /tmp/p.deb; dpkg -i /tmp/p.deb
            sh -c '{person} /etc/hostname /etc/kiz-person; true'""")
        def ancestors(program):
            [e, *_] = self.target.events(program) or [None]
            self.assertIsNotNone(e, f"no event of {program}")
            self.assertEqual(e["rule"], "Write below etc")
            return [e["output_fields"].get(f"proc.aexepath[{n}]") for n in range(1, 8)]
        self.assertIn("/usr/bin/dpkg", ancestors(package))
        self.assertNotIn("/usr/bin/dpkg", ancestors(person))

    def test_only_the_rules_kiz_chose_are_on(self):
        self.target.line()
        # "Read sensitive file trusted after startup" is in the stable rules and off in kiz's choice
        log = self.target.sh("journalctl -u kiz-falco.service --no-pager").stdout
        self.assertIn("Disabling rules with name: *", log)
        for rule in ("User mgmt binaries", "Write below etc", "Adding ssh keys to authorized_keys",
                     "Terminal shell in container", "Read sensitive file untrusted",
                     "Launch Ingress Remote File Copy Tools in Container"):
            self.assertIn(f"Enabling rules with name: {rule}", log)

    def test_a_second_run_keeps_one_block_in_the_wazuh_agents_settings_and_falco_running(self):
        self.target.line()
        self.target.line()
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        self.assertEqual(conf.count("kiz-falco: begin"), 1)
        self.assertEqual(conf.count("<location>/var/lib/kiz-falco/events.json</location>"), 1)
        self.assertEqual(self.target.sh("systemctl is-active kiz-falco.service", check=False).stdout.strip(), "active")
        self.assertEqual(self.target.sh("ls -d /opt/kiz-falco* | sort").stdout.split(), ["/opt/kiz-falco"])

    def test_the_events_file_is_rotated_and_falco_writes_on_into_a_new_file_only_root_reads(self):
        self.target.line()
        self.target.sh(f"cp /bin/cat /usr/local/bin/kizrot1 && kizrot1 /etc/shadow >/dev/null")
        self.assertTrue(self.target.events("kizrot1"))
        self.target.sh("logrotate -f /etc/logrotate.d/kiz-falco")
        # the rotated file keeps the old events; the new file gets the next one, and only root reads either
        self.assertIn("kizrot1", self.target.sh(f"cat {EVENTS}.1").stdout)
        self.target.sh(f"cp /bin/cat /usr/local/bin/kizrot2 && kizrot2 /etc/shadow >/dev/null")
        self.assertTrue(self.target.events("kizrot2"), "Falco wrote no event into the new file after the rotation")
        self.assertEqual(self.target.sh(f"stat -c '%U %a' {EVENTS} {EVENTS}.1").stdout.split("\n")[:2],
                         ["root 600", "root 600"])
        # and the settings keep a week, a file of at most 100 MB a day
        conf = self.target.sh("cat /etc/logrotate.d/kiz-falco").stdout
        for want in ("rotate 7", "maxsize 100M", "create 0600 root root"):
            self.assertIn(want, conf)

    def test_without_logrotate_the_line_still_runs_falco_and_says_the_file_is_not_rotated(self):
        self.target.sh("mv /usr/sbin/logrotate /usr/sbin/logrotate.off")
        r = self.target.line()
        self.assertIn("no logrotate", r.stderr)
        self.assertEqual(self.target.sh("systemctl is-active kiz-falco.service", check=False).stdout.strip(), "active")

    def test_an_events_arguments_are_not_sent_only_the_program_and_the_file(self):
        # a command's arguments can hold a secret (curl -H 'Authorization: Bearer ...'); kiz server keeps the
        # alerts for a year, so the events carry the program, its parent, the user and the file, not the command line
        self.target.line()
        prog = f"kizcat{uuid.uuid4().hex[:6]}"
        self.target.sh(f"cp /bin/cat /usr/local/bin/{prog} && {prog} /etc/shadow /dev/null KIZSECRET123 >/dev/null 2>&1; true")
        found = self.target.events(prog)
        self.assertTrue(found)
        self.assertNotIn("KIZSECRET123", self.target.sh(f"cat {EVENTS}").stdout)
        fields = found[0]["output_fields"]
        self.assertEqual(fields["fd.name"], "/etc/shadow")
        self.assertEqual(fields["proc.exepath"], f"/usr/local/bin/{prog}")
        for gone in ("proc.cmdline", "proc.pcmdline", "proc.env"):
            self.assertNotIn(gone, fields)

    def test_falco_starts_after_the_wazuh_agent_reads_its_file_and_restarts_whenever_it_stops(self):
        self.target.line()
        ts = {u: int(self.target.sh(f"systemctl show -p ActiveEnterTimestampMonotonic --value {u}").stdout)
              for u in ("wazuh-agent.service", "kiz-falco.service")}
        # the Wazuh agent reads a file it newly finds from its end: started first, it misses none of Falco's events
        self.assertLess(ts["wazuh-agent.service"], ts["kiz-falco.service"])
        self.assertIn("Restart=always", self.target.sh("cat /etc/systemd/system/kiz-falco.service").stdout)
        # someone stops it by its process: systemd starts it again
        self.target.sh("systemctl kill -s TERM kiz-falco.service")
        for _ in range(30):
            if self.target.sh("systemctl is-active kiz-falco.service", check=False).stdout.strip() == "active" and \
               int(self.target.sh("systemctl show -p NRestarts --value kiz-falco.service").stdout) >= 1:
                break
            time.sleep(1)
        self.assertGreaterEqual(int(self.target.sh("systemctl show -p NRestarts --value kiz-falco.service").stdout), 1)

    def test_a_log_folder_or_events_file_someone_else_made_is_refused_before_anything_changes(self):
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        for setup in ("mkdir -p /var/lib/kiz-falco && chown nobody /var/lib/kiz-falco",
                      "mkdir -p /tmp/elsewhere && ln -s /tmp/elsewhere /var/lib/kiz-falco",
                      "install -d -m 700 /var/lib/kiz-falco && ln -s /etc/passwd /var/lib/kiz-falco/events.json"):
            with self.subTest(setup=setup):
                self.target.sh(f"rm -rf /var/lib/kiz-falco; {setup}")
                r = self.target.line(check=False)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("nothing was changed here", r.stderr)
                self.assertEqual(self.target.sh("ls -d /opt/kiz-falco* 2>/dev/null; true").stdout, "")
                self.assertEqual(self.target.sh("cat /var/ossec/etc/ossec.conf").stdout, conf)
        self.target.sh("rm -rf /var/lib/kiz-falco /tmp/elsewhere")

    def test_a_falco_that_writes_in_var_log_moves_to_var_lib_and_its_old_events_stay(self):
        self.target.line(setup=OLD_SETUP)
        self.assertIn("/var/log/kiz-falco/events.json", self.target.sh("cat /var/ossec/etc/ossec.conf").stdout)
        self.target.sh("echo '{\"kiz\":\"before\"}' >> /var/log/kiz-falco/events.json")
        r = self.target.line()
        self.assertIn("sudo rm -r /var/log/kiz-falco", r.stdout)
        prog = f"kizcat{uuid.uuid4().hex[:6]}"
        self.target.sh(f"cp /bin/cat /usr/local/bin/{prog} && {prog} /etc/shadow >/dev/null")
        self.assertTrue(self.target.events(prog), "no event in the new place")
        self.assertIn('{"kiz":"before"}', self.target.sh("cat /var/log/kiz-falco/events.json").stdout)
        self.assertNotIn(prog, self.target.sh("cat /var/log/kiz-falco/events.json").stdout)
        self.assertNotIn("/var/log/kiz-falco", self.target.sh("cat /var/ossec/etc/ossec.conf /etc/logrotate.d/kiz-falco "
                         "/etc/systemd/system/kiz-falco* /opt/kiz-falco/falco.yaml").stdout)

    def test_a_move_that_stops_leaves_the_old_falco_and_its_events_in_var_log(self):
        self.target.line(setup=OLD_SETUP)
        self.target.sh("touch /opt/kiz-falco/kiz-test-marker; mkdir -p /etc/systemd/system/kiz-falco.service.d && printf "
                       "'[Service]\\nExecStartPre=/usr/bin/test -e /opt/kiz-falco/kiz-test-marker\\n' > "
                       "/etc/systemd/system/kiz-falco.service.d/test.conf")
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Falco did not start", r.stderr)
        self.assertIn("where kiz server no longer takes them from", r.stderr)
        self.assertEqual(self.target.sh("systemctl is-active kiz-falco.service", check=False).stdout.strip(), "active")
        self.assertIn("<location>/var/log/kiz-falco/events.json</location>", self.target.sh("cat /var/ossec/etc/ossec.conf").stdout)
        prog = f"kizcat{uuid.uuid4().hex[:6]}"
        self.target.sh(f"cp /bin/cat /usr/local/bin/{prog} && {prog} /etc/shadow >/dev/null; sleep 5")
        self.assertIn(prog, self.target.sh("cat /var/log/kiz-falco/events.json").stdout)

    def test_a_crash_after_the_first_seconds_is_seen_too(self):
        # Falco that starts, then stops again within the check: the line does not say it runs
        self.target.line()
        self.target.sh("touch /opt/kiz-falco/kiz-test-marker; mkdir -p /etc/systemd/system/kiz-falco.service.d && "
                       "printf '[Service]\\nRuntimeMaxSec=4\\nRestartSec=1\\n' > /etc/systemd/system/kiz-falco.service.d/test.conf")
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Falco runs on", r.stdout)
        # started again by systemd within the 15 seconds, or between two starts at the check
        self.assertTrue("Falco did not stay running" in r.stderr or "Falco did not start" in r.stderr, r.stderr[-500:])

    def test_two_lines_at_once_do_not_run_together(self):
        self.target.sh("nohup flock /run/kiz-falco.lock sleep 600 >/dev/null 2>&1 & sleep 1")
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("another run of this line", r.stderr)
        self.assertEqual(self.target.sh("ls -d /opt/kiz-falco* 2>/dev/null; true").stdout, "")

    def test_the_events_file_is_rotated_every_ten_minutes_when_it_passes_100_mb(self):
        self.target.line()
        self.assertEqual(self.target.sh("systemctl is-active kiz-falco-rotate.timer", check=False).stdout.strip(), "active")
        timer = self.target.sh("cat /etc/systemd/system/kiz-falco-rotate.timer").stdout
        self.assertIn("OnUnitActiveSec=10min", timer)
        self.target.sh(f"head -c 110M /dev/zero | tr '\\0' x > {EVENTS} && systemctl start kiz-falco-rotate.service")
        self.assertLess(int(self.target.sh(f"stat -c %s {EVENTS}").stdout), 1024 * 1024)

    def fail_new_falco(self):
        """Falco's unit refuses to start unless /opt/kiz-falco holds the marker the test put in the first install:
        the next run's new Falco does not start, as a broken download or setting would make it."""
        self.target.sh("mkdir -p /etc/systemd/system/kiz-falco.service.d && printf '[Service]\\nExecStartPre=/usr/bin/test -e "
                       "/opt/kiz-falco/kiz-test-marker\\n' > /etc/systemd/system/kiz-falco.service.d/test.conf")

    def test_a_rerun_whose_new_falco_does_not_start_puts_the_running_falco_and_its_settings_back(self):
        self.target.line()
        self.target.sh("touch /opt/kiz-falco/kiz-test-marker")
        conf_before = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        unit_before = self.target.sh("cat /etc/systemd/system/kiz-falco.service").stdout
        self.fail_new_falco()
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Falco did not start", r.stderr)
        self.assertIn("put back", r.stderr)
        # the Falco that ran before runs again, from its own folder, with its settings; nothing half-made is left
        self.assertEqual(self.target.sh("systemctl is-active kiz-falco.service", check=False).stdout.strip(), "active")
        self.assertEqual(self.target.sh("ls /opt/kiz-falco/kiz-test-marker", check=False).returncode, 0)
        self.assertEqual(self.target.sh("ls -d /opt/kiz-falco* | sort").stdout.split(), ["/opt/kiz-falco"])
        self.assertEqual(self.target.sh("cat /var/ossec/etc/ossec.conf").stdout, conf_before)
        self.assertEqual(self.target.sh("cat /etc/systemd/system/kiz-falco.service").stdout, unit_before)
        # and it still sees what people do
        prog = f"kizcat{uuid.uuid4().hex[:6]}"
        self.target.sh(f"cp /bin/cat /usr/local/bin/{prog} && {prog} /etc/shadow >/dev/null")
        self.assertTrue(self.target.events(prog), "the Falco put back sees nothing")

    def test_a_first_run_whose_falco_does_not_start_leaves_the_server_as_it_was(self):
        conf_before = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        self.fail_new_falco()
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Falco did not start", r.stderr)
        self.assertEqual(self.target.sh("ls -d /opt/kiz-falco* 2>/dev/null; true").stdout, "")
        self.assertEqual(self.target.sh("ls /etc/systemd/system/kiz-falco.service 2>/dev/null; true").stdout, "")
        self.assertEqual(self.target.sh("ls /etc/logrotate.d/kiz-falco 2>/dev/null; true").stdout, "")
        self.assertEqual(self.target.sh("ls /etc/systemd/system/kiz-falco-rotate.* 2>/dev/null; true").stdout, "")
        self.assertEqual(self.target.sh("cat /var/ossec/etc/ossec.conf").stdout, conf_before)
        self.assertNotEqual(self.target.sh("systemctl is-enabled kiz-falco.service", check=False).stdout.strip(),
                            "enabled")

    def test_a_run_that_was_killed_after_moving_the_old_falco_aside_finds_it_again(self):
        self.target.line()
        self.target.sh("touch /opt/kiz-falco/kiz-test-marker && systemctl stop kiz-falco"
                       " && mv /opt/kiz-falco /opt/kiz-falco.old")
        self.fail_new_falco()
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.target.sh("systemctl is-active kiz-falco.service", check=False).stdout.strip(), "active")
        self.assertEqual(self.target.sh("ls /opt/kiz-falco/kiz-test-marker", check=False).returncode, 0)
        self.assertEqual(self.target.sh("ls -d /opt/kiz-falco* | sort").stdout.split(), ["/opt/kiz-falco"])

    def test_without_a_wazuh_agent_the_line_changes_nothing_and_says_what_to_run_first(self):
        self.target.sh("systemctl stop wazuh-agent; rm -f /etc/systemd/system/wazuh-agent.service; rm -rf /var/ossec;"
                       " systemctl daemon-reload")
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no Wazuh agent", r.stderr)
        self.assertIn("./kiz scan app01", r.stderr)
        self.assertEqual(self.target.sh("ls -d /opt/kiz-falco* /var/lib/kiz-falco 2>/dev/null; true").stdout, "")

    def test_on_another_machine_the_line_changes_nothing(self):
        r = self.target.line(check=False, KIZ_TARGET_HOSTNAME="web02")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("this machine is app01", r.stderr)
        self.assertEqual(self.target.sh("ls -d /opt/kiz-falco* 2>/dev/null; true").stdout, "")


if __name__ == "__main__":
    unittest.main()

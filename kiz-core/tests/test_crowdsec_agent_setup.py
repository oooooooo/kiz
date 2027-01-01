"""The line ./kiz scan <target> prints for CrowdSec (scripts/crowdsec-agent-setup.sh), run for real: on a target
server stood in for by an Ubuntu container with systemd as its first process (the Collector's test target), where the
real CrowdSec from its GitHub release reads the journal's SSH lines and the web servers' logs, with the rules and data
kiz pinned from the crowdsecurity/hub and sec-lists repositories. The target's Wazuh agent is stood in for by its
settings file and a unit of the same name (the real agent's reading of the file is checked on a real target). The
attacks come from documentation addresses (RFC 5737), as lines in the logs. Needs Docker and github.com: without them
the test fails, never skips."""

import base64
import gzip
import json
import shutil
import time
import unittest
import uuid
from pathlib import Path

from tests.test_falco_agent_setup import FAKE_WAZUH
from tests.test_otel_agent_setup import target_image, versions
from tests.test_step_ca import docker

REPO = Path(__file__).resolve().parents[2]
SETUP = REPO / "scripts" / "crowdsec-agent-setup.sh"
ITEMS = REPO / "scripts" / "crowdsec-items.txt"
NAME = "app01"
ALERTS = "/var/lib/kiz-crowdsec/alerts/alerts.json"
VAR = "/var/lib/kiz-crowdsec"
OPT = "/opt/kiz-crowdsec"
UNIT = "kiz-crowdsec.service"


def items_gz(text: str | None = None) -> str:
    """The list of pinned files as ./kiz scan passes it: its lines without the comments, gzip, base64."""
    if text is None:
        text = "".join(x + "\n" for x in ITEMS.read_text().splitlines() if x and not x.startswith("#"))
    return base64.b64encode(gzip.compress(text.encode(), mtime=0)).decode()


class Target:
    def __init__(self, image: str, hostname=NAME):
        if not shutil.which("docker"):
            raise AssertionError("docker is not installed: this test checked nothing")
        self.name = f"kiz-crowdsec-test-target-{uuid.uuid4().hex[:8]}"
        docker("run", "-d", "--name", self.name, "--hostname", hostname, "--privileged", "--cgroupns=host",
               "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw", "--tmpfs", "/run", "--tmpfs", "/run/lock", image)
        for _ in range(60):
            state = self.sh("systemctl is-system-running", check=False).stdout.strip()
            if state in ("running", "degraded"):
                return
            time.sleep(1)
        raise AssertionError(f"systemd did not start in the target: {state}")

    def sh(self, cmd, check=True, input=None, timeout=300):
        return docker("exec", "-i", self.name, "bash", "-c", cmd, check=check, input=input, timeout=timeout)

    def line(self, check=True, **extra):
        """The line as ./kiz scan prints it (sudo env VAR=... bash -c "$(...)"), run as root here."""
        v = versions()
        env = {"CROWDSEC_AGENT_NAME": NAME, "KIZ_TARGET_HOSTNAME": NAME,
               **{k: v[k] for k in ("CROWDSEC_VERSION", "CROWDSEC_SHA256_LINUX_X64", "CROWDSEC_HUB_COMMIT",
                                    "CROWDSEC_SECLISTS_COMMIT")},
               "KIZ_CROWDSEC_ITEMS_GZ": items_gz(), **extra}
        args = ["exec", "-i"] + [x for k, val in env.items() for x in ("-e", f"{k}={val}")]
        return docker(*args, self.name, "bash", "-c", SETUP.read_text(), check=check, timeout=900)

    def active(self, unit=UNIT) -> str:
        return self.sh(f"systemctl is-active {unit}", check=False).stdout.strip()

    def ssh_guesses(self, ip: str, n=12, user="test"):
        """Failed SSH logins from <ip>, as sshd-session writes them to the journal: one entry each (journalctl
        --follow, which CrowdSec reads, gave only 1 of 12 lines that one logger wrote from its input at once)."""
        self.sh(f'for i in $(seq 1 {n}); do logger -t sshd-session "Invalid user {user}$i from {ip} port 4000$i";'
                f' logger -t sshd-session "Failed password for invalid user {user}$i from {ip} port 4000$i ssh2"; done')

    def web_probes(self, ip: str, path="/var/log/nginx/access.log", extra=""):
        """Requests for files a web server does not have (.env, .php), from <ip>, in a combined log."""
        now = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())
        lines = "".join(f'{ip} - - [{now}] "GET /kiz{i}{extra}.env HTTP/1.1" 404 10 "-" "curl/8"\n'
                        f'{ip} - - [{now}] "GET /nope{i}{extra}.php HTTP/1.1" 404 10 "-" "curl/8"\n'
                        for i in range(15))
        self.sh(f"cat >> {path}", input=lines)

    def alerts(self, ip: str, wait=40) -> list[dict]:
        """The alert lines about <ip>, waiting for them up to <wait> seconds."""
        found = []
        for _ in range(wait):
            out = self.sh(f"cat {ALERTS} 2>/dev/null", check=False).stdout
            found = [a for a in (json.loads(x) for x in out.splitlines() if x.strip()) if a.get("srcip") == ip]
            if found:
                return found
            time.sleep(1)
        return found

    def close(self):
        docker("rm", "-f", self.name, check=False)


class CrowdSecLineTest(unittest.TestCase):
    PARALLEL_EACH_TEST = True   # each test starts its own container: tests.parallel runs them at once
    @classmethod
    def setUpClass(cls):
        cls.image = target_image()

    def setUp(self):
        self.target = Target(self.image)
        self.addCleanup(self.target.close)
        self.target.sh(FAKE_WAZUH)
        # a web server's log folders, as nginx and apache make them
        self.target.sh("mkdir -p /var/log/nginx /var/log/apache2 && touch /var/log/nginx/access.log"
                       " /var/log/apache2/access.log")

    def test_ssh_password_guessing_becomes_a_json_line_the_wazuh_agent_reads(self):
        r = self.target.line()
        self.assertIn("CrowdSec runs on app01", r.stdout)
        self.assertEqual(self.target.active(), "active")
        self.assertEqual(self.target.sh(f"systemctl is-enabled {UNIT}", check=False).stdout.strip(), "enabled")
        self.target.ssh_guesses("198.51.100.7")
        found = self.target.alerts("198.51.100.7")
        self.assertTrue(found, "no alert of the SSH password guessing")
        self.assertEqual(found[0]["crowdsec"], "alert")
        self.assertRegex(found[0]["scenario"], r"^crowdsecurity/ssh-(slow-)?bf(_user-enum)?$")
        self.assertGreaterEqual(found[0]["events_count"], 1)
        # only CrowdSec's user and root read the alerts (they say who attacks this server), in a folder of root's
        # alone that no one else can rename
        self.assertEqual(self.target.sh(f"stat -c '%U %a' {ALERTS} {VAR}/alerts {VAR}/db {VAR}").stdout.splitlines(),
                         ["kiz-crowdsec 600", "kiz-crowdsec 700", "kiz-crowdsec 700", "root 755"])
        # the Wazuh agent reads the file, as JSON, in a block of kiz's own
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        self.assertIn(f"<location>{ALERTS}</location>", conf)
        self.assertIn("<log_format>json</log_format>", conf)
        self.assertIn("<server><address>kizsrv</address></server>", conf)   # the agent's own settings stay

    def test_probes_of_nginx_and_apache_become_alerts(self):
        self.target.line()
        self.target.web_probes("203.0.113.10")
        self.target.web_probes("203.0.113.11", path="/var/log/apache2/access.log")
        for ip in ("203.0.113.10", "203.0.113.11"):
            with self.subTest(ip=ip):
                scenarios = {a["scenario"] for a in self.target.alerts(ip)}
                self.assertTrue(scenarios & {"crowdsecurity/http-probing", "crowdsecurity/http-sensitive-files"},
                                scenarios)

    def test_an_alert_carries_no_user_name_or_address_tried_only_the_attacker_and_the_rule(self):
        # a user name tried can be a password typed in the wrong box, a path can hold a token: kiz server keeps the
        # alerts for a year, so an alert says who attacked with which rule, not what they sent
        self.target.line()
        self.target.ssh_guesses("198.51.100.8", user="KIZSECRET1")
        self.target.web_probes("203.0.113.12", extra="KIZSECRET2")
        self.assertTrue(self.target.alerts("198.51.100.8"))
        self.assertTrue(self.target.alerts("203.0.113.12"))
        out = self.target.sh(f"cat {ALERTS}").stdout
        self.assertNotIn("KIZSECRET", out)
        for a in (json.loads(x) for x in out.splitlines() if x.strip()):
            self.assertEqual(set(a), {"crowdsec", "scenario", "srcip", "events_count", "start_at", "stop_at"})

    def test_crowdsec_runs_as_its_own_user_with_no_network_and_only_its_folders_to_write(self):
        # it reads lines attackers write: a hole in it is not root's, cannot reach out, and changes nothing else
        self.target.line()
        pid = self.target.sh(f"systemctl show -p MainPID --value {UNIT}").stdout.strip()
        self.assertEqual(self.target.sh(f"ps -o user= -p {pid}").stdout.strip(), "kiz-crowdsec")
        entry = self.target.sh("getent passwd kiz-crowdsec").stdout.strip().split(":")
        self.assertLess(int(entry[2]), 1000)
        self.assertRegex(entry[6], r"/(nologin|false)$")
        show = self.target.sh(f"systemctl show -p NoNewPrivileges,ProtectSystem,RestrictAddressFamilies,"
                              f"CapabilityBoundingSet,IPAddressDeny,ReadWritePaths {UNIT}").stdout
        for want in ("NoNewPrivileges=yes", "ProtectSystem=strict", "RestrictAddressFamilies=AF_UNIX",
                     "CapabilityBoundingSet=cap_dac_read_search", f"ReadWritePaths={VAR}/db {VAR}/alerts"):
            self.assertIn(want, show)
        self.assertRegex(show, r"IPAddressDeny=\S")
        # its plugin is its own (CrowdSec runs no other), nothing else in /opt/kiz-crowdsec is
        self.assertEqual(self.target.sh(f"find {OPT} ! -user root").stdout.split(), [f"{OPT}/plugins/notification-file"])

    def test_a_false_sshd_line_from_another_user_is_no_alert(self):
        # journald sets who wrote a line (_UID): an account on this server cannot make CrowdSec tell kiz server that
        # some address guesses passwords
        self.target.line()
        self.target.sh('for i in $(seq 1 12); do setpriv --reuid=65534 --regid=65534 --clear-groups logger -t sshd-session'
                       ' "Failed password for invalid user u$i from 198.51.100.21 port 4000$i ssh2"; done')
        self.target.ssh_guesses("198.51.100.22")
        self.assertTrue(self.target.alerts("198.51.100.22"))
        self.assertEqual(self.target.alerts("198.51.100.21", wait=1), [])

    def test_ssh_lines_from_before_the_line_ran_are_not_alerts(self):
        # CrowdSec reads the journal from its end: an old guessing is no new attack, nor one each restart
        self.target.ssh_guesses("198.51.100.9")
        self.target.line()
        self.target.ssh_guesses("198.51.100.10")
        self.assertTrue(self.target.alerts("198.51.100.10"))
        self.assertEqual(self.target.alerts("198.51.100.9", wait=1), [])
        self.target.sh(f"systemctl restart {UNIT}")
        time.sleep(10)
        self.assertEqual(self.target.alerts("198.51.100.9", wait=1), [])

    def listening(self) -> set[str]:
        """The TCP and UDP ports something listens on in the target (the kernel's tables: the image has no ss)."""
        out = self.target.sh("cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6").stdout
        ports = set()
        for row in out.splitlines()[1:]:
            f = row.split()
            if len(f) > 3 and ":" in f[1] and f[3] in ("0A", "07"):   # TCP LISTEN, UDP unconnected
                ports.add(f[1].rsplit(":", 1)[1])
        return ports

    def test_crowdsec_opens_no_port_and_sends_nothing_to_its_central_api(self):
        before = self.listening()
        self.target.line()
        self.assertEqual(self.listening() - before, set())
        config = self.target.sh(f"cat {OPT}/etc/config.yaml").stdout
        self.assertNotRegex(config, r"(?m)^\s*online_client\s*:")
        self.assertIn("Central API disabled", self.target.sh(f"journalctl -u {UNIT} --no-pager").stdout)

    def test_only_the_rules_kiz_pinned_are_on_and_no_hub_is_reached(self):
        self.target.line()
        listed = self.target.sh(f"{OPT}/bin/cscli -c {OPT}/etc/config.yaml scenarios list -o raw").stdout
        names = {x.split(",")[0] for x in listed.splitlines()[1:] if x}
        self.assertEqual(names, {"crowdsecurity/ssh-bf", "crowdsecurity/ssh-slow-bf", "crowdsecurity/http-probing",
                                 "crowdsecurity/http-admin-interface-probing", "crowdsecurity/http-bad-user-agent",
                                 "crowdsecurity/http-sensitive-files", "crowdsecurity/http-path-traversal-probing",
                                 "crowdsecurity/http-sqli-probbing-detection", "crowdsecurity/http-xss-probbing"})
        self.assertEqual(self.target.sh(f"cat {OPT}/etc/hub/.index.json").stdout.strip(), "{}")
        # what it put here, as ./kiz scan compares it (readable by the user who logs in)
        v = versions()
        items = "".join(x + "\n" for x in ITEMS.read_text().splitlines() if x.strip() and not x.startswith("#"))
        self.assertEqual(self.target.sh(f"cat {OPT}/kiz-stamp").stdout,
                         f"crowdsec {v['CROWDSEC_VERSION']} {v['CROWDSEC_HUB_COMMIT']} {v['CROWDSEC_SECLISTS_COMMIT']}\n" + items)
        self.assertEqual(self.target.sh(f"stat -c '%a' {OPT}/kiz-stamp").stdout.strip(), "644")
        self.assertEqual(self.target.sh("systemctl list-timers --all --no-pager | grep -c crowdsec", check=False)
                         .stdout.strip(), "0")

    def test_a_pinned_file_that_downloads_different_is_refused_before_anything_changes(self):
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        text = "".join(x + "\n" for x in ITEMS.read_text().splitlines() if x and not x.startswith("#"))
        wrong = "0" * 64 + text[64:]
        r = self.target.line(check=False, KIZ_CROWDSEC_ITEMS_GZ=items_gz(wrong))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not the one kiz pinned", r.stderr)
        self.assertIn("nothing was changed here", r.stderr)
        self.assertEqual(self.target.sh(f"ls -d {OPT}* 2>/dev/null; true").stdout, "")
        self.assertEqual(self.target.sh("cat /var/ossec/etc/ossec.conf").stdout, conf)

    def test_a_list_of_files_not_shaped_as_kiz_makes_it_is_refused(self):
        for bad in ("../../etc/passwd", "hub ../x.yaml", "sec-lists web/a.txt ../a"):
            with self.subTest(bad=bad):
                r = self.target.line(check=False, KIZ_CROWDSEC_ITEMS_GZ=items_gz("a" * 64 + " " + bad + "\n"))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("nothing was changed here", r.stderr)
                self.assertEqual(self.target.sh(f"ls -d {OPT}* 2>/dev/null; true").stdout, "")

    def test_a_second_run_keeps_one_block_and_crowdsec_still_tells(self):
        self.target.line()
        self.target.line()
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        self.assertEqual(conf.count("kiz-crowdsec: begin"), 1)
        self.assertEqual(conf.count(f"<location>{ALERTS}</location>"), 1)
        self.assertEqual(self.target.active(), "active")
        self.assertEqual(self.target.sh(f"ls -d {OPT}* | sort").stdout.split(), [OPT])
        self.target.ssh_guesses("198.51.100.11")
        self.assertTrue(self.target.alerts("198.51.100.11"), "no alert after the second run")

    def test_crowdsec_starts_after_the_wazuh_agent_and_restarts_whenever_it_stops(self):
        self.target.line()
        ts = {u: int(self.target.sh(f"systemctl show -p ActiveEnterTimestampMonotonic --value {u}").stdout)
              for u in ("wazuh-agent.service", UNIT)}
        self.assertLess(ts["wazuh-agent.service"], ts[UNIT])
        self.assertIn("Restart=always", self.target.sh(f"cat /etc/systemd/system/{UNIT}").stdout)
        self.target.sh(f"systemctl kill -s KILL {UNIT}")
        for _ in range(40):
            if self.target.active() == "active" and \
               int(self.target.sh(f"systemctl show -p NRestarts --value {UNIT}").stdout) >= 1:
                break
            time.sleep(1)
        self.assertGreaterEqual(int(self.target.sh(f"systemctl show -p NRestarts --value {UNIT}").stdout), 1)

    def test_the_alerts_file_is_kept_to_a_week_of_100_mb_files(self):
        self.target.line()
        plugin = self.target.sh(f"cat {OPT}/etc/notifications/kiz.yaml").stdout
        for want in ("enabled: true", "max_size: 100", "max_files: 7"):
            self.assertIn(want, plugin)

    def test_a_folder_someone_else_made_or_a_user_of_that_name_is_refused_before_anything_changes(self):
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        for setup in (f"mkdir -p {VAR} && chown nobody {VAR}",
                      f"mkdir -p /tmp/elsewhere && ln -s /tmp/elsewhere {VAR}",
                      f"mkdir -p {VAR}/alerts && chown nobody {VAR}/alerts",
                      f"mkdir -p {VAR}/db && chmod 777 {VAR}/db",
                      f"mkdir -p {VAR} && chmod 777 {VAR}",
                      "useradd -m -s /bin/bash -u 1500 kiz-crowdsec"):
            with self.subTest(setup=setup):
                self.target.sh(f"rm -rf {VAR}; userdel -r kiz-crowdsec 2>/dev/null; {setup}")
                r = self.target.line(check=False)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("nothing was changed here", r.stderr)
                self.assertEqual(self.target.sh(f"ls -d {OPT}* 2>/dev/null; true").stdout, "")
                self.assertEqual(self.target.sh("cat /var/ossec/etc/ossec.conf").stdout, conf)
        self.target.sh(f"rm -rf {VAR} /tmp/elsewhere; userdel -r kiz-crowdsec 2>/dev/null; true")

    def test_a_crash_after_the_first_seconds_is_seen_too(self):
        # CrowdSec that starts, then stops again within the check: the line does not say it runs
        self.target.line()
        self.target.sh(f"touch {OPT}/kiz-test-marker; mkdir -p /etc/systemd/system/{UNIT}.d && "
                       f"printf '[Service]\\nRuntimeMaxSec=4\\nRestartSec=1\\n' > /etc/systemd/system/{UNIT}.d/test.conf")
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("CrowdSec runs on", r.stdout)
        self.assertTrue("CrowdSec did not stay running" in r.stderr or "CrowdSec did not start" in r.stderr, r.stderr[-500:])

    def test_a_failed_rerun_leaves_crowdsec_and_the_wazuh_agent_stopped_and_disabled_as_they_were(self):
        self.target.line()
        self.target.sh(f"touch {OPT}/kiz-test-marker; systemctl disable --now {UNIT}; systemctl stop wazuh-agent")
        self.fail_new_crowdsec()
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.target.active(), "inactive")
        self.assertEqual(self.target.sh(f"systemctl is-enabled {UNIT}", check=False).stdout.strip(), "disabled")
        self.assertEqual(self.target.active("wazuh-agent.service"), "inactive")

    def test_a_block_mark_without_its_end_stops_the_line_before_anything_changes(self):
        self.target.sh("echo '<!-- kiz-crowdsec: begin (by hand) -->' >> /var/ossec/etc/ossec.conf")
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not one pair", r.stderr)
        self.assertIn("nothing was changed here", r.stderr)
        self.assertEqual(self.target.sh("cat /var/ossec/etc/ossec.conf").stdout, conf)
        self.assertEqual(self.target.sh(f"ls -d {OPT}* {VAR} 2>/dev/null; true").stdout, "")

    def test_a_failed_run_keeps_what_another_line_wrote_in_ossec_conf_and_takes_out_only_its_block(self):
        # the Falco line's block, written while this line ran (before CrowdSec starts, as root: "+"): the undo takes
        # out kiz-crowdsec's block only
        self.fail_new_crowdsec()
        self.target.sh(f"cat > /etc/systemd/system/{UNIT}.d/a.conf",
                       input='[Service]\nExecStartPre=+/bin/sh -c "echo \'<!-- kiz-falco: begin -->\' >> /var/ossec/etc/ossec.conf"\n')
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        conf = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        self.assertIn("<!-- kiz-falco: begin -->", conf)
        self.assertNotIn("kiz-crowdsec", conf)

    def test_two_lines_at_once_do_not_run_together(self):
        self.target.sh("nohup flock /run/kiz-crowdsec.lock sleep 600 >/dev/null 2>&1 & sleep 1")
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("another run of this line", r.stderr)
        self.assertEqual(self.target.sh(f"ls -d {OPT}* 2>/dev/null; true").stdout, "")

    def fail_new_crowdsec(self):
        """CrowdSec's unit refuses to start unless /opt/kiz-crowdsec holds the marker the test put in the first
        install: the next run's new CrowdSec does not start, as a broken download or setting would make it."""
        self.target.sh(f"mkdir -p /etc/systemd/system/{UNIT}.d && printf '[Service]\\nExecStartPre=/usr/bin/test -e "
                       f"{OPT}/kiz-test-marker\\n' > /etc/systemd/system/{UNIT}.d/test.conf")

    def test_a_rerun_whose_new_crowdsec_does_not_start_puts_the_running_one_and_its_settings_back(self):
        self.target.line()
        self.target.sh(f"touch {OPT}/kiz-test-marker")
        conf_before = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        unit_before = self.target.sh(f"cat /etc/systemd/system/{UNIT}").stdout
        self.fail_new_crowdsec()
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("CrowdSec did not start", r.stderr)
        self.assertIn("put back", r.stderr)
        self.assertEqual(self.target.active(), "active")
        self.assertEqual(self.target.sh(f"ls {OPT}/kiz-test-marker", check=False).returncode, 0)
        self.assertEqual(self.target.sh(f"ls -d {OPT}* | sort").stdout.split(), [OPT])
        self.assertEqual(self.target.sh("cat /var/ossec/etc/ossec.conf").stdout, conf_before)
        self.assertEqual(self.target.sh(f"cat /etc/systemd/system/{UNIT}").stdout, unit_before)
        # and the CrowdSec put back still tells (its key to its own API is the one it had)
        self.target.ssh_guesses("198.51.100.12")
        self.assertTrue(self.target.alerts("198.51.100.12"), "the CrowdSec put back tells nothing")

    def test_a_first_run_whose_crowdsec_does_not_start_leaves_the_server_as_it_was(self):
        conf_before = self.target.sh("cat /var/ossec/etc/ossec.conf").stdout
        self.fail_new_crowdsec()
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("CrowdSec did not start", r.stderr)
        self.assertEqual(self.target.sh(f"ls -d {OPT}* 2>/dev/null; true").stdout, "")
        self.assertEqual(self.target.sh(f"ls /etc/systemd/system/{UNIT} 2>/dev/null; true").stdout, "")
        self.assertEqual(self.target.sh("cat /var/ossec/etc/ossec.conf").stdout, conf_before)
        self.assertNotEqual(self.target.sh(f"systemctl is-enabled {UNIT}", check=False).stdout.strip(), "enabled")
        self.assertEqual(self.target.sh(f"ls -d {VAR} 2>/dev/null; getent passwd kiz-crowdsec; true").stdout, "")

    def test_without_a_wazuh_agent_the_line_changes_nothing_and_says_what_to_run_first(self):
        self.target.sh("systemctl stop wazuh-agent; rm -f /etc/systemd/system/wazuh-agent.service; rm -rf /var/ossec;"
                       " systemctl daemon-reload")
        r = self.target.line(check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no Wazuh agent", r.stderr)
        self.assertIn("./kiz scan app01", r.stderr)
        self.assertEqual(self.target.sh(f"ls -d {OPT}* {VAR} 2>/dev/null; true").stdout, "")

    def test_on_another_machine_the_line_changes_nothing(self):
        r = self.target.line(check=False, KIZ_TARGET_HOSTNAME="web02")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("this machine is app01", r.stderr)
        self.assertEqual(self.target.sh(f"ls -d {OPT}* 2>/dev/null; true").stdout, "")


if __name__ == "__main__":
    unittest.main()

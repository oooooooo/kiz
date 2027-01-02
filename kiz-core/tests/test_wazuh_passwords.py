"""Wazuh without its published default passwords (README's former "known limitation").

scripts/install-wazuh-passwords.sh env    makes the three passwords in .env when missing
scripts/install-wazuh-passwords.sh apply  starts the indexer and sets its two users' passwords from .env
compose/wazuh.override.yml hands the values to the manager and the Wazuh screen.
"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
NAMES = ("KIZ_WAZUH_ADMIN_PASSWORD", "KIZ_WAZUH_KIBANASERVER_PASSWORD", "KIZ_WAZUH_API_PASSWORD")

# ./kiz stand-in: logs each call (and what an indexer request sent on stdin); the indexer answers
# $STATUS (default 200) to PATCH and 200 to the health check
KIZ = r"""#!/usr/bin/env bash
here="$(cd "$(dirname "$0")" && pwd)"
body=""
if [[ "$*" == *"exec -T wazuh.indexer"*"curl"* || "$*" == *"keystore"* ]]; then body="$(cat)"; fi
all="$*"; echo "kiz ${all//$'\n'/\\n} <<< $body" >> "$here/calls.log"   # one line per call
# the security index starts after the indexer answers: its API says 500 for the first $SEC_LATE requests
if [[ "$*" == *"-X GET"*"/_plugins/_security/api/internalusers/admin" ]]; then
  n=$(( $(cat "$here/sec.count" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$here/sec.count"
  if (( n <= ${SEC_LATE:-0} )); then printf '{"status":"INTERNAL_SERVER_ERROR","message":"Security index not initialized"}\n500'
  else printf '{}\n200'; fi
elif [[ "$*" == *"-X PATCH"* ]]; then printf '{"status":"OK"}\n%s' "${STATUS:-200}"
elif [[ "$*" == *"/authinfo" ]]; then   # logging in as a demo user with its published password
  u="${body#user = \"}"; u="${u%%:*}"
  if [[ " ${DEFAULT_OK:-} " == *" $u "* ]]; then printf '{}\n200'; else printf '{}\n401'; fi
elif [[ "$*" == *"exec -T wazuh.indexer curl"* ]]; then printf '{}\n200'
elif [[ "$*" == *"exec -T wazuh.dashboard"* && "${SCREEN:-}" == real ]]; then
  # the screen's own shell: the script runs here on a copy of its settings file ($here/screen/wazuh.yml);
  # $here/fakebin comes first in PATH (a failing mv, say)
  script="${*: -1}"; script="${script//\/usr\/share\/wazuh-dashboard\/data\/wazuh\/config/$here/screen}"
  PATH="$here/fakebin:$PATH" sh -c "$script"
elif [[ "$*" == *"exec -T wazuh.dashboard"* ]]; then echo "${SCREEN:-same}"
fi
exit 0
"""


class PasswordScriptTest(unittest.TestCase):
    OFFICIAL = ('_meta:\n  type: "internalusers"\n\nadmin:\n  hash: "$2y$12$ADMIN"\n  reserved: true\n\n'
                'kibanaserver:\n  hash: "$2a$12$KIBANASERVER"\n\nkibanaro:\n  hash: "$2a$12$KIBANARO"\n\n'
                'logstash:\n  hash: "$2a$12$LOGSTASH"\n\nreadall:\n  hash: "$2a$12$READALL"\n')

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "kiz"
        (self.root / "scripts" / "lib").mkdir(parents=True)
        shutil.copy(REPO / "scripts" / "install-wazuh-passwords.sh", self.root / "scripts")
        for lib in (REPO / "scripts" / "lib").glob("*.sh"):
            shutil.copy(lib, self.root / "scripts" / "lib")
        (self.root / "kiz").write_text(KIZ)
        (self.root / "kiz").chmod(0o755)
        self.env_file = self.root / ".env"
        self.env_file.write_text("ZBX_DB_PASSWORD=Unrelated-Secret-777\n")
        self.env_file.chmod(0o600)
        official = self.root / "vendor/wazuh-docker/single-node/config/wazuh_indexer/internal_users.yml"
        official.parent.mkdir(parents=True)
        official.write_text(self.OFFICIAL)

    def run_it(self, *args, **env):
        return subprocess.run([str(self.root / "scripts" / "install-wazuh-passwords.sh"), *args], capture_output=True,
                              text=True, cwd=tempfile.gettempdir(), timeout=60,
                              env={**os.environ, "KIZ_WAIT_SECONDS": "0", **env})

    def values(self):
        return dict(l.split("=", 1) for l in self.env_file.read_text().splitlines() if "=" in l)

    def calls(self):
        f = self.root / "calls.log"
        return f.read_text().splitlines() if f.exists() else []

    def test_env_makes_strong_passwords_that_every_wazuh_part_accepts(self):
        r = self.run_it("env")
        self.assertEqual(r.returncode, 0, r.stderr)
        v = self.values()
        for name in NAMES:
            pw = v[name]
            self.assertGreaterEqual(len(pw), 24, name)
            self.assertLessEqual(len(pw), 64, name)                   # the API refuses longer ones
            for cls in (r"[A-Z]", r"[a-z]", r"[0-9]", r"[._-]"):       # the API's rule
                self.assertRegex(pw, cls, name)
            # safe in compose files ($), JSON, sed and YAML in the official scripts (| & \ ' " /)
            self.assertRegex(pw, r"^[A-Za-z0-9._-]+$", name)
            self.assertNotIn(pw, r.stdout + r.stderr)                 # never shown
        self.assertEqual(len({v[n] for n in NAMES}), 3)
        self.assertEqual(stat.S_IMODE(self.env_file.stat().st_mode), 0o600)
        self.assertEqual(self.calls(), [])                            # only .env: nothing is started

    def test_env_keeps_the_values_already_there(self):
        self.env_file.write_text("KIZ_WAZUH_ADMIN_PASSWORD=Kept.1234\n")
        self.run_it("env")
        self.assertEqual(self.values()["KIZ_WAZUH_ADMIN_PASSWORD"], "Kept.1234")
        before = self.env_file.read_text()
        self.run_it("env")
        self.assertEqual(self.env_file.read_text(), before)

    def test_apply_waits_for_the_security_index_before_setting_passwords(self):
        # the indexer answers before its security index is ready: PATCH then fails with HTTP 500
        # (./kiz install on a new dev EC2, 2026-11-14)
        self.run_it("env")
        r = self.run_it("apply", SEC_LATE="1", KIZ_WAIT_SECONDS="30")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        ready = max(i for i, c in enumerate(calls) if "internalusers/admin" in c and "-X GET" in c)
        first_patch = min(i for i, c in enumerate(calls) if "-X PATCH" in c)
        self.assertLess(ready, first_patch)

    def test_apply_says_what_to_look_at_when_the_security_index_never_starts(self):
        self.run_it("env")
        r = self.run_it("apply", SEC_LATE="99")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("./kiz logs wazuh.indexer", r.stderr)
        self.assertFalse(any("-X PATCH" in c for c in self.calls()))

    def test_apply_starts_the_indexer_then_sets_both_users_through_stdin(self):
        self.run_it("env")
        v = self.values()
        r = self.run_it("apply")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        self.assertTrue(calls[0].startswith("kiz up -d wazuh.indexer"), calls)
        patches = [c for c in calls if "-X PATCH" in c]
        self.assertEqual(len(patches), 2)
        for user, name in (("admin", "KIZ_WAZUH_ADMIN_PASSWORD"), ("kibanaserver", "KIZ_WAZUH_KIBANASERVER_PASSWORD")):
            [c] = [c for c in patches if f"/_plugins/_security/api/internalusers/{user} " in c]
            argv, body = c.split(" <<< ", 1)
            self.assertNotIn(v[name], argv)                           # not on a command line (ps)
            self.assertIn(f'"value": "{v[name]}"', body)
            self.assertIn('"path": "/password"', body)
        for name in NAMES:
            self.assertNotIn(v[name], r.stdout + r.stderr)
        self.assertNotIn("are the ones in .env", r.stdout + r.stderr)   # every update: nothing new to say

    def test_demo_users_still_on_their_published_password_get_a_random_one(self):
        # the indexer hides hashes, so kiz tries the published password (the user's name) itself
        self.run_it("env")
        r = self.run_it("apply", DEFAULT_OK="kibanaro readall")     # logstash: someone changed it
        self.assertEqual(r.returncode, 0, r.stderr)
        patched = sorted(c.split("internalusers/", 1)[1].split(" ", 1)[0] for c in self.calls() if "-X PATCH" in c)
        self.assertEqual(patched, ["admin", "kibanaro", "kibanaserver", "readall"])
        probes = [c for c in self.calls() if "/authinfo" in c]
        self.assertEqual(len(probes), 3)                             # every demo user in the official file
        for c in probes:
            self.assertIn("-K -", c)                                 # the login goes on stdin, not argv
        [c] = [c for c in self.calls() if "internalusers/kibanaro " in c]
        value = re.search(r'"value": "([^"]+)"', c).group(1)
        self.assertRegex(value, r"^[A-Za-z0-9._-]{24,64}$")
        self.assertIn("kibanaro", r.stdout + r.stderr)                 # says which demo user was closed
        self.assertNotIn(value, r.stdout + r.stderr)

    def test_the_screen_takes_a_changed_api_password_and_restarts(self):
        r = self.run_it("screen", SCREEN="changed")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        [c] = [c for c in calls if "exec -T wazuh.dashboard" in c]
        self.assertIn("ENVIRON", c)                                    # the value is read inside, from its env
        self.assertIn("kiz restart wazuh.dashboard <<< ", calls)
        self.log_reset()
        r = self.run_it("screen", SCREEN="same")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(any("restart" in c for c in self.calls()))

    SETTINGS = ("hosts:\n  - 1513629884013:\n      url: https://wazuh.manager\n      username: wazuh-wui\n"
                "      password: old-password\n  - 999:\n      password: someone-elses\n")

    def screen_file(self):
        f = self.root / "screen" / "wazuh.yml"
        f.parent.mkdir(exist_ok=True)
        f.write_text(self.SETTINGS)
        return f

    def test_the_screen_writes_the_api_password_as_it_is(self):
        # sub() would turn & into the replaced text and eat backslashes
        f = self.screen_file()
        pw = "Ab&c\\9&x"
        r = self.run_it("screen", SCREEN="real", API_PASSWORD=pw)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"      password: {pw}\n", f.read_text())
        self.assertIn("      password: someone-elses\n", f.read_text())    # another host's entry stays
        self.assertNotIn(pw, r.stdout + r.stderr)

    def test_the_screen_is_not_restarted_when_the_new_file_could_not_replace_the_old(self):
        f = self.screen_file()
        (self.root / "fakebin").mkdir()
        (self.root / "fakebin" / "mv").write_text("#!/bin/sh\nexit 1\n")
        (self.root / "fakebin" / "mv").chmod(0o755)
        new = "made-up-value-123"
        r = self.run_it("screen", SCREEN="real", API_PASSWORD=new)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(any("restart" in c for c in self.calls()))
        self.assertIn("old-password", f.read_text())

    def test_apply_refuses_an_api_password_the_settings_cannot_hold_before_starting_anything(self):
        self.run_it("env")
        self.env_file.write_text(self.env_file.read_text().replace(
            [l for l in self.env_file.read_text().splitlines() if l.startswith("KIZ_WAZUH_API_PASSWORD=")][0],
            "KIZ_WAZUH_API_PASSWORD=Abc9&x-long-enough"))
        r = self.run_it("apply")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("KIZ_WAZUH_API_PASSWORD", r.stderr)
        self.assertNotIn("Abc9&x", r.stdout + r.stderr)
        self.assertEqual([c for c in self.calls() if "up -d" in c], [])     # the manager reads it at start

    def test_every_indexer_request_has_a_time_limit(self):
        # a hung indexer must not stop ./kiz install or update for ever
        self.run_it("env")
        self.run_it("apply", DEFAULT_OK="kibanaro")
        curls = [c for c in self.calls() if "exec -T wazuh.indexer curl" in c]
        self.assertTrue(curls)
        for c in curls:
            self.assertIn("--max-time", c)

    def log_reset(self):
        (self.root / "calls.log").unlink(missing_ok=True)

    def test_apply_stops_when_the_indexer_refuses(self):
        self.run_it("env")
        r = self.run_it("apply", STATUS="403")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("admin", r.stderr)
        self.assertIn("403", r.stderr)
        for value in self.values().values():
            self.assertNotIn(value, r.stdout + r.stderr)

    def test_apply_without_the_values_says_what_to_run(self):
        r = self.run_it("apply")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("KIZ_WAZUH_ADMIN_PASSWORD", r.stderr)
        self.assertEqual([c for c in self.calls() if "PATCH" in c], [])

    def test_unknown_subcommand(self):
        self.assertEqual(self.run_it("nope").returncode, 2)


def block(text, service):
    start = text.index(f"\n  {service}:\n")
    nxt = re.search(r"\n  [A-Za-z0-9_.-]+:\n", text[start + 1:])
    return text[start:start + 1 + nxt.start()] if nxt else text[start:]


class ComposeTest(unittest.TestCase):
    override = (REPO / "compose" / "wazuh.override.yml").read_text()

    def test_the_manager_gets_the_indexer_password_as_a_secret_file_and_its_hook(self):
        manager = block(self.override, "wazuh.manager")
        self.assertRegex(manager, r"secrets:\n      - source: kiz_wazuh_indexer_password\n"
                                  r"        target: kiz_wazuh_indexer_password\n        mode: 0400")
        i = manager.index("source: ../../../compose/wazuh-manager/kiz-indexer-password.sh")
        hook = manager[i:i + 300]
        self.assertIn("target: /entrypoint-scripts/kiz-indexer-password.sh", hook)
        self.assertIn("read_only: true", hook)
        self.assertIn("create_host_path: false", hook)
        top = self.override[self.override.index("\nsecrets:\n"):]
        self.assertIn("kiz_wazuh_indexer_password:\n    environment: KIZ_WAZUH_ADMIN_PASSWORD", top)

    def test_no_container_gets_the_indexer_password_in_its_environment(self):
        # empty: the official start-up then skips its sed (argv) and the plain-text filebeat.yml;
        # kiz hands it over on stdin (install-wazuh-passwords.sh manager). It is not in docker inspect either.
        for service in ("wazuh.manager", "wazuh.dashboard"):
            self.assertRegex(block(self.override, service), r"\n      - INDEXER_PASSWORD=\s")
        self.assertEqual(re.findall(r"\$\{KIZ_WAZUH_ADMIN_PASSWORD", self.override), [])  # only as the secret's source

    def test_the_manager_and_the_screen_get_the_values_from_env(self):
        manager, screen = block(self.override, "wazuh.manager"), block(self.override, "wazuh.dashboard")
        for b, pairs in ((manager, [("API_PASSWORD", "KIZ_WAZUH_API_PASSWORD")]),
                         (screen, [("DASHBOARD_PASSWORD", "KIZ_WAZUH_KIBANASERVER_PASSWORD"),
                                   ("API_PASSWORD", "KIZ_WAZUH_API_PASSWORD")])):
            for var, name in pairs:
                self.assertIn(f"- {var}=${{{name}:?run ./kiz update}}", b)

    def test_the_manager_publishes_the_agents_events_port_and_no_enrollment_port(self):
        # agents connect with the key kiz made (./kiz agent-key wazuh); 1515 took anyone's enrollment
        manager = block(self.override, "wazuh.manager")
        ports = manager[manager.index("ports: !override"):manager.index("environment:")]
        self.assertEqual(re.findall(r'- "([^"]+)"', ports),
                         ["${KIZ_AGENT_LISTEN:-127.0.0.1}:1514:1514", "127.0.0.1:55000:55000"])

    def test_the_manager_keeps_the_official_volumes_and_replaces_only_its_settings(self):
        # volumes are merged by target: !override would drop the official ones (the agents' keys among them)
        manager = block(self.override, "wazuh.manager")
        self.assertNotIn("volumes: !override", manager)
        self.assertEqual(manager.count("target: /wazuh-config-mount/etc/ossec.conf"), 1)

    def test_a_missing_settings_file_is_never_created_as_a_folder(self):
        screen = block(self.override, "wazuh.dashboard")
        i = screen.index("source: ../../../compose/wazuh-dashboard.generated.yml")
        self.assertIn("create_host_path: false", screen[i:i + 300])

    def test_the_screen_no_longer_mounts_the_official_api_settings_with_the_default_password(self):
        screen = block(self.override, "wazuh.dashboard")
        self.assertIn("volumes: !override", screen)
        self.assertNotIn("wazuh_dashboard/wazuh.yml", screen)
        for kept in ("wazuh.dashboard.pem:/usr/share/wazuh-dashboard/certs/wazuh-dashboard.pem",
                     "wazuh.dashboard-key.pem:/usr/share/wazuh-dashboard/certs/wazuh-dashboard-key.pem",
                     "root-ca.pem:/usr/share/wazuh-dashboard/certs/root-ca.pem",
                     "- wazuh-dashboard-config:/usr/share/wazuh-dashboard/data/wazuh/config",
                     "- wazuh-dashboard-custom:/usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom"):
            self.assertIn(kept, screen)


class KizAgentManagerFilesTest(unittest.TestCase):
    """The kiz agent's lines on kiz server's Wazuh: kiz's rules and the Filebeat filter reach the manager."""
    override = (REPO / "compose" / "wazuh.override.yml").read_text()

    def mount(self, source, target):
        manager = block(self.override, "wazuh.manager")
        i = manager.index(f"source: ../../../compose/wazuh-manager/{source}")
        m = manager[i:i + 300]
        self.assertIn(f"target: {target}", m)
        self.assertIn("read_only: true", m)
        self.assertIn("create_host_path: false", m)

    def test_the_rules_are_copied_in_by_the_official_start_up_and_the_filter_runs_as_a_hook(self):
        # /var/ossec/etc is a volume: a file bound into it leaves an empty file behind when the bind goes away;
        # the official start-up copies /wazuh-config-mount/* into /var/ossec on every start instead
        self.mount("kiz_rules.xml", "/wazuh-config-mount/etc/rules/kiz_rules.xml")
        self.mount("kiz-filebeat-drop.sh", "/entrypoint-scripts/kiz-filebeat-drop.sh")

    def test_a_changed_rule_or_hook_recreates_the_manager(self):
        # by the hash ./kiz gives compose (the label): KizCliTest.test_docker_compose_gets_the_hash_of_every_file...
        self.assertIn("kiz.manager-conf: ${KIZ_WAZUH_MANAGER_CONF_SHA:?run ./kiz update}", self.override)


class KizRulesTest(unittest.TestCase):
    """compose/wazuh-manager/kiz_rules.xml (shapes checked on the dev EC2's manager 4.14.9, 2026-11-16)."""
    rules = (REPO / "compose" / "wazuh-manager" / "kiz_rules.xml").read_text()

    def rule(self, rid):
        m = re.search(rf'<rule id="{rid}" level="(\d+)">(.*?)</rule>', self.rules, re.S)
        self.assertIsNotNone(m)
        return int(m[1]), m[2]

    def test_any_kiz_shaped_line_is_a_high_forged_line_unless_from_the_wodle(self):
        level, body = self.rule(100501)
        self.assertEqual(level, 10)                      # wazuhmon: 10-11 = High
        self.assertIn("<decoded_as>json</decoded_as>", body)
        self.assertIn('<field name="kiz">^agent$</field>', body)
        self.assertNotIn("<location", body)

    def test_the_wodles_lines_by_the_whole_location_are_level_3_without_the_full_log(self):
        level, body = self.rule(100500)
        self.assertEqual(level, 3)                       # the lowest level alerts.json gets
        self.assertIn("<if_sid>100501</if_sid>", body)
        # anchored: a log file named "x->command_kiz-agent" ends the same way
        self.assertIn(r'<location type="pcre2">^\([A-Za-z0-9._-]+\) any->command_kiz-agent$</location>', body)
        self.assertIn("<options>no_full_log</options>", body)

    def test_each_rule_has_only_its_own_group(self):
        # the Filebeat filter and wazuh-forward match "groups":["kiz_agent"] exactly; a forged line must reach both
        groups = re.findall(r'<group name="([^"]*)">(.*?)</group>', self.rules, re.S)
        self.assertEqual([(g, re.findall(r'<rule id="(\d+)"', b)) for g, b in groups],
                         [("kiz_forged,", ["100501"]), ("kiz_agent,", ["100500"]), ("kiz_falco,", [str(n) for n in range(100510, 100519)]),
                          ("kiz_crowdsec,", ["100520"])])

    def test_falcos_lines_from_an_agent_are_high_with_the_rule_in_the_description(self):
        level, body = self.rule(100510)
        self.assertEqual(level, 10)                      # wazuhmon: 10-11 = High (a card and a message)
        self.assertIn("<decoded_as>json</decoded_as>", body)
        self.assertIn('<field name="source">^syscall$</field>', body)
        self.assertIn("<description>kiz: Falco: $(rule)</description>", body)
        # only the six rules kiz turns on (scripts/falco-agent-setup.sh KIZ_FALCO_RULES): another name is no Falco line
        names = re.search(r'<field name="rule">(.*?)</field>', body)[1]
        setup = (REPO / "scripts" / "falco-agent-setup.sh").read_text()
        chosen = re.findall(r'^  "([^"]+)"$', setup[setup.index("KIZ_FALCO_RULES=("):], re.M)[:6]
        self.assertEqual(len(chosen), 6)
        for rule in chosen:
            self.assertTrue(re.search(names, rule), rule)
        for other in ("Write below etc2", "x Write below etc", "Anything", ""):
            self.assertFalse(re.search(names, other), other)

    def test_a_package_dpkg_installs_is_kept_and_not_told(self):
        # the user's choice of 2027-01-02. One rule for each ancestor the events name (KIZ_FALCO_OUTPUT), by the real
        # path of its program on the host: a name, a file's name or a container's own /usr/bin/dpkg is an attacker's
        # to choose. Tried with wazuh-logtest of the manager 4.14.10 (docs/decision-reasons.md 91.)
        setup = (REPO / "scripts" / "falco-agent-setup.sh").read_text()
        said = re.findall(r"ancestor(\d)=%proc\.aexepath\[(\d)\]", setup)
        self.assertEqual(said, [(str(n), str(n)) for n in range(1, 8)])
        for n, _ in said:
            with self.subTest(ancestor=n):
                level, body = self.rule(f"10051{n}")
                self.assertEqual(level, 3)       # the lowest level alerts.json keeps; wazuh-forward sends from 7 on
                self.assertIn("<if_sid>100510</if_sid>", body)
                self.assertEqual(re.findall(r'<field name="([^"]+)">([^<]+)</field>', body),
                                 [("rule", "^User mgmt binaries$|^Write below etc$"), ("output_fields.container.id", "^host$"),
                                  (f"output_fields.proc.aexepath[{n}]", "^/usr/bin/dpkg$")])

    def test_the_collectors_new_certificate_is_kept_and_not_told(self):
        # kiz's own renewal (scripts/otel-agent-setup.sh), as the user that can write nowhere else below /etc
        level, body = self.rule(100518)
        self.assertEqual(level, 3)
        self.assertIn("<if_sid>100510</if_sid>", body)
        self.assertEqual(re.findall(r'<field name="([^"]+)">([^<]+)</field>', body),
                         [("rule", "^Write below etc$"), ("output_fields.container.id", "^host$"),
                          ("output_fields.user.name", "^kiz-otel$"), ("output_fields.fd.name", "^/etc/kiz-otel/tls/")])

    def test_falcos_rule_matches_only_its_file_sent_by_an_agent(self):
        # the location the manager gives an agent's line: "(name) any->path" (seen on the dev EC2's manager 4.14.9,
        # 2026-12-16; alerts.json shows the bare path). Wazuh's pcre2 is Perl's; Python's re reads this one the same
        _, body = self.rule(100510)
        loc = re.search(r'<location type="pcre2">(.*?)</location>', body)[1]
        ok = ["(app01) any->/var/lib/kiz-falco/events.json", "(web-02.example.jp) any->/var/lib/kiz-falco/events.json"]
        bad = ["/var/lib/kiz-falco/events.json",                       # the manager's own file, not an agent's
               "(app01) any->/var/lib/kiz-falco/events.json.1",          # another file
               "(app01) any->/tmp/x->/var/lib/kiz-falco/events.json",
               "(app01) any->/var/lib/kiz-falco/eventsXjson",
               "(app01) any->/var/log/kiz-falco/events.json",   # where it was: Ubuntu's syslog group may write in /var/log
               "(app 01) any->/var/lib/kiz-falco/events.json"]
        for x in ok:
            self.assertTrue(re.search(loc, x), x)
        for x in bad:
            self.assertFalse(re.search(loc, x), x)

    # the scenarios the CrowdSec line turns on (scripts/crowdsec-items.txt), by the names inside their files, as
    # CrowdSec 1.8.2 logged them ("Adding leaky bucket", 2026-12-19)
    CROWDSEC_SCENARIOS = ("ssh-bf", "ssh-bf_user-enum", "ssh-slow-bf", "ssh-slow-bf_user-enum", "http-probing",
                          "http-admin-interface-probing", "http-bad-user-agent", "http-sensitive-files",
                          "http-path-traversal-probing", "http-sqli-probbing-detection", "http-xss-probbing")

    def test_crowdsecs_alerts_from_an_agent_are_high_with_the_scenario_and_address_in_the_description(self):
        level, body = self.rule(100520)
        self.assertEqual(level, 10)                      # wazuhmon: 10-11 = High, as Wazuh's own SSH rule 5712
        self.assertIn("<decoded_as>json</decoded_as>", body)
        self.assertIn('<field name="crowdsec">^alert$</field>', body)
        self.assertIn("<description>kiz: CrowdSec: $(scenario) from $(srcip)</description>", body)
        names = re.search(r'<field name="scenario">(.*?)</field>', body)[1]
        # in the form Wazuh's OS_Regex reads (no type: it has no ( | ) groups, and splits at every |): each name whole
        self.assertNotIn("(", names)
        self.assertTrue(all(re.fullmatch(r"\^crowdsecurity/[a-z_-]+\$", x) for x in names.split("|")), names)
        for name in self.CROWDSEC_SCENARIOS:
            self.assertTrue(re.search(names, "crowdsecurity/" + name), name)
        for other in ("crowdsecurity/ssh-bf2", "x/ssh-bf", "crowdsecurity/ssh-bfXuser-enum", "ssh-bf", "Anything", ""):
            self.assertFalse(re.search(names, other), other)
        # each scenario file the line fetches is one of them (a new file there needs its name here)
        items = (REPO / "scripts" / "crowdsec-items.txt").read_text()
        files = re.findall(r"^\S+ hub scenarios/crowdsecurity/(\S+)\.yaml$", items, re.M)
        self.assertEqual(len(files), 9)

    def test_crowdsecs_rule_matches_only_its_file_sent_by_an_agent(self):
        _, body = self.rule(100520)
        loc = re.search(r'<location type="pcre2">(.*?)</location>', body)[1]
        ok = ["(app01) any->/var/lib/kiz-crowdsec/alerts/alerts.json", "(web-02.example.jp) any->/var/lib/kiz-crowdsec/alerts/alerts.json"]
        bad = ["/var/lib/kiz-crowdsec/alerts/alerts.json", "(app01) any->/var/lib/kiz-crowdsec/alerts/alerts.json.1",
               "(app01) any->/tmp/x->/var/lib/kiz-crowdsec/alerts/alerts.json", "(app01) any->/var/lib/kiz-crowdsec/alerts/alertsXjson",
               "(app01) any->/var/lib/kiz-falco/events.json", "(app 01) any->/var/lib/kiz-crowdsec/alerts/alerts.json"]
        for x in ok:
            self.assertTrue(re.search(loc, x), x)
        for x in bad:
            self.assertFalse(re.search(loc, x), x)


class FilebeatDropHookTest(unittest.TestCase):
    """compose/wazuh-manager/kiz-filebeat-drop.sh: the kiz agent's lines stay in alerts.json, out of the indexer."""
    YML = ("\n# Wazuh - Filebeat configuration file\nfilebeat.modules:\n  - module: wazuh\n    alerts:\n"
           "      enabled: true\n\noutput.elasticsearch:\n  hosts: ['https://wazuh.indexer:9200']\n\n"
           "seccomp:\n  default_action: allow\n")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.r = Path(self.tmp.name)
        (self.r / "etc/filebeat").mkdir(parents=True)
        self.yml = self.r / "etc/filebeat/filebeat.yml"

    def run_hook(self):
        return subprocess.run(["bash", str(REPO / "compose/wazuh-manager/kiz-filebeat-drop.sh")], capture_output=True,
                              text=True, env={**os.environ, "KIZ_HOOK_ROOT": str(self.r)}, timeout=30)

    def drop_pattern(self):
        self.yml.write_text(self.YML)
        r = self.run_hook()
        self.assertEqual(r.returncode, 0, r.stderr)
        text = self.yml.read_text()
        self.assertTrue(text.startswith(self.YML))
        m = re.search(r"\nprocessors:\n  - drop_event:\n      when:\n        regexp:\n          message: '(.*)'\n$", text)
        self.assertIsNotNone(m, text)
        return re.compile(m[1].replace("''", "'"))

    def test_drops_only_alerts_that_begin_as_rule_100500s(self):
        # the start of the alert is Wazuh's (timestamp, then rule); what the target sends is under data, later. A
        # target can put "groups":["kiz_agent"] into its own JSON, so the groups field alone would hide a forged alert
        pat = self.drop_pattern()
        mine = ('{"timestamp":"2026-11-16T01:00:00.000+0000","rule":{"level":3,"description":"kiz: a line from the '
                'kiz agent","id":"100500","firedtimes":1,"mail":false,"groups":["kiz_agent"]},"agent":{"id":"005"}}')
        forged = ('{"timestamp":"2026-11-16T01:00:00.000+0000","rule":{"level":10,"description":"kiz: a line shaped '
                  'like the kiz agent\'s from somewhere else than the kiz agent (forged)","id":"100501","groups":'
                  '["kiz_forged"]},"data":{"kiz":"agent","groups":["kiz_agent"],"rule":{"level":3,"id":"100500"}}}')
        self.assertTrue(pat.search(mine))
        self.assertFalse(pat.search(forged))

    def test_a_write_that_fails_leaves_the_settings_as_they_were(self):
        # a full disk halfway through the append would leave a broken filebeat.yml: no alert would reach the indexer
        self.yml.write_text(self.YML)
        bin_ = self.r / "bin"
        bin_.mkdir()
        (bin_ / "mv").write_text("#!/bin/sh\nexit 1\n")
        (bin_ / "mv").chmod(0o755)
        r = subprocess.run(["bash", str(REPO / "compose/wazuh-manager/kiz-filebeat-drop.sh")], capture_output=True,
                           text=True, env={**os.environ, "KIZ_HOOK_ROOT": str(self.r), "PATH": f"{bin_}:{os.environ['PATH']}"},
                           timeout=30)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.yml.read_text(), self.YML)
        self.assertEqual(sorted(x.name for x in self.yml.parent.iterdir()), ["filebeat.yml"])
        self.assertIn("reach the indexer", r.stderr)

    def test_settings_of_another_shape_are_left_as_they_are_and_the_manager_still_starts(self):
        for yml in (self.YML + "processors:\n  - add_host_metadata: ~\n", "output.elasticsearch:\n  hosts: []\n"):
            self.yml.write_text(yml)
            r = self.run_hook()
            self.assertEqual(r.returncode, 0)
            self.assertEqual(self.yml.read_text(), yml)
            self.assertIn("reach the indexer", r.stderr)


class ManagerHookTest(unittest.TestCase):
    """compose/wazuh-manager/kiz-indexer-password.sh, run by the manager's start-up on every start."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.r = Path(self.tmp.name)
        self.log = self.r / "calls.log"
        for d in ("run/secrets", "usr/share/filebeat/bin", "var/ossec/bin", "etc/filebeat", "var/lib/filebeat"):
            (self.r / d).mkdir(parents=True)
        (self.r / "run/secrets/kiz_wazuh_indexer_password").write_text("Kz9.SecretValue123")
        # stand-ins: log the arguments and what came on stdin
        for tool in ("usr/share/filebeat/bin/filebeat", "var/ossec/bin/wazuh-keystore"):
            (self.r / tool).write_text(f'#!/usr/bin/env bash\nin="$(cat)"; echo "{Path(tool).name} $* <<< $in" >> {self.log}\n'
                                       '[[ "$*" == *"keystore create"* ]] && touch "$KIZ_HOOK_ROOT/var/lib/filebeat/filebeat.keystore"\nexit 0\n')
            (self.r / tool).chmod(0o755)
        # the template the official start-up copies on every start, then 1-config-filebeat (username only)
        (self.r / "etc/filebeat/filebeat.yml").write_text(
            "output.elasticsearch:\n  hosts: ['https://wazuh.indexer:9200']\n  username: 'admin'\n  #password:\n  ssl:\n")

    def run_hook(self):
        return subprocess.run(["bash", str(REPO / "compose/wazuh-manager/kiz-indexer-password.sh")], capture_output=True,
                              text=True, env={**os.environ, "KIZ_HOOK_ROOT": str(self.r)}, timeout=30)

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_both_keystores_get_it_on_stdin_and_filebeat_yml_only_a_reference(self):
        r = self.run_hook()
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        for c in calls:
            self.assertNotIn("SecretValue", c.split(" <<< ", 1)[0])    # never an argument
        self.assertTrue(any(c.startswith("filebeat keystore create") for c in calls))
        [add] = [c for c in calls if "keystore add KIZ_INDEXER_PASSWORD --stdin --force" in c]
        self.assertTrue(add.endswith("<<< Kz9.SecretValue123"))
        self.assertIn("-path.data /var/lib/filebeat", add)
        [user] = [c for c in calls if "wazuh-keystore -f indexer -k username" in c]
        self.assertTrue(user.endswith("<<< admin"))
        [pw] = [c for c in calls if "wazuh-keystore -f indexer -k password" in c]
        self.assertTrue(pw.endswith("<<< Kz9.SecretValue123"))
        yml = (self.r / "etc/filebeat/filebeat.yml").read_text()
        self.assertIn("  password: '${KIZ_INDEXER_PASSWORD}'\n", yml)
        self.assertNotIn("SecretValue", yml)
        self.assertNotIn("SecretValue", r.stdout + r.stderr)

    def test_an_existing_keystore_is_kept_and_the_value_replaced(self):
        (self.r / "var/lib/filebeat/filebeat.keystore").write_text("x")
        r = self.run_hook()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(any("keystore create" in c for c in self.calls()))

    def test_without_the_secret_it_stops_and_says_so(self):
        (self.r / "run/secrets/kiz_wazuh_indexer_password").unlink()
        r = self.run_hook()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kiz_wazuh_indexer_password", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_a_filebeat_yml_without_a_password_line_is_an_error_not_a_silent_401(self):
        (self.r / "etc/filebeat/filebeat.yml").write_text("output.elasticsearch:\n  username: 'admin'\n")
        r = self.run_hook()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("filebeat.yml", r.stderr)


if __name__ == "__main__":
    unittest.main()

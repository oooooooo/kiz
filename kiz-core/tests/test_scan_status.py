"""./kiz scan with no target: one line per target, and the command that fixes what is missing.

The results come from kiz-core's stored scans, the agents from kiz server's Wazuh (agent_control -l).
"""
import datetime
import hashlib
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from kiz_core import findings, scan_status
from kiz_core.__main__ import main

NOW = datetime.datetime(2026, 11, 14, 12, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=9)))
AGENTS = """
Wazuh agent_control. List of available agents:
   ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local
   ID: 001, Name: kiz-server, IP: any, Active
   ID: 002, Name: app01, IP: any, Disconnected
   ID: 003, Name: web01, IP: any, Never connected

List of agentless devices:
"""
# agent_upgrade -l: the agents older than kiz server's Wazuh (the agents refuse the remote upgrade itself)
OUTDATED = """ID    Name                                Version
002   app01                               Wazuh v4.14.8
004   batch 2                             Wazuh v4.13.1

Total outdated agents: 2
"""


def server(source, collected="2026-11-14T09:00:00+09:00", apps=True):
    # what host_findings writes: "アプリ" is always there, an empty list when no folder was scanned
    info = {"OS": "Ubuntu 24.04", "アプリ": [{"name": "web", "dir": "/srv/web"}] if apps else []}
    return {"source": source, "group": "サーバ", "collected": collected,
            "assets": [{"name": source, "group": "サーバ", "info": info}], "findings": []}


def aws(source, collected="2026-11-14T09:00:00+09:00"):
    return {"source": source, "group": f"AWS {source}", "collected": collected, "assets": [], "findings": []}


class ParseAgentsTest(unittest.TestCase):
    def test_the_agents_and_their_state_without_the_manager_itself(self):
        self.assertEqual(scan_status.parse_agents(AGENTS),
                         {"kiz-server": "Active", "app01": "Disconnected", "web01": "Never connected"})


class ParseOutdatedTest(unittest.TestCase):
    def test_the_outdated_agents_and_their_version(self):
        self.assertEqual(scan_status.parse_outdated(OUTDATED), {"app01": "v4.14.8", "batch 2": "v4.13.1"})

    def test_none_outdated(self):
        self.assertEqual(scan_status.parse_outdated("All agents are updated.\n"), {})

    def test_an_answer_without_its_end_line_is_unknown_not_none(self):
        # agent_upgrade prints its errors on stdout and exits 0 (Wazuh's agent_upgrade.py)
        for text in ("Internal error: wazuh-db is not ready\n", "Error 2005: could not connect\n", "", AGENTS,
                     "002   app01   Wazuh v4.14.8\n"):
            with self.subTest(text=text):
                self.assertIsNone(scan_status.parse_outdated(text))
        self.assertEqual(scan_status.parse_outdated(AGENTS + OUTDATED), {"app01": "v4.14.8", "batch 2": "v4.13.1"})


class OutdatedRowsTest(unittest.TestCase):
    def test_an_older_agent_gets_the_scan_that_prints_the_line_to_run_there(self):
        agents = {"app01": "Active", "kiz-server": "Active"}
        rows = {r["name"]: r for r in scan_status.rows(agents, [server("app01"), server("kiz server")], NOW,
                                                       outdated={"app01": "v4.14.8", "kiz-server": "v4.14.8"})}
        self.assertEqual(rows["app01"]["problems"], ["the Wazuh agent's version (v4.14.8) is not kiz server's"])
        self.assertEqual(rows["app01"]["cmd"], "./kiz scan app01")
        self.assertEqual(rows["kiz-server"]["cmd"], "./kiz install")      # its line comes from ./kiz install

    def test_an_agent_that_does_not_connect_is_said_once(self):
        rows = scan_status.rows({"app01": "Disconnected"}, [server("app01")], NOW, outdated={"app01": "v4.14.8"})
        self.assertEqual(rows[0]["problems"], ["the Wazuh agent is disconnected"])

    def test_the_list_on_stdin_holds_both(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "app01.json").write_text(json.dumps(server("app01")))
            buf = io.StringIO()
            import sys
            old, sys.stdin = sys.stdin, io.StringIO(AGENTS.replace("Disconnected", "Active") + OUTDATED)
            try:
                with redirect_stdout(buf):
                    main(["scan-status", "--findings-dir", d, "--spool-dir", d])
            finally:
                sys.stdin = old
        self.assertIn("the Wazuh agent's version (v4.14.8) is not kiz server's", buf.getvalue())

    def test_versions_that_could_not_be_checked_are_said_with_what_to_check(self):
        out = scan_status.render(scan_status.rows({"app01": "Active"}, [server("app01")], NOW, outdated=None),
                                 color=False, agents_known=True, versions_known=False, check="./kiz server status")
        self.assertIn("the Wazuh agents' versions could not be checked", out)
        self.assertTrue(out.endswith("      ./kiz server status\n"))


class ZabbixRowsTest(unittest.TestCase):
    def rows(self, zabbix):
        return {r["name"]: r for r in scan_status.rows({"app01": "Active", "kiz-server": "Active"},
                                                      [server("app01"), server("kiz server")], NOW, zabbix=zabbix)}

    def test_a_server_without_a_zabbix_agent_gets_the_scan_that_prints_its_steps(self):
        r = self.rows({"kiz-server": "available"})["app01"]
        self.assertEqual(r["problems"], ["no Zabbix agent: no up/down or load monitoring"])
        self.assertEqual(r["cmd"], "./kiz scan app01")

    def test_an_agent_that_sends_nothing_is_said(self):
        r = self.rows({"kiz-server": "available", "app01": "unavailable"})["app01"]
        self.assertEqual(r["problems"], ["the Zabbix agent sends no data"])
        self.assertEqual(r["cmd"], "./kiz scan app01")                      # its steps: the line again

    def test_an_agent_that_has_sent_nothing_yet_gets_its_line(self):
        # "registered, no data" is also an agent that sends to kiz server's old address (the dev EC2 moved,
        # 2026-11-15): the line again re-points it; just set up, the user waits a minute or two
        r = self.rows({"kiz-server": "available", "app01": "unknown"})["app01"]
        self.assertEqual(r["problems"], ["the Zabbix agent has sent no data yet (just set up: wait a minute or two)"])
        self.assertEqual(r["cmd"], "./kiz scan app01")

    def test_a_server_on_the_key_every_server_shares_gets_its_line_again(self):
        # another server holding that key could send as it (2026-11-21): the line again gives it its own key
        rows = {r["name"]: r for r in scan_status.rows(
            {"app01": "Active", "kiz-server": "Active"}, [server("app01"), server("kiz server")], NOW,
            zabbix={"kiz-server": "available", "app01": "available"}, zabbix_shared={"app01"})}
        self.assertEqual(rows["app01"]["problems"],
                         ["the Zabbix agent sends with the key every server shares: another server could send as it"])
        self.assertEqual(rows["app01"]["cmd"], "./kiz scan app01")
        self.assertEqual(rows["kiz-server"]["problems"], [])

    def test_the_shared_key_is_said_from_the_list_on_stdin(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "app01.json").write_text(json.dumps(server("app01")))
            import sys
            text = (AGENTS.replace("Disconnected", "Active") + "All agents are updated.\n"
                    + "zabbix\tkiz-server\tavailable\nzabbix\tapp01\tavailable\nzabbix-shared\tapp01\n"
                    + "zabbix-hosts: complete\n")
            buf = io.StringIO()
            old, sys.stdin = sys.stdin, io.StringIO(text)
            try:
                with redirect_stdout(buf):
                    main(["scan-status", "--findings-dir", d, "--spool-dir", d])
            finally:
                sys.stdin = old
        self.assertIn("the key every server shares", buf.getvalue())

    def test_aws_has_no_zabbix_agent_to_miss(self):
        res = scan_status.rows({}, [{"source": "prod", "group": "AWS prod", "collected": NOW.isoformat()}], NOW,
                               zabbix={})
        self.assertEqual(res[0]["problems"], [])

    def test_a_server_with_both_agents_has_no_problem_and_unknown_says_nothing(self):
        self.assertEqual(self.rows({"kiz-server": "available", "app01": "available"})["app01"]["problems"], [])
        self.assertEqual(self.rows(None)["app01"]["problems"], [])

    def test_the_list_on_stdin_and_a_list_not_known_is_said(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "app01.json").write_text(json.dumps(server("app01")))
            import sys
            for text, want in ((AGENTS.replace("Disconnected", "Active") + "All agents are updated.\n"
                                + "zabbix\tkiz-server\tavailable\nzabbix-hosts: complete\n", "no Zabbix agent"),
                               (AGENTS.replace("Disconnected", "Active") + "All agents are updated.\n",
                                "the Zabbix agents could not be checked")):
                buf = io.StringIO()
                old, sys.stdin = sys.stdin, io.StringIO(text)
                try:
                    with redirect_stdout(buf):
                        main(["scan-status", "--findings-dir", d, "--spool-dir", d])
                finally:
                    sys.stdin = old
                self.assertIn(want, buf.getvalue())


class OutdatedAgentsCommandTest(unittest.TestCase):
    """./kiz update, at the end: the agents to upgrade, each with the command that says how."""

    def run_it(self, text, *args):
        import sys
        buf = io.StringIO()
        old, sys.stdin = sys.stdin, io.StringIO(text)
        try:
            with redirect_stdout(buf):
                code = main(["outdated-agents", *args])
        finally:
            sys.stdin = old
        return code, buf.getvalue()

    def test_each_outdated_agent_with_its_command(self):
        code, out = self.run_it("001   kiz-server   Wazuh v4.14.8\n" + OUTDATED)
        self.assertEqual(code, 0)
        self.assertIn("app01 (v4.14.8)", out)
        self.assertIn("      ./kiz scan app01\n", out)
        self.assertIn("      ./kiz scan 'batch 2'\n", out)
        self.assertIn("      ./kiz install\n", out)

    def test_nothing_when_every_agent_is_up_to_date(self):
        self.assertEqual(self.run_it("All agents are updated.\n"), (0, ""))

    def test_an_answer_that_is_no_list_fails(self):
        # ./kiz update then asks again, and says what to check
        code, out = self.run_it("Internal error: wazuh-db is not ready\n")
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")


class ZabbixHostsTest(unittest.TestCase):
    """The servers whose Zabbix agent reports to kiz server (kiz core zabbix-hosts, read-only token)."""

    class FakeAPI:
        """Like Zabbix: only the fields in output (and tags with selectTags), only the hosts the filter keeps."""
        def __init__(self, hosts):
            self.hosts, self.calls = hosts, []

        def call(self, method, params=None):
            self.calls.append((method, params))
            assert method == "host.get"
            want = set(params.get("output", [])) | {"hostid"}
            out = []
            for h in self.hosts:
                if any(str(h.get(k, "0")) != str(v) for k, v in (params.get("filter") or {}).items()):
                    continue
                row = {k: v for k, v in h.items() if k in want}
                if "selectTags" in params:
                    row["tags"] = h.get("tags", [])
                out.append(row)
            return out

    def test_one_line_per_host_with_whether_data_arrives_and_an_end_line(self):
        api = self.FakeAPI([{"host": "Zabbix server", "active_available": "1"},
                            {"host": "app01", "active_available": "2"},
                            {"host": "web01", "active_available": "0"},
                            {"host": "KIZ Wazuh alerts", "active_available": "0"}])
        text = scan_status.zabbix_lines(api)
        self.assertEqual(text.splitlines(), ["zabbix\tkiz-server\tavailable", "zabbix\tapp01\tunavailable",
                                             "zabbix\tweb01\tunknown", "zabbix-hosts: complete"])

    def test_a_disabled_host_is_left_out_and_missing_fields_would_show(self):
        api = self.FakeAPI([{"host": "app01", "active_available": "1"},
                            {"host": "old01", "active_available": "1", "status": "1"}])
        self.assertEqual(scan_status.zabbix_lines(api).splitlines(),
                         ["zabbix\tapp01\tavailable", "zabbix-hosts: complete"])

    MINE = {"tag": "managed-by", "value": "kiz"}

    def test_a_kiz_server_on_the_key_every_server_shares_is_listed(self):
        # its own key (./kiz agent-key --copy zabbix) carries the key's name in a tag: the read-only token
        # cannot read the key's name itself
        api = self.FakeAPI([
            {"host": "Zabbix server", "active_available": "1"},
            {"host": "app01", "active_available": "1", "tags": [self.MINE]},                       # shared key
            {"host": "app02", "active_available": "1",
             "tags": [self.MINE, {"tag": "kiz-psk-identity", "value": "kiz-0123456789abcdef"}]},   # its own
            {"host": "theirs", "active_available": "1", "tags": [{"tag": "team", "value": "a"}]},  # a person's
            {"host": "KIZ Wazuh alerts", "active_available": "0", "tags": [self.MINE]}])
        lines = scan_status.zabbix_lines(api).splitlines()
        self.assertEqual([l for l in lines if l.startswith("zabbix-shared")], ["zabbix-shared\tapp01"])
        self.assertEqual(lines[-1], "zabbix-hosts: complete")
        self.assertEqual(scan_status.parse_zabbix("\n".join(lines)),
                         {"kiz-server": "available", "app01": "available", "app02": "available", "theirs": "available"})
        self.assertEqual(scan_status.parse_zabbix_shared("\n".join(lines)), {"app01"})
        self.assertIsNone(scan_status.parse_zabbix_shared("zabbix-shared\tapp01\n"))   # no end line: not known

    def test_parse_knows_a_list_without_its_end_line_is_unknown(self):
        self.assertEqual(scan_status.parse_zabbix("zabbix\tapp01\tavailable\nzabbix-hosts: complete\n"),
                         {"app01": "available"})
        self.assertIsNone(scan_status.parse_zabbix("zabbix\tapp01\tavailable\n"))
        self.assertIsNone(scan_status.parse_zabbix(AGENTS))


class RowsTest(unittest.TestCase):
    def rows(self, results, agents=AGENTS):
        return {r["name"]: r for r in scan_status.rows(None if agents is None else scan_status.parse_agents(agents),
                                                      results, NOW)}

    def test_a_server_with_everything_has_no_problem(self):
        r = self.rows([server("kiz server")])["kiz-server"]      # kiz server is named as in ./kiz scan kiz-server
        self.assertEqual((r["checked"], r["problems"], r["cmd"]), ("2026-11-14", [], ""))

    def test_a_server_without_a_wazuh_agent_gets_the_scan_that_prints_the_line_to_run_there(self):
        r = self.rows([server("batch01")])["batch01"]
        self.assertIn("no Wazuh agent", r["problems"][0])
        self.assertEqual(r["cmd"], "./kiz scan batch01")

    def test_kiz_server_without_its_agent_is_told_to_run_install_again(self):
        r = self.rows([server("kiz server")], agents="   ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local\n")
        self.assertEqual(r["kiz-server"]["cmd"], "./kiz install")

    def test_an_agent_that_does_not_connect_is_named_with_its_state(self):
        rows = self.rows([server("app01")])
        self.assertEqual(rows["app01"]["problems"], ["the Wazuh agent is disconnected"])
        self.assertEqual(rows["app01"]["cmd"], "./kiz scan app01")
        self.assertEqual(rows["web01"]["problems"][0], "the Wazuh agent never connected")

    def test_an_agent_without_a_scan_is_listed_as_never_checked(self):
        r = self.rows([])["web01"]
        self.assertIsNone(r["checked"])
        self.assertIn("never scanned", r["problems"])
        self.assertEqual(r["cmd"], "./kiz scan web01")

    def test_a_server_whose_apps_were_never_given_says_what_to_type(self):
        r = self.rows([server("kiz server", apps=False)])["kiz-server"]
        self.assertEqual(r["problems"], ["only the OS was checked"])
        self.assertEqual(r["cmd"], "./kiz scan kiz-server <folder>")
        self.assertEqual(r["fill"][0], "<folder>")
        self.assertIn("kiz-server", r["fill"][1])

    def test_an_old_scan_is_said_with_its_age(self):
        r = self.rows([server("kiz server", collected="2026-11-01T09:00:00+09:00")])["kiz-server"]
        self.assertEqual(r["problems"], ["last scanned 13 days ago"])
        self.assertEqual(r["cmd"], "./kiz scan kiz-server /srv/web")        # its app too, not only the OS

    def test_kiz_server_never_scanned_gets_the_folder_to_type(self):
        # without a folder only the OS is read: the folder is what to type
        r = scan_status.rows({"kiz-server": "Active"}, [], NOW)[0]
        self.assertEqual(r["cmd"], "./kiz scan kiz-server <folder>")
        self.assertEqual(r["fill"][0], "<folder>")

    def test_kiz_servers_own_agent_that_does_not_connect_is_repaired_by_install(self):
        # ./kiz scan kiz-server does not look at the agent; ./kiz install prints its line
        r = self.rows([server("kiz server")], agents="   ID: 001, Name: kiz-server, IP: any, Disconnected\n")
        self.assertEqual(r["kiz-server"]["cmd"], "./kiz install")

    def test_an_aws_account_is_scanned_again_with_its_profile(self):
        rows = self.rows([aws("prod", collected="2026-10-01T09:00:00+09:00"), aws("dev")])
        self.assertEqual(rows["prod (AWS)"]["cmd"], "./kiz scan --aws prod")
        self.assertEqual(rows["dev (AWS)"]["problems"], [])        # no agent on an AWS account

    def test_when_the_agents_could_not_be_asked_no_server_is_said_to_lack_one(self):
        r = self.rows([server("batch01")], agents=None)["batch01"]
        self.assertEqual(r["problems"], [])

    def test_what_kiz_stores_itself_is_no_target(self):
        # found on real kiz servers: the kiz agents' host lines (2026-11-27), the new monitoring's cards (2027-01-02)
        own = self.sources_of_kiz_core()
        self.assertEqual(findings.OWN_SOURCES, own)   # no more either: a server of that name could not be scanned
        rows = self.rows([server("app01"), *({**server(s), "assets": []} for s in own)], agents=None)
        self.assertEqual(list(rows), ["app01"])

    def sources_of_kiz_core(self):
        """the SOURCE of every module of kiz_core that stores findings of its own: a new one is not forgotten"""
        found = (re.search(r'^SOURCE = "([^"]+)"', f.read_text(encoding="utf-8"), re.M)
                 for f in Path(scan_status.__file__).parent.rglob("*.py"))
        return {m[1] for m in found if m}

    def test_a_name_that_would_break_the_command_is_quoted(self):
        r = self.rows([server("a b;id", apps=False)], agents=None)["a b;id"]
        self.assertEqual(r["cmd"], "./kiz scan 'a b;id' <folder>")


class RenderTest(unittest.TestCase):
    def test_one_line_per_target_and_the_command_below_a_problem(self):
        rows = scan_status.rows(scan_status.parse_agents(AGENTS), [server("kiz server"), server("app01")], NOW)
        out = scan_status.render(rows, color=False, agents_known=True)
        lines = out.splitlines()
        self.assertEqual(lines[0].split(), ["TARGET", "SCANNED"])
        kiz = next(l for l in lines if l.startswith("kiz-server"))
        self.assertEqual(kiz.split(), ["kiz-server", "2026-11-14"])
        i = next(n for n, l in enumerate(lines) if l.startswith("app01"))
        self.assertIn("the Wazuh agent is disconnected", lines[i])
        self.assertEqual(lines[i + 1], "      ./kiz scan app01")

    def test_problems_are_yellow_and_commands_cyan(self):
        rows = scan_status.rows(scan_status.parse_agents(AGENTS), [server("app01", apps=False)], NOW)
        out = scan_status.render(rows, color=True, agents_known=True)
        self.assertIn("\033[1;33mthe Wazuh agent is disconnected", out)
        self.assertIn("\033[36m./kiz scan app01", out)
        plain = scan_status.render(rows, color=False, agents_known=True)
        self.assertNotIn("\033[", plain)

    def test_no_target_yet_says_how_to_add_one(self):
        out = scan_status.render([], color=False, agents_known=True)
        self.assertIn("./kiz scan <ssh name>", out)
        self.assertIn("<ssh name>: ", out)

    def test_agents_not_asked_is_said_even_with_no_results(self):
        # registered servers would otherwise hide behind "No targets yet" (codex review 2026-11-14)
        out = scan_status.render([], color=False, agents_known=False, check="./kiz server status")
        self.assertIn("Wazuh agents could not be checked", out)
        self.assertNotIn("No targets yet", out)
        self.assertIn("      ./kiz server status\n", out)                    # what to check next
        self.assertIn("      ./kiz scan <ssh name>\n", out)                  # and how to add a server

    def test_agents_not_asked_is_said_once(self):
        out = scan_status.render(scan_status.rows(None, [server("app01")], NOW), color=False, agents_known=False,
                                 check="./kiz status")
        self.assertEqual(out.count("Wazuh agents could not be checked"), 1)
        self.assertTrue(out.endswith("      ./kiz status\n"))

    def test_the_check_command_comes_from_the_command_line(self):
        sys_stdin = io.StringIO("")
        import sys
        old, sys.stdin = sys.stdin, sys_stdin
        buf = io.StringIO()
        try:
            with tempfile.TemporaryDirectory() as d, redirect_stdout(buf):
                main(["scan-status", "--no-agents", "--from-pc", "--findings-dir", d])
        finally:
            sys.stdin = old
        self.assertIn("      ./kiz server status\n", buf.getvalue())


class StaleAppsAndRegionsTest(unittest.TestCase):
    """A scan replaces only what it read: an app or a region not read for a week is named, with the scan that
    reads it again (the target's own last scan may be today)."""

    OLD = "2026-11-01T09:00:00+09:00"

    def row(self, res, name="app01"):
        listed = scan_status.rows({"app01": "Active", "kiz-server": "Active"}, [res], NOW,
                                  zabbix={"app01": "available", "kiz-server": "available"})
        return {r["name"]: r for r in listed}[name]

    def test_apps_not_checked_for_a_week_are_named_with_the_folder_that_holds_them(self):
        res = server("app01")
        res["assets"][0]["info"]["アプリ"] = [{"dir": "/home/w/scripts/a", "checked": self.OLD},
                                              {"dir": "/home/w/scripts/b/front", "checked": self.OLD},
                                              {"dir": "/srv/new", "checked": NOW.isoformat()}]
        r = self.row(res)
        self.assertEqual(r["problems"], ["2 apps last checked 13 days ago"])
        self.assertEqual(r["cmd"], "./kiz scan app01 /home/w/scripts")

    def test_stale_apps_with_nothing_in_common_are_each_given(self):
        res = server("app01")
        res["assets"][0]["info"]["アプリ"] = [{"dir": "/srv/a", "checked": self.OLD}, {"dir": "/opt/b", "checked": self.OLD}]
        self.assertEqual(self.row(res)["cmd"], "./kiz scan app01 /opt/b /srv/a")

    def test_a_common_folder_too_far_above_an_app_is_not_given(self):
        # the scan looks 5 folders down for apps: the deep one would be dropped, not checked
        res = server("app01")
        deep = "/srv/1/2/3/4/5/6/app"
        res["assets"][0]["info"]["アプリ"] = [{"dir": deep, "checked": self.OLD}, {"dir": "/srv/b", "checked": self.OLD}]
        self.assertEqual(self.row(res)["cmd"], f"./kiz scan app01 {deep} /srv/b")

    def test_an_old_server_scan_names_its_apps_too(self):
        # ./kiz scan app01 alone reads only the OS: the command must read the apps again as well
        res = server("app01", collected=self.OLD)
        res["assets"][0]["info"]["アプリ"] = [{"dir": "/srv/a", "checked": self.OLD}, {"dir": "/srv/b", "checked": self.OLD}]
        r = self.row(res)
        self.assertIn("last scanned 13 days ago", r["problems"])
        self.assertEqual(r["cmd"], "./kiz scan app01 /srv")

    def test_regions_not_checked_for_a_week_are_named_with_their_scan(self):
        res = aws("prod")
        res["regions"] = {"ap-northeast-1": NOW.isoformat(), "us-east-1": self.OLD, "eu-west-1": self.OLD}
        r = self.row(res, "prod (AWS)")
        self.assertEqual(r["problems"], ["2 regions last checked 13 days ago"])
        self.assertEqual(r["cmd"], "./kiz scan --aws prod eu-west-1 us-east-1")

    def test_an_old_account_scan_names_every_region_it_has(self):
        # ./kiz scan --aws prod alone reads only the profile's region
        res = aws("prod", collected=self.OLD)
        res["regions"] = {"ap-northeast-1": self.OLD, "us-east-1": self.OLD}
        r = self.row(res, "prod (AWS)")
        self.assertIn("last scanned 13 days ago", r["problems"])
        self.assertEqual(r["cmd"], "./kiz scan --aws prod ap-northeast-1 us-east-1")


class CommandTest(unittest.TestCase):
    def test_reads_the_agent_list_on_stdin_and_the_stored_results(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "app01.json").write_text(json.dumps(server("app01")))
            for own, group in (("kiz-metrics", "kiz"), ("kiz-otel", "サーバ")):      # as kiz server stores them
                (Path(d) / f"{own}.json").write_text(json.dumps({
                    "source": own, "group": group, "collected": "2026-11-14T09:00:00+09:00", "findings": [],
                    "inventory": [], "assets": []}))
            buf = io.StringIO()
            import sys
            old = sys.stdin
            sys.stdin = io.StringIO(AGENTS)
            try:
                with redirect_stdout(buf):
                    code = main(["scan-status", "--findings-dir", d, "--spool-dir", d])
            finally:
                sys.stdin = old
        self.assertEqual(code, 0)
        self.assertIn("the Wazuh agent is disconnected", buf.getvalue())
        self.assertIn("web01", buf.getvalue())
        self.assertNotIn("kiz-metrics", buf.getvalue())
        self.assertNotIn("kiz-otel", buf.getvalue())


def spool_with(root, agent_id, name, at, agent=scan_status.KIZ_AGENT_VERSION, status="ok", skip=None):
    """what wazuh-forward keeps for ./kiz scan: the last done line's time, kiz agent and status (wazuh.Spool)"""
    d = root / agent_id
    d.mkdir(parents=True, exist_ok=True)
    (d / "last.json").write_text(json.dumps({"at": at, "name": name, "status": status,
                                             "skip": scan_status.skip_hash([]) if skip is None else skip,
                                             **({"agent": agent} if agent is not None else {})}))


EMPTY = hashlib.sha256(b"").hexdigest()[:16]


class KizAgentReportsTest(unittest.TestCase):
    """What the kiz agents sent (wazuh-forward's spool): ./kiz scan says which servers' kiz agent has not reported."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())

    def test_the_last_report_per_agent(self):
        spool_with(self.root, "005", "kiz-server", 300.0)
        spool_with(self.root, "004", "app01", 100.0)
        (self.root / "004" / "2026-11-14.jsonl").write_text("x" * 1000)        # the days are not read
        self.assertEqual(scan_status.kiz_agent_reports(self.root),
                         {"005": {"name": "kiz-server", "last": 300.0, "agent": scan_status.KIZ_AGENT_VERSION, "status": "ok", "skip": EMPTY},
                          "004": {"name": "app01", "last": 100.0, "agent": scan_status.KIZ_AGENT_VERSION, "status": "ok", "skip": EMPTY}})

    def test_a_record_from_before_kiz_kept_the_agent_is_an_agent_of_no_known_version(self):
        spool_with(self.root, "005", "kiz-server", 300.0, agent=None)
        self.assertEqual(scan_status.kiz_agent_reports(self.root), {"005": {"name": "kiz-server", "last": 300.0, "agent": "", "status": "ok", "skip": EMPTY}})

    def test_a_record_that_cannot_be_read_is_no_report(self):
        for text in ('{"at": "x"', '{"at":' + "[" * 100000 + "]" * 100000 + "}", '[]'):
            spool_with(self.root, "005", "kiz-server", 1.0)
            (self.root / "005" / "last.json").write_text(text)
            self.assertEqual(scan_status.kiz_agent_reports(self.root), {})

    def test_no_spool_is_not_known(self):
        self.assertIsNone(scan_status.kiz_agent_reports(self.root / "missing"))

    def test_the_ids_of_the_agents(self):
        self.assertEqual(scan_status.parse_agent_ids(AGENTS), {"kiz-server": "001", "app01": "002", "web01": "003"})


class KizAgentRowsTest(unittest.TestCase):
    AGENTS = {"app01": "Active", "kiz-server": "Active"}
    IDS = {"app01": "002", "kiz-server": "001"}

    def rows(self, reports, agents=None):
        return {r["name"]: r for r in scan_status.rows(agents or self.AGENTS, [server("app01"), server("kiz server")],
                                                      NOW, reports=reports, ids=self.IDS)}

    def test_a_connected_server_whose_kiz_agent_never_reported_gets_its_line(self):
        r = self.rows({"001": {"name": "kiz-server", "last": NOW.timestamp() - 3600, "agent": scan_status.KIZ_AGENT_VERSION, "skip": EMPTY}})
        self.assertEqual(r["app01"]["problems"], ["no report from the kiz agent yet"])
        self.assertEqual(r["app01"]["cmd"], "./kiz scan app01")
        self.assertEqual(r["kiz-server"]["problems"], [])

    def test_no_report_for_26_hours_is_said_with_the_line(self):
        r = self.rows({"001": {"name": "kiz-server", "last": NOW.timestamp() - 27 * 3600, "agent": scan_status.KIZ_AGENT_VERSION, "skip": EMPTY},
                       "002": {"name": "app01", "last": NOW.timestamp() - 25 * 3600, "agent": scan_status.KIZ_AGENT_VERSION, "skip": EMPTY}})
        self.assertEqual(r["kiz-server"]["problems"], ["no report from the kiz agent for 27 hours"])
        self.assertEqual(r["kiz-server"]["cmd"], "./kiz install")
        self.assertEqual(r["app01"]["problems"], [])

    def test_a_kiz_agent_from_before_it_sent_the_server_s_line_gets_its_line(self):
        # version 1 looks for secret values, but sends no restart, kernel or containers (the host line)
        r = self.rows({"001": {"name": "kiz-server", "last": NOW.timestamp() - 3600, "agent": "1", "skip": EMPTY},
                       "002": {"name": "app01", "last": NOW.timestamp() - 3600, "agent": "1", "skip": EMPTY}})
        for name, cmd in (("kiz-server", "./kiz install"), ("app01", "./kiz scan app01")):
            self.assertEqual(r[name]["problems"], ["the kiz agent is an older version that does not send whether "
                                                   "the server needs a restart, nor its containers"])
            self.assertTrue(r[name]["cmd"].startswith(cmd), r[name]["cmd"])

    def test_a_kiz_agent_from_before_kiz_server_scanned_its_apps_files_gets_its_line(self):
        # version 2 sends the server's line, but its apps' files in forms kiz server does not scan (none, or whole
        # Docker files: docs/decisions.md 74.)
        r = self.rows({"001": {"name": "kiz-server", "last": NOW.timestamp() - 3600, "agent": "2", "skip": EMPTY},
                       "002": {"name": "app01", "last": NOW.timestamp() - 3600, "agent": scan_status.KIZ_AGENT_VERSION, "skip": EMPTY}})
        self.assertEqual(scan_status.KIZ_AGENT_VERSION, "5")
        self.assertEqual(r["kiz-server"]["problems"],
                         ["the kiz agent is an older version whose apps' lock files kiz server does not check"])
        self.assertEqual(r["kiz-server"]["cmd"], "./kiz install")
        self.assertEqual(r["app01"]["problems"], [])

    def test_a_server_set_up_before_the_wazuh_agent_refused_commands_gets_its_line(self):
        # version 4 sends all of it; only setting the server up again writes the Wazuh agent's settings
        r = self.rows({"001": {"name": "kiz-server", "last": NOW.timestamp() - 3600, "agent": "4", "skip": EMPTY},
                       "002": {"name": "app01", "last": NOW.timestamp() - 3600, "agent": "4", "skip": EMPTY}})
        for name, cmd in (("kiz-server", "./kiz install"), ("app01", "./kiz scan app01")):
            self.assertEqual(r[name]["problems"],
                             ["its agents were set up by an older kiz, without this one's security settings"])
            self.assertEqual(r[name]["cmd"], cmd)

    def test_a_version_3_kiz_agent_that_sends_no_os_package_list_gets_its_line(self):
        # version 3 sends its apps' files, not the OS package list (docs/decisions.md 78.)
        r = self.rows({"001": {"name": "kiz-server", "last": NOW.timestamp() - 3600, "agent": "3", "skip": EMPTY},
                       "002": {"name": "app01", "last": NOW.timestamp() - 3600, "agent": scan_status.KIZ_AGENT_VERSION, "skip": EMPTY}})
        self.assertEqual(r["kiz-server"]["problems"], ["the kiz agent is an older version that does not send the OS package list"])
        self.assertEqual(r["kiz-server"]["cmd"], "./kiz install")
        self.assertEqual(r["app01"]["problems"], [])

    def test_the_apps_kiz_server_could_not_check_are_said_and_the_apps_source_is_no_row(self):
        reports = {i: {"name": n, "last": NOW.timestamp() - 3600, "agent": scan_status.KIZ_AGENT_VERSION, "skip": EMPTY}
                   for n, i in self.IDS.items()}
        said = {"not_whole": "the kiz agent's newest report of the apps was not whole after 2 hours (the one before it is shown)",
                "unreadable": "kiz server could not read part of the kiz agent's reports of the apps (the last results are shown)",
                "scan_failed": "kiz server's vulnerability scan of the apps failed (tried again every hour; the last results are shown)",
                "not_written": "kiz server could not write the apps' files for the scan (is its disk full?; the last results are shown)"}
        for state, text in said.items():
            with self.subTest(state=state):
                apps = {"source": "kiz-agent-apps", "group": "サーバ", "collected": "2026-11-14T09:00:00+09:00", "findings": [],
                        "assets": [{"name": "app01", "group": "サーバ", "agent": "002", "appsState": state, "info": {}},
                                   {"name": "kiz server", "group": "サーバ", "agent": "001", "appsState": "scanned", "info": {}}]}
                r = {x["name"]: x for x in scan_status.rows(self.AGENTS, [server("app01"), server("kiz server"), apps], NOW,
                                                             reports=reports, ids=self.IDS)}
                self.assertEqual(sorted(r), ["app01", "kiz-server"])
                self.assertEqual(r["app01"]["problems"], [text])
                self.assertEqual(r["kiz-server"]["problems"], [])

    def test_a_kiz_agent_from_before_it_looked_for_secret_values_gets_its_line(self):
        # its line put the stub there (it only said it ran): it reports, but looks for nothing
        for agent in ("stub-1", ""):
            with self.subTest(agent=agent):
                r = self.rows({"001": {"name": "kiz-server", "last": NOW.timestamp() - 3600, "agent": agent, "skip": EMPTY},
                               "002": {"name": "app01", "last": NOW.timestamp() - 3600, "agent": scan_status.KIZ_AGENT_VERSION, "skip": EMPTY}})
                self.assertEqual(r["kiz-server"]["problems"],
                                 ["the kiz agent is an older version that does not look for secret values"])
                self.assertEqual(r["kiz-server"]["cmd"], "./kiz install")
                self.assertEqual(r["app01"]["problems"], [])
        # a target's stub: its line comes from a scan of it; an old one silent for long: said once, as silent
        r = self.rows({"002": {"name": "app01", "last": NOW.timestamp() - 3600, "agent": "stub-1", "skip": EMPTY},
                       "001": {"name": "kiz-server", "last": NOW.timestamp() - 30 * 3600, "agent": "stub-1", "skip": EMPTY}})
        self.assertEqual(r["app01"]["problems"], ["the kiz agent is an older version that does not look for secret values"])
        self.assertEqual(r["app01"]["cmd"], "./kiz scan app01")
        self.assertEqual(r["kiz-server"]["problems"], ["no report from the kiz agent for 30 hours"])

    def test_a_kiz_agent_that_could_not_look_is_said_with_why_and_what_to_do(self):
        now = NOW.timestamp() - 3600
        for status, said, fix in (
                ("no_scanner", "the kiz agent could not look for secret values: Betterleaks is not installed "
                               "(the line could not download it from github.com)", True),
                ("bad_hash", "the kiz agent could not look for secret values: its files changed after the line put them there", True),
                ("no_isolation", "the kiz agent could not look for secret values: this server cannot run Betterleaks "
                                 "without network and as each app's owner (unshare and setpriv)", False),
                ("no_key", "the kiz agent could not look for secret values: it could not write /var/lib/kiz-agent", False),
                ("no_state", "the kiz agent could not look for secret values: it could not write /var/lib/kiz-agent", False)):
            with self.subTest(status=status):
                r = self.rows({"002": {"name": "app01", "last": now, "agent": scan_status.KIZ_AGENT_VERSION, "status": status, "skip": EMPTY},
                               "001": {"name": "kiz-server", "last": now, "agent": scan_status.KIZ_AGENT_VERSION, "status": "ok", "skip": EMPTY}})
                self.assertEqual(r["app01"]["problems"], [said])
                self.assertEqual(r["app01"]["cmd"], "./kiz scan app01" if fix else "")
                self.assertEqual(r["kiz-server"]["problems"], [])
        # it looked, even if not at everything: the cards say the rest (D2)
        for status in ("ok", "find_incomplete", "out_of_time", ""):
            r = self.rows({"002": {"name": "app01", "last": now, "agent": scan_status.KIZ_AGENT_VERSION, "status": status, "skip": EMPTY}})
            self.assertEqual(r["app01"]["problems"], [], status)

    def test_a_kiz_agent_with_another_list_of_files_to_skip_gets_its_line(self):
        # config/kiz.toml [secrets] skip changed after the line ran there: the agent reads the old list
        now = NOW.timestamp() - 3600
        reports = {"002": {"name": "app01", "last": now, "agent": scan_status.KIZ_AGENT_VERSION, "status": "ok", "skip": EMPTY},
                   "001": {"name": "kiz-server", "last": now, "agent": scan_status.KIZ_AGENT_VERSION, "status": "ok",
                           "skip": scan_status.skip_hash([".env.prd"])}}
        r = {x["name"]: x for x in scan_status.rows(self.AGENTS, [server("app01"), server("kiz server")], NOW,
                                                    reports=reports, ids=self.IDS, skip=[".env.prd"])}
        self.assertEqual(r["app01"]["problems"],
                         ["the kiz agent uses an older list of files to skip (config/kiz.toml [secrets] skip)"])
        self.assertEqual(r["app01"]["cmd"], "./kiz scan app01")
        self.assertEqual(r["kiz-server"]["problems"], [])
        # an agent that says no list (the one before it did) is an older agent, not another list
        r = {x["name"]: x for x in scan_status.rows(self.AGENTS, [server("app01")], NOW, ids=self.IDS, skip=[],
                                                    reports={"002": {**reports["002"], "skip": ""}})}
        self.assertEqual(r["app01"]["problems"], ["the kiz agent is an older version that does not look for secret values"])
        # the list not known (config/kiz.toml could not be read): not compared
        r = {x["name"]: x for x in scan_status.rows(self.AGENTS, [server("app01")], NOW, reports=reports, ids=self.IDS)}
        self.assertEqual(r["app01"]["problems"], [])
        self.assertEqual(scan_status.skip_hash([".env.prd", "master.key"]),
                         hashlib.sha256(b".env.prd\nmaster.key\n").hexdigest()[:16])

    def test_reported_compares_the_list_of_files_to_skip_of_kiz_servers_settings(self):
        import sys, time, contextlib
        from unittest import mock
        example = Path(__file__).resolve().parents[2] / "config" / "kiz.example.toml"
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "kiz.toml"
            cfg.write_text(example.read_text().replace("skip = []", 'skip = [".env.prd"]'))
            spool_with(Path(d), "001", "kiz-server", time.time() - 3600)
            outs = []
            for config in (cfg, Path(d) / "missing.toml"):
                old, sys.stdin = sys.stdin, io.StringIO(AGENTS)
                buf = io.StringIO()
                try:
                    with mock.patch.dict("os.environ", {"TEAMS_SEC_URL": ""}), redirect_stdout(buf), \
                            contextlib.redirect_stderr(io.StringIO()):
                        main(["--config", str(config), "kiz-agent-reported", "kiz-server", "--spool-dir", d])
                finally:
                    sys.stdin = old
                outs.append(buf.getvalue().strip())
        self.assertEqual(outs, ["kiz-reported=skip", "kiz-reported=ok"])   # settings not readable: not compared

    def test_reported_says_why_it_could_not_look(self):
        import sys, time
        with tempfile.TemporaryDirectory() as d:
            spool_with(Path(d), "001", "kiz-server", time.time() - 3600, status="no_scanner")
            old, sys.stdin = sys.stdin, io.StringIO(AGENTS)
            buf = io.StringIO()
            try:
                with redirect_stdout(buf):
                    main(["kiz-agent-reported", "kiz-server", "--spool-dir", d])
            finally:
                sys.stdin = old
        self.assertEqual(buf.getvalue().strip(), "kiz-reported=cannot:no_scanner")

    def test_the_version_kiz_server_expects_is_the_one_the_kiz_agent_prints(self):
        agent = (Path(__file__).resolve().parents[2] / "scripts" / "kiz-agent").read_text()
        printed = set(re.findall(r'"agent":"([^"]*)"', agent))
        self.assertEqual(printed, {scan_status.KIZ_AGENT_VERSION})

    def test_what_wazuh_forward_kept_from_a_stub_is_read_as_old(self):
        # the layers joined: the spool as wazuh.Spool writes it from the stub's done line (and a skipped one)
        import sys
        from kiz_core import wazuh
        with tempfile.TemporaryDirectory() as d:
            spool = wazuh.Spool(Path(d))
            at = "%sT01:00:00.000+0000" % datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
            for i, data in enumerate(({"kiz": "agent", "v": "1", "type": "done", "run": "0" * 16, "agent": "stub-1", "skip": EMPTY},
                                      {"kiz": "agent", "v": "1", "type": "done", "run": "1" * 16, "agent": "stub-1",
                                       "skipped": "hourly"})):
                spool.feed([json.dumps({"timestamp": at, "id": f"1.{i}", "location": "command_kiz-agent",
                                        "agent": {"id": "001", "name": "kiz-server"},
                                        "rule": {"id": "100500", "level": 3, "groups": ["kiz_agent"]},
                                        "data": data})])
            old, sys.stdin = sys.stdin, io.StringIO(AGENTS)
            buf = io.StringIO()
            try:
                with redirect_stdout(buf):
                    main(["kiz-agent-reported", "kiz-server", "--spool-dir", d])
            finally:
                sys.stdin = old
        self.assertEqual(buf.getvalue().strip(), "kiz-reported=old")

    def test_a_report_of_an_earlier_registration_with_the_same_name_does_not_count(self):
        r = self.rows({"009": {"name": "app01", "last": NOW.timestamp()}})
        self.assertEqual(r["app01"]["problems"], ["no report from the kiz agent yet"])

    def test_a_disconnected_wazuh_agent_is_said_once_not_also_the_kiz_agent(self):
        r = self.rows({}, agents={"app01": "Disconnected", "kiz-server": "Active"})
        self.assertEqual(r["app01"]["problems"], ["the Wazuh agent is disconnected"])

    def test_reports_not_known_say_nothing_per_server(self):
        self.assertEqual(self.rows(None)["app01"]["problems"], [])

    def test_the_command_reads_the_spool(self):
        import sys
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "app01.json").write_text(json.dumps(server("app01")))
            spool_with(Path(d), "002", "app01", datetime.datetime.now().timestamp() - 30 * 3600 - 60)
            buf = io.StringIO()
            old, sys.stdin = sys.stdin, io.StringIO(AGENTS.replace("Disconnected", "Active"))
            try:
                with redirect_stdout(buf):
                    main(["scan-status", "--findings-dir", d, "--spool-dir", d])
            finally:
                sys.stdin = old
        self.assertIn("no report from the kiz agent for 30 hours", buf.getvalue())

    def reported(self, name, reports_at=None, agent=scan_status.KIZ_AGENT_VERSION):
        import sys
        with tempfile.TemporaryDirectory() as d:
            if reports_at is not None:
                spool_with(Path(d), "001", "kiz-server", reports_at, agent=agent)
            old, sys.stdin = sys.stdin, io.StringIO(AGENTS)
            try:
                return main(["kiz-agent-reported", name, "--spool-dir", d])
            finally:
                sys.stdin = old

    def test_reported_prints_its_answer_and_exits_0_when_it_answered(self):
        # the exit status alone cannot tell "never" from a stopped kiz-core (docker exec exits 1 too)
        import time
        for name, at, want in (("kiz-server", None, "kiz-reported=never"),
                               ("kiz-server", time.time() - 30 * 3600 - 60, "kiz-reported=stale:30"),
                               ("kiz-server", time.time() - 3600, "kiz-reported=ok"),
                               ("app01", None, "kiz-reported=not-connected")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(self.reported(name, reports_at=at), 0)
            self.assertEqual(buf.getvalue().strip(), want, name)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(self.reported("kiz-server", reports_at=time.time() - 3600, agent="stub-1"), 0)
        self.assertEqual(buf.getvalue().strip(), "kiz-reported=old")

    def test_a_filebeat_without_kizs_filter_is_said(self):
        import sys
        with tempfile.TemporaryDirectory() as d:
            for tail, said in (("kiz-filebeat: missing\n", True), ("kiz-filebeat: ok\n", False), ("", False),
                               ("kiz-filebeat: unknown\n", False)):
                buf = io.StringIO()
                old, sys.stdin = sys.stdin, io.StringIO(AGENTS + tail)
                try:
                    with redirect_stdout(buf):
                        main(["scan-status", "--findings-dir", d, "--spool-dir", d])
                finally:
                    sys.stdin = old
                self.assertEqual("the kiz agents' lines reach Wazuh's search database" in buf.getvalue(), said, tail)

    def test_a_filebeat_that_could_not_be_asked_is_said_as_not_checked(self):
        import sys
        with tempfile.TemporaryDirectory() as d:
            buf = io.StringIO()
            old, sys.stdin = sys.stdin, io.StringIO(AGENTS + "kiz-filebeat: unknown\n")
            try:
                with redirect_stdout(buf):
                    main(["scan-status", "--findings-dir", d, "--spool-dir", d])
            finally:
                sys.stdin = old
        self.assertIn("kiz's filter in Wazuh's Filebeat settings could not be checked", buf.getvalue())

    def test_render_says_when_the_reports_could_not_be_read(self):
        out = scan_status.render([], color=False, agents_known=True, reports_known=False)
        self.assertIn("the kiz agents' reports could not be checked", out)


if __name__ == "__main__":
    unittest.main()

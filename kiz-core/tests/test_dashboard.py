import shlex
import tempfile
import re
import subprocess
import time
import unittest
from pathlib import Path

from kiz_core import sources, sca, i18n, metrics
from kiz_core.dashboard import collect, runbook
from kiz_core.zabbix import dashuser
from kiz_core.findings import build

NOW = int(time.time())


class FakeAPI:
    def __init__(self, hosts, problems, triggers, items=(), trends=(), history=()):
        self.hosts, self.problems, self.triggers = hosts, problems, triggers
        self.items, self.trends_rows, self.history_rows = list(items), list(trends), list(history)
        self.calls = []

    def call(self, method, params=None):
        self.calls.append(method)
        p = params or {}
        if method == "host.get":   # like Zabbix: only the fields asked for, only the hosts the filter keeps
            keep = set(p.get("output", [])) | {"hostid"}
            keep |= {"interfaces"} if "selectInterfaces" in p else set()
            keep |= {"hostgroups"} if "selectHostGroups" in p else set()
            return [{k: v for k, v in h.items() if k in keep} for h in self.hosts
                    if all(str(h.get(k, "0")) == str(v) for k, v in (p.get("filter") or {}).items())]
        if method == "problem.get":
            return self.problems
        if method == "trigger.get":   # monitored: enabled trigger, item and host (like Zabbix)
            return [t for t in self.triggers if t["triggerid"] in p["triggerids"]
                    and not (p.get("monitored") and t.get("_disabled"))]
        if method == "item.get":   # like Zabbix: only the keys the filter asks for
            keys = (p.get("filter") or {}).get("key_")
            keys = None if keys is None else ([keys] if isinstance(keys, str) else list(keys))
            return [i for i in self.items if keys is None or i.get("key_") in keys]
        if method == "trend.get":
            return [r for r in self.trends_rows if r["itemid"] in p["itemids"]]
        if method == "history.get":
            # like Zabbix 8.0 (asked on kiz server, 2027-01-01): from time_from, values that start with one of search's
            find = (p.get("search") or {}).get("value")
            rows = [r for r in self.history_rows if r["itemid"] in p["itemids"] and int(r["clock"]) >= p.get("time_from", 0)
                    and (find is None or (p.get("startSearch") and p.get("searchByAny") and r["value"].startswith(tuple(find))))]
            return sorted(rows, key=lambda r: int(r["clock"]), reverse=p.get("sortorder") == "DESC")[:p.get("limit")]
        raise AssertionError(method)


def host(i, group="KIZ/Linux"):
    return {"hostid": str(i), "host": f"web-{i:02d}", "name": f"web-{i:02d}", "hostgroups": [{"name": group}]}


def trig(tid, desc, hosts, prio="4", tags=()):
    return {"triggerid": tid, "description": desc, "comments": "why", "priority": prio,
            "hosts": [{"hostid": str(h), "host": f"web-{h:02d}", "name": f"web-{h:02d}"} for h in hosts],
            "tags": list(tags), "items": [{"name": "Free", "lastvalue": "3", "units": "%"}]}


def prob(eid, tid, sev, name):
    return {"eventid": str(eid), "objectid": tid, "clock": str(NOW - 600), "severity": sev,
            "name": name, "acknowledged": "0", "opdata": ""}


class ClassifyTest(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(runbook.classify("KIZ: Wazuh dashboard is down", []), "down")
        self.assertEqual(runbook.classify("Linux: Zabbix agent is not available", []), "down")
        self.assertEqual(runbook.classify("FS [/]: Space is critically low", []), "disk")
        self.assertEqual(runbook.classify("High CPU utilization", []), "resource")
        self.assertEqual(runbook.classify("x", [{"tag": "scope", "value": "security"}]), "security")
        self.assertEqual(runbook.classify("Something odd", []), "other")

    def test_wazuh_alert_says_where_to_look(self):
        g = runbook.guidance("security", "Wazuh: high alert (level 10-11)", "KIZ Wazuh alerts", False)
        texts = " ".join(s["text"] for s in g["steps"])
        self.assertIn("ssh kiz", texts)                               # where: the PC, through the tunnel
        self.assertIn("admin", texts)
        self.assertNotRegex(texts, "(?i)threat hunting|discover|まとめて")   # no screen's menu or way of use: the URL opens the list
        [link] = [s["cmd"] for s in g["steps"] if s["cmd"].startswith("http")]
        self.assertIn("data.srcip", link)   # where they came from: the IP the last step says to stop
        self.assertIn("KIZ_WAZUH_ADMIN_PASSWORD", texts)              # the line of kiz's own .env
        # the card's band only: the screen lists every level (3 to 6 too, which kiz does not send)
        self.assertIn("http://localhost:5492/app/data-explorer/discover#?_a=(discover:(columns:!(agent.name,rule.level,rule.description,data.srcip),isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))&_g=(time:(from:now-30m,to:now))&_q=(query:(language:kuery,query:'rule.level>=10%20and%20rule.level<=11'))",
                      [s["cmd"] for s in g["steps"]])
        self.assertIn("30 分", g["verify"])

    def test_wazuhs_card_cause_names_no_screen_menu(self):
        from kiz_core.zabbix import wazuhmon
        t = trig("20", "Wazuh: critical alert (level 12+)", [1], tags=[{"tag": "scope", "value": "security"}])
        t["comments"] = wazuhmon.COMMENT.format(range="レベル 12 以上", window="30 分")   # as bootstrap writes it
        g = collect.state(FakeAPI([host(1)], [prob(1, "20", "5", "Wazuh: critical alert (level 12+)")], [t]))["groups"][0]
        self.assertNotRegex(g["cause"], "(?i)threat hunting")
        self.assertIn("rule.level>=12'))", " ".join(s["cmd"] for s in g["steps"]))

    def test_a_card_of_zabbixs_own_security_trigger_offers_no_wazuh_link(self):
        # Zabbix's Linux template tags /etc/passwd changes scope=security: Wazuh's alerts list has nothing for it
        g = runbook.guidance("security", "Linux: /etc/passwd has been changed", "web-01", False)
        self.assertFalse([s for s in g["steps"] if "localhost:5492" in s["cmd"] + s["text"]])

    def test_the_link_follows_the_trigger_window(self):
        from unittest import mock
        from kiz_core.zabbix import wazuhmon
        with mock.patch.object(wazuhmon, "WINDOW", "60m"):
            g = runbook.guidance("security", "Wazuh: high alert (level 10-11)", "KIZ Wazuh alerts", False, since=7200)
        self.assertIn("from:'1970-01-01T01:00:00.000Z'", " ".join(s["cmd"] for s in g["steps"]))
        self.assertIn("60 分前から", " ".join(s["text"] for s in g["steps"]))

    def test_wazuh_alerts_open_from_30_minutes_before_the_problem_came(self):
        import datetime as dt
        since = int(dt.datetime(2027, 1, 15, 8, 40, tzinfo=dt.timezone.utc).timestamp())
        t = trig("20", "Wazuh: high alert (level 10-11)", [1], tags=[{"tag": "scope", "value": "security"}])
        p = prob(1, "20", "4", "Wazuh: high alert (level 10-11)")
        p["clock"] = str(since)
        later = prob(2, "20", "4", "Wazuh: high alert (level 10-11)")   # the same card, opened again later
        later["clock"] = str(since + 7200)
        g = collect.state(FakeAPI([host(1)], [later, p], [t]))["groups"][0]   # Zabbix lists the newest first
        self.assertTrue(any(s["cmd"].startswith("http://localhost:5492/app/data-explorer/discover#?_a=(discover:(columns:!(agent.name,rule.level,rule.description,data.srcip),isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))&_g=(time:(from:'2027-01-15T08:10:00.000Z',to:now))")
                            for s in g["steps"]), g["steps"])

    def test_what_to_do_never_names_the_tools(self):   # names of kiz's own .env lines (KIZ_*) are kiz's
        # Users need not know Zabbix or Wazuh: the words say what to do. Commands stay as they must run;
        # the title and the evidence keep the tools' own words, so the cause can still be looked up.
        cases = [("down", "Linux: Zabbix agent is not available", "web-01", False),
                 ("down", "KIZ: Wazuh dashboard is down", "kiz server", True),
                 ("disk", "Linux: FS [/]: Running out of free inodes", "web-01", False),
                 ("resource", "Linux: High CPU utilization", "web-01", False),
                 ("security", "Wazuh: high alert (level 10-11)", "KIZ Wazuh alerts", False),
                 ("other", "Linux: Zabbix agent: Getting closer to process limit", "web-01", False)]
        for kind, desc, where, self_host in cases:
            g = runbook.guidance(kind, desc, where, self_host)
            words = re.sub(r"\bKIZ_[A-Z_]+", "", " ".join([g["next"], g["verify"], *(st["text"] for st in g["steps"])]))
            with self.subTest(kind=kind, desc=desc):
                self.assertNotRegex(words, "(?i)zabbix|wazuh")

    def test_kiz_component_down_names_the_service(self):
        g = runbook.guidance("down", "KIZ: Wazuh dashboard is down", "kiz server", True)
        cmds = [s["cmd"] for s in g["steps"]]
        self.assertIn("./kiz start wazuh.dashboard", cmds)
        self.assertIn("./kiz status wazuh.dashboard", cmds)
        self.assertIn("./kiz logs --tail 100 wazuh.dashboard", cmds)
        self.assertIn("./kiz", g["where"])

    def test_the_port_check_copied_as_it_is_opens_no_file(self):
        # "nc -vz <kiz server> 10051" reads a file named kiz and writes one named 10051
        for kind in ("down", "other", "resource", "disk"):
            for s in runbook.guidance(kind, "Linux: Zabbix agent is not available", "app01", False)["steps"]:
                self.assertNotRegex(s["cmd"].replace("2>/dev/null", ""), "[<>]")


class StateTest(unittest.TestCase):
    def test_monitoring_server_is_the_first_map_row_named_kiz(self):
        me = {"hostid": "9", "host": "Zabbix server", "name": "kiz server", "hostgroups": [{"name": "Zabbix servers"}]}
        st = collect.state(FakeAPI([host(1), me], [], []))
        self.assertEqual(st["map"][0]["name"], "kiz")
        self.assertEqual([h["name"] for h in st["map"][0]["hosts"]], ["kiz server"])

    def test_groups_same_trigger_across_hosts_and_maps_every_host(self):
        hosts = [host(i) for i in range(1, 6)]
        triggers = [trig("10", "FS [/]: Space is low (used > {$VFS.FS.PUSED.MAX.WARN:\"/\"}%)", [1]),
                    trig("11", "FS [/]: Space is low (used > {$VFS.FS.PUSED.MAX.WARN:\"/\"}%)", [2]),
                    trig("12", "Linux: Zabbix agent is not available", [3], prio="5")]
        problems = [prob(1, "10", "2", "FS [/]: Space is low (used > 80%)"),
                    prob(2, "11", "2", "FS [/]: Space is low (used > 80%)"),
                    prob(3, "12", "5", "Linux: Zabbix agent is not available"),
                    ]
        st = collect.state(FakeAPI(hosts, problems, triggers))
        self.assertEqual(st["total"], 5)
        self.assertEqual(st["levels"], {"critical": 1, "high": 0, "warning": 2, "ok": 2})
        self.assertEqual([g["kind"] for g in st["groups"]], ["down", "disk"])  # most severe first
        disk = st["groups"][1]
        self.assertEqual(disk["count"], 2)
        self.assertEqual(disk["title"], "FS [/]: Space is low")
        self.assertTrue(disk["steps"] and disk["verify"])
        cells = {c["name"]: c for row in st["map"] for c in row["hosts"]}
        self.assertEqual(cells["web-03"]["level"], "critical")
        self.assertEqual(cells["web-05"]["level"], "ok")

    def test_space_and_inodes_of_one_disk_are_one_card(self):
        space = "Linux: FS [/var]: Space is critically low (used > {$VFS.FS.PUSED.MAX.CRIT:\"/var\"}%)"
        inode = "Linux: FS [/var]: Running out of free inodes (free < {$VFS.FS.INODE.PFREE.MIN.CRIT:\"/var\"}%)"
        other = "Linux: FS [/srv]: Space is critically low (used > {$VFS.FS.PUSED.MAX.CRIT:\"/srv\"}%)"
        triggers = [trig("10", space, [1], prio="2"), trig("11", inode, [1]), trig("12", other, [1])]
        problems = [prob(1, "10", "2", "Linux: FS [/var]: Space is critically low (used > 90%)"),
                    prob(2, "11", "4", "Linux: FS [/var]: Running out of free inodes (free < 10%)"),
                    prob(3, "12", "4", "Linux: FS [/srv]: Space is critically low (used > 90%)")]
        st = collect.state(FakeAPI([host(1)], problems, triggers))
        var = [g for g in st["groups"] if "[/var]" in g["title"]]
        self.assertEqual(len(var), 1)                       # one disk, one card
        self.assertEqual(len([g for g in st["groups"] if "[/srv]" in g["title"]]), 1)   # another disk stays apart
        g = var[0]
        self.assertEqual(g["level"], "high")                # the worse of the two
        self.assertEqual(g["count"], 1)
        # Zabbix's own words stay, so the cause can still be looked up
        self.assertEqual(g["title"], "Linux: FS [/var]: Running out of free inodes (free < 10%)"
                                     " / Space is critically low (used > 90%)")
        self.assertEqual(len(g["evidence"]), 2)
        self.assertIn("ファイルの数", " ".join(s["text"] for s in g["steps"]))   # inodes need their own step

    def test_different_problems_on_different_servers_stay_apart(self):
        space = "Linux: FS [/var]: Space is low (used > {$VFS.FS.PUSED.MAX.WARN:\"/var\"}%)"
        inode = "Linux: FS [/var]: Running out of free inodes (free < {$VFS.FS.INODE.PFREE.MIN.CRIT:\"/var\"}%)"
        triggers = [trig("10", space, [1], prio="2"), trig("11", inode, [2]),
                    trig("12", space, [3], prio="2"), trig("13", inode, [3]),
                    trig("14", space, [4], prio="2"), trig("15", inode, [4])]
        problems = [prob(1, "10", "2", "Linux: FS [/var]: Space is low (used > 80%)"),
                    prob(2, "11", "4", "Linux: FS [/var]: Running out of free inodes (free < 10%)"),
                    prob(3, "12", "2", "Linux: FS [/var]: Space is low (used > 80%)"),
                    prob(4, "13", "4", "Linux: FS [/var]: Running out of free inodes (free < 10%)"),
                    prob(5, "14", "2", "Linux: FS [/var]: Space is low (used > 80%)"),
                    prob(6, "15", "4", "Linux: FS [/var]: Running out of free inodes (free < 10%)")]
        st = collect.state(FakeAPI([host(i) for i in range(1, 5)], problems, triggers))
        by_hosts = {tuple(h["name"] for h in g["hosts"]): g for g in st["groups"]}
        self.assertEqual(set(by_hosts), {("web-01",), ("web-02",), ("web-03", "web-04")})
        self.assertEqual(by_hosts[("web-01",)]["level"], "warning")    # space only: not the other server's High
        self.assertNotIn("inode", by_hosts[("web-01",)]["title"])
        self.assertIn("inode", by_hosts[("web-03", "web-04")]["title"])  # same pair of problems: one row

    def test_disk_commands_look_at_the_disk_with_the_problem(self):
        import shlex
        for desc, self_host, path in [("Linux: FS [/var]: Running out of free inodes", False, "/var"),
                                      ("Linux: FS [/hostfs/srv/data]: Running out of free inodes", True, "/srv/data"),
                                      ("Linux: FS [/hostfs]: Running out of free inodes", True, "/"),
                                      ("Linux: FS [/my disk]: Running out of free inodes", False, "/my disk")]:
            cmds = [st["cmd"] for st in runbook.guidance("disk", desc, "web-01", self_host)["steps"]]
            with self.subTest(desc=desc):
                self.assertTrue(cmds[0].startswith(f"sudo find {shlex.quote(path)} -xdev"), cmds[0])
                self.assertTrue(cmds[1].startswith(f"sudo du -xh {shlex.quote(path)} "), cmds[1])

    def test_a_merged_card_keeps_every_cause(self):
        space = trig("10", "Linux: FS [/var]: Space is low (used > {$VFS.FS.PUSED.MAX.WARN:\"/var\"}%)", [1], prio="2")
        inode = trig("11", "Linux: FS [/var]: Running out of free inodes (free < {$VFS.FS.INODE.PFREE.MIN.CRIT:\"/var\"}%)", [1])
        space["comments"], inode["comments"] = "Space is over 80%.", "Inodes are nearly gone."
        problems = [prob(2, "10", "2", "Linux: FS [/var]: Space is low (used > 80%)"),
                    prob(1, "11", "4", "Linux: FS [/var]: Running out of free inodes (free < 10%)")]
        g = collect.state(FakeAPI([host(1)], problems, [space, inode]))["groups"][0]
        self.assertIn("Space is over 80%.", g["cause"])
        self.assertIn("Inodes are nearly gone.", g["cause"])

    def test_a_disk_name_with_a_bracket_is_not_cut(self):
        a = "Linux: FS [/mnt/data]old]: Space is low (used > {$VFS.FS.PUSED.MAX.WARN:\"/mnt/data]old\"}%)"
        b = "Linux: FS [/mnt/data]new]: Space is low (used > {$VFS.FS.PUSED.MAX.WARN:\"/mnt/data]new\"}%)"
        problems = [prob(1, "10", "2", "Linux: FS [/mnt/data]old]: Space is low (used > 80%)"),
                    prob(2, "11", "2", "Linux: FS [/mnt/data]new]: Space is low (used > 80%)")]
        st = collect.state(FakeAPI([host(1)], problems, [trig("10", a, [1], prio="2"), trig("11", b, [1], prio="2")]))
        self.assertEqual(len(st["groups"]), 2)
        cmd = runbook.guidance("disk", a, "web-01", False)["steps"][0]["cmd"]
        self.assertTrue(cmd.startswith("sudo du -xh '/mnt/data]old' "), cmd)

    def test_the_disk_load_and_secret_commands_say_where_they_come_from(self):
        cards = {"disk": runbook.guidance("disk", "Linux: FS [/]: Running out of free inodes", "web-01", False)["steps"],
                 "kiz server's disk": runbook.guidance("disk", "Linux: FS [/]: Space is low", "kiz server", True)["steps"],
                 "memory": runbook.guidance("resource", "Linux: High memory utilization", "web-01", False)["steps"],
                 "cpu": runbook.guidance("resource", "Linux: High CPU utilization", "web-01", False)["steps"],
                 "git history": build.history_steps("a.rb", "/srv/app", "web-01"),
                 "a part of kiz": runbook.guidance("down", "KIZ: wazuh-indexer is down", "kiz server", True)["steps"],
                 "agent": runbook.guidance("down", "Zabbix agent is not available", "web-01", False)["steps"],
                 "service": runbook.guidance("down", "Service is down", "web-01", False)["steps"],
                 "forwarder": runbook.forward_card("ja")["steps"],
                 "reboot": sources.REBOOT_STEPS, "kernel": build._RESTART,
                 "no disk values": metrics._nodisk_steps("web-01")["steps"]}
        for name, steps in cards.items():
            for s in steps:
                if s["cmd"] and not s["cmd"].startswith(("./kiz ", "ssh -- ", ": ", "rm ")):
                    with self.subTest(card=name, cmd=s["cmd"]):
                        self.assertTrue(s["source"]["name"])

    def test_space_alone_has_no_inode_step(self):
        g = runbook.guidance("disk", "Linux: FS [/]: Space is low", "web-01", False)
        self.assertNotIn("ファイルの数", " ".join(s["text"] for s in g["steps"]))

    def test_a_problem_whose_item_is_no_longer_watched_is_not_shown(self):
        # Zabbix keeps the problem of a disk left out by discovery open until the item is deleted (7 days)
        gone = trig("10", "Linux: FS [/hostfs/usr/lib/wsl]: Space is critically low", [1])
        gone["_disabled"] = True
        live = trig("11", "Linux: FS [/]: Space is low", [1], prio="2")
        st = collect.state(FakeAPI([host(1)], [prob(1, "10", "4", "Linux: FS [/hostfs/usr/lib/wsl]: Space is critically low"),
                                               prob(2, "11", "2", "Linux: FS [/]: Space is low")], [gone, live]))
        self.assertEqual([g["title"] for g in st["groups"]], ["Linux: FS [/]: Space is low"])

    def test_no_problems_means_all_clear(self):
        st = collect.state(FakeAPI([host(1)], [], []))
        self.assertEqual(st["groups"], [])
        self.assertEqual(st["levels"]["ok"], 1)


class WazuhEvidenceTest(unittest.TestCase):
    def evidence(self, band, alerts):
        """The card's evidence; alerts: (minutes ago, text), as wazuh-forward sends them to the one item of every level."""
        now = int(time.time())
        rows = [{"itemid": "7", "clock": str(now - 60 * ago), "value": text} for ago, text in alerts]
        t = trig("20", band, [1], tags=[{"tag": "scope", "value": "security"}])
        t["items"] = [{"name": "Wazuh: alert", "lastvalue": min(alerts)[1], "units": ""},
                      {"name": "Wazuh: alert level", "lastvalue": min(alerts)[1][1:].split(" ")[0], "units": ""}]
        api = FakeAPI([host(1)], [prob(1, "20", "4", band)], [t], items=[{"itemid": "7", "key_": "wazuh.alert"}], history=rows)
        [g] = collect.state(api)["groups"]
        self.assertEqual(g["kind"], "security")
        return g["evidence"]

    def test_ssh_guessing_and_another_intrusion_are_two_cards_each_with_its_own_alerts(self):
        guess = "L10 web-01 rule 5712: sshd: brute force trying to get access to the system (from 203.0.113.5)"
        falco = "L10 web-01 rule 100510: kiz: Falco: Write below etc"
        now = int(time.time())
        rows = [{"itemid": "8", "clock": str(now - n), "value": guess} for n in range(2000)] + \
               [{"itemid": "7", "clock": str(now - 900), "value": falco}]
        sec = [{"tag": "scope", "value": "security"}, {"tag": "source", "value": "wazuh"}]
        high, own = "Wazuh: high alert (level 10-11)", "Wazuh: repeated failed SSH logins"
        api = FakeAPI([host(1)], [prob(1, "20", "4", high), prob(2, "21", "4", own)],
                      [trig("20", high, [1], tags=sec), trig("21", own, [1], tags=sec)],
                      items=[{"itemid": "7", "key_": "wazuh.alert"}, {"itemid": "8", "key_": "wazuh.guess"}], history=rows)
        cards = {g["title"]: g for g in collect.state(api)["groups"]}
        self.assertEqual({t: g["evidence"] for t, g in cards.items()}, {high: [falco], own: [guess]})
        self.assertEqual({(g["kind"], g["level"]) for g in cards.values()}, {("security", "high")})

    def test_the_ssh_guessing_card_says_how_to_see_a_login_and_stop_passwords(self):
        since = 1767312000   # 2026-01-02 00:00 UTC
        g = runbook.guidance("security", "Wazuh: repeated failed SSH logins", "KIZ Wazuh alerts", False, since=since)
        said = [f"{s['text']} {s['cmd']}" for s in g["steps"]]
        # in this order: every server first; a key that works before passwords stop, and again after (no lock-out)
        order = ["from:'2026-01-01T23:30:00.000Z'", f"--since=@{since - 1800} | grep Accepted", "sudo sshd -T", "sudo grep -RinE",
                 "-o ControlPath=none -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no",
                 "sudoedit", "sudo sshd -t && ", "もう一度"]
        at = [next((i for i, x in enumerate(said) if word in x), None) for word in order]
        self.assertNotIn(None, at, said)
        self.assertEqual(at, sorted(set(at)))
        self.assertIn("元に戻し", said[at[-1]])
        self.assertTrue(all(s.get("source") for s in g["steps"] if s["cmd"].startswith("sudo")))
        self.assertNotRegex(" ".join(s["text"] for s in g["steps"]).replace("KIZ_WAZUH_ADMIN_PASSWORD", "") + g["next"] + g["verify"],
                            "(?i)zabbix|wazuh")

    def test_the_ssh_guessing_card_finds_every_line_that_lets_a_password_in(self):
        # tried with a real sshd on Ubuntu 24.04, Debian 12 and Rocky 9 (2027-01-02): a password got in by each
        g = runbook.guidance("security", "Wazuh: repeated failed SSH logins", "KIZ Wazuh alerts", False)
        [find] = [s["cmd"] for s in g["steps"] if s["cmd"].startswith("sudo grep")]
        lets = ["PasswordAuthentication yes", "  PasswordAuthentication 'yes'", '\tpasswordauthentication="yes"',
                "  ChallengeResponseAuthentication yes", "KbdInteractiveAuthentication yes",
                "  AuthenticationMethods publickey,password"]   # a key and a password: "no" would lock this user out
        other = ["#PasswordAuthentication yes", "PasswordAuthentication no", "PubkeyAuthentication yes"]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "sshd_config").write_text("\n".join(lets + other) + "\n")
            out = subprocess.run(["bash", "-c", find.replace("sudo ", "").replace("/etc/ssh", d)], capture_output=True, text=True)
        self.assertEqual([x.split(":", 2)[2] for x in out.stdout.splitlines()], lets)

    def test_the_evidence_is_the_alerts_of_the_cards_own_level(self):
        # a brute force at level 10, and the card showed the level 7 that came after it
        brute = "L10 web-01 rule 5712: sshd: brute force trying to get access to the system (from 203.0.113.5)"
        changed = "L7 kiz-server rule 550: Integrity checksum changed. /home/ubuntu/kiz/x.yml"
        worst = "L12 web-01 rule 40112: Multiple failures followed by a success (from 203.0.113.5)"
        alerts = [(1, changed), (5, brute), (9, worst)]
        for band, want in (("Wazuh: high alert (level 10-11)", brute), ("Wazuh: alert (level 7-9)", changed),
                           ("Wazuh: critical alert (level 12+)", worst)):
            with self.subTest(band=band):
                self.assertEqual(self.evidence(band, alerts), [want])

    def test_every_level_is_in_one_band_and_only_the_last_half_hour_counts(self):
        alerts = [(20 - n, f"L{n} web-01 rule 1: x") for n in range(7, 17)] + [(29, "L10 in"), (31, "L10 out"), (31, "L7 out")]
        for band, want in (("Wazuh: alert (level 7-9)", {"L7", "L8", "L9"}), ("Wazuh: high alert (level 10-11)", {"L10", "L11"}),
                           ("Wazuh: critical alert (level 12+)", {"L12", "L13", "L14", "L15", "L16"})):
            with self.subTest(band=band):
                got = self.evidence(band, alerts)
                self.assertEqual({x.split(" ")[0] for x in got}, want)
                self.assertFalse([x for x in got if x.endswith("out")])
                self.assertEqual("L10 in" in got, "L10" in want)

    def test_one_attack_repeated_many_times_does_not_hide_another(self):
        got = self.evidence("Wazuh: high alert (level 10-11)", [(1, "L10 web-01 rule 1: a")] * 2000 + [(5, "L11 web-02 rule 2: b")])
        self.assertEqual(got, ["L10 web-01 rule 1: a", "L11 web-02 rule 2: b"])

    def test_a_disk_name_that_is_no_path_gets_no_command_with_it(self):
        # find reads -delete as what to do, whatever the quotes: the command would delete the folder it is run in
        for desc in ("Linux: FS [-delete]: Running out of free inodes", "FS [-delete]: Space is low", "FS [x/y]: Space is low",
                     "FS [-delete\n]: Space is low"):
            with self.subTest(desc):
                g = runbook.guidance("disk", desc, "web-01", False)
                self.assertFalse([s["cmd"] for s in g["steps"] if "-delete" in s["cmd"] or "x/y" in s["cmd"]])
                self.assertEqual(g["steps"][0]["cmd"], "df -h; df -i")        # which disk it is, found out first

    def test_a_card_of_two_problems_of_a_disk_names_the_disk(self):
        g = runbook.guidance("disk", "Linux: FS [/var]: Space is low Linux: FS [/var]: Running out of free inodes", "web-01", False)
        self.assertIn("sudo find /var -xdev", g["steps"][0]["cmd"])
        self.assertIn("sudo du -xh /var ", g["steps"][1]["cmd"])

    def test_a_disk_name_that_looks_like_the_end_of_the_name_is_taken_whole(self):
        odd = "Linux: FS [/data]: archive]: Space is low"
        for desc in (odd, f"{odd} Linux: FS [/data]: archive]: Running out of free inodes"):
            with self.subTest(desc):
                cmds = [s["cmd"] for s in runbook.guidance("disk", desc, "web-01", False)["steps"]]
                self.assertIn("sudo du -xh '/data]: archive' --max-depth=3 2>/dev/null | sort -h | tail -20", cmds)

    def test_a_command_with_a_control_character_is_not_offered_to_copy(self):
        # pasted into a terminal, \x03 ends the quoted name and what follows runs as a command of its own
        import shlex
        bad, good = "/srv/app\x03\ntouch x\n#", "/srv/共有\u3000app"
        def found(base):
            return {"id": base, "kind": "vuln", "level": "high", "asset": "app01", "assetGroup": "サーバ", "key": "vuln|a|b",
                    "title": "t", "where": base + "/Gemfile.lock", "next": "n", "cause": "c", "evidence": [], "verify": "v",
                    "steps": [{"text": "上げます。", "cmd": f"cd {shlex.quote(base)} && bundle update b"}]}
        for bases, want in (([bad], ""), ([good], f"cd '{good}' && bundle update b"),
                            ([bad, good], f"cd '{good}' && bundle update b")):
            with self.subTest(bases=bases):
                sources = [{"source": "x", "collected": "2027-01-01T00:00:00+09:00", "findings": [found(b) for b in bases],
                            "inventory": [], "assets": []}]
                [g] = collect.state(FakeAPI([], [], []), sources)["groups"]
                self.assertEqual(g["steps"][0]["cmd"], want)
                self.assertIs("制御文字" in g["steps"][0]["text"], bad in bases)   # why a place has no command

    def test_a_server_that_sends_many_alerts_does_not_hide_another_servers(self):
        noisy = [(n, f"L10 web-01 rule 1: x (from 203.0.113.{n})") for n in range(1, 11)]
        got = self.evidence("Wazuh: high alert (level 10-11)", noisy + [(20, "L10 web-02 rule 100510: a shell in a container")])
        self.assertIn("L10 web-02 rule 100510: a shell in a container", got)
        self.assertEqual(len(got), 6)
        self.assertEqual(got[0], noisy[0][1])                     # still the newest first

    def test_each_different_alert_is_one_line_the_newest_first(self):
        # two attackers in turn, many times: each source once
        a, b = ("L10 web-01 rule 5712: sshd: brute force (from 203.0.113.%d)" % n for n in (5, 6))
        self.assertEqual(self.evidence("Wazuh: high alert (level 10-11)", [(4, a), (3, b), (2, a), (1, b), (40, "L10 old")]), [b, a])
        many = [(n, f"L11 web-01 rule 1: x (from 203.0.113.{n})") for n in range(1, 10)]
        self.assertEqual(self.evidence("Wazuh: high alert (level 10-11)", many), [text for _, text in many[:6]])


class KizOwnProblemsTest(unittest.TestCase):
    """kiz's own problems on the host "KIZ Wazuh alerts" (zabbix/wazuhmon.py KIZ_TRIGGERS) are not 侵入の疑い."""

    KIZ = [{"tag": "scope", "value": "kiz"}, {"tag": "source", "value": "kiz"}]

    def test_a_server_over_the_kiz_agents_limit_is_one_card_naming_each_server(self):
        from kiz_core.zabbix import wazuhmon
        t = trig("30", wazuhmon.LIMIT, [1], prio="5", tags=self.KIZ)
        t["items"] = [{"name": "kiz agent: over the day's limit", "lastvalue": "KIZ: the kiz agent of app02: x", "units": ""}]
        names = ["KIZ: the kiz agent of app01: more than 5000 lines today", "KIZ: the kiz agent of app02: x"]
        st = collect.state(FakeAPI([host(1)], [prob(1, "30", "5", names[0]), prob(2, "30", "5", names[1])], [t]))
        [g] = st["groups"]
        self.assertEqual((g["kind"], g["level"], g["by"]), ("other", "critical", "zabbix"))
        self.assertEqual(g["evidence"], names)                   # each server's own problem, not the last value twice
        self.assertEqual(g["where"], "kiz server")
        words = " ".join([g["next"], *(st["text"] for st in g["steps"])])
        self.assertIn("./kiz scan", " ".join(st["cmd"] for st in g["steps"]))
        self.assertNotRegex(words, "(?i)zabbix|wazuh|threat hunting|alerts.log")

    def test_alerts_not_forwarded_or_kept_shows_the_last_reason(self):
        from kiz_core.zabbix import wazuhmon
        t = trig("31", wazuhmon.FORWARD, [1], prio="4", tags=self.KIZ)
        t["items"] = [{"name": "kiz: Wazuh alerts forwarded and kept", "lastvalue": "1", "units": ""}]
        reason = "kiz server could not save the read position of Wazuh's alerts: No space left on device"
        items = [{"hostid": "1", "key_": "kiz.forward.error", "lastvalue": reason, "lastclock": str(NOW - 1700)},
                 {"hostid": "1", "key_": "kiz.forward.alive", "lastvalue": "1", "lastclock": str(NOW - 1800)}]
        st = collect.state(FakeAPI([host(1)], [prob(1, "31", "4", wazuhmon.FORWARD)], [t], items=items))
        g = next(g for g in st["groups"] if g["title"] == wazuhmon.FORWARD)
        self.assertTrue(any(reason in e for e in g["evidence"]), g["evidence"])

    def test_alerts_not_sent_say_to_look_them_up_and_that_the_card_clears_without_them(self):
        from kiz_core.zabbix import wazuhmon
        t = trig("31", wazuhmon.FORWARD, [1], prio="4", tags=self.KIZ)
        reason = ("Zabbix refused up to 3 Wazuh alerts of 2027-01-15 08:00 UTC 5 times; they were not sent "
                  "(Wazuh's own screen still has them)")
        items = [{"hostid": "1", "key_": "kiz.forward.error", "lastvalue": reason, "lastclock": str(NOW - 1700)},
                 {"hostid": "1", "key_": "kiz.forward.alive", "lastvalue": "1", "lastclock": str(NOW - 1800)}]
        st = collect.state(FakeAPI([host(1)], [prob(1, "31", "4", wazuhmon.FORWARD)], [t], items=items))
        g = next(g for g in st["groups"] if g["title"] == wazuhmon.FORWARD)
        g = i18n.localize({"groups": [g]}, "ja", "UTC")["groups"][0]   # the link comes from the reason's alerts
        texts = " ".join(st["text"] for st in g["steps"])
        from kiz_core.dashboard.runbook import url
        self.assertTrue(any(s["cmd"].startswith(url("wazuh") + "/app/data-explorer/discover#") for s in g["steps"]))   # opens them
        self.assertIn("その時刻のアラート", texts)      # the reason gives it in kiz server's time zone (i18n)
        self.assertNotRegex(texts, "(?i)threat hunting")            # no screen's menu (AGENTS.md)
        self.assertIn("./kiz update", [st["cmd"] for st in g["steps"]])
        self.assertIn("そのあと 35 分", g["verify"])                # it clears by itself; the alerts do not come back
        self.assertIn("戻りません", g["verify"])

    def test_an_old_reason_is_not_shown_as_the_reason_now(self):
        # a full disk weeks ago, a stopped container now: the old "No space left" would mislead
        from kiz_core.zabbix import wazuhmon
        t = trig("31", wazuhmon.FORWARD, [1], prio="4", tags=self.KIZ)
        # the heartbeat came after that reason: it is not why the forwarder stopped now
        items = [{"hostid": "1", "key_": "kiz.forward.error", "lastvalue": "No space left on device",
                  "lastclock": str(NOW - 1800)},
                 {"hostid": "1", "key_": "kiz.forward.alive", "lastvalue": "1", "lastclock": str(NOW - 1700)}]
        st = collect.state(FakeAPI([host(1)], [prob(1, "31", "4", wazuhmon.FORWARD)], [t], items=items))
        g = next(g for g in st["groups"] if g["title"] == wazuhmon.FORWARD)
        self.assertFalse(any("No space" in e for e in g["evidence"]))
        self.assertIn("理由は届いていません", g["evidence"][0])

    def test_many_servers_over_the_limit_say_how_many_more_servers(self):
        from kiz_core.zabbix import wazuhmon
        t = trig("30", wazuhmon.LIMIT, [1], prio="5", tags=self.KIZ)
        probs = [prob(i, "30", "5", f"KIZ: the kiz agent of app{i:02d}: x") for i in range(1, 16)]
        # one server said many times (a day, every hour) is one server
        probs += [prob(100 + i, "30", "5", "KIZ: the kiz agent of app01: y") for i in range(20)]
        g = collect.state(FakeAPI([host(1)], probs, [t]))["groups"][0]
        self.assertEqual(len(g["evidence"]), 13)
        self.assertEqual(g["evidence"][-1], "ほか 3 台")

    def test_lines_kiz_server_could_not_keep_point_at_kiz_servers_disk(self):
        from kiz_core.zabbix import wazuhmon
        g = runbook.guidance("other", wazuhmon.LOST, "KIZ Wazuh alerts", False)
        self.assertIn("df -h", [st["cmd"] for st in g["steps"]])
        self.assertEqual(g["where"], "kiz server")
        self.assertNotIn("乗っ取", " ".join(st["text"] for st in g["steps"]))

    def test_alerts_not_forwarded_or_kept_says_how_to_look_at_kiz_server(self):
        from kiz_core.zabbix import wazuhmon
        g = runbook.guidance(runbook.classify(wazuhmon.FORWARD, self.KIZ), wazuhmon.FORWARD, "KIZ Wazuh alerts", False)
        cmds = [st["cmd"] for st in g["steps"]]
        self.assertIn("df -h", cmds)
        self.assertIn("./kiz status", cmds)
        self.assertEqual(g["where"], "kiz server")
        self.assertIn("30 分", g["verify"])
        self.assertNotRegex(" ".join([g["next"], *(st["text"] for st in g["steps"])]), "(?i)zabbix|wazuh-forward")


class WhoFoundItTest(unittest.TestCase):
    """Each 対応 card says which tool found it (by), for the ledger's "Wazuh / Zabbix が見つけたもの" links."""

    def test_zabbix_problems_are_wazuh_s_only_with_wazuh_s_tag(self):
        # Zabbix's own Linux template tags some triggers scope=security too (/etc/passwd changed)
        sec = [{"tag": "scope", "value": "security"}]
        wazuh = trig("20", "Wazuh: high alert (level 10-11)", [1], tags=sec + [{"tag": "source", "value": "wazuh"}])
        passwd = trig("21", "Linux: /etc/passwd has been changed", [1], tags=sec)
        disk = trig("22", "Linux: FS [/]: Space is critically low", [1])
        st = collect.state(FakeAPI([host(1)], [prob(1, "20", "4", "w"), prob(2, "21", "2", "p"), prob(3, "22", "4", "d")],
                                   [wazuh, passwd, disk]))
        self.assertEqual(sorted(g["by"] for g in st["groups"]), ["wazuh", "zabbix", "zabbix"])

    def test_findings_are_the_scan_s_but_os_settings_are_wazuh_s(self):
        def f(kind, key):
            return {"id": key, "kind": kind, "level": "high", "asset": "app01", "assetGroup": "g", "key": key,
                    "title": key, "where": "w", "next": "n", "cause": "c", "evidence": [], "steps": [], "verify": "v"}
        src = [{"source": "wazuh-sca", "assets": [], "findings": [f("config", "config|sca|ssh-root")], "inventory": []},
               {"source": "app01", "assets": [], "findings": [f("vuln", "vuln|bundler|rails"),
                                                              f("config", "config|docker|root")], "inventory": []}]
        by = {g["title"]: g["by"] for g in collect.state(FakeAPI([], [], []), sources=src)["groups"]}
        self.assertEqual(by, {"config|sca|ssh-root": "wazuh", "vuln|bundler|rails": "scan", "config|docker|root": "scan"})

    def test_a_zabbix_problem_has_a_key_that_stays_over_reloads(self):
        # the ledger opens a card by its key: the ids (g1, g2…) are numbered again on every load
        disk = trig("22", "Linux: FS [/]: Space is critically low", [1])
        first = collect.state(FakeAPI([host(1)], [prob(1, "22", "4", "d")], [disk]))["groups"][0]
        # a new, more serious problem comes before it on the next load and takes its number
        down = trig("33", "Linux: Zabbix agent is not available", [2], prio="5")
        groups = collect.state(FakeAPI([host(1), host(2)], [prob(2, "33", "5", "a"), prob(1, "22", "4", "d")],
                                       [down, disk]))["groups"]
        again = next(g for g in groups if g["title"] == first["title"])
        self.assertNotEqual(first["id"], again["id"])   # renumbered, as on a real reload
        self.assertTrue(first["key"])
        self.assertEqual(first["key"], again["key"])

    def test_a_zabbix_host_s_cell_carries_its_id_for_the_link(self):
        st = collect.state(FakeAPI([host(1)], [], []), sources=[{"source": "app02", "assets": [{"name": "app02", "group": "g"}],
                                                                  "findings": [], "inventory": []}])
        cells = {c["name"]: c for r in st["map"] for c in r["hosts"]}
        self.assertEqual(cells["web-01"]["zabbixId"], "1")
        self.assertNotIn("zabbixId", cells["app02"])


class FindingsMergeTest(unittest.TestCase):
    def test_steps_an_earlier_kiz_saved_are_not_mixed_into_todays(self):
        # its "npm install" for a Yarn app is what today's steps replaced: it must not come back beside them
        old = [{"text": "時期を決めます。", "cmd": ""}, {"text": "新しい LTS に上げます。", "cmd": "sudo do-release-upgrade"}]
        src = {"name": "Ubuntu の文書", "url": "https://ubuntu.com/x"}
        new = [old[0], {"text": "最新にします。", "cmd": "sudo apt dist-upgrade", "source": src}, {**old[1], "source": src}]
        for both in ([old, new], [new, old]):
            self.assertEqual([s["cmd"] for s in collect._merge_steps(both)], ["", "sudo apt dist-upgrade", "sudo do-release-upgrade"])
        self.assertEqual([s["cmd"] for s in collect._merge_steps([old, old])], ["", "sudo do-release-upgrade"])   # all it has

    def test_a_place_an_earlier_kiz_saved_keeps_the_commands_only_it_has(self):
        # a target's secret card is never scanned again: without its own "remove" line nothing could clear it
        new = [{"text": "消します。", "cmd": "./kiz remove kiz-server /srv/new", "source": {"name": "x", "url": "https://x"}}]
        old = [{"text": "消します。", "cmd": "./kiz remove t1 /srv/old --secrets"}]
        cmds = "\n".join(s["cmd"] for s in collect._merge_steps([old, new]))
        self.assertIn("./kiz remove t1 /srv/old --secrets", cmds)
        self.assertIn("./kiz remove kiz-server /srv/new", cmds)

    def test_places_fixed_in_different_ways_keep_each_ways_order(self):
        # a step only one place has came after the other's deploy, or after the restart that applies it
        src = {"name": "x", "url": "https://x"}
        def way(name):
            return [{"text": f"{name} を直します。", "cmd": f"fix {name}", "source": src}, {"text": "デプロイします。", "cmd": ""}]
        steps = collect._merge_steps([way("a"), way("b"), way("a")])
        self.assertEqual([s["text"] for s in steps], ["a を直します。", "デプロイします。", "b を直します。", "デプロイします。"])

    def test_the_same_steps_from_two_releases_pages_are_one_list(self):
        fs = [sca._ssh_no("PermitRootLogin", f"CIS Ubuntu Linux {r} LTS Benchmark v1.0.0.") for r in ("22.04", "24.04")]
        steps = collect._merge_steps([list(f) for f in fs])
        self.assertEqual(len(steps), len(fs[0]))
        self.assertIn("systemctl restart", steps[-1]["cmd"])

    def test_a_step_whose_words_are_another_ones_general_words(self):
        for both in ([0, 1], [1, 0]):
            steps = [[{"text": "v1", "textMany": "general", "cmd": "a"}], [{"text": "general", "cmd": "b"}]]
            [s] = collect._merge_steps([steps[i] for i in both])
            self.assertEqual((s["text"], s["lines"]), ("general", 2))

    def test_a_step_keeps_where_it_comes_from(self):
        source = {"name": "npm の文書", "url": "https://docs.npmjs.com/x"}
        def f(server):
            return {"id": server, "kind": "vuln", "level": "high", "asset": server, "assetGroup": "サーバ",
                    "key": "vuln|npm|lodash", "title": "lodash", "where": f"/srv/{server}/package-lock.json", "next": "n",
                    "cause": "c", "causeMany": "{n} か所", "evidence": [], "verify": "v",
                    "steps": [{"text": "上げる", "cmd": f"cd {server}", "source": source}, {"text": "試す", "cmd": ""}]}
        for servers in (("app01",), ("app01", "app02")):   # alone, and merged into one row
            with self.subTest(servers=servers):
                src = [{"source": s, "assets": [{"name": s, "group": "サーバ"}], "findings": [f(s)], "inventory": []}
                       for s in servers]
                steps = collect.state(FakeAPI([], [], []), sources=src)["groups"][0]["steps"]
                self.assertEqual(steps[0]["source"], source)
                self.assertNotIn("source", steps[1])

    def test_many_places_get_one_cause_and_every_command(self):
        def f(name):
            return {"id": name, "kind": "eol", "level": "critical", "asset": name, "assetGroup": "AWS prod: Lambda",
                    "key": "eol|aws-lambda|python3.10", "title": "Python 3.10 のサポートが終了しています",
                    "where": f"Lambda {name}", "next": "python3.14 へ移行する", "cause": f"{name} は python3.10 で動いています。",
                    "causeMany": "{n} か所が Python 3.10 を使っています。", "evidence": [],
                    "steps": [{"text": "直す", "cmd": ""}, {"text": "切り替える", "cmd": f"aws lambda x --function-name {name}"}],
                    "verify": "v", "end": "2026-10-31", "days": -6}
        src = [{"source": "prod", "assets": [{"name": "a", "group": "g"}, {"name": "b", "group": "g"}],
                "findings": [f("a"), f("b")], "inventory": []}]
        g = collect.state(FakeAPI([], [], []), sources=src)["groups"][0]
        self.assertEqual(g["cause"], "2 か所が Python 3.10 を使っています。")
        self.assertEqual(g["where"], "2 か所")
        self.assertEqual(g["steps"][1]["cmd"], "aws lambda x --function-name a\naws lambda x --function-name b")
        self.assertEqual(g["steps"][1]["lines"], 2)
        self.assertEqual(g["steps"][0]["cmd"], "")


    def test_the_same_app_path_on_two_servers_is_two_places_with_their_own_commands(self):
        # `where` names no server: counted by where, app01's and app02's /srv/shop was 1 か所, and the page paired
        # app02's place with nothing (its places and wheres go by the same index; 2026-11-16 review)
        def f(server):
            return {"id": server, "kind": "vuln", "level": "high", "asset": server, "assetGroup": "サーバ",
                    "key": "vuln|npm|lodash", "title": "lodash", "where": "/srv/shop/package-lock.json", "next": "n",
                    "cause": "c", "causeMany": "{n} か所", "evidence": [], "verify": "v",
                    "steps": [{"text": "上げる", "cmd": f"ssh {server} npm update lodash"}]}
        src = [{"source": s, "assets": [{"name": s, "group": "サーバ"}], "findings": [f(s)], "inventory": []}
               for s in ("app01", "app02")]
        g = collect.state(FakeAPI([], [], []), sources=src)["groups"][0]
        self.assertEqual(g["count"], 2)
        self.assertEqual(len(g["wheres"]), len(g["places"]))
        self.assertEqual(g["steps"][0]["cmd"], "ssh app01 npm update lodash\nssh app02 npm update lodash")
        # one path, two servers: each line of 対象 says which server
        self.assertEqual(g["wheres"], ["app01: /srv/shop/package-lock.json", "app02: /srv/shop/package-lock.json"])
        self.assertEqual([p["asset"] for p in g["places"]], ["app01", "app02"])


class KeptSecretCardsTest(unittest.TestCase):
    def secret(self, asset, verify):
        return {"id": asset, "kind": "secret", "level": "high", "asset": asset, "assetGroup": "サーバ",
                "key": f"secret|jwt|{asset}", "title": "コードに秘密の値（JWT）", "where": f"/srv/{asset}/a.js:1", "next": "n",
                "cause": "c", "evidence": [], "steps": [], "verify": verify, "app": f"/srv/{asset}"}

    def test_a_card_kept_from_a_target_s_secrets_scan_names_no_command_that_checks_nothing(self):
        # ./kiz scan <target> --secrets sends no app files any more: the card kept from before named it
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "サーバ"}], "inventory": [],
                "findings": [self.secret("app01", "次の ./kiz scan app01 /srv/app01 --secrets でこの項目が消えれば完了です。")]},
               {"source": "kiz server", "assets": [{"name": "kiz server", "group": "kiz"}], "inventory": [],
                "findings": [self.secret("kiz server", "次の ./kiz scan kiz-server /srv/kiz でこの項目が消えれば完了です。")]}]
        groups = {g["hosts"][0]["name"]: g for g in collect.state(FakeAPI([], [], []), sources=src)["groups"]}
        self.assertEqual(groups["app01"]["verify"], "このフォルダ（中のアプリを含む）の秘密の値をすべて直したら、PC で下のコマンドを実行して、この結果を消します（このフォルダとその下の秘密の値の結果は、直していないものも消えます。脆弱性など、ほかの種類の結果は残ります）。対象サーバの秘密の値は、今は kiz が確かめ直せません。")
        # the step that drops only these cards, for that app (a fix cannot be checked again on a target yet)
        self.assertIn("./kiz remove app01 /srv/app01 --secrets", [st["cmd"] for st in groups["app01"]["steps"]])
        self.assertEqual(groups["kiz server"]["verify"], "次の ./kiz scan kiz-server /srv/kiz でこの項目が消えれば完了です。")
        self.assertNotIn("--secrets", " ".join(st["cmd"] for st in groups["kiz server"]["steps"]))

    def test_a_card_saved_with_the_earlier_no_recheck_text_gets_the_removal_step_once(self):
        # kiz before #11 saved a target's secret card with "kiz cannot check again" and no step: it stayed with
        # nothing to do. A card saved by today's kiz already has the step and must not get it twice.
        before = "利用者が直しても、kiz は今は確かめ直せません（kiz の開発者が、対象サーバの上で調べる kiz agent を準備しています）。"
        today = {**self.secret("app02", collect.NO_RECHECK_YET), "key": "secret|jwt|app02",
                 "steps": [{"text": "直したら、この結果を消します（PC で実行）。", "cmd": "./kiz remove app02 /srv/app02 --secrets"}]}
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "サーバ"}], "inventory": [],
                "findings": [self.secret("app01", before)]},
               {"source": "app02", "assets": [{"name": "app02", "group": "サーバ"}], "inventory": [],
                "findings": [today]},
               {"source": "kiz server", "assets": [{"name": "kiz server", "group": "kiz"}], "inventory": [],
                "findings": [self.secret("kiz server", before)]}]
        groups = {g["hosts"][0]["name"]: g for g in collect.state(FakeAPI([], [], []), sources=src)["groups"]}
        self.assertEqual(groups["app01"]["verify"], collect.NO_RECHECK_YET)
        # kiz server's card, saved by a scan that gave no command to look again: the command takes kiz-server
        self.assertEqual([st["cmd"] for st in groups["kiz server"]["steps"]],
                         ["./kiz remove kiz-server '/srv/kiz server' --secrets"])
        self.assertEqual([st["cmd"] for st in groups["app01"]["steps"]], ["./kiz remove app01 /srv/app01 --secrets"])
        # the same words as a card built today (one text, so one cannot be fixed without the other)
        self.assertEqual(groups["app01"]["steps"][0]["text"], build.DROP_AFTER_FIX_STEP)
        self.assertEqual([st["cmd"] for st in groups["app02"]["steps"]], ["./kiz remove app02 /srv/app02 --secrets"])

    # as kiz before the git history steps wrote it (not the constant: a typo in it would pass the test)
    SAID = {"text": "git の履歴にも残っています。公開しているリポジトリなら、履歴から消すことも検討します。", "cmd": ""}
    BEFORE = [{"text": "サーバでその行を見て…", "cmd": "sed -n '7p' x"}, {"text": "本物なら…", "cmd": ""}, {"text": "コードから消し…", "cmd": ""}]

    def saved_secret(self, asset, verify, where, app, end):
        """a secret card as kiz before the git history steps saved it: the unchecked words, then <end>"""
        return {**self.secret(asset, verify), "key": "secret|jwt", "where": where, "app": app,
                "steps": self.BEFORE + [self.SAID] + end}

    def history(self, rel, base="/srv/x", asset="app01"):
        return build.history_steps(rel, base, asset)

    def test_a_card_saved_saying_the_value_is_in_the_git_history_gets_the_steps_that_look_and_remove_it(self):
        # kiz never read .git: "it is in the git history too" was not checked. A target's card cannot be scanned again,
        # so the saved one would say it for ever
        self.assertEqual(len(self.history("a.rb")), 8)
        # a saved card knows no repository: the path from the app's folder, the line named by that folder
        self.assertEqual(self.history("a.rb", "/srv/my app")[0]["cmd"],
                         ": '/srv/my app ' app01 && git fetch --quiet --tags origin '+refs/heads/*:refs/remotes/origin/*' && "
                         "git --literal-pathspecs log --all --oneline -- a.rb")
        drop = lambda asset, app: [{"text": build.DROP_AFTER_FIX_STEP, "cmd": f"./kiz remove {asset} {shlex.quote(app)} --secrets"}]
        before11 = "利用者が直しても、kiz は今は確かめ直せません（kiz の開発者が、対象サーバの上で調べる kiz agent を準備しています）。"
        cases = {
            # a target's card, with its removal step
            "target": (self.saved_secret("app01", collect.NO_RECHECK_YET, "/srv/my app/config/x.rb:7", "/srv/my app",
                                         drop("app01", "/srv/my app")),
                       "config/x.rb", drop("app01", "/srv/my app")),
            # saved before #11 with no removal step: collect adds it, after the history steps
            "before #11": (self.saved_secret("app01", before11, "/srv/app01/a.js:1", "/srv/app01", []),
                           "a.js", drop("app01", "/srv/app01")),
            # kept from a target's --secrets scan: collect adds the removal step too
            "--secrets": (self.saved_secret("app01", "次の ./kiz scan app01 /srv/app01 --secrets でこの項目が消えれば完了です。",
                                            "/srv/app01/a.js:1", "/srv/app01", []),
                          "a.js", drop("app01", "/srv/app01")),
            # kiz server's own: no removal step (scanned again)
            "kiz server": (self.saved_secret("kiz server", "次の ./kiz scan kiz-server /srv/kiz でこの項目が消えれば完了です。",
                                             "/srv/kiz/a.js:1", "/srv/kiz", []), "a.js", []),
            # a colon in the file's name: only the line number is cut; a quote is quoted
            "colon and quote": (self.saved_secret("app01", collect.NO_RECHECK_YET, "/srv/app01/a:b/it's.rb:12", "/srv/app01",
                                                  drop("app01", "/srv/app01")), "a:b/it's.rb", drop("app01", "/srv/app01")),
            # no app folder, or a place not under it: the steps without a file to name
            "no app": (self.saved_secret("app01", collect.NO_RECHECK_YET, "/srv/app01/a.js:1", "", drop("app01", "/")),
                       "", drop("app01", "/")),
            "not under the app": (self.saved_secret("app01", collect.NO_RECHECK_YET, "/srv/other/a.js:1", "/srv/app01",
                                                    drop("app01", "/srv/app01")), "", drop("app01", "/srv/app01")),
        }
        for name, (card, rel, end) in cases.items():
            with self.subTest(name):
                src = [{"source": card["asset"], "assets": [{"name": card["asset"], "group": "サーバ"}], "inventory": [],
                        "findings": [card]}]
                steps = collect.state(FakeAPI([], [], []), sources=src)["groups"][0]["steps"]
                want = self.BEFORE + self.history(rel, card["app"], card["asset"]) + end
                self.assertEqual([(s["text"], s["cmd"]) for s in steps], [(s["text"], s["cmd"]) for s in want])
                self.assertNotIn(self.SAID["text"], [s["text"] for s in steps])
        self.assertEqual(self.history("")[0]["cmd"], "")
        self.assertEqual(self.history("a:b/it's.rb", "/srv/app01")[0]["cmd"],
                         ": '/srv/app01 ' app01 && git fetch --quiet --tags origin '+refs/heads/*:refs/remotes/origin/*' && "
                         "git --literal-pathspecs log --all --oneline -- 'a:b/it'\"'\"'s.rb'")

    def test_a_saved_target_card_and_a_new_kiz_server_card_line_up_in_one_group(self):
        # the steps are merged by their place in the list: a card rewritten from before must line up with one built today
        old = self.saved_secret("app01", collect.NO_RECHECK_YET, "/srv/app01/a.js:1", "/srv/app01",
                                [{"text": build.DROP_AFTER_FIX_STEP, "cmd": "./kiz remove app01 /srv/app01 --secrets"}])
        new = build.secret_findings([{"RuleID": "jwt", "File": "/scan/src/x/lib/b.js", "StartLine": 3}], "kiz server", "kiz",
                                    "/srv/kiz", "kiz", rescan="./kiz scan kiz-server /srv/kiz")[0]
        new = {**new, "key": "secret|jwt", "steps": self.BEFORE + new["steps"][3:]}   # the same first words as the old card
        src = [{"source": "kiz server", "assets": [{"name": "kiz server", "group": "kiz"}], "inventory": [], "findings": [new]},
               {"source": "app01", "assets": [{"name": "app01", "group": "サーバ"}], "inventory": [], "findings": [old]}]
        groups = collect.state(FakeAPI([], [], []), sources=src)["groups"]
        self.assertEqual(len(groups), 1)
        steps = groups[0]["steps"]
        self.assertEqual([s["text"] for s in steps],
                         [s["text"] for s in self.BEFORE + self.history("a.js")] + [build.DROP_AFTER_FIX_STEP])
        # one git log per place, one line each, named by its folder; the same commands once
        log = "git fetch --quiet --tags origin '+refs/heads/*:refs/remotes/origin/*' && git --literal-pathspecs log --all --oneline -- "
        self.assertEqual(steps[3]["cmd"], f": '/srv/kiz ' 'kiz server' && {log}lib/b.js\n: '/srv/app01 ' app01 && {log}a.js")
        self.assertEqual(steps[4]["cmd"], "pipx install git-filter-repo")

    def card(self, asset, base, repo="", remote="", file="config/x.rb"):
        f = build.secret_findings([{"RuleID": "jwt", "File": f"/scan/src/x/{file}", "StartLine": 1}], asset, "サーバ",
                                  base, "x", repo=repo, remote=remote)[0]
        return {"source": asset, "assets": [{"name": asset, "group": "サーバ"}], "inventory": [], "findings": [f]}

    def history_lines(self, src):
        groups = collect.state(FakeAPI([], [], []), sources=src)["groups"]
        self.assertEqual(len(groups), 1)
        return groups[0]["steps"][3]["cmd"].split("\n")

    def test_one_history_check_per_repository_in_a_card_for_many_places(self):
        # the same file name in two repositories was one line, run in one clone only (codex, PR #81)
        lines = self.history_lines([self.card("app01", "/srv/a", "/srv/a", "https://github.com/acme/a"),
                                    self.card("app02", "/srv/b", "/srv/b", "https://github.com/acme/b"),
                                    # the same repository and folder on another server: the same check, once
                                    self.card("app03", "/srv/a", "/srv/a", "https://github.com/acme/a")])
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith(": '/srv/a '; ") and 'if [ "$u" = https://github.com/acme/a ]' in lines[0], lines[0])
        self.assertTrue(lines[1].startswith(": '/srv/b '; ") and 'if [ "$u" = https://github.com/acme/b ]' in lines[1], lines[1])
        # the steps for the rewrite are the same for every repository: said to be done once per repository
        groups = collect.state(FakeAPI([], [], []), sources=[self.card("app01", "/srv/a"), self.card("app02", "/srv/b")])["groups"]
        self.assertIn("リポジトリが複数なら、リポジトリごとにここからを繰り返します", groups[0]["steps"][5]["text"])

    def test_one_folder_name_on_two_servers_with_no_url_is_two_lines(self):
        # /srv/current deployed from two repositories whose URLs kiz could not read: the server tells them apart
        lines = self.history_lines([self.card("app01", "/srv/current"), self.card("app02", "/srv/current")])
        self.assertEqual([line.split(" && ")[0] for line in lines], [": '/srv/current ' app01", ": '/srv/current ' app02"])

    def test_a_card_saved_with_the_check_from_pr_81_gets_the_line_of_today(self):
        # PR #81's line named no repository: two such cards for config/x.rb were one line
        def saved(asset, app):
            f = self.card(asset, app)["findings"][0]
            steps = [dict(s) for s in f["steps"]]
            steps[3] = {"text": "開発環境で、このアプリのリポジトリの clone の、このアプリのフォルダに移り（アプリが複数なら、アプリごとにその行を）、"
                                "このファイルを git にコミットしたことがあるか確かめます。何も出ず、値をほかの名前のファイルでコミットしたこともなければ、"
                                "ここで終わりです。",
                        "cmd": f"git fetch --quiet --tags origin '+refs/heads/*:refs/remotes/origin/*' && git --literal-pathspecs log --all --oneline -- config/x.rb"}
            return {"source": asset, "assets": [{"name": asset, "group": "サーバ"}], "inventory": [], "findings": [{**f, "steps": steps}]}
        groups = collect.state(FakeAPI([], [], []), sources=[saved("app01", "/srv/a"), saved("app02", "/srv/b")])["groups"]
        steps = groups[0]["steps"]
        self.assertEqual(steps[3]["text"], self.history("x")[0]["text"])
        self.assertEqual(steps[3]["cmd"].split("\n"),
                         [f": '/srv/a ' app01 && git fetch --quiet --tags origin '+refs/heads/*:refs/remotes/origin/*' && git --literal-pathspecs log --all --oneline -- config/x.rb",
                          f": '/srv/b ' app02 && git fetch --quiet --tags origin '+refs/heads/*:refs/remotes/origin/*' && git --literal-pathspecs log --all --oneline -- config/x.rb"])
        self.assertEqual(len(steps), len(self.card("app01", "/srv/a")["findings"][0]["steps"]))   # nothing doubled

    def test_a_card_saved_with_the_steps_of_today_is_kept_as_it_is(self):
        card = build.secret_findings([{"RuleID": "jwt", "File": "/scan/src/x/a.js", "StartLine": 1}], "app01", "サーバ",
                                     "/srv/app01", "app01")[0]
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "サーバ"}], "inventory": [], "findings": [card]}]
        steps = collect.state(FakeAPI([], [], []), sources=src)["groups"][0]["steps"]
        self.assertEqual([(s["text"], s["cmd"]) for s in steps], [(s["text"], s["cmd"]) for s in card["steps"]])

    def test_a_card_for_kiz_server_first_and_a_target_keeps_the_targets_removal_step(self):
        # the steps were counted by the first place's: kiz server's has no removal step
        same = lambda asset, verify: {**self.secret(asset, verify), "key": "secret|jwt",
                                      "steps": [{"text": "a", "cmd": ""}] + ([{"text": "直したら、この結果を消します（PC で実行）。",
                                                 "cmd": f"./kiz remove {asset} /srv/{asset} --secrets"}] if asset != "kiz server" else [])}
        src = [{"source": "kiz server", "assets": [{"name": "kiz server", "group": "kiz"}], "inventory": [],
                "findings": [same("kiz server", "次の ./kiz scan kiz-server /srv/kiz でこの項目が消えれば完了です。")]},
               {"source": "app01", "assets": [{"name": "app01", "group": "サーバ"}], "inventory": [],
                "findings": [same("app01", "x")]}]
        [g] = collect.state(FakeAPI([], [], []), sources=src)["groups"]
        self.assertIn("./kiz remove app01 /srv/app01 --secrets", " ".join(st["cmd"] for st in g["steps"]))

    def test_one_card_for_a_target_and_kiz_server_says_how_each_is_checked(self):
        # one rule on both: one card (AGENTS.md: one key, one row), and the first one's text was the card's for
        # both, offering kiz server's command for the target's place (2026-11-16 review)
        same = lambda asset, verify: {**self.secret(asset, verify), "key": "secret|jwt"}
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "サーバ"}], "inventory": [],
                "findings": [same("app01", "次の ./kiz scan app01 /srv/app01 --secrets でこの項目が消えれば完了です。")]},
               {"source": "kiz server", "assets": [{"name": "kiz server", "group": "kiz"}], "inventory": [],
                "findings": [same("kiz server", "次の ./kiz scan kiz-server /srv/kiz でこの項目が消えれば完了です。")]}]
        [g] = collect.state(FakeAPI([], [], []), sources=src)["groups"]
        self.assertEqual(g["verify"].splitlines(), [
            "app01：このフォルダ（中のアプリを含む）の秘密の値をすべて直したら、PC で下のコマンドを実行して、この結果を消します（このフォルダとその下の秘密の値の結果は、直していないものも消えます。脆弱性など、ほかの種類の結果は残ります）。対象サーバの秘密の値は、今は kiz が確かめ直せません。",
            "kiz server：次の ./kiz scan kiz-server /srv/kiz でこの項目が消えれば完了です。"])


class KeptResultsShowWhenTheyWereReadTest(unittest.TestCase):
    def test_a_card_shows_its_oldest_reading_not_the_last_scan_of_the_server(self):
        # a scan replaces only the apps it read: an app kept from last month is not "checked today"
        def f(app, checked=None):
            return {"id": app, "kind": "vuln", "level": "high", "asset": "app01", "assetGroup": "サーバ",
                    "key": "vuln|npm|x", "title": "t", "where": f"{app}/package-lock.json", "next": "n", "cause": "c",
                    "evidence": [], "steps": [], "verify": "v", "app": app, **({"checked": checked} if checked else {})}
        src = [{"source": "app01", "collected": "2026-11-15T09:00:00+09:00", "assets": [{"name": "app01", "group": "g"}],
                "findings": [f("/srv/b", "2026-11-15T09:00:00+09:00"), f("/srv/a", "2026-10-01T09:00:00+09:00")],
                "inventory": []}]
        g = collect.state(FakeAPI([], [], []), sources=src)["groups"][0]
        self.assertEqual(g["collected"], "2026-10-01T09:00:00+09:00")
        src[0]["findings"] = [f("/srv/b", "2026-11-15"), f("/srv/a", "2026-10-01T09:00:00+09:00")]
        g = collect.state(FakeAPI([], [], []), sources=src)["groups"][0]      # a time without a zone: no crash
        self.assertIn(g["collected"], ("2026-11-15", "2026-10-01T09:00:00+09:00"))
        src[0]["findings"] = [f("/srv/a")]                                 # no reading of its own: the scan's
        g = collect.state(FakeAPI([], [], []), sources=src)["groups"][0]
        self.assertEqual(g["collected"], "2026-11-15T09:00:00+09:00")


class SameAssetInTwoSourcesTest(unittest.TestCase):
    def test_one_map_cell_and_the_scans_facts_are_kept(self):
        # the scan of kiz server and the OS configuration checks both name "kiz server"
        src = [{"source": "kiz server", "assets": [{"name": "kiz server", "group": "サーバ", "info": {"OS": "Ubuntu"}}],
                "findings": [], "inventory": []},
               {"source": "wazuh-sca", "assets": [{"name": "kiz server", "group": "サーバ", "info": {}}],
                "findings": [], "inventory": []}]
        st = collect.state(FakeAPI([], [], []), sources=src)
        cells = [h for r in st["map"] for h in r["hosts"] if h["name"] == "kiz server"]
        self.assertEqual(len(cells), 1)
        self.assertEqual(cells[0]["info"]["OS"], "Ubuntu")
        self.assertEqual(st["total"], 1)


class MonitoringTest(unittest.TestCase):
    """Per server, what kiz server receives: the scan's word for Wazuh, Zabbix's own word for Zabbix (2026-11-14)."""

    def cells(self, hosts):
        src = [{"source": n, "assets": [{"name": n, "group": "サーバ",
                                          "info": {"監視": {"wazuh": "active", "zabbix": "available"}}}],
                "findings": [], "inventory": []} for n in ("app01", "web01", "kiz server")]
        st = collect.state(FakeAPI(hosts, [], []), sources=src)
        return {h["name"]: h["info"].get("監視") for r in st["map"] for h in r["hosts"]}

    def test_zabbix_says_now_whether_its_agent_sends(self):
        hosts = [{"hostid": "1", "host": "app01", "name": "app01", "hostgroups": [], "active_available": "2"},
                 {"hostid": "2", "host": "Zabbix server", "name": "kiz server", "hostgroups": [], "active_available": "1"}]
        cells = self.cells(hosts)
        self.assertEqual(cells["app01"], {"wazuh": "active", "zabbix": "stopped"})       # registered, sends nothing
        self.assertEqual(cells["web01"], {"wazuh": "active", "zabbix": "none"})          # not on Zabbix (any more)
        self.assertEqual(cells["kiz server"], {"wazuh": "active", "zabbix": "available"})

    def test_when_zabbix_last_heard_from_a_server_is_said(self):
        # a green check already says it arrives: the time says how fresh (2026-11-15, the user)
        hosts = [{"hostid": "1", "host": "app01", "name": "app01", "hostgroups": [], "active_available": "1"}]
        items = [{"hostid": "1", "key_": "system.uptime", "lastvalue": "86400", "lastclock": "1763200000"},
                 {"hostid": "1", "key_": "system.hostname", "lastvalue": "app01", "lastclock": "1763203600"},
                 {"hostid": "1", "key_": "system.cpu.num", "lastvalue": "", "lastclock": "0"}]
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "サーバ",
                                               "info": {"監視": {"wazuh": "active", "zabbix": "available"}}}],
                "findings": [], "inventory": []}]
        st = collect.state(FakeAPI(hosts, [], [], items=items), sources=src)
        [cell] = [h for r in st["map"] for h in r["hosts"] if h["name"] == "app01"]
        self.assertEqual(cell["info"]["監視"]["zabbixAt"], 1763203600)          # the newest value of any item
        self.assertNotIn("zabbixAt", cell["info"])                              # not one more line of facts


class OneServerOneIdentityTest(unittest.TestCase):
    """A server's Zabbix host name and its display name can differ, and one server's display name can be another's
    host name: each cell and card names its own server (CodeRabbit, PR #2)."""

    HOSTS = [{"hostid": "1", "host": "app01", "name": "App One", "hostgroups": [], "active_available": "1"},
             {"hostid": "2", "host": "db-7", "name": "app01", "hostgroups": [], "active_available": "2"}]

    def test_each_cell_says_its_own_zabbix_state(self):
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "サーバ",
                                               "info": {"監視": {"wazuh": "active", "zabbix": "available"}}}],
                "findings": [], "inventory": []}]
        for hosts in (self.HOSTS, self.HOSTS[::-1]):                         # whatever order Zabbix lists them
            st = collect.state(FakeAPI(hosts, [], []), sources=src)
            cells = {h["name"]: h["info"].get("監視") for r in st["map"] for h in r["hosts"]}
            self.assertEqual(cells["App One"], {"wazuh": "active", "zabbix": "available"})
            self.assertIsNone(cells["app01"])            # db-7: the scan of app01 is App One's, not its own

    def test_a_card_names_the_server_as_the_ledger_does(self):
        f = {"id": "v", "kind": "vuln", "level": "high", "asset": "db-7", "assetGroup": "サーバ", "key": "vuln|npm|x",
             "title": "t", "where": "/srv/a/package-lock.json", "next": "n", "cause": "c", "evidence": [], "steps": [],
             "verify": "v"}
        st = collect.state(FakeAPI(self.HOSTS, [], []),
                           sources=[{"source": "db-7", "assets": [], "findings": [f], "inventory": []}])
        [g] = st["groups"]
        self.assertEqual(g["hosts"], [{"hostid": "2", "name": "app01"}])     # the cell of db-7 is named app01


    def test_a_cell_searches_the_software_of_a_scan_by_its_display_name_too(self):
        # App One was scanned by its display name before, and by its host name now: both results are its own
        def src(source, sw):
            return {"source": source, "assets": [{"name": source, "group": "サーバ", "info": {}}], "inventory": [],
                    "findings": [{"id": source, "kind": "vuln", "level": "high", "asset": source, "assetGroup": "サーバ",
                                  "key": "vuln|npm|x", "title": "t", "where": "w", "next": "n", "cause": "c",
                                  "evidence": [], "steps": [], "verify": "v", "sw": [sw], "scope": "/srv/a"}]}
        hosts = [{"hostid": "1", "host": "app01", "name": "App One", "hostgroups": [], "active_available": "1"}]
        st = collect.state(FakeAPI(hosts, [], []), sources=[src("app01", ["express", "4.17.1"]),
                                                             src("App One", ["lodash", "4.17.15"])])
        [cell] = [h for r in st["map"] for h in r["hosts"]]
        self.assertIn(["express", "4.17.1", "/srv/a"], cell["sw"])
        self.assertIn(["lodash", "4.17.15", "/srv/a"], cell["sw"])
        self.assertEqual(len(cell["sw"]), len({tuple(x) for x in cell["sw"]}))     # each once
        # db-7 shown as "app01" (another host's host name): app01's software is not db-7's
        st = collect.state(FakeAPI(self.HOSTS, [], []), sources=[src("app01", ["express", "4.17.1"])])
        sw = {h["name"]: h["sw"] for r in st["map"] for h in r["hosts"]}
        self.assertNotIn(["express", "4.17.1", "/srv/a"], sw["app01"])

    def test_each_cell_says_the_name_the_scan_and_the_commands_use(self):
        # the commands to copy (./kiz scan, ssh) take that name, not the display name
        hosts = self.HOSTS + [{"hostid": "3", "host": "Zabbix server", "name": "kiz server", "hostgroups": [],
                               "active_available": "1"},
                              {"hostid": "4", "host": "web-7", "name": "web01", "hostgroups": [], "active_available": "1"}]
        src = [{"source": s, "assets": [{"name": s, "group": "サーバ", "info": {}}], "findings": [], "inventory": []}
               for s in ("app01", "web01", "batch09")]                        # web01: scanned by its display name
        st = collect.state(FakeAPI(hosts, [], []), sources=src)
        scan = {h["name"]: h["scan"] for r in st["map"] for h in r["hosts"]}
        self.assertEqual(scan, {"App One": "app01", "app01": "db-7", "kiz server": "kiz server", "web01": "web01",
                                "batch09": "batch09"})

    def test_a_down_card_logs_in_by_the_host_name(self):
        t = {"triggerid": "9", "description": "Linux: Zabbix agent is not available", "comments": "why",
             "priority": "4", "hosts": [{"hostid": "1", "host": "app01", "name": "App One"}], "tags": [],
             "items": []}
        st = collect.state(FakeAPI(self.HOSTS, [prob(1, "9", "4", t["description"])], [t]), sources=[])
        cmds = [x["cmd"] for x in st["groups"][0]["steps"]]
        self.assertIn("ssh -- app01 uptime", cmds)
        self.assertEqual(st["groups"][0]["where"], "App One")              # the place: as the ledger names it

    def test_kiz_server_s_own_cards_name_it_kiz_server(self):
        # "Zabbix server" is Zabbix's built-in host name: the user need not know it
        t = {"triggerid": "8", "description": "Linux: FS [/]: Space is low", "comments": "why", "priority": "4",
             "hosts": [{"hostid": "3", "host": "Zabbix server", "name": "kiz server"}], "tags": [], "items": []}
        hosts = [{"hostid": "3", "host": "Zabbix server", "name": "kiz server", "hostgroups": [], "active_available": "1"}]
        st = collect.state(FakeAPI(hosts, [prob(1, "8", "4", t["description"])], [t]), sources=[])
        self.assertEqual(st["groups"][0]["where"], "kiz server")
        t = {**t, "triggerid": "7", "description": "Linux: Zabbix agent is not available"}
        st = collect.state(FakeAPI(hosts, [prob(2, "7", "4", t["description"])], [t]), sources=[])
        self.assertNotIn("Zabbix server", " ".join(x["cmd"] for x in st["groups"][0]["steps"]))

    def test_each_cell_searches_its_own_server_s_software(self):
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "サーバ", "info": {}}], "inventory": [],
                "findings": [{"id": "v", "kind": "vuln", "level": "high", "asset": "app01", "assetGroup": "サーバ",
                              "key": "vuln|npm|x", "title": "t", "where": "w", "next": "n", "cause": "c",
                              "evidence": [], "steps": [], "verify": "v", "sw": [["express", "4.17.1"]],
                              "scope": "/srv/a"}]}]
        for hosts in (self.HOSTS, self.HOSTS[::-1]):
            st = collect.state(FakeAPI(hosts, [], []), sources=src)
            sw = {h["name"]: h["sw"] for r in st["map"] for h in r["hosts"]}
            self.assertIn(["express", "4.17.1", "/srv/a"], sw["App One"])        # host app01
            self.assertNotIn(["express", "4.17.1", "/srv/a"], sw["app01"])       # db-7

class SearchDataTest(unittest.TestCase):
    def test_two_servers_with_the_same_app_path_are_two_places(self):
        # `where` has no server name in it (/srv/a/package-lock.json on app01 and on app02)
        def f(level, asset):
            return {"id": level + asset, "kind": "vuln", "level": level, "asset": asset, "assetGroup": "g",
                    "key": "vuln|npm|express", "title": "t", "where": "/srv/a/package-lock.json", "next": "n",
                    "cause": "c", "evidence": [], "steps": [], "verify": "v", "sw": [], "scope": "/srv/a"}
        src = [{"source": "s", "assets": [{"name": "app01", "group": "g"}, {"name": "app02", "group": "g"}],
                "findings": [f("high", "app01"), f("critical", "app02")]}]
        st = collect.state(FakeAPI([], [], []), sources=src)
        self.assertEqual([(p["asset"], p["level"]) for p in st["groups"][0]["places"]], [("app01", "high"), ("app02", "critical")])

    def test_a_server_named_by_two_sources_keeps_the_facts_of_both(self):
        # a scan and the OS configuration checks name the same server outside Zabbix
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "サーバ", "info": {"OS": "Ubuntu 24.04", "CPU": "4"}}]},
               {"source": "sca", "assets": [{"name": "app01", "group": "サーバ", "info": {"OS": "other", "設定の検査": "4 件"}}]}]
        st = collect.state(FakeAPI([], [], []), sources=src)
        [cell] = [c for row in st["map"] for c in row["hosts"] if c["name"] == "app01"]
        self.assertEqual(cell["info"], {"OS": "Ubuntu 24.04", "CPU": "4", "設定の検査": "4 件"})

    def test_each_place_keeps_its_own_level(self):
        # one key in two apps (Critical in /srv/a, High in /srv/b), and a second, worse finding in /srv/b
        def f(level, where, scope):
            return {"id": level + where, "kind": "vuln", "level": level, "asset": "app01", "assetGroup": "g",
                    "key": "vuln|npm|express", "title": "t", "where": where, "next": "n", "cause": "c", "evidence": [],
                    "steps": [], "verify": "v", "sw": [], "scope": scope}
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "g"}],
                "findings": [f("critical", "/srv/a/package-lock.json", "/srv/a"), f("high", "/srv/b/package-lock.json", "/srv/b")]}]
        st = collect.state(FakeAPI([], [], []), sources=src)
        self.assertEqual([(p["scope"], p["level"]) for p in st["groups"][0]["places"]], [("/srv/a", "critical"), ("/srv/b", "high")])
        src[0]["findings"].append(f("critical", "/srv/b/package-lock.json", "/srv/b"))
        st = collect.state(FakeAPI([], [], []), sources=src)
        self.assertEqual([(p["scope"], p["level"]) for p in st["groups"][0]["places"]], [("/srv/a", "critical"), ("/srv/b", "critical")])

    def test_software_per_asset_and_per_place(self):
        vuln = {"id": "v", "kind": "vuln", "level": "high", "asset": "app01", "assetGroup": "g",
                "key": "vuln|npm|express", "title": "express に脆弱性", "where": "/srv/myapp/package-lock.json（4.17.1 → 4.21.2）",
                "next": "n", "cause": "c", "evidence": [], "steps": [{"text": "t", "cmd": "cd /srv/myapp && npm i"}],
                "verify": "v", "sw": [["express", "4.17.1"]], "scope": "/srv/myapp", "cvss": 9.8}
        inv = [{"product": "nodejs", "cycle": "22", "label": "Node.js 22", "end": "2027-04-30", "days": 300,
                "asset": "app01", "assetGroup": "g", "where": "/srv/myapp/.nvmrc", "level": "ok", "newest": "24"},
               {"product": "aws-lambda", "cycle": "nodejs18.x", "label": "Node.js 18", "end": "2025-09-01", "days": -400,
                "asset": "fn1", "assetGroup": "AWS prod: Lambda", "where": "Lambda fn1", "level": "critical", "newest": "nodejs24.x"}]
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "g", "info": {"OS": "Ubuntu 22.04.2 LTS"}},
                                              {"name": "fn1", "group": "AWS prod: Lambda", "info": {"ランタイム": "nodejs18.x"}}],
                "findings": [vuln], "inventory": inv}]
        st = collect.state(FakeAPI([], [], []), sources=src)
        cells = {c["name"]: c for row in st["map"] for c in row["hosts"]}
        self.assertIn(["node", "22", "/srv/myapp"], cells["app01"]["sw"])
        self.assertIn(["express", "4.17.1", "/srv/myapp"], cells["app01"]["sw"])
        self.assertIn(["ubuntu", "22.04.2", ""], cells["app01"]["sw"])
        self.assertIn(["node", "18", ""], cells["fn1"]["sw"])
        self.assertEqual(st["groups"][0]["places"], [{"asset": "app01", "scope": "/srv/myapp", "sw": [["express", "4.17.1"]], "cvss": 9.8, "level": "high"}])
        self.assertEqual({tuple(i["sw"]) for i in st["eol"]}, {("node", "22"), ("node", "18")})

    def test_the_os_packages_are_searched_apart_from_the_state(self):
        # every package of every server: too many for /api/state, which the page reloads every 30 seconds
        src = [{"source": "app01", "assets": [{"name": "app01", "group": "g", "info": {},
                                               "packages": [["nginx", "1.24.0"], ["nodejs", "18.19.1"]]}]},
               {"source": "aws", "assets": [{"name": "fn1", "group": "AWS", "info": {}}]}]
        st = collect.state(FakeAPI([], [], []), sources=src)
        self.assertNotIn("nginx", json.dumps(st))
        got = collect.packages(sources=src)
        self.assertEqual(got["hosts"], {"app01": [["nginx", "1.24.0"], ["node", "18.19.1"]]})   # node, as the search names it
        self.assertIsInstance(got["generated"], int)
        # a name sent by a target is not trusted to be a plain one (it becomes a key in the page)
        src[0]["assets"][0]["packages"] = [["nginx", "1"], "x", ["a"], [1, "2"]]
        self.assertEqual(collect.packages(sources=src)["hosts"], {"app01": [["nginx", "1"]]})

    def test_the_eol_rows_leave_out_what_only_the_merge_needs(self):
        row = {"product": "nodejs", "cycle": "22", "label": "Node.js 22", "end": "2027-04-30", "days": 300,
               "asset": "app01", "assetGroup": "g", "where": "/srv/a/.nvmrc", "level": "ok", "newest": "24",
               "card": {"what": "w", "steps": [], "extended": ""}}
        st = collect.state(FakeAPI([], [], []), sources=[{"source": "app01", "assets": [], "findings": [],
                                                          "inventory": [row]}])
        self.assertNotIn("card", st["eol"][0])


class TrendsTest(unittest.TestCase):
    def test_rising_disk_is_first_with_days_to_limit(self):
        items = [{"itemid": "1", "hostid": "1", "key_": "vfs.fs.dependent.size[/hostfs,pused]"},
                 {"itemid": "2", "hostid": "1", "key_": "system.cpu.util"}]
        day = 86400
        trends = [{"itemid": "1", "clock": str(NOW - (29 - d) * day), "value_avg": str(50 + d)} for d in range(30)]
        trends += [{"itemid": "2", "clock": str(NOW - (29 - d) * day), "value_avg": "10"} for d in range(30)]
        tr = collect.trends(FakeAPI([{"hostid": "1", "name": "web-01"}], [], [], items, trends), 30)
        first = tr["charts"][0]
        self.assertEqual((first["metric"], first["rising"]), ("ディスク /", True))
        self.assertTrue(10 <= first["daysToLimit"] <= 12)   # 79% now, +1 pt/day -> ~11 days to 90%
        self.assertFalse(tr["charts"][1]["rising"])

    def test_scan_series_are_added_and_cut_to_the_range(self):
        pts = [[NOW - (39 - d) * 86400, 10.0] for d in range(40)]
        src = [{"source": "prod", "trends": [{"host": "AWS prod", "metric": "料金", "unit": "USD", "now": 10.0,
                                               "rising": True, "change": "+40%", "note": "n", "points": pts}]}]
        tr = collect.trends(FakeAPI([], [], [], [], []), 7, sources=src)
        self.assertEqual(len(tr["charts"]), 1)
        c = tr["charts"][0]
        self.assertEqual((c["unit"], c["limit"], c["rising"]), ("USD", None, True))
        self.assertLessEqual(len(c["points"]), 8)

    def test_a_server_with_zabbix_graphs_shows_no_scan_snapshots(self):
        # the agent sends every minute; one point per scan only says the same thing less well (2026-11-15: two
        # memory graphs for worker01, one named the same as the other)
        items = [{"itemid": "1", "hostid": "1", "key_": "vm.memory.util"}]
        hist = [{"itemid": "1", "clock": str(NOW - 600 * i), "value": "40"} for i in range(5)]
        pts = [[NOW - 3600 * i, 30.0] for i in range(3)]
        scan = lambda host, unit="%": {"host": host, "metric": "メモリ", "unit": unit, "now": 30.0, "rising": False,
                                       "learning": True, "points": pts}
        src = [{"source": "app01", "trends": [scan("app01")]},          # Zabbix knows it as "App One"
               {"source": "app02", "trends": [scan("app02")]},          # no Zabbix agent
               {"source": "prod", "trends": [scan("AWS prod", "USD")]}]
        api = FakeAPI([{"hostid": "1", "host": "app01", "name": "App One"}], [], [], items, [], history=hist)
        tr = collect.trends(api, 7, sources=src)
        self.assertEqual(sorted(c["host"] for c in tr["charts"]), ["AWS prod", "App One", "app02"])

    def test_only_the_metrics_zabbix_graphs_are_hidden(self):
        # Zabbix has CPU only (no memory item): the scan's memory line is all there is (2026-11-15 review)
        items = [{"itemid": "1", "hostid": "1", "key_": "system.cpu.util"}]
        hist = [{"itemid": "1", "clock": str(NOW - 600 * i), "value": "5"} for i in range(5)]
        pts = [[NOW - 3600 * i, 30.0] for i in range(3)]
        scan = lambda metric: {"host": "app01", "metric": metric, "unit": "%", "now": 30.0, "rising": False,
                               "learning": True, "points": pts}
        src = [{"source": "app01", "trends": [scan("CPU（検査時点）"), scan("メモリ")]}]
        api = FakeAPI([{"hostid": "1", "host": "app01", "name": "app01"}], [], [], items, [], history=hist)
        got = sorted((c["host"], c["metric"]) for c in collect.trends(api, 7, sources=src)["charts"])
        self.assertEqual(got, [("app01", "CPU"), ("app01", "メモリ")])

    def test_a_metric_zabbix_has_too_few_points_for_keeps_its_scan_line(self):
        # one point (an agent set up a minute ago) draws no Zabbix chart: the scan line is all there is
        items = [{"itemid": "1", "hostid": "1", "key_": "vm.memory.util"}]
        hist = [{"itemid": "1", "clock": str(NOW - 60), "value": "40"}]
        pts = [[NOW - 3600 * i, 30.0] for i in range(3)]
        src = [{"source": "app01", "trends": [{"host": "app01", "metric": "メモリ", "unit": "%", "now": 30.0,
                                               "rising": False, "learning": True, "points": pts}]}]
        api = FakeAPI([{"hostid": "1", "host": "app01", "name": "app01"}], [], [], items, [], history=hist)
        got = [(c["host"], c["metric"]) for c in collect.trends(api, 7, sources=src)["charts"]]
        self.assertEqual(got, [("app01", "メモリ")])

    def test_a_zabbix_graph_that_stopped_before_the_scan_keeps_the_scan_line(self):
        # a stopped agent's last 7 days still draw a chart: it would show an old value as the current one, with the
        # newer scan's value hidden behind it (2026-11-15 review). Within a day, Zabbix's graph says it better.
        items = [{"itemid": "1", "hostid": "1", "key_": "vm.memory.util"}]
        pts = [[NOW - 3600 * i, 30.0] for i in (2, 1, 0)]
        src = [{"source": "app01", "trends": [{"host": "app01", "metric": "メモリ", "unit": "%", "now": 30.0,
                                               "rising": False, "learning": True, "points": pts}]}]
        for stopped, kept in ((3 * 86400, True), (23 * 3600, False)):
            with self.subTest(stopped=stopped):
                hourly = [{"itemid": "1", "clock": str(NOW - stopped - 3600 * i), "value_avg": "40"} for i in range(72)]
                api = FakeAPI([{"hostid": "1", "host": "app01", "name": "app01"}], [], [], items, hourly)
                got = [c.get("now") for c in collect.trends(api, 7, sources=src)["charts"]]
                self.assertEqual(sorted(got), [30.0, 40.0] if kept else [40.0])

    def test_a_display_name_that_is_another_host_s_name_hides_nothing(self):
        # "app02" is web1's display name, and also the host name of a server with no graphs in Zabbix
        items = [{"itemid": "1", "hostid": "1", "key_": "vm.memory.util"}]
        hist = [{"itemid": "1", "clock": str(NOW - 600 * i), "value": "40"} for i in range(5)]
        pts = [[NOW - 3600 * i, 30.0] for i in range(3)]
        src = [{"source": "app02", "trends": [{"host": "app02", "metric": "メモリ", "unit": "%", "now": 30.0,
                                               "rising": False, "learning": True, "points": pts}]}]
        api = FakeAPI([{"hostid": "1", "host": "web1", "name": "app02"}, {"hostid": "2", "host": "app02", "name": "x"}],
                      [], [], items, [], history=hist)
        got = sorted((c["host"], c["metric"]) for c in collect.trends(api, 7, sources=src)["charts"])
        self.assertEqual(got.count(("app02", "メモリ")), 2)   # web1's from Zabbix (shown as app02), app02's from its scans


class PageWordsTest(unittest.TestCase):
    def test_the_hot_places_header_does_not_repeat_its_title(self):
        # 2026-11-15, the user: "やばい順" says what "問題の多い場所" and the score column already say, and the
        # header has no explanation after it (its words: search.js hotHeader, tested in node)
        page = (Path(collect.__file__).parent / "static" / "index.html").read_text()
        self.assertNotIn("やばい順", page)
        self.assertNotIn("形は種類、色は重さ", page)


class DashUserTest(unittest.TestCase):
    def test_token_file_is_private(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "dashboard.token"
            dashuser.write_token("secret", path)
            self.assertEqual(path.read_text(), "secret")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()


# ---- AGPL-3.0 notices: the bottom-right footer, /license and /source ----
import http.client  # noqa: E402
import json  # noqa: E402
import threading  # noqa: E402
from http.server import ThreadingHTTPServer  # noqa: E402
from unittest import mock  # noqa: E402

from kiz_core.dashboard import server  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


class SourceLinkTest(unittest.TestCase):
    def test_github_links_to_the_running_commit(self):
        sha = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(server.source_link("https://github.com/oooooooo/kiz/", sha),
                         f"https://github.com/oooooooo/kiz/tree/{sha}")

    def test_without_a_commit_or_on_other_hosts_the_base_url(self):
        self.assertEqual(server.source_link("https://github.com/oooooooo/kiz", ""), "https://github.com/oooooooo/kiz")
        self.assertEqual(server.source_link("https://git.example.com/ops/kiz", "0123abc"), "https://git.example.com/ops/kiz")

    def test_only_http_urls_and_hex_commits_are_used(self):
        self.assertEqual(server.source_link("javascript:alert(1)", ""), server.DEFAULT_SOURCE)
        self.assertEqual(server.source_link("", ""), server.DEFAULT_SOURCE)
        self.assertEqual(server.source_link("https://github.com/oooooooo/kiz", "main; rm -rf /"),
                         "https://github.com/oooooooo/kiz")


class FooterTest(unittest.TestCase):
    """Bottom right, like Mastodon: the version and a link to its source (AGPL-3.0 section 13)."""

    def serve(self, **env):
        with mock.patch.dict("os.environ", env):
            handler = server.handler_for(server.Source("http://zabbix.invalid/api_jsonrpc.php"))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return httpd.server_address[1]

    def get(self, port, path):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", path)
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read().decode()

    def test_a_request_without_an_http_version_is_closed_without_an_error(self):
        """HTTP/0.9's request line gives http.server no headers to ask (the review of 2026-12-18: the same as the
        targets' gateway, which ./dev fuzz found)."""
        with mock.patch.dict("os.environ", {}):
            handler = server.handler_for(server.Source("http://zabbix.invalid/api_jsonrpc.php"))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        errors = []
        httpd.handle_error = lambda request, address: errors.append(address)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        import socket
        with socket.create_connection(("127.0.0.1", httpd.server_address[1]), timeout=5) as s:
            s.sendall(b"GET /\r\n\r\n")
            got = b""
            while chunk := s.recv(4096):
                got += chunk
        time.sleep(0.2)
        self.assertEqual(errors, [])
        self.assertNotIn(b"Wazuh", got)

    def test_the_os_packages_have_their_own_address(self):
        with mock.patch.object(collect, "packages", return_value={"generated": 1, "hosts": {"app01": [["nginx", "1.24.0"]]}}) as m:
            port = self.serve()
            status, headers, body = self.get(port, "/api/packages")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["hosts"], {"app01": [["nginx", "1.24.0"]]})
            self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
            self.get(port, "/api/packages")
            self.assertEqual(m.call_count, 1)                  # cached: the findings files are read once a minute
            # Zabbix is not needed for it (the dashboard token is not read)
            self.assertNotIn("error", json.loads(body))

    def test_the_os_packages_that_cannot_be_read_are_an_error_not_a_dropped_answer(self):
        # the page then says it could not search them (not "no server has nginx") and tries again
        with mock.patch.object(collect, "packages", side_effect=[OSError("disk"), {"generated": 1, "hosts": {}}]) as m:
            port = self.serve()
            status, _, body = self.get(port, "/api/packages")
            self.assertEqual(status, 200)
            self.assertIn("error", json.loads(body))
            self.assertNotIn("disk", body if isinstance(body, str) else body.decode())   # no detail to the page
            self.assertEqual(json.loads(self.get(port, "/api/packages")[2]), {"generated": 1, "hosts": {}})
            self.assertEqual(m.call_count, 2)                  # the error is not cached

    def footer(self, html):
        return html[html.index('<footer id="legal"'):html.index("</footer>")]

    def test_version_and_a_github_icon_for_the_source(self):
        port = self.serve(KIZ_SOURCE_URL="https://github.com/someone/kiz-fork", KIZ_SOURCE_REV="abc1234def")
        f = self.footer(self.get(port, "/")[2])
        self.assertIn("kiz abc1234 ", f)                    # the running commit, short
        self.assertIn('href="/source"', f)
        self.assertIn('aria-label="ソース（GitHub）"', f)
        self.assertIn("<svg", f)
        for gone in ["無保証", "AGPL-3.0 以降の条件", "/license"]:
            self.assertNotIn(gone, f)

    def test_other_hosts_get_a_word_not_the_github_icon(self):
        port = self.serve(KIZ_SOURCE_URL="https://git.example.com/ops/kiz", KIZ_SOURCE_REV="")
        f = self.footer(self.get(port, "/")[2])
        self.assertIn('href="/source"', f)
        self.assertIn(">ソース</a>", f)
        self.assertNotIn("<svg", f)
        self.assertNotIn("__KIZ", f)                       # no placeholder left without a commit

    def test_source_redirects_to_the_running_commit(self):
        port = self.serve(KIZ_SOURCE_URL="https://github.com/someone/kiz-fork", KIZ_SOURCE_REV="abc1234")
        status, headers, _ = self.get(port, "/source")
        self.assertEqual(status, 302)
        self.assertEqual(headers["Location"], "https://github.com/someone/kiz-fork/tree/abc1234")


class HostHeaderTest(unittest.TestCase):
    """DNS rebinding: a web page on evil.example re-points its name to 127.0.0.1 and reads the dashboard.
    The browser still sends Host: evil.example, so only this dashboard's own names are answered."""

    def serve(self, **env):
        with mock.patch.dict("os.environ", env):
            handler = server.handler_for(server.Source("http://zabbix.invalid/api_jsonrpc.php"))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return httpd.server_address[1]

    def get(self, port, path, host):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.putrequest("GET", path, skip_host=True)
        if host is not None:
            c.putheader("Host", host)
        c.endheaders()
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read().decode()

    def test_local_names_with_any_port_are_answered(self):
        port = self.serve()
        for host in ["localhost:8090", "127.0.0.1:18090", "[::1]:8090", "[0:0:0:0:0:0:0:1]:8090", "LOCALHOST",
                     "localhost.:8090"]:
            with self.subTest(host=host):
                self.assertEqual(self.get(port, "/healthz", host)[0], 200)
        # the compose service name is not a local name: a request the tunnel rewrote to it would skip the
        # Cloudflare Access check (dashboard/access.py)
        self.assertEqual(self.get(port, "/", "kiz-dashboard:8090")[0], 421)

    def test_other_names_are_refused_on_every_path(self):
        port = self.serve()
        for host in ["evil.example", "evil.example:8090", "localhost.evil.example", "127.0.0.1.nip.io:8090", "", None]:
            for path in ["/", "/api/state", "/healthz"]:
                with self.subTest(host=host, path=path):
                    status, headers, body = self.get(port, path, host)
                    self.assertEqual(status, 421)
                    self.assertEqual(headers["Content-Type"], "application/problem+json")
                    problem = json.loads(body)
                    self.assertTrue(problem["type"] and problem["title"])
                    self.assertIn("server.py:", problem["detail"])
                    self.assertNotIn("<footer", body)    # never the page itself
                    self.assertNotIn("kiz-dashboard", body)   # nor the names it answers to

    def test_two_host_headers_are_refused_in_either_order(self):
        port = self.serve()
        for hosts in [("localhost", "evil.example"), ("evil.example", "localhost")]:
            with self.subTest(hosts=hosts):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.putrequest("GET", "/api/state", skip_host=True)
                for h in hosts:
                    c.putheader("Host", h)
                c.endheaders()
                r = c.getresponse()
                self.assertEqual(r.status, 400)
                self.assertNotIn("<footer", r.read().decode())

    def test_the_refusal_tells_the_user_in_japanese_where_to_open_it(self):
        port = self.serve()
        problem = json.loads(self.get(port, "/", "evil.example")[2])
        self.assertIn("ダッシュボード", problem["title"])
        self.assertIn("http://localhost:", problem["detail"])

    def test_the_shared_name_is_answered_only_when_sharing_is_set(self):
        port = self.serve(KIZ_SHARE_HOST="kiz.example.com")
        self.assertEqual(self.get(port, "/healthz", "kiz.example.com")[0], 200)
        self.assertEqual(self.get(port, "/healthz", "kiz.example.com:443")[0], 200)
        status, _, body = self.get(port, "/healthz", "other.example.com")
        self.assertEqual(status, 421)
        self.assertNotIn("kiz.example.com", body)          # the shared name is not told to a stranger
        port = self.serve(KIZ_SHARE_HOST="")
        self.assertEqual(self.get(port, "/healthz", "kiz.example.com")[0], 421)


class StoredResultsTest(unittest.TestCase):
    """The page's searches and graphs read the results kiz-core stored in the dashboard's findings folder."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.found = Path(tmp.name)
        pts = [[NOW - 3600 * i, 30.0] for i in range(3)]
        (self.found / "app01.json").write_text(json.dumps({
            "source": "app01", "assets": [{"name": "app01", "packages": [["nginx", "1.24.0"]]}],
            "trends": [{"host": "app01", "metric": "メモリ", "unit": "%", "now": 30.0, "rising": False,
                        "learning": True, "points": pts}]}))
        api = FakeAPI([], [], [])
        p = mock.patch.object(server.Source, "_api", lambda _: api)
        p.start()
        self.addCleanup(p.stop)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.handler_for(
            server.Source("http://zabbix.invalid/x", findings_dir=self.found)))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.port = httpd.server_address[1]

    def get(self, path):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("GET", path, headers={"Host": "localhost"})
        return json.loads(c.getresponse().read())

    def test_the_package_search_finds_a_stored_servers_packages(self):
        self.assertEqual(self.get("/api/packages")["hosts"], {"app01": [["nginx", "1.24.0"]]})

    def test_the_graphs_show_a_stored_scans_line(self):
        charts = self.get("/api/trends?days=7")["charts"]
        self.assertEqual([(c["host"], c["metric"]) for c in charts], [("app01", "メモリ")])

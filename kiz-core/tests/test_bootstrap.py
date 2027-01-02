import datetime
import json
import re
import unittest

from kiz_core.config import ConfigError, parse
from kiz_core.zabbix import bootstrap
from kiz_core.zabbix.api import ZabbixError

PSK = "0123456789abcdef" * 4   # the agents' key (KIZ_ZABBIX_AGENT_PSK)
SELF = "fedcba9876543210" * 4  # kiz server's own agent's key (KIZ_ZABBIX_SELF_PSK)

ENV = {"TEAMS": "https://x.invalid/t", "PD": "k"}
RAW = {
    "notify": {
        "channels": {"teams-sec": {"type": "teams_workflow", "url": "${TEAMS}"},
                     "pager": {"type": "pagerduty", "routing_key": "${PD}"}},
        "routes": [{"severity": ["critical"], "to": ["teams-sec", "pager"]},
                   {"severity": ["warning", "high"], "to": ["teams-sec"]},
                   {"category": ["heartbeat"], "to": ["teams-sec"]}],
    }
}


class FakeZabbix:
    """Tiny in-memory stand-in for the Zabbix API, enough for bootstrap.apply(, agent_psk=PSK, self_psk=SELF)."""

    def __init__(self, admin_password="zabbix"):
        self.admin_password = admin_password
        self.calls = []
        self.macros, self.mediatypes, self.actions = {}, {}, {}
        self.usergroups, self.users, self.hostgroups = {}, {}, {}
        self.templategroups, self.items, self.triggers, self.hostmacros = {}, {}, {}, {}
        self.templates = {"10001": {"host": "Linux by Zabbix agent active", "description": ""},
                          "10002": {"host": "Linux by Zabbix agent", "description": ""},
                          "10003": {"host": "Zabbix server health", "description": ""}}
        # built-in host as shipped: passive Linux template + server health
        self.hosts = {"10084": {"host": "Zabbix server", "name": "Zabbix server",
                                "templates": ["10002", "10003"]}}
        self._n = 20000   # like Zabbix, what kiz makes gets IDs above the built-in ones (template precedence)

    def _id(self):
        self._n += 1
        return str(self._n)

    @staticmethod
    def _only(row, p, idkey):
        """Like Zabbix: of a row, only the fields `output` asks for (and the row's ID); no `output` gives them all."""
        out = p.get("output", "extend")
        return dict(row) if out == "extend" else {k: v for k, v in row.items() if k in out or k == idkey}

    def _macros(self, hostid, p):
        """What host.get and template.get add for selectMacros: only the fields asked for, and no value of a secret
        macro (type 1, or 2 in a vault): Zabbix never gives it back."""
        if "selectMacros" not in p:
            return {}
        rows = []
        for m, v in self.hostmacros.items():
            if v["hostid"] != hostid:
                continue
            row = {"hostmacroid": m, "macro": v["macro"], "type": str(v.get("type", "0")),
                   "description": v.get("description", "")}
            if row["type"] != "1":   # a vault macro (2) gives back its path, not the value
                row["value"] = v.get("value", "")
            rows.append(self._only(row, {"output": p["selectMacros"]}, None))
        return {"macros": rows}

    def _templates_of(self, h, p):
        if "selectParentTemplates" not in p:
            return {}
        return {"parentTemplates": [self._only({"templateid": t, "host": self.templates[t]["host"]},
                                               {"output": p["selectParentTemplates"]}, None)
                                    for t in h.get("templates", [])]}

    def _refused(self, method):
        """refuse = {method: times}: Zabbix refuses that call so many times, as when a run stops half-way."""
        left = getattr(self, "refuse", {}).get(method, 0)
        if left:
            self.refuse[method] = left - 1
            raise ZabbixError(f"{method}: refused (test)")

    def login(self, username, password):
        if username != "Admin" or password != self.admin_password:
            raise ZabbixError("user.login: Incorrect user name or password")

    def call(self, method, params=None):
        self.calls.append(method)
        p = params or {}
        self._refused(method)
        if method == "autoregistration.update":
            self.autoregistration = dict(p)
            return True
        if method == "user.get":
            name = p["filter"]["username"]
            if name == "Admin":
                return [{"userid": "1"}]
            return [{"userid": uid, "medias": u.get("medias", [])} for uid, u in self.users.items()
                    if u["username"] == name]
        if method == "user.update" and p.get("userid") == "1":
            assert p["current_passwd"] == self.admin_password
            self.admin_password = p["passwd"]
            return {"userids": ["1"]}
        if method == "user.update":
            self.users[p["userid"]].update(p)
            return {"userids": [p["userid"]]}
        if method == "user.create":
            uid = self._id()
            self.users[uid] = dict(p)
            return {"userids": [uid]}
        if method == "usermacro.get":
            m = p["filter"]["macro"]
            return [{"globalmacroid": m}] if m in self.macros else []
        if method in ("usermacro.createglobal", "usermacro.updateglobal"):
            key = p.get("macro") or p["globalmacroid"]
            self.macros[key] = p["value"]
            return {}
        if method == "mediatype.get":
            rows = [{"mediatypeid": i, "name": m["name"], "description": m.get("description", "")}
                    for i, m in self.mediatypes.items()]
            if "filter" in p:
                return [r for r in rows if r["name"] == p["filter"]["name"]]
            return [r for r in rows if r["name"].startswith(p["search"]["name"])]
        if method == "mediatype.create":
            i = self._id()
            self.mediatypes[i] = dict(p)
            return {"mediatypeids": [i]}
        if method == "mediatype.update":
            self.mediatypes[p["mediatypeid"]].update(p)
            return {}
        if method == "mediatype.delete":
            for i in p:
                del self.mediatypes[i]
            return {}
        if method == "usergroup.get":
            return [{"usrgrpid": i} for i, g in self.usergroups.items() if g["name"] == p["filter"]["name"]]
        if method == "usergroup.create":
            i = self._id()
            self.usergroups[i] = dict(p)
            return {"usrgrpids": [i]}
        if method == "role.get":
            return [{"roleid": "3"}]
        if method == "hostgroup.get":
            return [{"groupid": i} for i, g in self.hostgroups.items() if g == p["filter"]["name"]]
        if method == "hostgroup.create":
            i = self._id()
            self.hostgroups[i] = p["name"]
            return {"groupids": [i]}
        if method == "template.get":   # by name (filter) or by ID (templateids)
            names = (p.get("filter") or {}).get("host")
            names = names if names is None or isinstance(names, list) else [names]
            return [self._only({"templateid": i, "host": t["host"], "description": t["description"]}, p, "templateid")
                    | self._macros(i, p)
                    for i, t in self.templates.items()
                    if (names is None or t["host"] in names) and i in p.get("templateids", [i])]
        if method == "templategroup.get":
            return [{"groupid": i} for i, g in self.templategroups.items() if g == p["filter"]["name"]]
        if method == "templategroup.create":
            i = self._id()
            self.templategroups[i] = p["name"]
            return {"groupids": [i]}
        if method == "template.create":
            i = self._id()
            self.templates[i] = {"host": p["host"], "description": p["description"]}
            for m in p.get("macros", []):   # Zabbix keeps a template's macros as user macros of its own
                self.hostmacros[self._id()] = {"hostid": i, **m}
            return {"templateids": [i]}
        if method == "item.get":   # of templates or hosts, or by ID; an item made on its host or template: templateid 0
            ids = p.get("templateids", []) + p.get("hostids", [])
            owner = {**{i: t["host"] for i, t in self.templates.items()}, **{i: h["host"] for i, h in self.hosts.items()}}
            return [self._only({"itemid": i, "key_": it["key_"], "name": it.get("name", ""),
                                "templateid": it.get("templateid", "0")}, p, "itemid")
                    | ({"hosts": [{"hostid": it["hostid"], "host": owner[it["hostid"]]}]} if "selectHosts" in p else {})
                    for i, it in self.items.items()
                    if (it["hostid"] in ids if ids else True) and i in p.get("itemids", [i])]
        if method == "item.create":
            i = self._id()
            self.items[i] = dict(p)
            return {"itemids": [i]}
        if method == "item.update":
            self.items[p["itemid"]].update(p)
            return {}
        if method == "trigger.get":
            names = [self.templates[t]["host"] for t in p.get("templateids", [])]
            return [self._only({"triggerid": i, "description": t["description"], "status": str(t.get("status", 0))},
                               p, "triggerid")
                    for i, t in self.triggers.items() if not names or any(f"/{n}/" in t["expression"] for n in names)]
        if method == "trigger.create":
            assert any(f"/{t['host']}/" in p["expression"] for t in self.templates.values())
            i = self._id()
            self.triggers[i] = dict(p)
            return {"triggerids": [i]}
        if method == "trigger.update":
            self.triggers[p["triggerid"]].update(p)
            return {}
        if method == "host.get":   # like Zabbix: the hosts every filter given matches, only the fields asked for
            want = (p.get("filter") or {}).get("host")
            out = []
            for i, h in self.hosts.items():
                if want is not None and h["host"] not in (want if isinstance(want, list) else [want]):
                    continue
                if "groupids" in p and not set(p["groupids"]) & set(h.get("groups", [])):
                    continue
                if "hostids" in p and i not in p["hostids"]:
                    continue
                full = {"hostid": i, "host": h["host"], "name": h.get("name", h["host"]),
                        "description": h.get("description", ""), "status": h.get("status", "0"),
                        "tls_accept": h.get("tls_accept", "1"), "tls_connect": h.get("tls_connect", "1")}
                row = self._only(full, p, "hostid")
                if "selectTags" in p:
                    row["tags"] = [dict(t) for t in h.get("tags", [])]
                out.append(row | self._templates_of(h, p) | self._macros(i, p))
            return out
        if method == "host.create":
            i = self._id()
            self.hosts[i] = {"host": p["host"], "name": p.get("name", p["host"]),
                             "templates": [t["templateid"] for t in p.get("templates", [])],
                             "groups": [g["groupid"] for g in p["groups"]], "description": p.get("description", "")}
            return {"hostids": [i]}
        if method == "host.update":
            h = self.hosts[p["hostid"]]
            if h.get("refuse"):
                raise ZabbixError("host.update: Cannot update a discovered host")
            if "tags" in p:
                h["tags"] = [dict(t) for t in p["tags"]]
            for t in p.get("templates_clear", []):
                h["templates"].remove(t["templateid"])
            if "templates" in p:
                new = [t["templateid"] for t in p["templates"]]
                assert not ({"10001", "10002"} <= set(new)), "passive and active Linux templates conflict"
                h["templates"] = new
            if "name" in p:
                h["name"] = p["name"]
            for k in ("status", "tls_accept", "tls_connect", "tls_psk_identity", "tls_psk"):
                if k in p:
                    h[k] = str(p[k])
            return {}
        if method == "usermacro.create":
            if any(m["hostid"] == p["hostid"] and m["macro"] == p["macro"] for m in self.hostmacros.values()):
                raise ZabbixError(f"usermacro.create: Macro \"{p['macro']}\" already exists")
            i = self._id()
            self.hostmacros[i] = dict(p)
            return {}
        if method == "usermacro.update":
            self.hostmacros[p["hostmacroid"]].update(p)
            return {}
        if method == "action.get" and "filter" in p:   # by kind (eventsource 2: autoregistration)
            return [{"actionid": i, "name": a["name"], "status": str(a.get("status", 0))}
                    for i, a in self.actions.items() if str(a.get("eventsource")) == str(p["filter"]["eventsource"])]
        if method == "action.get":
            return [{"actionid": i, "name": a["name"]} for i, a in self.actions.items()
                    if a["name"].startswith(p["search"]["name"])]
        if method == "action.update":
            if getattr(self, "fail_on_action_write", False):
                raise ZabbixError("action.update failed (test)")
            a = dict(p)
            self.actions[a.pop("actionid")].update(a)
            return {"actionids": [p["actionid"]]}
        if method == "action.delete":
            for i in p:
                del self.actions[i]
            return {}
        if method == "action.create":
            if getattr(self, "fail_on_action_write", False):
                raise ZabbixError("action.create failed (test)")
            if any(a["name"] == p["name"] for a in self.actions.values()):
                raise ZabbixError(f"action {p['name']!r} already exists")   # names are unique in Zabbix
            i = self._id()
            self.actions[i] = dict(p)
            return {"actionids": [i]}
        raise AssertionError(f"unexpected call {method}")


class BootstrapTest(unittest.TestCase):
    def setUp(self):
        self.cfg = parse(RAW, ENV)
        self.api = FakeZabbix()

    def test_first_run_rotates_default_admin_password(self):
        bootstrap.apply(self.api, self.cfg, "S3cret-new", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(self.api.admin_password, "S3cret-new")

    def test_secrets_stored_as_macros(self):
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(self.api.macros["{$KIZ_TEAMS_SEC_URL}"], ENV["TEAMS"])
        self.assertEqual(self.api.macros["{$KIZ_PAGER_ROUTING_KEY}"], ENV["PD"])
        for mt in self.api.mediatypes.values():
            self.assertNotIn(ENV["TEAMS"], str(mt["parameters"]))

    def test_actions_per_severity_route_and_no_autoregistration(self):
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        actions = sorted(self.api.actions.values(), key=lambda a: a["name"])
        names = [a["name"] for a in actions]
        self.assertEqual(len(actions), 2)  # 2 severity routes (category route skipped), no autoregistration
        crit = next(a for a in actions if "critical" in a["name"])
        self.assertEqual([c["value"] for c in crit["filter"]["conditions"]], ["5"])
        self.assertEqual(len(crit["operations"]), 2)
        warn_high = next(a for a in actions if "warning/high" in a["name"])
        self.assertEqual([c["value"] for c in warn_high["filter"]["conditions"]], ["2", "3", "4"])
        self.assertFalse(any("auto-register" in n for n in names))

    def test_idempotent_and_removes_stale_channels(self):
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        first = (len(self.api.mediatypes), len(self.api.actions), len(self.api.users))
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual((len(self.api.mediatypes), len(self.api.actions), len(self.api.users)), first)

        raw = {"notify": {"channels": {"teams-sec": RAW["notify"]["channels"]["teams-sec"]},
                          "routes": [{"severity": ["critical"], "to": ["teams-sec"]}]}}
        bootstrap.apply(self.api, parse(raw, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual([m["name"] for m in self.api.mediatypes.values()], ["KIZ: teams-sec"])


    def test_a_failure_half_way_keeps_the_alert_actions_there_were(self):
        # deleting first and creating after left no alert actions at all when a create failed
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        before = sorted(a["name"] for a in self.api.actions.values())
        self.api.fail_on_action_write = True
        with self.assertRaises(ZabbixError):
            bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(sorted(a["name"] for a in self.api.actions.values()), before)

    def notify_media_types(self):
        user = next(u for u in self.api.users.values() if u["username"] == bootstrap.NOTIFY_USER)
        return {m["mediatypeid"] for m in user["medias"]}

    def test_switching_channels_keeps_the_old_one_receiving_until_the_actions_are_in_place(self):
        # the old actions stay when the new ones fail; they must still have somewhere to send
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        before = self.notify_media_types()
        only_slack = {"notify": {"channels": {"pager": RAW["notify"]["channels"]["pager"]},
                                 "routes": [{"severity": ["critical"], "to": ["pager"]}]}}
        self.api.fail_on_action_write = True
        with self.assertRaises(ZabbixError):
            bootstrap.apply(self.api, parse(only_slack, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertLessEqual(before, self.notify_media_types())
        self.api.fail_on_action_write = False
        bootstrap.apply(self.api, parse(only_slack, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(len(self.notify_media_types()), 1)   # afterwards only the new one

    def test_actions_are_updated_in_place(self):
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        ids = set(self.api.actions)
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(set(self.api.actions), ids)   # same objects, not deleted and made again

    def test_no_channel_set_up_yet_leaves_no_action(self):
        bootstrap.apply(self.api, self.cfg, "pw", agent_psk=PSK, self_psk=SELF)
        none_yet = parse(RAW, {k: "" for k in ENV})
        bootstrap.apply(self.api, none_yet, "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(self.api.mediatypes, {})
        self.assertEqual([a["name"] for a in self.api.actions.values()], [])


class AgentRegistrationTest(unittest.TestCase):
    """Zabbix agents of target servers register only with kiz's key (PSK): unencrypted registration let anyone
    who reaches 10051 add hosts and fake the values of others (TODO.md, 0.)."""

    def test_registration_takes_the_key_only(self):
        api = FakeZabbix()
        result = bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(api.autoregistration,
                         {"tls_accept": 2, "tls_psk_identity": bootstrap.agent_psk_identity(PSK), "tls_psk": PSK})
        self.assertNotIn(PSK, json.dumps(result))                 # the result is printed: never the key

    def test_the_keys_name_follows_the_key_so_a_new_key_never_clashes_with_an_old_one(self):
        # Zabbix refuses one identity with two keys: a new key in .env would stop ./kiz update (review 2026-11-14)
        a, b = bootstrap.agent_psk_identity(PSK), bootstrap.agent_psk_identity("f" * 64)
        self.assertRegex(a, r"^kiz-[0-9a-f]{16}$")
        self.assertNotEqual(a, b)
        self.assertNotIn(PSK[:16], a)                                   # a name, not a piece of the key

    def kiz_host(self, api, name, accept, tags=(), registered=True, **more):
        """A host in KIZ/Linux; registered: linked to kiz's template, as kiz's registration does."""
        gid = bootstrap.ensure_hostgroup(api, bootstrap.LINUX_HOSTGROUP)   # ./kiz agent-key --copy zabbix makes it
        tmpl = [i for i, t in api.templates.items() if t["host"] == bootstrap.LINUX_TEMPLATE] if registered else []
        api.hosts[name] = {"host": name, "name": name, "templates": tmpl, "groups": [gid], "tls_accept": accept,
                           "tags": [dict(t) for t in tags], **more}

    MINE = {"tag": "managed-by", "value": "kiz"}

    def test_kiz_s_hosts_take_the_key_only(self):
        # no plain-text grace period: a kiz host without the key stops sending, and ./kiz scan names it.
        # A host that takes a key only already is left as it is: its own key (./kiz agent-key --copy zabbix)
        api = FakeZabbix()
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        for name, accept in (("plain", "1"), ("both", "3"), ("keyed", "2")):
            self.kiz_host(api, name, accept, tags=[self.MINE])
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertNotIn("tls_psk", api.hosts["keyed"])
        for name in ("plain", "both"):
            h = api.hosts[name]
            self.assertEqual((h["tls_accept"], h["tls_connect"], h["tls_psk_identity"], h["tls_psk"]),
                             ("2", "2", bootstrap.agent_psk_identity(PSK), PSK), name)

    def test_hosts_without_kiz_s_mark_are_not_touched(self):
        # kiz's group and template are no proof of kiz's: a person can put a host there
        api = FakeZabbix()
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.kiz_host(api, "registered", "1")                                       # kiz's template, no mark
        self.kiz_host(api, "manual", "1", registered=False)
        self.kiz_host(api, "theirs", "2", tags=[{"tag": "team", "value": "a"}])    # a person's own key
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        for name in ("registered", "manual", "theirs"):
            self.assertNotIn("tls_psk", api.hosts[name], name)
        self.assertEqual(api.hosts["registered"]["tls_accept"], "1")
        self.assertEqual(api.hosts["registered"]["tags"], [])
        self.assertEqual(api.hosts["10084"]["tls_psk"], SELF)                      # kiz server's own host: its own key

    def test_a_kiz_host_using_a_certificate_is_not_touched(self):
        api = FakeZabbix()
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.kiz_host(api, "cert", "4", tags=[self.MINE])
        # a certificate one way only: Zabbix keeps the two ways apart, and PSK would end the certificate one
        self.kiz_host(api, "cert-out", "1", tags=[self.MINE], tls_connect="4")
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(api.hosts["cert"]["tls_accept"], "4")
        self.assertNotIn("tls_psk", api.hosts["cert"])
        self.assertEqual((api.hosts["cert-out"]["tls_accept"], api.hosts["cert-out"]["tls_connect"]), ("1", "4"))
        self.assertNotIn("tls_psk", api.hosts["cert-out"])

    def test_a_host_zabbix_will_not_change_does_not_stop_the_rest(self):
        api = FakeZabbix()
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.kiz_host(api, "stuck", "1", tags=[self.MINE], refuse=True)
        self.kiz_host(api, "other", "1", tags=[self.MINE])
        r = bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)             # no exception
        self.assertEqual(api.hosts["other"]["tls_accept"], "2")
        # but not "done": that host still takes agents without the key
        self.assertEqual(r["agents_not_moved"], ["stuck"])
        self.assertNotIn("agents_not_moved", bootstrap.apply(FakeZabbix(), parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF))

    def test_a_key_zabbix_would_refuse_is_refused_before_anything_changes(self):
        for bad in ("", "abc", "g" * 64, PSK + "\n", "a" * 33, "a" * 514):
            with self.subTest(bad=bad):
                api = FakeZabbix()
                with self.assertRaises(ConfigError):
                    bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=bad, self_psk=SELF)
                self.assertEqual(api.calls, [])



class SelfMonitoringKeyTest(unittest.TestCase):
    """kiz server's own values (CPU, disk, its parts' processes) come only from its own agent, with its own key:
    without one, anyone who reached 10051 could send them as host "Zabbix server" (TODO.md, 2026-11-17)."""

    def test_kiz_servers_host_takes_its_own_key_only(self):
        api = FakeZabbix()
        result = bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        h = api.hosts["10084"]
        self.assertEqual((h["tls_accept"], h["tls_psk_identity"], h["tls_psk"]), ("2", bootstrap.SELF_PSK_IDENTITY, SELF))
        self.assertNotIn(SELF, json.dumps(result))                # the result is printed: never the key
        # the targets' key is another key under another name: a target cannot send as kiz server
        self.assertNotEqual(bootstrap.SELF_PSK_IDENTITY, bootstrap.agent_psk_identity(PSK))
        self.assertEqual(api.autoregistration["tls_psk"], PSK)

    def test_running_it_again_or_with_a_new_key_leaves_the_host_with_the_key_in_env(self):
        api = FakeZabbix()
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(api.hosts["10084"]["tls_psk"], SELF)
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk="ab" * 32)
        self.assertEqual((api.hosts["10084"]["tls_accept"], api.hosts["10084"]["tls_psk"]), ("2", "ab" * 32))

    def test_a_missing_bad_or_shared_key_stops_before_zabbix_is_changed(self):
        for bad in ("", "NOT-A-KEY", "a" * 31, PSK):   # PSK: the targets' key would let them send as kiz server
            with self.subTest(bad=bad[:9]):
                api = FakeZabbix()
                with self.assertRaises(ConfigError) as e:
                    bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=bad)
                self.assertIn("KIZ_ZABBIX_SELF_PSK", str(e.exception))
                self.assertIn("./kiz update", str(e.exception))
                self.assertEqual(api.calls, [])

    def test_the_command_takes_the_key_from_its_environment(self):
        import os
        from unittest import mock

        from kiz_core import __main__ as cli
        seen = {}
        with mock.patch.dict(os.environ, {"KIZ_ZABBIX_ADMIN_PASSWORD": "x", "KIZ_ZABBIX_AGENT_PSK": PSK,
                                          "KIZ_ZABBIX_SELF_PSK": SELF}), \
                mock.patch.object(cli, "load", lambda path: mock.Mock()), \
                mock.patch("kiz_core.zabbix.api.ZabbixAPI.wait_ready", return_value="8.0.0"), \
                mock.patch.object(bootstrap, "apply", lambda *a, **k: seen.update(k) or {}), \
                mock.patch("sys.stdout"):
            self.assertEqual(cli.cmd_bootstrap(mock.Mock(config="x")), 0)
        self.assertEqual(seen["self_psk"], SELF)
        with mock.patch.dict(os.environ, {"KIZ_ZABBIX_ADMIN_PASSWORD": "x", "KIZ_ZABBIX_AGENT_PSK": PSK,
                                          "KIZ_ZABBIX_SELF_PSK": ""}):
            with self.assertRaises(ConfigError) as e:
                cli.cmd_bootstrap(mock.Mock(config="x"))
        self.assertIn("KIZ_ZABBIX_SELF_PSK", str(e.exception))
        self.assertIn("./kiz update", str(e.exception))


class SelfMonitoringAgentComposeTest(unittest.TestCase):
    """compose.yaml: kiz server's own agent sends with the key kiz-bootstrap gives its host, under the same name."""

    def test_the_agent_and_the_bootstrap_get_the_same_key_from_env(self):
        import re
        from pathlib import Path
        text = (Path(__file__).resolve().parents[2] / "compose.yaml").read_text()
        agent = re.search(r"^  zabbix-agent:\n(.*?)^  \S", text, re.S | re.M)[1]
        self.assertIn("ZBX_TLSCONNECT: psk", agent)
        self.assertIn(f"ZBX_TLSPSKIDENTITY: {bootstrap.SELF_PSK_IDENTITY}", agent)
        self.assertIn("ZBX_TLSPSK: ${KIZ_ZABBIX_SELF_PSK:?run ./kiz update}", agent)
        boot = re.search(r"^  kiz-bootstrap:\n(.*?)^  \S", text, re.S | re.M)[1]
        self.assertIn("KIZ_ZABBIX_SELF_PSK: ${KIZ_ZABBIX_SELF_PSK:?run ./kiz update}", boot)

class SelfMonitoringTest(unittest.TestCase):
    def setUp(self):
        self.api = FakeZabbix()
        bootstrap.apply(self.api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)

    def host(self):
        return self.api.hosts["10084"]

    def test_self_host_uses_active_linux_template_and_stack_template(self):
        names = sorted(self.api.templates[t]["host"] for t in self.host()["templates"])
        self.assertEqual(names, ["KIZ stack", "Linux by Zabbix agent active", "Zabbix server health"])
        self.assertEqual(self.host()["name"], "kiz server")
        macros = {m["macro"]: m["value"] for m in self.api.hostmacros.values()}
        self.assertEqual(macros["{$VFS.FS.FSNAME.MATCHES}"], "^/hostfs")

    def test_the_server_health_template_is_linked_where_it_was_not(self):
        api = FakeZabbix()
        api.hosts["10084"]["templates"].remove("10003")
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertIn("Zabbix server health", [api.templates[t]["host"] for t in api.hosts["10084"]["templates"]])

    def test_disks_that_can_never_fill_up_are_not_watched(self):
        # WSL2 mounts the kernel headers and tools as small read-only disks that are full by design;
        # watching them gave four "disk full" problems on every WSL2 install.
        import re
        macros = {m["macro"]: m["value"] for m in self.api.hostmacros.values()}
        skip = re.compile(macros["{$VFS.FS.FSNAME.NOT_MATCHES}"])
        for fs in ("/hostfs/usr/src/linux-headers-6.18.54.1-microsoft-standard-WSL2",
                   "/hostfs/usr/lib/linux-tools/6.18.54.1-microsoft-standard-WSL2",
                   "/hostfs/mnt/wslg/distro", "/hostfs/usr/lib/wsl/drivers",
                   "/hostfs/dev", "/hostfs/run/user/1000", "/hostfs/dev/shm"):
            with self.subTest(fs=fs):
                self.assertTrue(skip.search(fs))
        for fs in ("/hostfs", "/hostfs/home", "/hostfs/var", "/hostfs/boot", "/hostfs/srv/runner",
                   "/hostfs/usr/src/linux-headers-6.8.0-45-generic"):
            with self.subTest(fs=fs):
                self.assertFalse(skip.search(fs))

    def test_one_item_and_high_trigger_per_component(self):
        from kiz_core.zabbix import selfmon
        stack = next(i for i, t in self.api.templates.items() if t["host"] == selfmon.STACK_TEMPLATE)
        items = [i for i in self.api.items.values() if i["hostid"] == stack]
        triggers = [t for t in self.api.triggers.values() if f"/{selfmon.STACK_TEMPLATE}/" in t["expression"]]
        self.assertEqual(len(items), len(selfmon.STACK_CHECKS))
        self.assertEqual(len(triggers), len(selfmon.STACK_CHECKS))
        self.assertTrue(all(t["priority"] == 4 for t in triggers))
        self.assertTrue(all(i["type"] == 7 for i in items))  # active agent
        # each part's trigger by its name, on its own item's key, for 3 minutes
        self.assertEqual(sorted((t["description"], t["expression"]) for t in triggers),
                         sorted((f"KIZ: {c} is down", f"max(/KIZ stack/{k},3m)=0") for c, k in selfmon.STACK_CHECKS))
        self.assertEqual(sorted(i["key_"] for i in items), sorted(k for _, k in selfmon.STACK_CHECKS))

    def test_rerun_is_idempotent(self):
        before = (len(self.api.templates), len(self.api.items), len(self.api.triggers), len(self.api.hostmacros))
        bootstrap.apply(self.api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        after = (len(self.api.templates), len(self.api.items), len(self.api.triggers), len(self.api.hostmacros))
        self.assertEqual(before, after)
        self.assertEqual(len(self.host()["templates"]), 3)

    def test_refuses_hand_made_stack_template(self):
        api = FakeZabbix()
        api.templates["9"] = {"host": "KIZ stack", "description": "by a person"}
        with self.assertRaisesRegex(ZabbixError, "not created by kiz"):
            bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)


class RunsBootstrap:
    """For tests that run ./kiz core bootstrap on a FakeZabbix, as ./kiz install and ./kiz update run it."""

    def bootstrap(self, api, port=None, fails=False):
        """./kiz core bootstrap as ./kiz install and ./kiz update run it (cmd_bootstrap), on this Zabbix: what it
        said on stderr. fails: Zabbix refuses a call, so the command stops with ZabbixError."""
        import contextlib
        import io
        import os
        from unittest import mock

        from kiz_core import __main__ as cli
        env = {"KIZ_ZABBIX_ADMIN_PASSWORD": "pw", "KIZ_ZABBIX_AGENT_PSK": PSK, "KIZ_ZABBIX_SELF_PSK": SELF}
        if port is not None:
            env["KIZ_ZABBIX_WEB_PORT"] = port
        api.wait_ready = lambda *a, **k: "8.0.0"
        with mock.patch.dict(os.environ, env) as e:
            if port is None:   # .env names no port
                e.pop("KIZ_ZABBIX_WEB_PORT", None)
            err = io.StringIO()
            with mock.patch.object(cli, "load", lambda path: parse(RAW, ENV)), \
                    mock.patch("kiz_core.zabbix.api.ZabbixAPI", lambda url: api), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                if fails:
                    with self.assertRaises(ZabbixError):
                        cli.cmd_bootstrap(mock.Mock(config="x"))
                else:
                    self.assertEqual(cli.cmd_bootstrap(mock.Mock(config="x")), 0)
        return err.getvalue()

    def macro(self, api, hostid, name):
        return next(m for m in api.hostmacros.values() if m["hostid"] == hostid and m["macro"] == name)

    def made_by_the_kiz_before(self, api):
        """Run the kiz before 2026-12-26 (tests/fixtures/zabbix/selfmon_17b0e5f.py) on this Zabbix, as a kiz server
        made then had run it."""
        import importlib.util
        import sys
        from pathlib import Path
        f = Path(__file__).resolve().parent / "fixtures" / "zabbix" / "selfmon_17b0e5f.py"
        spec = importlib.util.spec_from_file_location("kiz_core.zabbix.selfmon_17b0e5f", f)
        before = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = before
        try:
            spec.loader.exec_module(before)
            before.apply(api, bootstrap.SELF_PSK_IDENTITY, SELF)
        finally:
            del sys.modules[spec.name]


class ZabbixWebSelfCheckPortTest(RunsBootstrap, unittest.TestCase):
    """kiz server's own agent runs on the host's network, where Zabbix web answers on 127.0.0.1:KIZ_ZABBIX_WEB_PORT
    (compose.yaml), not on the container's 8080: checked there, "KIZ: Zabbix web is down" stayed on while it ran
    (the dev EC2 from 2026-11-17, the new production kiz server 2026-12-26)."""

    MACRO = "{$KIZ.ZABBIX.WEB.PORT}"

    def stack_macros(self, api):
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        return [(m["macro"], m["value"]) for m in api.hostmacros.values() if m["hostid"] == tid]

    def test_a_new_kiz_server_checks_zabbix_web_on_the_port_the_user_opens(self):
        api = FakeZabbix()
        self.assertEqual(self.bootstrap(api), "")
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "5491")])
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        self.assertTrue(self.macro(api, tid, self.MACRO)["description"].startswith("Managed by kiz"))
        item = next(i for i in api.items.values() if i["name"] == "KIZ: Zabbix web running")
        self.assertEqual((item["hostid"], item["key_"]), (tid, "net.tcp.service[http,127.0.0.1,{$KIZ.ZABBIX.WEB.PORT}]"))
        # a host macro of the same name would win over the template's
        self.assertNotIn(self.MACRO, [m["macro"] for m in api.hostmacros.values() if m["hostid"] == "10084"])

    def test_a_port_changed_in_env_is_the_port_checked(self):
        api = FakeZabbix()
        self.bootstrap(api, "15491")
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "15491")])
        self.bootstrap(api, "25491")   # ./kiz update after the port moved again
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "25491")])

    def test_a_port_that_is_no_port_falls_back_to_the_default(self):
        for bad in ("", "abc", "0", "70000", "5491;x"):
            with self.subTest(bad=bad):
                api = FakeZabbix()
                self.bootstrap(api, bad)
                self.assertEqual(self.stack_macros(api), [(self.MACRO, "5491")])

    def test_an_existing_kiz_server_made_by_the_kiz_before_gets_the_port_at_its_next_update(self):
        api = FakeZabbix()
        self.made_by_the_kiz_before(api)
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "8080")])
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        self.assertEqual(self.bootstrap(api), "")   # kiz's own macro: taken over, nothing to say
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "5491")])
        self.assertTrue(self.macro(api, tid, self.MACRO)["description"].startswith("Managed by kiz"))
        self.assertEqual(self.bootstrap(api), "")   # again: nothing more
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "5491")])

    def test_the_macro_the_kiz_before_made_and_someone_set_to_the_right_port_by_hand_is_taken_over(self):
        # the production kiz server, 2026-12-26: the value set to 5491 by hand, the kiz before's description kept
        api = FakeZabbix()
        self.made_by_the_kiz_before(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        self.macro(api, tid, self.MACRO)["value"] = "5491"
        self.assertEqual(self.bootstrap(api, "15491"), "")
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "15491")])
        self.assertTrue(self.macro(api, tid, self.MACRO)["description"].startswith("Managed by kiz"))

    def test_a_macro_of_kiz_s_name_someone_made_on_kiz_s_template_is_left_and_named(self):
        api = FakeZabbix()
        self.bootstrap(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        gone = next(m for m, v in api.hostmacros.items() if v["macro"] == self.MACRO)
        del api.hostmacros[gone]
        api.hostmacros["900"] = {"hostid": tid, "macro": self.MACRO, "value": "8080", "description": "manual"}
        err = self.bootstrap(api, "15491")
        self.assertEqual(api.hostmacros["900"], {"hostid": tid, "macro": self.MACRO, "value": "8080",
                                                 "description": "manual"})
        self.assertRegex(err, r"^WARN: ")
        self.assertIn(self.MACRO, err)
        self.assertIn("kiz did not make", err)
        self.assertIn("15491", err)        # what kiz would have set
        self.assertIn("./kiz update", err)  # what makes kiz's own once it is gone
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_host_macro_that_wins_over_the_port_is_named_and_left(self):
        # a host's macro comes before its template's: one put on kiz server's host to quiet the wrong alarm
        # would keep the old port after this fix
        api = FakeZabbix()
        self.bootstrap(api)
        api.hostmacros["901"] = {"hostid": "10084", "macro": self.MACRO, "value": "8080", "description": ""}
        err = self.bootstrap(api)
        self.assertEqual(api.hostmacros["901"]["value"], "8080")
        self.assertRegex(err, r"^WARN: ")
        self.assertIn(self.MACRO, err)
        self.assertIn("5491", err)
        self.assertEqual(len(err.splitlines()), 1)
        api.hostmacros["901"]["value"] = "5491"   # the same port: it does no harm
        self.assertEqual(self.bootstrap(api), "")

    def test_a_template_left_without_the_macro_gets_it_at_the_next_run(self):
        api = FakeZabbix()
        self.bootstrap(api)
        gone = next(m for m, v in api.hostmacros.items() if v["macro"] == self.MACRO)
        del api.hostmacros[gone]   # a run stopped between making the template and its macro
        self.bootstrap(api)
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "5491")])

    def test_a_macro_a_person_put_on_kiz_s_template_is_left_as_it_is(self):
        api = FakeZabbix()
        self.bootstrap(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        api.hostmacros["900"] = {"hostid": tid, "macro": "{$MINE}", "value": "x"}
        self.bootstrap(api)
        self.assertEqual(sorted(self.stack_macros(api)), [(self.MACRO, "5491"), ("{$MINE}", "x")])

    def test_a_run_stopped_right_after_making_the_template_makes_the_macro_at_the_next_run(self):
        api = FakeZabbix()
        api.refuse = {"usermacro.create": 1}   # the template is made, its macro is not
        self.bootstrap(api, fails=True)
        self.assertEqual(self.stack_macros(api), [])
        self.assertEqual(self.bootstrap(api), "")
        self.assertEqual(self.stack_macros(api), [(self.MACRO, "5491")])

    def test_a_same_name_macro_someone_made_with_kiz_s_port_is_left_without_a_warning(self):
        # it does no harm now; a warning on every ./kiz update would teach the user to skip them
        api = FakeZabbix()
        self.bootstrap(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        del api.hostmacros[next(m for m, v in api.hostmacros.items() if v["macro"] == self.MACRO)]
        api.hostmacros["900"] = {"hostid": tid, "macro": self.MACRO, "value": "5491", "description": "manual"}
        self.assertEqual(self.bootstrap(api), "")
        self.assertEqual(api.hostmacros["900"]["description"], "manual")

    def test_kiz_s_port_macro_someone_made_secret_is_not_overwritten(self):
        api = FakeZabbix()
        self.bootstrap(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        m = self.macro(api, tid, self.MACRO)
        m.update(type="1", value="15491")
        mine = dict(m)
        err = self.bootstrap(api)
        self.assertEqual(m, mine)
        self.assertIn("secret", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_template_macro_the_host_s_own_overrides_is_not_said_to_be_used(self):
        api = FakeZabbix()
        self.bootstrap(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        del api.hostmacros[next(m for m, v in api.hostmacros.items() if v["macro"] == self.MACRO)]
        api.hostmacros["900"] = {"hostid": tid, "macro": self.MACRO, "value": "8080", "description": "manual"}
        api.hostmacros["901"] = {"hostid": "10084", "macro": self.MACRO, "value": "5491", "description": ""}
        err = self.bootstrap(api)
        self.assertIn("kiz did not make", err)          # still someone's macro on kiz's template
        self.assertNotIn("Zabbix uses its value", err)   # but the host's own 5491 is the one used

    def test_a_secret_host_macro_of_the_port_s_name_is_named_as_one_kiz_cannot_read(self):
        api = FakeZabbix()
        self.bootstrap(api)
        api.hostmacros["901"] = {"hostid": "10084", "macro": self.MACRO, "value": "5491", "type": "1",
                                 "description": ""}
        err = self.bootstrap(api)
        self.assertRegex(err, r"^WARN: ")
        self.assertIn("secret", err)
        self.assertNotIn("differ", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_another_template_on_kiz_server_s_host_with_the_port_s_macro_is_named(self):
        # Zabbix takes a macro on two templates of one level from the template of the lowest ID
        api = FakeZabbix()
        api.templates["50"] = {"host": "My web checks", "description": ""}
        api.hostmacros["903"] = {"hostid": "50", "macro": self.MACRO, "value": "8080", "description": ""}
        api.hosts["10084"]["templates"].append("50")
        err = self.bootstrap(api)
        self.assertIn("50", api.hosts["10084"]["templates"])
        self.assertEqual(api.hostmacros["903"]["value"], "8080")
        self.assertRegex(err, r"^WARN: ")
        self.assertIn("template 'My web checks'", err)
        self.assertIn("./kiz update", err)
        self.assertIn(self.MACRO, err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_port_macro_zabbix_does_not_use_is_not_named(self):
        # the host's own macro comes first; among templates of one level, the lowest ID's
        for case in ("host has the port", "kiz's template comes first"):
            with self.subTest(case=case):
                api = FakeZabbix()
                self.bootstrap(api)   # kiz's template first: one made later gets a higher ID, as in Zabbix
                if case == "host has the port":
                    api.templates["50"] = {"host": "My web checks", "description": ""}
                    api.hostmacros["901"] = {"hostid": "10084", "macro": self.MACRO, "value": "5491",
                                             "description": ""}
                else:
                    api.templates["99999"] = {"host": "My web checks", "description": ""}
                tid = "50" if case == "host has the port" else "99999"
                api.hostmacros["903"] = {"hostid": tid, "macro": self.MACRO, "value": "8080", "description": ""}
                api.hosts["10084"]["templates"].append(tid)
                self.assertEqual(self.bootstrap(api), "")

    def test_an_item_someone_made_with_a_key_kiz_uses_is_left_and_named(self):
        api = FakeZabbix()
        self.bootstrap(api)
        item = next(i for i in api.items.values() if i["key_"].startswith("net.tcp.service"))
        item.update(name="My check", delay="9m", tags=[{"tag": "mine", "value": ""}])
        mine = dict(item)
        err = self.bootstrap(api)
        self.assertEqual(item, mine)
        self.assertRegex(err, r"^WARN: ")
        self.assertIn("My check", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_kiz_s_check_someone_turned_off_for_the_old_false_alarm_is_named(self):
        # "KIZ: Zabbix web is down" was on while Zabbix web ran: someone may have disabled it. Now that the port is
        # right, it would stay off with nothing said, and a real outage would go unseen.
        api = FakeZabbix()
        self.made_by_the_kiz_before(api)
        trig = next(t for t in api.triggers.values() if t["description"] == "KIZ: Zabbix web is down")
        trig["status"] = 1
        err = self.bootstrap(api)
        self.assertEqual(trig["status"], 1)   # their choice: kiz does not turn it back on
        self.assertRegex(err, r"^WARN: ")
        self.assertIn("KIZ: Zabbix web is down", err)
        self.assertIn("./kiz update", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_compose_gives_the_bootstrap_the_port_it_publishes_zabbix_web_on(self):
        import re
        from pathlib import Path
        text = (Path(__file__).resolve().parents[2] / "compose.yaml").read_text()
        boot = re.search(r"^  kiz-bootstrap:\n(.*?)^  \S", text, re.S | re.M)[1]
        web = re.search(r"^  zabbix-web:\n(.*?)^  \S", text, re.S | re.M)[1]
        agent = re.search(r"^  zabbix-agent:\n(.*?)^  \S", text, re.S | re.M)[1]
        self.assertIn('"127.0.0.1:${KIZ_ZABBIX_WEB_PORT:-5491}:8080"', web)
        self.assertIn("network_mode: host", agent)
        env = re.search(r"^    environment:\n((?:      .*\n)+)", boot, re.M)[1]
        self.assertRegex(env, r"(?m)^      KIZ_ZABBIX_WEB_PORT: \$\{KIZ_ZABBIX_WEB_PORT:-5491\}$")


class SelfHostOwnershipTest(RunsBootstrap, unittest.TestCase):
    """kiz watches kiz server itself through Zabbix's built-in host "Zabbix server" (ID 10084 in Zabbix 8.0's
    own data, create/src/templates-aa.tmpl) and changes no host or macro someone made in Zabbix (AGENTS.md)."""

    FS = "{$VFS.FS.FSNAME.MATCHES}"

    def test_a_host_someone_made_with_the_built_in_host_s_name_is_not_changed(self):
        api = FakeZabbix()
        del api.hosts["10084"]   # the built-in host deleted, and one of the same name made by hand
        mine = {"host": "Zabbix server", "name": "my server", "templates": ["10002"], "description": "manual",
                "tls_accept": "1"}
        api.hosts["20001"] = dict(mine, templates=list(mine["templates"]))
        err = self.bootstrap(api)
        self.assertEqual(api.hosts["20001"], mine)
        self.assertEqual([m for m in api.hostmacros.values() if m["hostid"] == "20001"], [])
        self.assertRegex(err, r"^WARN: ")
        self.assertIn("10084", err)
        self.assertIn("does not watch kiz server itself", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_kiz_server_s_host_gets_disk_macros_marked_as_kiz_s(self):
        api = FakeZabbix()
        self.assertEqual(self.bootstrap(api), "")
        self.assertEqual(self.macro(api, "10084", self.FS)["value"], "^/hostfs")
        for m in api.hostmacros.values():
            with self.subTest(macro=m["macro"]):
                self.assertTrue(m["description"].startswith("Managed by kiz"))

    def test_disk_macros_the_kiz_before_made_are_taken_over(self):
        api = FakeZabbix()
        self.made_by_the_kiz_before(api)
        self.assertEqual(self.macro(api, "10084", self.FS).get("description", ""), "")
        self.assertEqual(self.bootstrap(api), "")
        self.assertTrue(self.macro(api, "10084", self.FS)["description"].startswith("Managed by kiz"))
        self.assertEqual(self.macro(api, "10084", self.FS)["value"], "^/hostfs")

    def test_a_disk_macro_someone_set_on_kiz_server_s_host_is_left_and_named(self):
        for description in ("", "mine"):   # with or without a description, not kiz's value
            with self.subTest(description=description):
                api = FakeZabbix()
                api.hostmacros["902"] = {"hostid": "10084", "macro": self.FS, "value": "^/", "description": description}
                err = self.bootstrap(api)
                self.assertEqual(api.hostmacros["902"], {"hostid": "10084", "macro": self.FS, "value": "^/",
                                                         "description": description})
                self.assertRegex(err, r"^WARN: ")
                self.assertIn(self.FS, err)
                self.assertIn("kiz did not make", err)
                self.assertEqual(len(err.splitlines()), 1)


class SelfHostStateTest(RunsBootstrap, unittest.TestCase):
    """kiz server's built-in host as someone left it: renamed, disabled, or a run stopped half-way."""

    FS = "{$VFS.FS.FSNAME.MATCHES}"

    def test_the_built_in_host_renamed_is_not_taken_over(self):
        # kiz server's agent sends as "Zabbix server": a renamed host gets nothing from it
        api = FakeZabbix()
        api.hosts["10084"]["host"] = "my-zabbix"
        before = json.dumps(api.hosts["10084"], sort_keys=True)
        err = self.bootstrap(api)
        self.assertEqual(json.dumps(api.hosts["10084"], sort_keys=True), before)
        self.assertEqual([m for m in api.hostmacros.values() if m["hostid"] == "10084"], [])
        self.assertIn("does not watch kiz server itself", err)

    def test_a_disabled_built_in_host_is_named_and_left_disabled(self):
        api = FakeZabbix()
        api.hosts["10084"]["status"] = "1"
        err = self.bootstrap(api)
        self.assertEqual(api.hosts["10084"]["status"], "1")
        self.assertRegex(err, r"^WARN: ")
        self.assertIn("disabled", err)
        self.assertIn("./kiz update", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_disk_macro_with_kiz_s_value_on_a_zabbix_kiz_never_set_up_is_not_taken(self):
        # only a host kiz set up before (its stack template linked) can hold the kiz before's unmarked macros
        api = FakeZabbix()
        api.hostmacros["904"] = {"hostid": "10084", "macro": self.FS, "value": "^/hostfs", "description": ""}
        self.assertEqual(self.bootstrap(api), "")   # the same value: no harm, nothing to say
        self.assertEqual(self.bootstrap(api), "")   # nor at the next run, which finds kiz's template linked
        self.assertEqual(api.hostmacros["904"]["description"], "")
        api.hostmacros["904"]["value"] = "^/srv"     # the person changes it: still theirs
        self.assertIn("kiz did not make", self.bootstrap(api))
        self.assertEqual(api.hostmacros["904"]["value"], "^/srv")

    def test_a_disabled_built_in_host_is_not_called_watched(self):
        api = FakeZabbix()
        api.hosts["10084"]["status"] = "1"
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()):
            result = bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertIs(result["self_monitoring"], False)

    def test_a_built_in_host_someone_set_to_certificates_is_left(self):
        # like the targets' hosts (bootstrap.agents_to_psk): a certificate is a person's choice kiz does not undo
        api = FakeZabbix()
        api.hosts["10084"].update(tls_accept="4", name="my zabbix")
        before = json.dumps(api.hosts["10084"], sort_keys=True)
        err = self.bootstrap(api)
        self.assertEqual(json.dumps(api.hosts["10084"], sort_keys=True), before)
        self.assertRegex(err, r"^WARN: ")
        self.assertIn("certificate", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_visible_name_someone_gave_the_built_in_host_is_kept(self):
        api = FakeZabbix()
        api.hosts["10084"]["name"] = "zabbix-01"
        self.assertEqual(self.bootstrap(api), "")
        self.assertEqual(api.hosts["10084"]["name"], "zabbix-01")
        self.assertIn("KIZ stack", [api.templates[t]["host"] for t in api.hosts["10084"]["templates"]])

    def test_an_item_someone_made_on_the_built_in_host_with_a_key_kiz_checks_keeps_kiz_s_template_off(self):
        # linking a template takes over the host's items of the same key (Zabbix 8.0, templates/linking)
        api = FakeZabbix()
        api.items["905"] = {"hostid": "10084", "key_": "proc.num[postgres]", "name": "My PostgreSQL check",
                            "delay": "9m"}
        err = self.bootstrap(api)
        self.assertEqual(api.items["905"], {"hostid": "10084", "key_": "proc.num[postgres]",
                                            "name": "My PostgreSQL check", "delay": "9m"})
        self.assertNotIn("KIZ stack", [api.templates[t]["host"] for t in api.hosts["10084"]["templates"]])
        self.assertRegex(err, r"^WARN: ")
        self.assertIn("My PostgreSQL check", err)
        self.assertIn("./kiz update", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_secret_disk_macro_someone_made_is_named_as_one_kiz_cannot_read(self):
        api = FakeZabbix()
        api.hostmacros["906"] = {"hostid": "10084", "macro": self.FS, "value": "^/hostfs", "type": "1",
                                 "description": "Managed by kiz. made secret by someone"}
        err = self.bootstrap(api)
        self.assertEqual(api.hostmacros["906"], {"hostid": "10084", "macro": self.FS, "value": "^/hostfs",
                                                 "type": "1", "description": "Managed by kiz. made secret by someone"})
        self.assertIn("secret", err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_host_port_macro_is_said_even_when_a_later_call_is_refused(self):
        api = FakeZabbix()
        api.hostmacros["907"] = {"hostid": "10084", "macro": "{$KIZ.ZABBIX.WEB.PORT}", "value": "8080",
                                 "description": ""}
        api.refuse = {"host.update": 1}
        err = self.bootstrap(api, fails=True)
        self.assertIn("{$KIZ.ZABBIX.WEB.PORT}", err)

    def test_an_item_someone_put_on_kiz_s_template_and_on_the_host_keeps_kiz_s_template_off(self):
        api = FakeZabbix()
        self.bootstrap(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        api.items["910"] = {"hostid": tid, "key_": "system.uptime", "name": "KIZ: uptime"}
        api.hosts["10084"]["templates"].remove(tid)
        api.items["911"] = {"hostid": "10084", "key_": "system.uptime", "name": "My uptime"}
        err = self.bootstrap(api)
        self.assertNotIn(tid, api.hosts["10084"]["templates"])
        self.assertIn("My uptime", err)

    def test_kiz_s_own_items_on_the_host_are_not_someone_s(self):
        # Zabbix's copy of kiz's template item on the linked host, and what an Unlink (without clear) leaves
        for case in ("from kiz's template", "left by an unlink"):
            with self.subTest(case=case):
                api = FakeZabbix()
                self.bootstrap(api)
                tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
                parent = next(i for i, it in api.items.items()
                              if it["hostid"] == tid and it["key_"] == "proc.num[postgres]")
                api.items["912"] = {"hostid": "10084", "key_": "proc.num[postgres]",
                                    "name": "KIZ: Zabbix database (PostgreSQL) running",
                                    "templateid": parent if case == "from kiz's template" else "0"}
                if case == "left by an unlink":
                    api.hosts["10084"]["templates"].remove(tid)
                self.assertEqual(self.bootstrap(api), "")
                self.assertIn(tid, api.hosts["10084"]["templates"])

    def test_an_item_of_another_template_with_a_key_kiz_checks_keeps_kiz_s_template_off(self):
        # Zabbix refuses to link two templates with one item key: ./kiz update would stop there every time
        api = FakeZabbix()
        api.templates["776"] = {"host": "My Postgres checks", "description": ""}
        api.items["777"] = {"hostid": "776", "key_": "proc.num[postgres]", "name": "Postgres processes"}
        api.hosts["10084"]["templates"].append("776")
        api.items["913"] = {"hostid": "10084", "key_": "proc.num[postgres]", "name": "Postgres processes",
                            "templateid": "777"}
        err = self.bootstrap(api)
        self.assertNotIn("KIZ stack", [api.templates[t]["host"] for t in api.hosts["10084"]["templates"]])
        self.assertIn("Postgres processes", err)
        self.assertIn("template 'My Postgres checks'", err)   # where it can be changed: not on the host
        self.assertNotIn("delete it there", err)
        self.assertIn("Unlink and clear", err)   # a plain Unlink leaves the item on the host
        self.assertEqual(len(err.splitlines()), 1)

    def test_a_template_port_macro_is_said_even_when_a_later_call_is_refused(self):
        for refused in ("usermacro.create", "usermacro.update", "item.update", "trigger.update", "host.update"):
            with self.subTest(refused=refused):
                api = FakeZabbix()
                api.templates["50"] = {"host": "My web checks", "description": ""}
                api.hostmacros["903"] = {"hostid": "50", "macro": "{$KIZ.ZABBIX.WEB.PORT}", "value": "8080",
                                         "description": ""}
                api.hosts["10084"]["templates"].append("50")
                self.bootstrap(api)
                del api.hostmacros[next(m for m, v in api.hostmacros.items() if v["macro"] == self.FS)]
                api.refuse = {refused: 1}
                err = self.bootstrap(api, fails=True)
                self.assertIn("My web checks", err)

    def test_a_port_macro_on_a_template_kiz_links_again_is_said_at_that_run(self):
        api = FakeZabbix()
        self.bootstrap(api)
        api.hosts["10084"]["templates"].remove("10003")   # Zabbix server health, unlinked by someone
        api.hostmacros["915"] = {"hostid": "10003", "macro": "{$KIZ.ZABBIX.WEB.PORT}", "value": "8080",
                                 "description": ""}
        err = self.bootstrap(api)   # links it again: its lower ID wins over kiz's template
        self.assertIn("template 'Zabbix server health'", err)

    def test_a_port_macro_kiz_s_own_will_win_over_again_is_not_said(self):
        api = FakeZabbix()
        self.bootstrap(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        del api.hostmacros[next(m for m, v in api.hostmacros.items()
                                if v["hostid"] == tid and v["macro"] == "{$KIZ.ZABBIX.WEB.PORT}")]
        api.templates["99999"] = {"host": "My web checks", "description": ""}
        api.hostmacros["916"] = {"hostid": "99999", "macro": "{$KIZ.ZABBIX.WEB.PORT}", "value": "8080",
                                 "description": ""}
        api.hosts["10084"]["templates"].append("99999")
        self.assertEqual(self.bootstrap(api), "")   # kiz's template gets its macro back, and its ID is lower

    def test_a_disk_macro_someone_set_is_said_even_when_kiz_s_template_is_refused(self):
        api = FakeZabbix()
        self.bootstrap(api)
        self.macro(api, "10084", self.FS).update(value="^/srv", description="")
        api.refuse = {"usermacro.update": 1}
        err = self.bootstrap(api, fails=True)
        self.assertIn(self.FS, err)

    def test_a_disabled_host_taking_certificates_is_said_disabled(self):
        api = FakeZabbix()
        api.hosts["10084"].update(status="1", tls_accept="6")
        api.hostmacros["914"] = {"hostid": "10084", "macro": "{$KIZ.ZABBIX.WEB.PORT}", "value": "8080",
                                 "description": ""}   # what it would check, were it on
        err = self.bootstrap(api)
        self.assertIn("disabled", err)
        self.assertNotIn("cannot say whether", err)   # being disabled says it: not watched
        self.assertEqual(len(err.splitlines()), 1)

    def test_the_kiz_before_s_description_on_another_macro_does_not_make_disk_macros_kiz_s(self):
        api = FakeZabbix()
        self.made_by_the_kiz_before(api)
        tid = next(i for i, t in api.templates.items() if t["host"] == "KIZ stack")
        self.macro(api, tid, "{$KIZ.ZABBIX.WEB.PORT}")["macro"] = "{$OTHER}"   # renamed, its description kept
        self.assertEqual(self.bootstrap(api), "")
        self.assertEqual(self.macro(api, "10084", self.FS).get("description", ""), "")

    def test_a_host_taking_a_key_and_certificates_is_left_and_not_said_unwatched(self):
        api = FakeZabbix()
        api.hosts["10084"]["tls_accept"] = "6"
        before = json.dumps(api.hosts["10084"], sort_keys=True)
        err = self.bootstrap(api)
        self.assertEqual(json.dumps(api.hosts["10084"], sort_keys=True), before)
        self.assertIn("certificates", err)
        self.assertIn("cannot say", err)

    def test_a_disk_macro_someone_set_is_said_even_when_a_later_call_is_refused(self):
        api = FakeZabbix()
        api.hostmacros["908"] = {"hostid": "10084", "macro": self.FS, "value": "^/", "description": ""}
        api.refuse = {"host.update": 1}
        err = self.bootstrap(api, fails=True)
        self.assertIn(self.FS, err)

    def test_a_vault_macro_kiz_marked_is_left(self):
        api = FakeZabbix()
        api.hostmacros["909"] = {"hostid": "10084", "macro": self.FS, "value": "secret/zabbix:fs", "type": "2",
                                 "description": "Managed by kiz. Set by ./kiz update; do not edit by hand."}
        mine = dict(api.hostmacros["909"])
        err = self.bootstrap(api)
        self.assertEqual(api.hostmacros["909"], mine)
        self.assertIn("secret", err)

    def test_a_run_refused_between_unlinking_and_linking_templates_is_mended_by_the_next(self):
        api = FakeZabbix()
        updates = {"n": 0}
        real = api.call

        def call(method, params=None):
            if method == "host.update" and "templates" in (params or {}):
                updates["n"] += 1
                if updates["n"] == 1:
                    raise ZabbixError("host.update: refused (test)")
            return real(method, params)
        api.call = call
        self.bootstrap(api, fails=True)
        self.assertEqual(api.hosts["10084"]["templates"], ["10003"])   # the passive Linux template is gone
        self.bootstrap(api)
        names = sorted(api.templates[t]["host"] for t in api.hosts["10084"]["templates"])
        self.assertEqual(names, ["KIZ stack", "Linux by Zabbix agent active", "Zabbix server health"])

    def test_what_was_said_before_a_later_step_fails_is_still_said(self):
        api = FakeZabbix()
        del api.hosts["10084"]
        api.refuse = {"hostgroup.create": 1}   # the Wazuh alerts host's group, made after self-monitoring
        err = self.bootstrap(api, fails=True)
        self.assertIn("does not watch kiz server itself", err)


class WazuhAlertsTest(unittest.TestCase):
    """Wazuh alerts arrive as trapper values; security-tagged triggers make them dashboard problems."""

    def setUp(self):
        from kiz_core.zabbix import wazuhmon
        self.wm = wazuhmon
        self.api = FakeZabbix()
        bootstrap.apply(self.api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)

    def tid(self):
        return next(i for i, t in self.api.templates.items() if t["host"] == self.wm.TEMPLATE)

    def test_trapper_items_only_accept_the_forwarder(self):
        items = {i["key_"]: i for i in self.api.items.values() if i["hostid"] == self.tid()}
        self.assertEqual(set(items), {"wazuh.alert.level", "wazuh.alert", "wazuh.guess.level", "wazuh.guess",
                                      "kiz.agent.limit", "kiz.agent.lost",
                                      "kiz.forward.alive", "kiz.forward.error"})
        self.assertTrue(all(i["type"] == 2 and i["trapper_hosts"] == "wazuh-forward" for i in items.values()))
        self.assertEqual((items["wazuh.alert.level"]["value_type"], items["wazuh.alert"]["value_type"]), (3, 4))
        self.assertEqual((items["wazuh.guess.level"]["value_type"], items["wazuh.guess"]["value_type"]), (3, 4))
        self.assertEqual([items[k]["value_type"] for k in ("kiz.agent.limit", "kiz.forward.alive", "kiz.forward.error")],
                         [4, 3, 4])
        # kiz's own items are not Wazuh's intrusion alerts
        for k in ("kiz.agent.limit", "kiz.forward.alive", "kiz.forward.error"):
            self.assertNotIn({"tag": "scope", "value": "security"}, items[k]["tags"], k)

    def kiz_trigger(self, key):
        [t] = [t for t in self.api.triggers.values() if f"/{self.wm.TEMPLATE}/{key}" in t["expression"]
               and "wazuh.alert" not in t["expression"]]
        return t

    def test_a_server_over_the_kiz_agents_limit_is_a_critical_problem_of_its_own_per_server(self):
        # decisions 19.: over the limit -> Critical, said; one problem per value: a second server is said too
        t = self.kiz_trigger("kiz.agent.limit")
        self.assertEqual(t["priority"], 5)
        self.assertEqual(t["type"], 1)
        # the last value only: Zabbix computes a period (count(...,1d)) again only on a new value, so the problem would
        # never clear; the forwarder sends "OK" when kiz server's day changes (wazuh.Spool)
        self.assertEqual(t["expression"], f'last(/{self.wm.TEMPLATE}/kiz.agent.limit)<>"OK"')
        self.assertEqual(t["event_name"], "{ITEM.VALUE1}")
        self.assertNotIn({"tag": "scope", "value": "security"}, t["tags"])

    def test_lines_kiz_server_could_not_keep_are_a_critical_problem_per_server(self):
        # decisions 19.: not dropped silently; kiz server's fault, not the target's
        t = self.kiz_trigger("kiz.agent.lost")
        self.assertEqual((t["priority"], t["type"], t["event_name"]), (5, 1, "{ITEM.VALUE1}"))
        self.assertEqual(t["expression"], f'last(/{self.wm.TEMPLATE}/kiz.agent.lost)<>"OK"')

    def test_a_forwarder_that_stops_keeping_or_sending_alerts_is_a_high_problem(self):
        # a heartbeat sent only when every save worked: stopped, stuck or failing to save all show the same way
        t = self.kiz_trigger("kiz.forward.alive")
        self.assertEqual(t["priority"], 4)
        self.assertEqual(t["expression"], f"nodata(/{self.wm.TEMPLATE}/kiz.forward.alive,30m)=1")
        self.assertNotIn({"tag": "scope", "value": "security"}, t["tags"])

    def test_three_security_triggers_by_level(self):
        trig = [t for t in self.api.triggers.values() if f"/{self.wm.TEMPLATE}/wazuh.alert" in t["expression"]]
        self.assertEqual(sorted(t["priority"] for t in trig), [2, 4, 5])
        self.assertTrue(all({"tag": "scope", "value": "security"} in t["tags"] for t in trig))
        # no opdata (Zabbix shortens text there): the dashboard shows the items' full last values, text first
        self.assertTrue(all(t["expression"].startswith(f"length(last(/{self.wm.TEMPLATE}/wazuh.alert))") for t in trig))
        self.assertTrue(all(t["opdata"] == "" for t in trig))

    def test_ssh_guessing_is_a_high_problem_of_its_own(self):
        [t] = [t for t in self.api.triggers.values() if f"/{self.wm.TEMPLATE}/wazuh.guess" in t["expression"]]
        self.assertEqual((t["description"], t["priority"]), ("Wazuh: repeated failed SSH logins", 4))
        self.assertIn({"tag": "scope", "value": "security"}, t["tags"])
        self.assertTrue(t["expression"].startswith(f"length(last(/{self.wm.TEMPLATE}/wazuh.guess))"))   # the message's text
        self.assertNotIn("wazuh.alert", t["expression"])

    def test_every_alert_problem_clears_when_alerts_stop(self):
        # Zabbix computes max(...,30m) again only on a new value: a card stayed open until the next alert, and the next
        # one sent no message. nodata() makes it compute the whole expression every 30 s (real Zabbix 8.0, 2027-01-02)
        trig = [t for t in self.api.triggers.values() if {"tag": "source", "value": "wazuh"} in t["tags"]]
        self.assertEqual(len(trig), 4)
        for t in trig:
            with self.subTest(t["description"]):
                self.assertRegex(t["expression"], r"nodata\(/KIZ Wazuh alert checks/wazuh\.(alert|guess)\.level,30m\)=0")

    def test_each_alert_problem_is_its_item_at_its_levels_while_alerts_come(self):
        def want(item, *levels):
            level = f"/KIZ Wazuh alert checks/{item}.level"
            return " and ".join([f"length(last(/KIZ Wazuh alert checks/{item}))>0", f"nodata({level},30m)=0",
                                 *(f"max({level},30m){x}" for x in levels)])
        self.assertEqual({t["description"]: t["expression"] for t in self.api.triggers.values()
                          if {"tag": "source", "value": "wazuh"} in t["tags"]},
                         {"Wazuh: critical alert (level 12+)": want("wazuh.alert", ">=12"),
                          "Wazuh: high alert (level 10-11)": want("wazuh.alert", ">=10", "<=11"),
                          "Wazuh: repeated failed SSH logins": want("wazuh.guess", ">=10", "<=11"),
                          "Wazuh: alert (level 7-9)": want("wazuh.alert", ">=7", "<=9")})

    def test_an_update_from_an_older_kiz_changes_its_triggers_and_adds_the_new_one(self):
        api, new = self.api, {}
        for i, t in list(api.triggers.items()):   # back to what the kiz of 2027-01-02 left
            if "wazuh.guess" in t["expression"]:
                del api.triggers[i]
            elif "nodata(/KIZ Wazuh alert checks/wazuh.alert" in t["expression"]:
                new[i] = t["expression"]
                t["expression"] = re.sub(r" and nodata\([^)]*\)=0", "", t["expression"])
        for i, it in list(api.items.items()):
            if it["key_"].startswith("wazuh.guess"):
                del api.items[i]
        self.assertEqual(len(new), 3)
        for _ in range(2):   # and ./kiz update again
            bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
            self.assertEqual({i: api.triggers[i]["expression"] for i in new}, new)   # the same triggers, changed
            self.assertEqual(len([t for t in api.triggers.values() if "wazuh.guess" in t["expression"]]), 1)
            self.assertEqual(len([t for t in api.items.values() if t["key_"].startswith("wazuh.guess")]), 2)

    def test_host_is_linked_and_rerun_creates_nothing_new(self):
        host = next(h for h in self.api.hosts.values() if h["host"] == "KIZ Wazuh alerts")
        self.assertEqual(host["templates"], [self.tid()])
        before = (len(self.api.hosts), len(self.api.items), len(self.api.triggers))
        bootstrap.apply(self.api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(before, (len(self.api.hosts), len(self.api.items), len(self.api.triggers)))


class OwnershipTest(unittest.TestCase):
    def test_refuses_to_overwrite_hand_made_media_type(self):
        api = FakeZabbix()
        api.mediatypes["1"] = {"name": "KIZ: teams-sec", "description": "made by a person"}
        with self.assertRaisesRegex(ZabbixError, "not created by kiz"):
            bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(api.mediatypes["1"]["description"], "made by a person")

    def test_never_deletes_unmarked_media_type(self):
        api = FakeZabbix()
        api.mediatypes["1"] = {"name": "KIZ: old-by-hand", "description": ""}
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertIn("1", api.mediatypes)


if __name__ == "__main__":
    unittest.main()


class BootstrapCommandTest(unittest.TestCase):
    def test_says_nothing_on_stderr_when_it_works(self):
        # "waiting for Zabbix API (http://zabbix-web:8080/...)" and "Zabbix 8.0.0" showed on every ./kiz update
        import contextlib
        import io
        import os
        from unittest import mock

        from kiz_core import __main__ as cli
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"KIZ_ZABBIX_ADMIN_PASSWORD": "x", "KIZ_ZABBIX_AGENT_PSK": PSK, "KIZ_ZABBIX_SELF_PSK": SELF}), \
                mock.patch.object(cli, "load", lambda path: mock.Mock()), \
                mock.patch("kiz_core.zabbix.api.ZabbixAPI.wait_ready", return_value="8.0.0"), \
                mock.patch.object(bootstrap, "apply", return_value={"ok": True}), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.cmd_bootstrap(mock.Mock(config="x")), 0)
        self.assertEqual(err.getvalue(), "")

    def test_hosts_zabbix_would_not_move_to_the_key_are_named_without_stopping_install_or_update(self):
        # a failure would stop ./kiz install before its test alert and kiz server's own Wazuh agent, every time
        import contextlib
        import io
        import os
        from unittest import mock

        from kiz_core import __main__ as cli
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"KIZ_ZABBIX_ADMIN_PASSWORD": "x", "KIZ_ZABBIX_AGENT_PSK": PSK, "KIZ_ZABBIX_SELF_PSK": SELF}), \
                mock.patch.object(cli, "load", lambda path: mock.Mock()), \
                mock.patch("kiz_core.zabbix.api.ZabbixAPI.wait_ready", return_value="8.0.0"), \
                mock.patch.object(bootstrap, "apply", return_value={"agents_not_moved": ["app01"]}), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.cmd_bootstrap(mock.Mock(config="x")), 0)
        self.assertIn("WARN", err.getvalue())
        self.assertIn("app01", err.getvalue())
        self.assertIn("without the key", err.getvalue())

    def test_without_the_agents_key_it_says_what_makes_it(self):
        import os
        from unittest import mock

        from kiz_core import __main__ as cli
        with mock.patch.dict(os.environ, {"KIZ_ZABBIX_ADMIN_PASSWORD": "x", "KIZ_ZABBIX_AGENT_PSK": "", "KIZ_ZABBIX_SELF_PSK": SELF}):
            with self.assertRaises(ConfigError) as e:
                cli.cmd_bootstrap(mock.Mock(config="x"))
        self.assertIn("./kiz update", str(e.exception))


class ZabbixApiUrlTest(unittest.TestCase):
    def test_only_http_urls_are_called(self):
        # urlopen also opens file: and ftp: URLs; ZABBIX_URL comes from the environment
        from kiz_core.zabbix.api import ZabbixAPI
        for url in ("file:///etc/passwd", "ftp://zabbix/api", "zabbix-web:8080", ""):
            with self.assertRaises(ValueError, msg=url):
                ZabbixAPI(url)
        ZabbixAPI("http://zabbix-web:8080/api_jsonrpc.php")
        ZabbixAPI("https://zabbix.example/api_jsonrpc.php")


class MessageTemplateTest(unittest.TestCase):
    """What a notification says (2026-11-19): what happened, not Zabbix's numbers. Zabbix's and Wazuh's own English
    is kept (it can be looked up); kiz adds in Japanese only what it knows (the trigger's comments)."""

    def test_a_problem_and_its_end_say_what_happened_and_kiz_s_note(self):
        from kiz_core.zabbix.bootstrap import MESSAGE_TEMPLATES
        problem, resolved = (next(t for t in MESSAGE_TEMPLATES if t["recovery"] == r) for r in (0, 1))
        for t in (problem, resolved):
            self.assertIn("{ITEM.VALUE1}", t["message"])          # a Wazuh alert: server, rule, where from
            self.assertTrue(t["message"].endswith("\n\n{TRIGGER.DESCRIPTION}"))   # kiz's note, or Zabbix's own
            for gone in ("{EVENT.ID}", "Host:", "Severity:"):     # a number nobody reads; said by the title and host
                self.assertNotIn(gone, t["message"])
        self.assertIn("{EVENT.DATE} {EVENT.TIME}", problem["message"])
        self.assertIn("{EVENT.DURATION}", resolved["message"])

    def test_a_wazuh_alert_that_ends_is_not_said_to_be_fixed(self):
        from kiz_core.zabbix import wazuhmon
        self.assertIn("直ったとは限りません", wazuhmon.COMMENT)

"""./kiz agent-key --copy zabbix <host> on kiz server: kiz-core's zabbix-host-key gives one target its own
Zabbix key (PSK), made from the master key in .env, and creates or updates its Zabbix host. Autoregistration is
off (docs/decisions.md, 65.): this is the only way a target's host comes to be."""

import contextlib
import hashlib
import hmac
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kiz_core import __main__ as cli
from kiz_core.config import ConfigError, parse
from kiz_core.zabbix import bootstrap, hostkey
from kiz_core.zabbix.api import ZabbixError

from tests.test_bootstrap import ENV, PSK, RAW, SELF, FakeZabbix

MASTER = "5a" * 32                  # KIZ_ZABBIX_AGENT_MASTER_KEY
REPO = Path(__file__).resolve().parents[2]
MINE = {"tag": "managed-by", "value": "kiz"}


class LikeZabbix(FakeZabbix):
    """FakeZabbix with hosts that behave like Zabbix 8.0's: a second host of one name and one key name with two keys
    are refused (host.get, like FakeZabbix's, returns only what was asked and never the key or its name)."""

    def _check_identity(self, hostid, p):
        ident, psk = p.get("tls_psk_identity"), p.get("tls_psk")
        if ident is None:
            return
        others = [(h.get("tls_psk_identity"), h.get("tls_psk")) for i, h in self.hosts.items() if i != hostid]
        reg = getattr(self, "autoregistration", None)
        if reg:
            others.append((reg.get("tls_psk_identity"), reg.get("tls_psk")))
        if any(o == ident and k != psk for o, k in others):
            raise ZabbixError(f"host: Invalid parameter \"/1/tls_psk\": another value with identity {ident}.")

    def call(self, method, params=None):
        p = params or {}
        if method == "host.create":
            self.calls.append(method)
            if getattr(self, "made_meanwhile", None):           # another ./kiz agent-key made it just now
                self.hosts.update(self.made_meanwhile)
                self.made_meanwhile = None
            if any(h["host"] == p["host"] for h in self.hosts.values()):
                raise ZabbixError(f"host.create: Invalid params. Host with the same name \"{p['host']}\" already exists.")
            if getattr(self, "refuse_create", False):
                raise ZabbixError(f"host.create: Invalid parameter \"/1/tls_psk\": {p.get('tls_psk')} is wrong.")
            self._check_identity(None, p)
            assert "interfaces" not in p or p["interfaces"] == []   # active checks only: no interface
            i = self._id()
            self.hosts[i] = {"host": p["host"], "name": p.get("name", p["host"]), "status": str(p.get("status", 0)),
                             "description": p.get("description", ""),
                             "templates": [t["templateid"] for t in p.get("templates", [])],
                             "groups": [g["groupid"] for g in p["groups"]],
                             "tags": [dict(t) for t in p.get("tags", [])],
                             **{k: str(p[k]) for k in ("tls_accept", "tls_connect", "tls_psk_identity", "tls_psk")
                                if k in p}}
            return {"hostids": [i]}
        if method == "host.update":   # what Zabbix refuses, then FakeZabbix's own update
            if getattr(self, "refuse_update", False):
                self.calls.append(method)
                raise ZabbixError(f"host.update: Invalid parameter \"/1/tls_psk\": {p.get('tls_psk')} is wrong.")
            self._check_identity(p["hostid"], p)
            self.updated = getattr(self, "updated", []) + [p["hostid"]]
        return super().call(method, params)


def expected_key(host, gen=0, master=MASTER):
    return hmac.new(bytes.fromhex(master), f"kiz zabbix psk\0{host}\0{gen}".encode(), hashlib.sha256).hexdigest()


def installed():
    """kiz server after ./kiz install with this version: bootstrap has run"""
    api = LikeZabbix()
    bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
    return api


def run_cmd(api, *argv, env=None):
    """kiz core zabbix-host-key as kiz-bootstrap runs it (python -m kiz_core ...), against `api`"""
    env = {"KIZ_ZABBIX_ADMIN_PASSWORD": "pw", "KIZ_ZABBIX_AGENT_PSK": PSK, "KIZ_ZABBIX_SELF_PSK": SELF,
           "KIZ_ZABBIX_AGENT_MASTER_KEY": MASTER} if env is None else env
    import logging
    out, err = io.StringIO(), io.StringIO()
    root = logging.getLogger()
    kept, level = root.handlers[:], root.level
    root.handlers = []   # main's logging.basicConfig then writes to the stderr below, as in the container
    env = {**env, "KIZ_LOG_LEVEL": "DEBUG"}
    try:
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("kiz_core.zabbix.api.ZabbixAPI", side_effect=lambda *a, **k: api), \
                mock.patch.object(api, "wait_ready", create=True, return_value="8.0.0"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["zabbix-host-key", *argv])
    finally:
        root.handlers, root.level = kept, level
    return rc, out.getvalue(), err.getvalue()


def host(api, name):
    return next((h for h in api.hosts.values() if h["host"] == name), None)


class HostKeyTest(unittest.TestCase):
    def test_a_new_server_gets_a_host_with_its_own_key_and_only_the_key_is_printed(self):
        api = installed()
        rc, out, err = run_cmd(api, "--", "app01")
        self.assertEqual(rc, 0, err)
        key = expected_key("app01")
        self.assertEqual(out, key + "\n")
        self.assertNotIn(key, err)
        self.assertNotIn(MASTER, out + err)
        h = host(api, "app01")
        self.assertEqual((h["tls_accept"], h["tls_connect"], h["tls_psk"]), ("2", "2", key))
        self.assertEqual(h["tls_psk_identity"], bootstrap.agent_psk_identity(key))
        self.assertIn(MINE, h["tags"])
        self.assertIn({"tag": "kiz-psk-identity", "value": bootstrap.agent_psk_identity(key)}, h["tags"])
        group = next(i for i, g in api.hostgroups.items() if g == bootstrap.LINUX_HOSTGROUP)
        template = next(i for i, t in api.templates.items() if t["host"] == bootstrap.LINUX_TEMPLATE)
        self.assertEqual((h["groups"], h["templates"], h["status"]), ([group], [template], "0"))
        self.assertIn("app01", err)                                     # what was done, on stderr

    def test_each_server_gets_another_key_and_another_key_name(self):
        api = installed()
        keys = {n: run_cmd(api, "--", n)[1].strip() for n in ("app01", "app02", "db-1.example")}
        self.assertEqual(len(set(keys.values())), 3)
        idents = {host(api, n)["tls_psk_identity"] for n in keys}
        self.assertEqual(len(idents), 3)
        self.assertNotIn(bootstrap.agent_psk_identity(PSK), idents)
        for k in keys.values():
            self.assertNotIn(k, (PSK, SELF, MASTER))

    def test_the_key_comes_from_the_master_key_so_kiz_server_can_make_it_again(self):
        # design C (2026-11-21): no key kept outside .env; a kiz server set up again gives the same keys
        a, b = installed(), installed()
        self.assertEqual(run_cmd(a, "--", "app01")[1], run_cmd(b, "--", "app01")[1])
        other = {"KIZ_ZABBIX_ADMIN_PASSWORD": "pw", "KIZ_ZABBIX_AGENT_PSK": PSK, "KIZ_ZABBIX_SELF_PSK": SELF,
                 "KIZ_ZABBIX_AGENT_MASTER_KEY": "6b" * 32}
        self.assertNotEqual(run_cmd(installed(), "--", "app01", env=other)[1], run_cmd(a, "--", "app01")[1])

    def test_asking_again_gives_the_same_key_and_changes_nothing_the_agent_uses(self):
        api = installed()
        first = run_cmd(api, "--", "app01")[1]
        before = dict(host(api, "app01"))
        rc, again, err = run_cmd(api, "--", "app01")
        self.assertEqual((rc, again), (0, first), err)
        after = host(api, "app01")
        self.assertEqual({k: after[k] for k in ("tls_psk", "tls_psk_identity", "tls_accept")},
                         {k: before[k] for k in ("tls_psk", "tls_psk_identity", "tls_accept")})
        self.assertEqual(len([h for h in api.hosts.values() if h["host"] == "app01"]), 1)
        self.assertEqual(sorted((t["tag"], t["value"]) for t in after["tags"]),
                         sorted((t["tag"], t["value"]) for t in before["tags"]))
        self.assertIn("keeps its own key", err)

    def test_a_server_whose_key_was_made_again_gets_that_key(self):
        # the counter of the times its key was made again is part of the key: another counter, another key
        api = installed()
        run_cmd(api, "--", "app01")
        h = host(api, "app01")
        h["tags"] = [t for t in h["tags"] if t["tag"] != "kiz-psk-gen"] + [{"tag": "kiz-psk-gen", "value": "1"}]
        rc, out, err = run_cmd(api, "--", "app01")
        self.assertEqual((rc, out), (0, expected_key("app01", 1) + "\n"), err)
        self.assertNotEqual(expected_key("app01", 1), expected_key("app01", 0))
        self.assertEqual(host(api, "app01")["tls_psk"], expected_key("app01", 1))
        self.assertIn({"tag": "kiz-psk-gen", "value": "1"}, host(api, "app01")["tags"])
        self.assertIn("changed", err)                                  # its agent needs the new key pasted

    def test_a_server_on_the_shared_key_moves_to_its_own_key(self):
        # registered before 2026-11-21 by autoregistration with the key every target shares
        api = installed()
        gid = bootstrap.ensure_hostgroup(api, bootstrap.LINUX_HOSTGROUP)   # made by kiz before 2026-11-21
        api.hosts["501"] = {"host": "app01", "name": "app01", "groups": [gid], "templates": [], "status": "0",
                            "tags": [dict(MINE), {"tag": "team", "value": "web"}], "tls_accept": "2",
                            "tls_connect": "2", "tls_psk_identity": bootstrap.agent_psk_identity(PSK), "tls_psk": PSK}
        rc, out, err = run_cmd(api, "--", "app01")
        self.assertEqual(rc, 0, err)
        h = api.hosts["501"]
        self.assertEqual(h["tls_psk"], out.strip())
        self.assertNotEqual(h["tls_psk"], PSK)
        self.assertIn({"tag": "team", "value": "web"}, h["tags"])        # a person's tag stays
        self.assertIn(MINE, h["tags"])
        self.assertIn("paste", err)                    # its agent is refused until the new key is pasted there

    def test_bootstrap_afterwards_leaves_the_server_on_its_own_key(self):
        # ./kiz update after step 3 (the real apply, then the host read again): never back to the shared key
        api = installed()
        key = run_cmd(api, "--", "app01")[1].strip()
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        h = host(api, "app01")
        self.assertEqual((h["tls_psk"], h["tls_psk_identity"], h["tls_accept"]),
                         (key, bootstrap.agent_psk_identity(key), "2"))

    def test_bootstrap_leaves_it_on_its_own_key_even_when_its_tags_were_removed(self):
        # tags are anyone's to change in Zabbix: removing kiz's tag must not put the host back on the shared key
        api = installed()
        key = run_cmd(api, "--", "app01")[1].strip()
        host(api, "app01")["tags"] = [dict(MINE)]
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(host(api, "app01")["tls_psk"], key)

    def test_a_disabled_kiz_host_is_enabled(self):
        api = installed()
        run_cmd(api, "--", "app01")
        host(api, "app01")["status"] = "1"
        rc, _, err = run_cmd(api, "--", "app01")
        self.assertEqual((rc, host(api, "app01")["status"]), (0, "0"), err)

    def test_a_host_someone_else_made_is_not_changed(self):
        # AGENTS.md: kiz changes only what carries its mark
        api = installed()
        api.hosts["601"] = {"host": "app01", "name": "app01", "groups": [], "templates": [], "status": "0",
                            "tags": [{"tag": "team", "value": "web"}], "tls_accept": "1", "tls_connect": "1"}
        rc, out, err = run_cmd(api, "--", "app01")
        self.assertNotEqual(rc, 0)
        self.assertEqual(out, "")
        self.assertEqual(api.hosts["601"]["tls_accept"], "1")
        self.assertNotIn("tls_psk", api.hosts["601"])
        self.assertIn("app01", err)
        self.assertIn("~/.ssh/config", err)                             # what to do instead

    def test_a_host_made_meanwhile_by_another_run_is_taken_when_it_is_kiz_s(self):
        api = installed()
        gid = bootstrap.ensure_hostgroup(api, bootstrap.LINUX_HOSTGROUP)   # made by kiz before 2026-11-21
        api.made_meanwhile = {"701": {"host": "app01", "name": "app01", "groups": [gid], "templates": [],
                                      "status": "0", "tags": [dict(MINE)], "tls_accept": "1", "tls_connect": "1"}}
        rc, out, err = run_cmd(api, "--", "app01")
        self.assertEqual(rc, 0, err)
        self.assertEqual(api.hosts["701"]["tls_psk"], out.strip())
        self.assertEqual(len([h for h in api.hosts.values() if h["host"] == "app01"]), 1)

    def test_a_host_made_meanwhile_by_someone_else_is_not_changed(self):
        api = installed()
        api.made_meanwhile = {"702": {"host": "app01", "name": "app01", "groups": [], "templates": [],
                                      "status": "0", "tags": [], "tls_accept": "1", "tls_connect": "1"}}
        rc, out, err = run_cmd(api, "--", "app01")
        self.assertNotEqual(rc, 0)
        self.assertEqual(out, "")
        self.assertNotIn("tls_psk", api.hosts["702"])
        self.assertIn("kiz did not make", err)

    def test_a_name_the_line_or_zabbix_cannot_take_is_refused_before_zabbix_is_asked(self):
        for bad in ("", "a", "-x", "app 01", "app01;rm", "user@app01", "x" * 129, "kiz-server", "KIZ-Server",
                    "Zabbix server", "KIZ Wazuh alerts", "app01\n"):
            with self.subTest(bad=bad):
                api = installed()
                calls = len(api.calls)
                rc, out, err = run_cmd(api, "--", bad)
                self.assertNotEqual(rc, 0)
                self.assertEqual(out, "")
                self.assertEqual(api.calls[calls:], [])
                self.assertIn("letters, digits and . _ -", err)

    def test_a_zabbix_error_never_shows_the_key(self):
        api = installed()
        gid = bootstrap.ensure_hostgroup(api, bootstrap.LINUX_HOSTGROUP)   # made by kiz before 2026-11-21
        api.hosts["801"] = {"host": "app01", "name": "app01", "groups": [gid], "templates": [], "status": "0",
                            "tags": [dict(MINE)], "tls_accept": "1", "tls_connect": "1"}
        api.refuse_update = True                     # its error repeats the value it refused
        rc, out, err = run_cmd(api, "--", "app01")
        self.assertNotEqual(rc, 0)
        self.assertEqual(out, "")
        self.assertNotIn(expected_key("app01"), err)
        self.assertNotIn(MASTER, err)
        self.assertIn("app01", err)
        api = installed()
        api.refuse_create = True                     # a new server: the create's error repeats it too
        rc, out, err = run_cmd(api, "--", "app02")
        self.assertNotEqual(rc, 0)
        self.assertEqual(out, "")
        self.assertNotIn(expected_key("app02"), err)
        self.assertIn("app02", err)

    def test_without_the_master_key_it_says_what_makes_it_and_asks_zabbix_nothing(self):
        for master in ("", "abc", PSK, SELF, "g" * 64):
            with self.subTest(master=master[:6]):
                api = installed()
                calls = len(api.calls)
                env = {"KIZ_ZABBIX_ADMIN_PASSWORD": "pw", "KIZ_ZABBIX_AGENT_PSK": PSK, "KIZ_ZABBIX_SELF_PSK": SELF,
                       "KIZ_ZABBIX_AGENT_MASTER_KEY": master}
                rc, out, err = run_cmd(api, "--", "app01", env=env)
                self.assertNotEqual(rc, 0)
                self.assertEqual(out, "")
                self.assertIn("./kiz update", err)
                self.assertEqual(api.calls[calls:], [])
                if master:
                    self.assertNotIn(master, err)

    def test_the_target_s_line_names_the_key_as_kiz_server_does(self):
        # scripts/zabbix-agent-setup.sh makes TLSPSKIdentity from the pasted key: both must give one name
        api = installed()
        key = run_cmd(api, "--", "app01")[1].strip()
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "zabbix_agent2.d").mkdir()
            (d / "zabbix_agent2.conf").write_text(f"LogFile=/tmp/x\nInclude={d}/zabbix_agent2.d/*.conf\n")
            (d / "kiz.psk").write_text(key + "\n")
            r = subprocess.run(["bash", "-c", f'. "{REPO}/scripts/zabbix-agent-setup.sh"; kiz_zabbix_conf '
                                f'"{d}/zabbix_agent2.conf" "{d}/zabbix_agent2.d" 10.0.0.5 app01 "{d}/kiz.psk"'],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            conf = (d / "zabbix_agent2.d" / "kiz.conf").read_text()
        self.assertIn(f"TLSPSKIdentity={host(api, 'app01')['tls_psk_identity']}\n", conf)


class AutoregistrationOffTest(unittest.TestCase):
    """Autoregistration stops (the user's decision of 2026-11-21): an agent holding the shared key no longer
    makes a host. Hosts already on the shared key keep sending until the line is run again on them."""

    def test_bootstrap_removes_kiz_s_autoregistration_action(self):
        api = LikeZabbix()
        api.actions["900"] = {"name": "KIZ: auto-register Linux agents", "eventsource": 2, "status": 0}
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertNotIn("KIZ: auto-register Linux agents", [a["name"] for a in api.actions.values()])
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)   # and stays away
        self.assertFalse([a for a in api.actions.values() if str(a.get("eventsource")) == "2"])

    def test_someone_else_s_autoregistration_action_is_kept_and_named(self):
        api = LikeZabbix()
        api.actions["901"] = {"name": "Register everything", "eventsource": 2, "status": 0}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"KIZ_ZABBIX_ADMIN_PASSWORD": "pw", "KIZ_ZABBIX_AGENT_PSK": PSK,
                                          "KIZ_ZABBIX_SELF_PSK": SELF}), \
                mock.patch.object(cli, "load", lambda path: parse(RAW, ENV)), \
                mock.patch("kiz_core.zabbix.api.ZabbixAPI", side_effect=lambda *a, **k: api), \
                mock.patch.object(api, "wait_ready", create=True, return_value="8.0.0"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["bootstrap"]), 0)
        self.assertIn("901", api.actions)
        self.assertIn("Register everything", err.getvalue())
        self.assertIn("WARN", err.getvalue())

    def test_a_server_on_the_shared_key_keeps_it_until_its_line_is_run_again(self):
        api = installed()
        gid = bootstrap.ensure_hostgroup(api, bootstrap.LINUX_HOSTGROUP)   # made by kiz before 2026-11-21
        api.hosts["502"] = {"host": "app02", "name": "app02", "groups": [gid], "templates": [], "status": "0",
                            "tags": [dict(MINE)], "tls_accept": "2", "tls_connect": "2",
                            "tls_psk_identity": bootstrap.agent_psk_identity(PSK), "tls_psk": PSK}
        api.updated = []
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertEqual(api.hosts["502"]["tls_psk"], PSK)
        self.assertNotIn("502", api.updated)                 # left as it is, not written again

    def test_a_fresh_install_has_kiz_s_group_before_the_dashboard_s_rights_are_given(self):
        # the read-only token sees only the groups there when bootstrap ran: a group made later by the first
        # ./kiz agent-key --copy zabbix left every server off the dashboard and ./kiz scan
        api = LikeZabbix()
        seen = []   # the groups there when the dashboard's rights are given (dashuser._ensure_group reads them)
        real = bootstrap.dashuser.apply
        with mock.patch.object(bootstrap.dashuser, "apply",
                               side_effect=lambda a, *r: (seen.extend(api.hostgroups.values()), real(a, *r))[1]):
            bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        self.assertIn(bootstrap.LINUX_HOSTGROUP, seen)

    def test_a_server_on_its_own_key_set_to_also_take_plain_agents_keeps_its_own_key(self):
        # a person set "unencrypted or PSK": bootstrap closes it again without putting the shared key in its place
        api = installed()
        key = run_cmd(api, "--", "app01")[1].strip()
        host(api, "app01")["tls_accept"] = "3"
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        h = host(api, "app01")
        self.assertEqual((h["tls_accept"], h["tls_psk"]), ("2", key))

    def test_a_kiz_host_that_takes_plain_agents_is_still_closed_to_them(self):
        # from before the shared key (2026-11-14): bootstrap still makes it take the shared key only
        api = installed()
        gid = bootstrap.ensure_hostgroup(api, bootstrap.LINUX_HOSTGROUP)   # made by kiz before 2026-11-21
        for i, accept in (("503", "1"), ("504", "3")):
            api.hosts[i] = {"host": f"old{i}", "name": f"old{i}", "groups": [gid], "templates": [], "status": "0",
                            "tags": [dict(MINE)], "tls_accept": accept, "tls_connect": "1"}
        bootstrap.apply(api, parse(RAW, ENV), "pw", agent_psk=PSK, self_psk=SELF)
        for i in ("503", "504"):
            self.assertEqual((api.hosts[i]["tls_accept"], api.hosts[i]["tls_psk"]), ("2", PSK))


if __name__ == "__main__":
    unittest.main()

"""Apply config/kiz.toml to Zabbix. Safe to run repeatedly (idempotent).

Everything kiz creates is named with the "KIZ: " prefix (or is the
kiz-notify user / KIZ groups), so it can be found, replaced and removed without
touching objects that people created by hand.
"""

from __future__ import annotations

import hashlib
import logging
import re
import secrets
import sys
from collections.abc import Callable

from ..config import Config, ConfigError
from ..events import KIZ_TO_ZABBIX
from . import dashuser, selfmon, wazuhmon
from .api import ZabbixAPI, ZabbixError

log = logging.getLogger(__name__)

PREFIX = selfmon.PREFIX
NOTIFY_USER = "kiz-notify"
NOTIFY_GROUP = "KIZ notify"
LINUX_HOSTGROUP = "KIZ/Linux"
LINUX_TEMPLATE = selfmon.LINUX_ACTIVE
DEFAULT_ADMIN_PASSWORD = "zabbix"   # Zabbix's documented default, replaced at the first bootstrap  # nosec B105
MANAGED_MARK = selfmon.MARK

# What happened, then kiz's note (2026-11-19). {ITEM.VALUE1} is what the trigger saw: a Wazuh alert's server, rule
# and where from (its text item comes first in the expression), or a value (95 %). {TRIGGER.DESCRIPTION} is the
# trigger's comments: kiz's Japanese note (what it means, what to do) on kiz's triggers, Zabbix's English on its
# templates'. Zabbix's and Wazuh's English stays as it is (it can be looked up). Not said: the event ID (a number only
# Zabbix's screens use), the host and severity (every channel shows them already). Lines a macro could not fill
# (*UNKNOWN*) are dropped by the channels (events.tidy).
MESSAGE_TEMPLATES = [
    {"eventsource": 0, "recovery": 0, "subject": "{EVENT.NAME}",
     "message": "Value: {ITEM.VALUE1}\nStarted: {EVENT.DATE} {EVENT.TIME}\n\n{TRIGGER.DESCRIPTION}"},
    {"eventsource": 0, "recovery": 1, "subject": "{EVENT.NAME}",
     "message": "Value: {ITEM.VALUE1}\nResolved after {EVENT.DURATION}\n\n{TRIGGER.DESCRIPTION}"},
    {"eventsource": 0, "recovery": 2, "subject": "Updated: {EVENT.NAME}",
     "message": "{USER.FULLNAME} {EVENT.UPDATE.ACTION}\n{EVENT.UPDATE.MESSAGE}"},
]


def macro_name(channel_name: str, field: str) -> str:
    return "{$KIZ_" + re.sub(r"[^A-Z0-9]", "_", f"{channel_name}_{field}".upper()) + "}"


def login_admin(api: ZabbixAPI, new_password: str) -> None:
    """Log in as Admin; on first run, replace the well-known default password."""
    try:
        api.login("Admin", new_password)
        return
    except ZabbixError:
        pass
    api.login("Admin", DEFAULT_ADMIN_PASSWORD)
    admin = api.call("user.get", {"filter": {"username": "Admin"}, "output": ["userid"]})[0]
    api.call("user.update", {"userid": admin["userid"], "current_passwd": DEFAULT_ADMIN_PASSWORD,
                             "passwd": new_password})
    log.info("changed the default Zabbix Admin password")
    api.login("Admin", new_password)


def ensure_secret_macro(api: ZabbixAPI, macro: str, value: str) -> None:
    found = api.call("usermacro.get", {"globalmacro": True, "filter": {"macro": macro},
                                       "output": ["globalmacroid"]})
    if found:
        api.call("usermacro.updateglobal", {"globalmacroid": found[0]["globalmacroid"],
                                            "value": value, "type": 1})
    else:
        api.call("usermacro.createglobal", {"macro": macro, "value": value, "type": 1})


def ensure_mediatype(api: ZabbixAPI, channel) -> str:
    for field in channel.secret_fields:
        ensure_secret_macro(api, macro_name(channel.name, field), channel.cfg[field])
    spec = {
        "name": PREFIX + channel.name,
        "type": 4,  # webhook
        "status": 0,
        "script": channel.full_zabbix_script(),
        "parameters": channel.zabbix_parameters(lambda f: macro_name(channel.name, f)),
        "timeout": "30s",
        "process_tags": 0,
        "message_templates": MESSAGE_TEMPLATES,
        "description": f"{MANAGED_MARK} ({channel.type_name}). Edit config/kiz.toml, not here.",
    }
    found = api.call("mediatype.get", {"filter": {"name": spec["name"]},
                                       "output": ["mediatypeid", "description"]})
    if found:
        if not found[0].get("description", "").startswith(MANAGED_MARK):
            raise ZabbixError(f"media type {spec['name']!r} exists but was not created by kiz; "
                              "rename it or the channel, then run bootstrap again (nothing was changed)")
        mid = found[0]["mediatypeid"]
        api.call("mediatype.update", {"mediatypeid": mid, **spec})
        return mid
    return api.call("mediatype.create", spec)["mediatypeids"][0]


def remove_stale_mediatypes(api: ZabbixAPI, keep_names: set[str]) -> None:
    found = api.call("mediatype.get", {"search": {"name": PREFIX}, "startSearch": True,
                                       "output": ["mediatypeid", "name", "description"]})
    # Only delete what we created (marked); never media types someone named "KIZ: ..." by hand.
    stale = [m["mediatypeid"] for m in found
             if m["name"] not in keep_names and m.get("description", "").startswith(MANAGED_MARK)]
    if stale:
        api.call("mediatype.delete", stale)


def _current_media(api: ZabbixAPI, except_types: set[str]) -> list[dict]:
    """The notify user's media for other media types (the channels being replaced), as they are now."""
    users = api.call("user.get", {"filter": {"username": NOTIFY_USER}, "output": ["userid"], "selectMedias": "extend"})
    keep = ("mediatypeid", "sendto", "active", "severity", "period")
    return [{k: m[k] for k in keep if k in m} for u in users for m in u.get("medias", [])
            if m["mediatypeid"] not in except_types]


def ensure_notify_user(api: ZabbixAPI, media: list[dict]) -> str:
    groups = api.call("usergroup.get", {"filter": {"name": NOTIFY_GROUP}, "output": ["usrgrpid"]})
    if groups:
        gid = groups[0]["usrgrpid"]
    else:
        # gui_access 3 = frontend login disabled: this account only receives notifications
        gid = api.call("usergroup.create", {"name": NOTIFY_GROUP, "gui_access": 3})["usrgrpids"][0]
    # Super admin role so the user may see (and be notified about) every host group.
    role = api.call("role.get", {"filter": {"type": 3}, "output": ["roleid"], "limit": 1})[0]
    users = api.call("user.get", {"filter": {"username": NOTIFY_USER}, "output": ["userid"]})
    if users:
        uid = users[0]["userid"]
        api.call("user.update", {"userid": uid, "medias": media, "usrgrps": [{"usrgrpid": gid}],
                                 "roleid": role["roleid"]})
        return uid
    return api.call("user.create", {
        "username": NOTIFY_USER,
        "passwd": secrets.token_urlsafe(32) + "aA1!",
        "roleid": role["roleid"],
        "usrgrps": [{"usrgrpid": gid}],
        "medias": media,
    })["userids"][0]


def ensure_hostgroup(api: ZabbixAPI, name: str) -> str:
    found = api.call("hostgroup.get", {"filter": {"name": name}, "output": ["groupid"]})
    if found:
        return found[0]["groupid"]
    return api.call("hostgroup.create", {"name": name})["groupids"][0]


def route_actions(config: Config, mediatype_ids: dict[str, str], userid: str) -> list[dict]:
    """One trigger action per route that has severities. Category-only routes are kiz-core only."""
    actions = []
    for i, route in enumerate(config.routes, start=1):
        if not route.severity:
            continue
        zsev = sorted({z for s in route.severity for z in KIZ_TO_ZABBIX[s]})
        actions.append({
            "name": f"{PREFIX}route {i} ({'/'.join(route.severity)} -> {', '.join(route.to)})",
            "eventsource": 0,
            "status": 0,
            "esc_period": "1h",
            "pause_suppressed": 1,
            # evaltype 0 = and/or: conditions of the same type are OR-ed
            "filter": {"evaltype": 0,
                       "conditions": [{"conditiontype": 4, "operator": 0, "value": str(z)} for z in zsev]},
            "operations": [{"operationtype": 0,
                            "opmessage": {"default_msg": 1, "mediatypeid": mediatype_ids[name]},
                            "opmessage_usr": [{"userid": userid}]} for name in route.to],
            "recovery_operations": [{"operationtype": 11, "opmessage": {"default_msg": 1}}],
            "update_operations": [{"operationtype": 12, "opmessage": {"default_msg": 1}}],
        })
    return actions


def others_autoregistration(api: ZabbixAPI) -> list[str]:
    """The enabled autoregistration actions kiz did not make: each still makes hosts for any agent holding the key
    every server shares (Zabbix's registration takes that key). Named, never changed (a person's)."""
    return sorted(a["name"] for a in api.call("action.get", {"filter": {"eventsource": 2},
                                                             "output": ["actionid", "name", "status"]})
                  if not a["name"].startswith(PREFIX) and str(a.get("status", "0")) == "0")


def replace_actions(api: ZabbixAPI, actions: list[dict]) -> None:
    """Make kiz's actions exactly `actions`: update the ones that exist (by name), create the new ones,
    and only then delete the ones no longer wanted. Deleting first left no alert actions at all when
    a create failed half-way."""
    old = {a["name"]: a["actionid"] for a in api.call(
        "action.get", {"search": {"name": PREFIX}, "startSearch": True, "output": ["actionid", "name"]})}
    for action in actions:
        if action["name"] in old:
            change = {k: v for k, v in action.items() if k != "eventsource"}   # cannot change after creation
            api.call("action.update", {"actionid": old[action["name"]], **change})
        else:
            api.call("action.create", action)
    stale = [aid for name, aid in old.items() if name not in {a["name"] for a in actions}]
    if stale:
        api.call("action.delete", stale)


# The key every target server shared until 2026-11-21 (KIZ_ZABBIX_AGENT_PSK): the hosts registered with it keep
# it until their line is run again, which gives them their own key (hostkey.py, docs/decisions.md, 70.). A key's
# identity (sent in clear text) is named after the key: Zabbix refuses one identity with two keys.
# scripts/zabbix-agent-setup.sh makes the same name from the key file.
def agent_psk_identity(psk: str) -> str:
    return "kiz-" + hashlib.sha256(psk.encode()).hexdigest()[:16]


def check_agent_psk(psk: str) -> str:
    if not re.fullmatch(r"(?:[0-9a-f]{2}){16,256}", psk or ""):   # whole bytes: Zabbix refuses an odd number
        raise ConfigError("KIZ_ZABBIX_AGENT_PSK in .env must be 32 to 512 hex digits (./kiz update makes one)")
    return psk


KIZ_HOST_TAG = {"tag": "managed-by", "value": "kiz"}


def agents_to_psk(api: ZabbixAPI, psk: str) -> list[str]:
    """kiz's hosts (KIZ/Linux with kiz's mark) that still take agents without a key take the shared key, and a key
    only: an agent without the key stops sending, and ./kiz scan names it with its steps. A host that takes a key
    only already is left as it is: its own key (hostkey.py) or the shared one. Not by its tags, which anyone may
    change in Zabbix: removing one would put a server back on the shared key. A host without kiz's mark, or one
    using certificates, is a person's and is not touched. One host Zabbix will not change does not stop the
    rest; the hosts it would not change are returned (they still take agents without the key)."""
    gid = api.call("hostgroup.get", {"filter": {"name": LINUX_HOSTGROUP}, "output": ["groupid"]})
    if not gid:
        return []
    ident = agent_psk_identity(psk)
    stuck = []
    for h in api.call("host.get", {"groupids": [gid[0]["groupid"]], "selectTags": ["tag", "value"],
                                   "output": ["hostid", "host", "tls_accept", "tls_connect"]}):
        tags = [{"tag": t["tag"], "value": t["value"]} for t in h.get("tags") or []]
        # a certificate either way is a person's setting (Zabbix keeps the two ways apart): not touched
        if (KIZ_HOST_TAG not in tags or str(h.get("tls_accept")) not in ("1", "3")
                or str(h.get("tls_connect")) == "4"):
            continue
        # a server on its own key that a person opened to plain agents too: closed again, its own key kept
        own = str(h.get("tls_accept")) == "3" and any(t["tag"] == "kiz-psk-identity" for t in tags)
        change = {"tls_accept": 2, "tls_connect": 2} if own else {
            "tls_accept": 2, "tls_connect": 2, "tls_psk_identity": ident, "tls_psk": psk}
        try:
            api.call("host.update", {"hostid": h["hostid"], **change})
        except ZabbixError as e:
            log.warning("could not move host %s to the agents' key: %s", h["host"], e)
            stuck.append(h["host"])
    return stuck


# kiz server's own agent (compose.yaml, zabbix-agent) sends with a key of its own: without one, anyone who reached
# 10051 could send the values of host "Zabbix server". Not the targets' key: a target would send as kiz server.
# One host uses this name, so a new key in .env can keep it (Zabbix refuses one name with two keys at a time).
SELF_PSK_IDENTITY = "kiz-self"


def check_self_psk(psk: str, agent_psk: str) -> str:
    if not re.fullmatch(r"(?:[0-9a-f]{2}){16,256}", psk or "") or psk == agent_psk:
        raise ConfigError("KIZ_ZABBIX_SELF_PSK in .env must be 32 to 512 hex digits, not the targets' key "
                          "(KIZ_ZABBIX_AGENT_PSK): ./kiz update makes one")
    return psk


def _warn(line: str) -> None:
    print(f"WARN: {line}", file=sys.stderr)


def apply(api: ZabbixAPI, config: Config, admin_password: str, agent_psk: str = "", self_psk: str = "",
          warn: Callable[[str], None] = _warn) -> dict:
    """warn: what kiz leaves in Zabbix as someone made it, said as soon as it is found (./kiz update's WARN lines)."""
    agent_psk = check_agent_psk(agent_psk)   # before anything changes
    self_psk = check_self_psk(self_psk, agent_psk)
    login_admin(api, admin_password)
    # the hosts first: they drop the old key's name before the registration takes the new one (one key per name)
    not_moved = agents_to_psk(api, agent_psk)
    api.call("autoregistration.update", {"tls_accept": 2, "tls_psk_identity": agent_psk_identity(agent_psk),
                                         "tls_psk": agent_psk})

    mediatype_ids = {name: ensure_mediatype(api, ch) for name, ch in config.channels.items()}

    media = [{"mediatypeid": mid, "sendto": name, "active": 0, "severity": 63,
              "period": "1-7,00:00-24:00"} for name, mid in mediatype_ids.items()]
    # The old channels keep their media until the new actions are in place: if writing the actions
    # fails half-way, the actions that stay still have somewhere to send (user.update replaces medias).
    userid = ensure_notify_user(api, media + _current_media(api, {m["mediatypeid"] for m in media}))

    # no autoregistration of kiz's: a host is made only by ./kiz agent-key --copy zabbix (docs/decisions.md, 70.)
    actions = route_actions(config, mediatype_ids, userid)
    replace_actions(api, actions)
    ensure_notify_user(api, media)   # now only the configured channels

    # Last: old media types may still be referenced by the actions/media replaced above.
    remove_stale_mediatypes(api, {PREFIX + n for n in config.channels})

    # The server watches itself: host metrics + every kiz component.
    self_monitoring = selfmon.apply(api, SELF_PSK_IDENTITY, self_psk, warn)

    # Wazuh alerts (sent by the wazuh-forward container) become security problems.
    wazuhmon.apply(api)

    # The targets' group, before the dashboard's rights: they cover the groups there now, and the first
    # ./kiz agent-key --copy zabbix would make it too late for the dashboard and ./kiz scan to see the servers
    ensure_hostgroup(api, LINUX_HOSTGROUP)

    # Read-only API token for the dashboard (written to the kiz-state volume).
    dashboard = dashuser.apply(api)

    return {"mediatypes": sorted(mediatype_ids), "actions": [a["name"] for a in actions],
            "self_monitoring": self_monitoring, "wazuh_alerts": True, "dashboard_token": dashboard,
            "agent_registration": "own key per server",
            **({"agents_not_moved": not_moved} if not_moved else {}),
            **({"autoregistration_by_others": others} if (others := others_autoregistration(api)) else {})}

"""Monitor the kiz server itself and its own components.

* The `zabbix-agent` container (host network + host PID namespace, host / mounted
  read-only at /hostfs) reports as Zabbix's built-in "Zabbix server" host, so that
  host gets CPU / memory / disk / network graphs from "Linux by Zabbix agent active".
* The managed template "KIZ: stack" checks every component's processes
  (seen through the host PID namespace) and raises a High problem when one is gone.
  The agent itself being down is covered by the Linux template's
  "Active checks are not available" trigger.
"""

from __future__ import annotations

from collections.abc import Callable

from .. import ports
from .api import ZabbixAPI, ZabbixError

SELF_HOST = "Zabbix server"            # built-in host; the agent container uses this Hostname
# Zabbix's own ID for it (8.0's create/src/templates-aa.tmpl): a host someone makes with that name gets another ID
SELF_HOSTID = "10084"
SELF_NAME = "kiz server"       # visible name
STACK_TEMPLATE = "KIZ stack"        # technical name (no ":" allowed)
PREFIX = "KIZ: "                       # what kiz names its objects with
STACK_TEMPLATE_NAME = f"{PREFIX}stack"   # visible name
TEMPLATE_GROUP = "KIZ"
LINUX_PASSIVE = "Linux by Zabbix agent"
LINUX_ACTIVE = "Linux by Zabbix agent active"
SERVER_HEALTH = "Zabbix server health"
MARK = "Managed by kiz"
# a macro's fields kiz reads: type, because Zabbix never gives back a secret macro's value
MACRO_FIELDS = ["hostmacroid", "macro", "value", "type", "description"]
DOWN_FOR = "3m"
PRIORITY_HIGH = 4

WEB_PORT_MACRO = "{$KIZ.ZABBIX.WEB.PORT}"
# the description the kiz before 2026-12-26 gave it, with no mark: that macro is kiz's too
WEB_PORT_MACRO_BEFORE = "Zabbix web port on this server (KIZ_ZABBIX_WEB_PORT)"

# (component, item key). proc.num[<name>,<user>,<state>,<cmdline regex>] counts processes.
STACK_CHECKS: list[tuple[str, str]] = [
    ("Zabbix server", "proc.num[zabbix_server]"),
    ("Zabbix database (PostgreSQL)", "proc.num[postgres]"),
    ("Zabbix web", f"net.tcp.service[http,127.0.0.1,{WEB_PORT_MACRO}]"),
    ("Wazuh manager: analysisd", "proc.num[wazuh-analysisd]"),
    ("Wazuh manager: remoted", "proc.num[wazuh-remoted]"),
    ("Wazuh manager: wazuh-db", "proc.num[wazuh-db]"),
    ("Wazuh manager: filebeat", "proc.num[filebeat]"),
    ("Wazuh API", "proc.num[,,,wazuh_apid]"),
    ("Wazuh indexer", "proc.num[java,,,org.opensearch.bootstrap.OpenSearch]"),
    ("Wazuh dashboard", "proc.num[node,,,wazuh-dashboard]"),
    ("kiz-core", 'proc.num[,,,"kiz_core serve"]'),
    ("dashboard", 'proc.num[,,,"kiz_core dashboard"]'),
    ("Wazuh alert forwarder", 'proc.num[,,,"kiz_core wazuh-forward"]'),
    ("Wazuh log cleaner", 'proc.num[,,,"kiz_core wazuh-retention"]'),
    ("Wazuh screen guard", 'proc.num[caddy,,,"kiz-wazuh-guard"]'),
    ("kiz agent app scanner", 'proc.num[,,,"/etc/kiz-agent-scan/scan.sh"]'),
]

# Component -> compose service, so the dashboard can say exactly what to restart / read.
SERVICE_OF = {
    "Zabbix server": "zabbix-server", "Zabbix database (PostgreSQL)": "zabbix-db", "Zabbix web": "zabbix-web",
    "Wazuh manager: analysisd": "wazuh.manager", "Wazuh manager: remoted": "wazuh.manager",
    "Wazuh manager: wazuh-db": "wazuh.manager", "Wazuh manager: filebeat": "wazuh.manager",
    "Wazuh API": "wazuh.manager", "Wazuh indexer": "wazuh.indexer", "Wazuh dashboard": "wazuh.dashboard",
    "kiz-core": "kiz-core", "dashboard": "kiz-dashboard", "Wazuh alert forwarder": "wazuh-forward",
    "Wazuh log cleaner": "wazuh-retention",
    "Wazuh screen guard": "wazuh-web-guard",
    "kiz agent app scanner": "kiz-agent-scan",
}

def template_macros() -> dict[str, str]:
    """The stack template's macros. Zabbix web as kiz server's own agent reaches it: on the host's network, at the
    port compose publishes it on (KIZ_ZABBIX_WEB_PORT), not the container's 8080."""
    return {WEB_PORT_MACRO: str(ports.port("zabbix"))}


# Only the host's own filesystems (mounted at /hostfs), not the container's bind mounts.
# Not the ones that can never fill up: the template's own exclusions (/dev, /sys, /run, /proc, shm)
# and what WSL2 mounts read-only and full by design (kernel headers and tools, WSLg, drivers).
# The template's "Read-only" item cannot be used: its disk-full triggers do not look at it.
# A new filter applies at the template's next disk discovery (hourly); Zabbix cannot run it on demand
# for active agents (task.create: "wrong discovery rule type"), and drops the left-out disks then.
HOST_MACROS = {
    "{$VFS.FS.FSNAME.MATCHES}": "^/hostfs",
    "{$VFS.FS.FSNAME.NOT_MATCHES}": (r"^/hostfs/(dev|sys|run|proc)(/|$)|/shm$"
                                     r"|^/hostfs/usr/(src/linux-headers-|lib/linux-tools/)[^/]+-WSL2$"
                                     r"|^/hostfs/(mnt/wslg|usr/lib/wsl)(/|$)"),
}


def trigger_expression(key: str) -> str:
    return f"max(/{STACK_TEMPLATE}/{key},{DOWN_FOR})=0"


def _ensure_template_group(api: ZabbixAPI) -> str:
    found = api.call("templategroup.get", {"filter": {"name": TEMPLATE_GROUP}, "output": ["groupid"]})
    if found:
        return found[0]["groupid"]
    return api.call("templategroup.create", {"name": TEMPLATE_GROUP})["groupids"][0]


def _read_stack_template(api: ZabbixAPI) -> dict | None:
    """kiz's stack template with its macros, items and triggers; None before kiz made it."""
    found = api.call("template.get", {"filter": {"host": STACK_TEMPLATE},
                                      "output": ["templateid", "description"], "selectMacros": MACRO_FIELDS})
    if not found:
        return None
    if not found[0].get("description", "").startswith(MARK):
        raise ZabbixError(f"template {STACK_TEMPLATE!r} exists but was not created by kiz")
    tid = found[0]["templateid"]
    items = api.call("item.get", {"templateids": [tid], "output": ["itemid", "key_", "name"]})
    triggers = api.call("trigger.get", {"templateids": [tid], "output": ["triggerid", "description", "status"]})
    return {**found[0], "items": {i["itemid"]: i for i in items}, "triggers": {t["description"]: t for t in triggers}}


def _write_stack_template(api: ZabbixAPI, stack: dict | None, macro_writes: list[dict]) -> str:
    """Make or bring up to date kiz's stack template, as planned: its ID."""
    if stack:
        tid = stack["templateid"]
    else:
        tid = api.call("template.create", {
            "host": STACK_TEMPLATE,
            "name": STACK_TEMPLATE_NAME,
            "groups": [{"groupid": _ensure_template_group(api)}],
            "description": f"{MARK}. Re-created by `./kiz update`; do not edit by hand.",
        })["templateids"][0]
    _write_macros(api, tid, macro_writes)
    items = {i["key_"]: i for i in (stack or {}).get("items", {}).values()}
    triggers = {d: t["triggerid"] for d, t in (stack or {}).get("triggers", {}).items()}
    for component, key in STACK_CHECKS:
        item = {"name": f"{PREFIX}{component} running", "delay": "1m",
                "tags": [{"tag": "component", "value": "kiz"}]}
        if key not in items:
            api.call("item.create", {"hostid": tid, "key_": key, "type": 7, "value_type": 3, **item})
        elif items[key]["name"].startswith(PREFIX):   # someone's item of that key: said, and its trigger reads it
            api.call("item.update", {"itemid": items[key]["itemid"], **item})
        trig = {"expression": trigger_expression(key), "priority": PRIORITY_HIGH,
                "comments": f"{component} のプロセス（または待ち受け）が {DOWN_FOR.replace('m', ' 分')}間見つかりません。"
                            "コンテナが終了したか、中のプロセスが落ちています。",
                "tags": [{"tag": "component", "value": "kiz"}]}
        desc = f"{PREFIX}{component} is down"
        if desc in triggers:
            api.call("trigger.update", {"triggerid": triggers[desc], **trig})
        else:
            api.call("trigger.create", {"description": desc, **trig})
    return tid


def _template_ids(api: ZabbixAPI, names: list[str]) -> dict[str, str]:
    rows = api.call("template.get", {"filter": {"host": names}, "output": ["templateid", "host"]})
    return {r["host"]: r["templateid"] for r in rows}


def _read_self_host(api: ZabbixAPI, warn: Callable[[str], None]) -> dict | None:
    """kiz server's host, when kiz may set it up: Zabbix's own (ID 10084), not taking certificates. Said as soon as
    it is read: what kiz leaves, and a disabled host (set up, but not watched: "watched" False)."""
    hosts = api.call("host.get", {"hostids": [SELF_HOSTID], "filter": {"host": SELF_HOST},
                                  "output": ["hostid", "name", "status", "tls_accept"],
                                  "selectParentTemplates": ["templateid", "host"], "selectMacros": MACRO_FIELDS})
    if not hosts:
        warn(f"kiz server's Zabbix has no host {SELF_HOST!r} with the ID Zabbix gives its own ({SELF_HOSTID}), so kiz "
             "does not watch kiz server itself (its CPU, memory, disks and parts): kiz takes over only the host Zabbix "
             "made, never one someone made with that name.")
        return None
    host = {**hosts[0], "watched": str(hosts[0].get("status")) != "1"}
    if not host["watched"]:   # someone turned it off: kiz does not turn it back on
        warn(f"kiz server's host {SELF_HOST!r} is disabled in Zabbix, so Zabbix does not watch kiz server itself (its "
             "CPU, memory, disks and parts). kiz leaves it: someone disabled it in Zabbix. Enable it there and run "
             "./kiz update.")
    if int(host.get("tls_accept") or 1) & 4:   # like the targets' hosts (bootstrap.agents_to_psk)
        if host["watched"]:
            warn(f"kiz server's host {SELF_HOST!r} takes certificates in Zabbix, which kiz does not undo, so kiz does "
                 "not set it up and cannot say whether Zabbix watches kiz server itself. kiz leaves it: someone set "
                 "it in Zabbix. To have kiz set it up, make it take a key (PSK) only there and run ./kiz update.")
        return None
    return host


def _plan_self_host(api: ZabbixAPI, host: dict, stack: dict | None, stack_port: dict | None, kiz_before: bool,
                    warn: Callable[[str], None]) -> dict:
    """What kiz will change on kiz server's host, read and said before anything is written."""
    disk = _macro_plan(host.get("macros", []), HOST_MACROS,
                       lambda m: kiz_before and not m.get("description") and _value(m) == HOST_MACROS[m["macro"]],
                       f"kiz server's host {SELF_HOST!r}", warn)
    linked = {t["host"]: t["templateid"] for t in host["parentTemplates"]}
    tids = _template_ids(api, [LINUX_ACTIVE, SERVER_HEALTH])
    if LINUX_ACTIVE not in tids:
        raise ZabbixError(f"template {LINUX_ACTIVE!r} not found in Zabbix")
    # Linking a template takes over the host's own items of the same keys, and Zabbix refuses it when another
    # template has one (Zabbix 8.0, templates/linking). kiz's own: from its template, or "KIZ: " ones an unlink left.
    stack_items = (stack or {}).get("items", {})
    keys = {i["key_"] for i in stack_items.values()} | {key for _, key in STACK_CHECKS}
    theirs = [i for i in api.call("item.get", {"hostids": [host["hostid"]],
                                               "output": ["itemid", "key_", "name", "templateid"]})
              if i["key_"] in keys and not _kiz_s_item(i, stack_items)]
    for item in theirs:
        _say_their_item(api, item, warn)
    # The passive Linux template expects an agent at 127.0.0.1:10050 inside the server
    # container, which never exists -> "agent is not available". Replace it (same item
    # keys, so it must be cleared before the active one is linked).
    passive = linked.pop(LINUX_PASSIVE, None)
    want = dict(linked)
    want[LINUX_ACTIVE] = tids[LINUX_ACTIVE]
    if SERVER_HEALTH in tids:
        want[SERVER_HEALTH] = tids[SERVER_HEALTH]
    want.pop(STACK_TEMPLATE, None)   # kiz's own: linked below unless an item someone made keeps it off
    if host["watched"]:
        _say_port_override(api, host, sorted(set(want.values())), None if theirs else stack, stack_port, warn)
    return {"passive": passive, "templates": sorted(set(want.values())), "stack": not theirs, "disk": disk}


def _write_self_host(api: ZabbixAPI, host: dict, plan: dict, stack_tid: str, psk_identity: str, psk: str) -> None:
    if plan["passive"] is not None:
        api.call("host.update", {"hostid": host["hostid"], "templates_clear": [{"templateid": plan["passive"]}]})
    templates = plan["templates"] + ([stack_tid] if plan["stack"] else [])
    # its agent's key only (bootstrap.SELF_PSK_IDENTITY): the agent sends, so tls_connect stays as it is
    api.call("host.update", {"hostid": host["hostid"],
                             **({"name": SELF_NAME} if host.get("name") == SELF_HOST else {}),   # not a name someone gave
                             "templates": [{"templateid": t} for t in sorted(set(templates))],
                             "tls_accept": 2, "tls_psk_identity": psk_identity, "tls_psk": psk})
    _write_macros(api, host["hostid"], plan["disk"])


def _kiz_s_item(item: dict, stack_items: dict[str, dict]) -> bool:
    """A host's item kiz made: Zabbix's copy of one on kiz's template, or one named "KIZ: " that unlinking the
    template (without clearing it) left on the host."""
    parent = str(item.get("templateid", "0"))
    return parent in stack_items if parent != "0" else item["name"].startswith(PREFIX)


def _say_their_item(api: ZabbixAPI, item: dict, warn: Callable[[str], None]) -> None:
    what = (f"kiz server's host {SELF_HOST!r} has an item {item['name']!r} kiz did not make, with a key kiz checks its "
            f"own parts with, so kiz does not link its template {STACK_TEMPLATE_NAME!r} there and does not watch those "
            "parts. kiz leaves it: someone made it in Zabbix.")
    parent = str(item.get("templateid", "0"))
    if parent == "0":
        warn(f"{what} To have kiz's, delete it there and run ./kiz update.")
        return
    # an item a template gave the host cannot be deleted on the host, and a plain Unlink leaves it there
    rows = api.call("item.get", {"itemids": [parent], "output": ["itemid"], "selectHosts": ["host"]})
    source = rows[0]["hosts"][0]["host"] if rows and rows[0].get("hosts") else "another template"
    warn(f"{what} It comes from its template {source!r}: to have kiz's, take the item off that template, or use "
         "Unlink and clear for that template on the host (Zabbix then drops what it checks there, with its history), "
         "and run ./kiz update.")


def _say_port_override(api: ZabbixAPI, host: dict, other_tids: list[str], stack: dict | None,
                       stack_port: dict | None, warn: Callable[[str], None]) -> None:
    """A {$KIZ.ZABBIX.WEB.PORT} Zabbix will take instead of kiz's once kiz has written what it planned: the host's
    own first, then of its templates the lowest ID's (templates of templates are not looked at). stack: kiz's
    template when it will be linked (None before it is made: its new ID is above the others); stack_port: the port
    macro it will have. Someone made it: said, not changed."""
    port = template_macros()[WEB_PORT_MACRO]
    on_host = next((m for m in host.get("macros", []) if m["macro"] == WEB_PORT_MACRO), None)
    if on_host is not None:
        if _value(on_host) != port:
            _say_port_macro(f"kiz server's host {SELF_HOST!r}", on_host, port, warn)
        return
    rows = api.call("template.get", {"templateids": other_tids, "output": ["templateid", "host"],
                                     "selectMacros": MACRO_FIELDS}) if other_tids else []
    having = [(int(t["templateid"]), t["host"], m) for t in rows for m in t.get("macros", [])
              if m["macro"] == WEB_PORT_MACRO]
    if stack_port is not None:
        having.append((int(stack["templateid"]) if stack else float("inf"), STACK_TEMPLATE, stack_port))
    if not having:
        return
    _, name, m = min(having, key=lambda x: x[0])
    if name != STACK_TEMPLATE and _value(m) != port:
        _say_port_macro(f"kiz server's template {name!r}", m, port, warn)


def _say_port_macro(where: str, macro: dict, port: str, warn: Callable[[str], None]) -> None:
    what = "a secret one, so kiz cannot see whether it is that port" if _value(macro) is None else "another port"
    warn(f"{where} has {WEB_PORT_MACRO}, which Zabbix uses instead of kiz's ({port}, the port Zabbix web answers on): "
         f"{what}, so Zabbix may say Zabbix web is down while it runs. kiz leaves it: someone made it in Zabbix. "
         "Delete it there (or set it to that port) and run ./kiz update.")


def _value(macro: dict) -> str | None:
    """Its value; None for a secret macro, whose value Zabbix never gives back."""
    return macro.get("value") if str(macro.get("type", "0")) == "0" else None


def _made_by_kiz_before(macro: dict) -> bool:
    """The port macro the kiz before 2026-12-26 made: its name and its description, with no mark."""
    return macro["macro"] == WEB_PORT_MACRO and macro.get("description") == WEB_PORT_MACRO_BEFORE


def _macro_plan(have: list[dict], want: dict[str, str], made_before: Callable[[dict], bool], where: str,
                warn: Callable[[str], None]) -> list[dict]:
    """The writes that give a host or template these macro values, in the macros kiz made (its mark, or made_before:
    the kiz before's) and can read. Its other macros are left, and said now when their value is not kiz's."""
    existing = {m["macro"]: m for m in have}
    writes = []
    for macro, value in want.items():
        mine = {"value": value, "description": f"{MARK}. Set by ./kiz update; do not edit by hand."}
        m = existing.get(macro)
        if m is None:
            writes.append({"macro": macro, **mine})
        elif _value(m) is None:   # someone made it secret: what it holds is theirs, whoever made it
            warn(f"{where} has a macro {macro} that is secret, so kiz cannot see whether it is kiz's ({value}). kiz "
                 "leaves it: someone made it secret in Zabbix. To use kiz's, delete it there and run ./kiz update.")
        elif m.get("description", "").startswith(MARK) or made_before(m):
            writes.append({"hostmacroid": m["hostmacroid"], **mine})
        elif _value(m) != value:   # the same value does no harm, and a warning on every ./kiz update would
            warn(f"{where} has a macro {macro} kiz did not make, whose value is not kiz's ({value}). kiz leaves it: "
                 "someone made it in Zabbix. To use kiz's, delete it there and run ./kiz update.")
    return writes


def _write_macros(api: ZabbixAPI, hostid: str, writes: list[dict]) -> None:
    for w in writes:
        if "hostmacroid" in w:
            api.call("usermacro.update", w)
        else:
            api.call("usermacro.create", {"hostid": hostid, **w})


def apply(api: ZabbixAPI, psk_identity: str, psk: str, warn: Callable[[str], None]) -> bool:
    """Whether kiz server watches itself. Everything is read and planned first, and what kiz leaves as someone made
    it goes to warn then: no write that Zabbix refuses can hide it."""
    stack = _read_stack_template(api)
    stack_macros = stack["macros"] if stack else []
    # set on every run, not only when made: a kiz server made before keeps 8080 until ./kiz update
    stack_writes = _macro_plan(stack_macros, template_macros(), _made_by_kiz_before,
                               f"kiz's template {STACK_TEMPLATE_NAME!r}", warn)
    for component, key in STACK_CHECKS:
        mine = next((i for i in (stack or {}).get("items", {}).values() if i["key_"] == key), None)
        if mine and not mine["name"].startswith(PREFIX):
            warn(f"kiz's template {STACK_TEMPLATE_NAME!r} has an item {mine['name']!r} kiz did not make, with the key "
                 f"kiz checks {component} with. kiz leaves it: someone made it in Zabbix. To use kiz's, delete it "
                 "there and run ./kiz update.")
    for desc, t in (stack or {}).get("triggers", {}).items():
        if desc.startswith(PREFIX) and str(t.get("status", "0")) == "1":   # someone turned it off: kept off
            warn(f"kiz's check {desc!r} on its template {STACK_TEMPLATE_NAME!r} is disabled in Zabbix, so it does not "
                 "say when that part stops. kiz leaves it: someone disabled it in Zabbix. Enable it there and run "
                 "./kiz update.")
    # the port macro kiz's template will have (template_macros() is that one macro): kiz's, written as planned, or
    # the one someone made there that kiz leaves
    stack_port = ({"macro": WEB_PORT_MACRO, "value": template_macros()[WEB_PORT_MACRO]} if stack_writes
                  else next((m for m in stack_macros if m["macro"] == WEB_PORT_MACRO), None))
    host = _read_self_host(api, warn)
    plan = None
    if host is not None:
        kiz_before = any(_made_by_kiz_before(m) for m in stack_macros)
        plan = _plan_self_host(api, host, stack, stack_port, kiz_before, warn)
    tid = _write_stack_template(api, stack, stack_writes)
    if plan is None:
        return False
    _write_self_host(api, host, plan, tid, psk_identity, psk)
    return host["watched"] and plan["stack"]

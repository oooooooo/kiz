# kiz's zabbix/selfmon.py as it was at 17b0e5f, before 2026-12-26: the tests make with it the Zabbix a kiz
# server made then has, and run today's bootstrap on it. Do not edit.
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

import logging

from .api import ZabbixAPI, ZabbixError

log = logging.getLogger(__name__)

SELF_HOST = "Zabbix server"            # built-in host; the agent container uses this Hostname
SELF_NAME = "kiz server"       # visible name
STACK_TEMPLATE = "KIZ stack"        # technical name (no ":" allowed)
STACK_TEMPLATE_NAME = "KIZ: stack"   # visible name
TEMPLATE_GROUP = "KIZ"
LINUX_PASSIVE = "Linux by Zabbix agent"
LINUX_ACTIVE = "Linux by Zabbix agent active"
SERVER_HEALTH = "Zabbix server health"
MARK = "Managed by kiz"
DOWN_FOR = "3m"
PRIORITY_HIGH = 4

# (component, item key). proc.num[<name>,<user>,<state>,<cmdline regex>] counts processes.
STACK_CHECKS: list[tuple[str, str]] = [
    ("Zabbix server", "proc.num[zabbix_server]"),
    ("Zabbix database (PostgreSQL)", "proc.num[postgres]"),
    ("Zabbix web", "net.tcp.service[http,127.0.0.1,{$KIZ.ZABBIX.WEB.PORT}]"),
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

TEMPLATE_MACROS = [
    {"macro": "{$KIZ.ZABBIX.WEB.PORT}", "value": "8080",
     "description": "Zabbix web port on this server (KIZ_ZABBIX_WEB_PORT)"},
]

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


def ensure_stack_template(api: ZabbixAPI) -> str:
    found = api.call("template.get", {"filter": {"host": STACK_TEMPLATE},
                                      "output": ["templateid", "description"]})
    if found:
        if not found[0].get("description", "").startswith(MARK):
            raise ZabbixError(f"template {STACK_TEMPLATE!r} exists but was not created by kiz")
        tid = found[0]["templateid"]
    else:
        tid = api.call("template.create", {
            "host": STACK_TEMPLATE,
            "name": STACK_TEMPLATE_NAME,
            "groups": [{"groupid": _ensure_template_group(api)}],
            "description": f"{MARK}. Re-created by `./kiz update`; do not edit by hand.",
            "macros": TEMPLATE_MACROS,
        })["templateids"][0]

    items = {i["key_"]: i["itemid"] for i in
             api.call("item.get", {"templateids": [tid], "output": ["itemid", "key_"]})}
    triggers = {t["description"]: t["triggerid"] for t in
                api.call("trigger.get", {"templateids": [tid], "output": ["triggerid", "description"]})}
    for component, key in STACK_CHECKS:
        item = {"name": f"KIZ: {component} running", "delay": "1m",
                "tags": [{"tag": "component", "value": "kiz"}]}
        if key in items:
            api.call("item.update", {"itemid": items[key], **item})
        else:
            api.call("item.create", {"hostid": tid, "key_": key, "type": 7, "value_type": 3, **item})
        trig = {"expression": trigger_expression(key), "priority": PRIORITY_HIGH,
                "comments": f"{component} のプロセス（または待ち受け）が {DOWN_FOR.replace('m', ' 分')}間見つかりません。"
                            "コンテナが終了したか、中のプロセスが落ちています。",
                "tags": [{"tag": "component", "value": "kiz"}]}
        desc = f"KIZ: {component} is down"
        if desc in triggers:
            api.call("trigger.update", {"triggerid": triggers[desc], **trig})
        else:
            api.call("trigger.create", {"description": desc, **trig})
    return tid


def _template_ids(api: ZabbixAPI, names: list[str]) -> dict[str, str]:
    rows = api.call("template.get", {"filter": {"host": names}, "output": ["templateid", "host"]})
    return {r["host"]: r["templateid"] for r in rows}


def ensure_self_host(api: ZabbixAPI, stack_tid: str, psk_identity: str, psk: str) -> bool:
    hosts = api.call("host.get", {"filter": {"host": SELF_HOST}, "output": ["hostid"],
                                  "selectParentTemplates": ["templateid", "host"],
                                  "selectMacros": ["hostmacroid", "macro"]})
    if not hosts:
        log.warning("host %r not found; self-monitoring skipped", SELF_HOST)
        return False
    host = hosts[0]
    linked = {t["host"]: t["templateid"] for t in host["parentTemplates"]}
    tids = _template_ids(api, [LINUX_ACTIVE, SERVER_HEALTH])
    if LINUX_ACTIVE not in tids:
        raise ZabbixError(f"template {LINUX_ACTIVE!r} not found in Zabbix")

    # The passive Linux template expects an agent at 127.0.0.1:10050 inside the server
    # container, which never exists -> "agent is not available". Replace it (same item
    # keys, so it must be cleared before the active one is linked).
    if LINUX_PASSIVE in linked:
        api.call("host.update", {"hostid": host["hostid"],
                                 "templates_clear": [{"templateid": linked.pop(LINUX_PASSIVE)}]})
    want = dict(linked)
    want[LINUX_ACTIVE] = tids[LINUX_ACTIVE]
    if SERVER_HEALTH in tids:
        want[SERVER_HEALTH] = tids[SERVER_HEALTH]
    want[STACK_TEMPLATE] = stack_tid
    # its agent's key only (bootstrap.SELF_PSK_IDENTITY): the agent sends, so tls_connect stays as it is
    api.call("host.update", {"hostid": host["hostid"], "name": SELF_NAME,
                             "templates": [{"templateid": t} for t in sorted(set(want.values()))],
                             "tls_accept": 2, "tls_psk_identity": psk_identity, "tls_psk": psk})

    existing = {m["macro"]: m["hostmacroid"] for m in host.get("macros", [])}
    for macro, value in HOST_MACROS.items():
        if macro in existing:
            api.call("usermacro.update", {"hostmacroid": existing[macro], "value": value})
        else:
            api.call("usermacro.create", {"hostid": host["hostid"], "macro": macro, "value": value})
    return True


def apply(api: ZabbixAPI, psk_identity: str, psk: str) -> bool:
    return ensure_self_host(api, ensure_stack_template(api), psk_identity, psk)

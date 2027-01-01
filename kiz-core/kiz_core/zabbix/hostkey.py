"""One Zabbix key (PSK) per target server (docs/decisions.md, 70.).

A server's key is computed from the master key in .env, the server's name and a counter of the times its key
was made again (a host tag; no command makes a key again yet: TODO.md), so kiz keeps no key outside .env and a
kiz server set up again gives every server the same key.
`./kiz agent-key --copy zabbix <name>` runs this in the one-shot kiz-bootstrap container (the only one with the
Admin password): it makes or updates the server's Zabbix host and prints the key, and nothing else, on stdout.
"""

from __future__ import annotations

import hashlib
import hmac
import re

from ..config import ConfigError
from . import bootstrap
from .api import ZabbixAPI, ZabbixError

GEN_TAG = "kiz-psk-gen"             # the times the key was made again (not secret)
IDENTITY_TAG = "kiz-psk-identity"   # the key's name, sent in clear text anyway: the read-only token sees tags only
# the names kiz's own hosts have, as ./kiz scan shows them: never a target's
RESERVED = {"kiz-server"}


def host_key(master: str, host: str, gen: int) -> str:
    return hmac.new(bytes.fromhex(master), f"kiz zabbix psk\0{host}\0{gen}".encode(), hashlib.sha256).hexdigest()


def check_master(master: str, *others: str) -> str:
    # the targets' shared key or kiz server's own: a target holding it could make every server's key
    if not re.fullmatch(r"(?:[0-9a-f]{2}){16,256}", master or "") or master in others:
        raise ConfigError("KIZ_ZABBIX_AGENT_MASTER_KEY in kiz server's .env must be 32 to 512 hex digits of its own "
                          "(not KIZ_ZABBIX_AGENT_PSK or KIZ_ZABBIX_SELF_PSK): run ./kiz update on kiz server")
    return master


def check_name(host: str) -> str:
    """The names the target's line and Wazuh take too: letters, digits and . _ -, 2 to 128, a letter or a digit
    first (a "-" would read as an option)."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,127}", host or "") or host.lower() in RESERVED:
        raise ConfigError(f"Zabbix gets no server named {host!r} from kiz: letters, digits and . _ - only, 2 to 128 "
                          "of them, starting with a letter or a digit, and not kiz-server (kiz server's own)")
    return host


class HostKeyError(ZabbixError):
    pass


def _tags(row: dict) -> list[dict]:
    return [{"tag": t["tag"], "value": t["value"]} for t in row.get("tags") or []]


def _find(api: ZabbixAPI, host: str) -> dict | None:
    rows = api.call("host.get", {"filter": {"host": host}, "output": ["hostid", "host", "status"],
                                 "selectTags": ["tag", "value"]})
    return rows[0] if rows else None


def _gen(tags: list[dict]) -> int:
    for t in tags:
        if t["tag"] == GEN_TAG and re.fullmatch(r"[0-9]{1,6}", t["value"]):
            return int(t["value"])
    return 0


def _not_kiz_s(host: str) -> HostKeyError:
    return HostKeyError(f"kiz server's Zabbix has a host {host} that kiz did not make (no managed-by: kiz tag), so kiz "
                        f"did not change it. Give this server another name in ~/.ssh/config (Host <name>, with its "
                        f"HostName), then: ./kiz scan <name>")


def apply(api: ZabbixAPI, master: str, host: str) -> tuple[str, str]:
    """(the key, what was done) for `host`: its host made, or moved to its own key."""
    found = _find(api, host)
    if found is None:
        groupid = bootstrap.ensure_hostgroup(api, bootstrap.LINUX_HOSTGROUP)
        tmpl = api.call("template.get", {"filter": {"host": bootstrap.LINUX_TEMPLATE}, "output": ["templateid"]})
        if not tmpl:
            raise HostKeyError(f"kiz server's Zabbix has no template {bootstrap.LINUX_TEMPLATE!r}, so kiz made no host "
                               f"for {host}. Run ./kiz update on kiz server, then this again")
        key = host_key(master, host, 0)
        ident = bootstrap.agent_psk_identity(key)
        try:
            api.call("host.create", {
                "host": host, "groups": [{"groupid": groupid}], "templates": [{"templateid": tmpl[0]["templateid"]}],
                "tags": [dict(bootstrap.KIZ_HOST_TAG), {"tag": GEN_TAG, "value": "0"},
                         {"tag": IDENTITY_TAG, "value": ident}],
                "tls_accept": 2, "tls_connect": 2, "tls_psk_identity": ident, "tls_psk": key})
            return key, f"kiz server's Zabbix: made the host {host}, with its own key."
        except ZabbixError:
            found = _find(api, host)   # made meanwhile by another run: taken only when it is kiz's
            if found is None:
                raise
    tags = _tags(found)
    if bootstrap.KIZ_HOST_TAG not in tags:
        raise _not_kiz_s(host)
    gen = _gen(tags)
    key = host_key(master, host, gen)
    ident = bootstrap.agent_psk_identity(key)
    had = next((t["value"] for t in tags if t["tag"] == IDENTITY_TAG), None)
    keep = [t for t in tags if t["tag"] not in (GEN_TAG, IDENTITY_TAG)]
    api.call("host.update", {"hostid": found["hostid"], "status": 0, "tls_accept": 2, "tls_connect": 2,
                             "tls_psk_identity": ident, "tls_psk": key,
                             "tags": keep + [{"tag": GEN_TAG, "value": str(gen)}, {"tag": IDENTITY_TAG, "value": ident}]})
    if had == ident:
        said = f"kiz server's Zabbix: the host {host} keeps its own key."
    elif had is None:
        said = (f"kiz server's Zabbix: the host {host} now takes its own key only, not the key every server shares. "
                f"Its agent sends nothing until you paste this key where the line on {host} waits at Agent key:.")
    else:
        # .env's master key is another one than when this server got its key (kiz server set up again without it)
        said = (f"kiz server's Zabbix: the key of {host} changed (kiz server's .env has another master key than when "
                f"{host} got its key). Its agent sends nothing until you paste this key where the line on {host} "
                f"waits at Agent key:.")
    if str(found.get("status", "0")) != "0":
        said += f" The host {host} was turned off in Zabbix: kiz turned it on."
    return key, said


def scrub(text: str) -> str:
    """Zabbix's error without any run of hex long enough to be a key (it repeats the values it refused)."""
    return re.sub(r"[0-9A-Fa-f]{32,}", "<hex>", text)

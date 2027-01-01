"""Read-only Zabbix account for the dashboard.

The dashboard never sees the Admin password. Bootstrap creates:
  * role "KIZ dashboard": User type, API allow-list of read-only methods, no frontend
  * user group "KIZ dashboard": frontend login disabled, read on every host group
  * user "kiz-dashboard" with an API token, written to TOKEN_PATH (kiz-state volume, 0600)
Re-running bootstrap rotates the token and refreshes the host-group rights (new groups).
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from .api import ZabbixAPI

USER = "kiz-dashboard"
GROUP = "KIZ dashboard"
ROLE = "KIZ dashboard"
TOKEN_NAME = "kiz-dashboard"   # the token's name, not its value  # nosec B105
TOKEN_PATH = Path(os.environ.get("KIZ_DASHBOARD_TOKEN", "/var/lib/kiz/dashboard.token"))

READ_METHODS = [
    "host.get", "hostgroup.get", "problem.get", "trigger.get", "item.get",
    "trend.get", "history.get", "event.get",
]


def _ensure_role(api: ZabbixAPI) -> str:
    rules = {"api.access": 1, "api.mode": 1, "api": READ_METHODS,
             "actions.default_access": 0, "modules.default_access": 0}
    found = api.call("role.get", {"filter": {"name": ROLE}, "output": ["roleid"]})
    if found:
        api.call("role.update", {"roleid": found[0]["roleid"], "rules": rules})
        return found[0]["roleid"]
    return api.call("role.create", {"name": ROLE, "type": 1, "rules": rules})["roleids"][0]


def _ensure_group(api: ZabbixAPI) -> str:
    groups = api.call("hostgroup.get", {"output": ["groupid"]})
    rights = [{"id": g["groupid"], "permission": 2} for g in groups]  # 2 = read-only
    found = api.call("usergroup.get", {"filter": {"name": GROUP}, "output": ["usrgrpid"]})
    if found:
        api.call("usergroup.update", {"usrgrpid": found[0]["usrgrpid"], "hostgroup_rights": rights})
        return found[0]["usrgrpid"]
    return api.call("usergroup.create", {"name": GROUP, "gui_access": 3,
                                         "hostgroup_rights": rights})["usrgrpids"][0]


def _ensure_user(api: ZabbixAPI, roleid: str, usrgrpid: str) -> str:
    found = api.call("user.get", {"filter": {"username": USER}, "output": ["userid"]})
    if found:
        api.call("user.update", {"userid": found[0]["userid"], "roleid": roleid,
                                 "usrgrps": [{"usrgrpid": usrgrpid}]})
        return found[0]["userid"]
    return api.call("user.create", {"username": USER, "passwd": secrets.token_urlsafe(32) + "aA1!",
                                    "roleid": roleid, "usrgrps": [{"usrgrpid": usrgrpid}]})["userids"][0]


def _new_token(api: ZabbixAPI, userid: str) -> str:
    found = api.call("token.get", {"filter": {"name": TOKEN_NAME, "userid": userid}, "output": ["tokenid"]})
    if found:
        tid = found[0]["tokenid"]
    else:
        tid = api.call("token.create", {"name": TOKEN_NAME, "userid": userid})["tokenids"][0]
    return api.call("token.generate", [tid])[0]["token"]


def write_token(token: str, path: Path = TOKEN_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(token)
    os.replace(tmp, path)


def apply(api: ZabbixAPI, path: Path = TOKEN_PATH) -> bool:
    """Returns False (and changes nothing on disk) when the token file cannot be written."""
    if not os.access(path.parent if path.parent.exists() else path.parent.parent, os.W_OK):
        return False
    userid = _ensure_user(api, _ensure_role(api), _ensure_group(api))
    write_token(_new_token(api, userid), path)
    return True

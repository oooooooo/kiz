"""Where the user opens kiz's screens: localhost and the port set in .env (compose.yaml passes it on).

The defaults spell K-I-Z on a phone keypad: 5490 the dashboard, 5491 Zabbix, 5492 Wazuh.
"""
from __future__ import annotations

import os

SCREENS = {  # name: (variable in .env, default, scheme)
    "dashboard": ("KIZ_DASHBOARD_PORT", 5490, "http"),
    "zabbix": ("KIZ_ZABBIX_WEB_PORT", 5491, "http"),
    "wazuh": ("KIZ_WAZUH_WEB_PORT", 5492, "http"),   # TLS is the SSH tunnel's
}


def port(name: str) -> int:
    var, default, _ = SCREENS[name]
    value = os.environ.get(var, "")
    return int(value) if value.isdigit() and 0 < int(value) < 65536 else default


def url(name: str) -> str:
    return f"{SCREENS[name][2]}://localhost:{port(name)}"


def links() -> dict[str, str]:
    return {name: url(name) for name in SCREENS}

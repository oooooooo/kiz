"""Minimal Zabbix JSON-RPC client (stdlib only). Targets Zabbix 8.0 LTS, also 7.4 (Bearer-token auth)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request


class ZabbixError(RuntimeError):
    pass


class ZabbixAPI:
    _NO_AUTH = {"user.login", "apiinfo.version"}

    def __init__(self, url: str, timeout: float = 20):
        if not url.startswith(("http://", "https://")):   # urlopen would also open file: and ftp:
            raise ValueError(f"ZABBIX_URL must start with http:// or https://: {url!r}")
        self.url = url
        self.timeout = timeout
        self.token: str | None = None
        self._id = 0

    def call(self, method: str, params=None):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params or {}, "id": self._id}).encode()
        headers = {"Content-Type": "application/json-rpc"}
        if self.token and method not in self._NO_AUTH:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:   # http(s) only (__init__)  # nosec B310
                data = json.loads(resp.read())
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise ZabbixError(f"{method}: cannot reach Zabbix API at {self.url}: {e}") from e
        if "error" in data:
            err = data["error"]
            raise ZabbixError(f"{method}: {err.get('message')} {err.get('data')}")
        return data["result"]

    def login(self, username: str, password: str) -> None:
        self.token = None
        self.token = self.call("user.login", {"username": username, "password": password})

    def version(self) -> str:
        return self.call("apiinfo.version")

    def wait_ready(self, attempts: int = 60, delay: float = 5) -> str:
        last = None
        for _ in range(attempts):
            try:
                return self.version()
            except ZabbixError as e:
                last = e
                time.sleep(delay)
        raise ZabbixError(f"Zabbix API not ready after {attempts * delay:.0f}s: {last}")

"""Support end dates from endoflife.date, with a 1-day file cache.

Levels (decided with the user): passed -> critical, <= 6 months -> high, <= 1 year -> warning.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import time
import urllib.request
from pathlib import Path

API = "https://endoflife.date/api/{product}.json"
CACHE_DIR = Path(os.environ.get("KIZ_STATE_DIR", "/var/lib/kiz")) / "cache"
CACHE_TTL = 86400
HIGH_DAYS, WARN_DAYS = 183, 365

NAMES = {"ubuntu": "Ubuntu", "debian": "Debian", "centos": "CentOS", "rhel": "RHEL", "almalinux": "AlmaLinux",
         "rocky": "Rocky Linux", "amazon-linux": "Amazon Linux", "ruby": "Ruby", "rails": "Rails", "nodejs": "Node.js",
         "python": "Python", "php": "PHP", "amazon-rds-mysql": "RDS MySQL", "amazon-rds-postgresql": "RDS PostgreSQL",
         "amazon-rds-mariadb": "RDS MariaDB", "amazon-aurora-mysql": "Aurora MySQL",
         "amazon-aurora-postgresql": "Aurora PostgreSQL", "zabbix": "Zabbix", "postgresql": "PostgreSQL"}

# For these products the date that ends security fixes is "support", not "eol"
# (AWS Lambda: "support" = runtime deprecation, "eol" = updates blocked).
SECURITY_END_IS_SUPPORT = {"aws-lambda"}


class EolDB:
    def __init__(self, fetch=None, cache_dir: Path | None = CACHE_DIR):
        self._fetch = fetch or self._http
        self.cache_dir = cache_dir
        self.mem: dict[str, list] = {}

    @staticmethod
    def _http(product: str) -> list:
        req = urllib.request.Request(API.format(product=product), headers={"User-Agent": "kiz"})
        with urllib.request.urlopen(req, timeout=20) as r:   # a fixed https address (API)  # nosec B310
            return json.loads(r.read())

    def product(self, name: str) -> list:
        if name in self.mem:
            return self.mem[name]
        path = self.cache_dir / f"eol-{name}.json" if self.cache_dir else None
        data = None
        if path and path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL:
            data = json.loads(path.read_text())
        if data is None:
            try:
                data = self._fetch(name)
                if path:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(json.dumps(data))
            except Exception:  # noqa: BLE001 — offline: use a stale cache if we have one
                data = json.loads(path.read_text()) if path and path.exists() else []
        self.mem[name] = data
        return data

    def lookup(self, product: str, cycle: str) -> dict | None:
        rows = self.product(product)
        row = next((r for r in rows if str(r.get("cycle")) == cycle), None)
        if row is None:
            return None
        key = "support" if product in SECURITY_END_IS_SUPPORT else "eol"
        end = row.get(key)
        if not isinstance(end, str):
            end = row.get("eol") if isinstance(row.get("eol"), str) else None
        newest = None
        family = re.match(r"[a-z]+", cycle).group(0) if product == "aws-lambda" and re.match(r"[a-z]+", cycle) else None
        has_lts = any(r.get("lts") is True for r in rows)
        for r in rows:  # endoflife.date lists newest first
            c = str(r.get("cycle"))
            if family and not c.startswith(family):
                continue
            if has_lts and r.get("lts") is not True:
                continue  # suggest LTS releases only (e.g. Ubuntu 26.04, not 26.10)
            newest = c
            break
        return {"product": product, "cycle": cycle, "end": end, "newest": newest,
                "label": row.get("releaseLabel") or f"{NAMES.get(product, product)} {cycle}",
                "extended": row.get("extendedSupport") if isinstance(row.get("extendedSupport"), str) else None}


def level_for(end: str | None, today: dt.date | None = None) -> tuple[str | None, int | None]:
    if not end:
        return None, None
    today = today or dt.date.today()
    days = (dt.date.fromisoformat(end) - today).days
    if days < 0:
        return "critical", days
    if days <= HIGH_DAYS:
        return "high", days
    if days <= WARN_DAYS:
        return "warning", days
    return None, days

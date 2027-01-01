"""Normalized event model shared by every notification channel."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITIES = ("info", "warning", "high", "critical")

# Zabbix trigger severity (0-5) -> kiz severity
# The one table (AGENTS.md "重要度"): Average(3) is high. The dashboard and the Zabbix webhook script use it too.
ZABBIX_TO_KIZ = {0: "info", 1: "info", 2: "warning", 3: "high", 4: "high", 5: "critical"}
# kiz severity -> Zabbix trigger severities it covers
KIZ_TO_ZABBIX = {kiz: [z for z, k in ZABBIX_TO_KIZ.items() if k == kiz] for kiz in ("info", "warning", "high", "critical")}


def tidy(message: str) -> str:
    """A message as sent: no line a Zabbix macro could not fill (*UNKNOWN*), no run of empty lines, no ends.
    The webhook script does the same (notify/base.py kizTidy), so both paths send the same."""
    lines = [line for line in str(message or "").split("\n") if "*UNKNOWN*" not in line]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


@dataclass
class Event:
    severity: str
    title: str
    message: str = ""
    host: str = ""
    category: str = "general"
    source: str = "kiz"
    event_id: str = ""
    resolved: bool = False
    extra: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.message = tidy(self.message)
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}; use one of {', '.join(SEVERITIES)}")

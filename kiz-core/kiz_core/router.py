"""Direct (backup) delivery path: route an Event to channels without Zabbix.

Used for heartbeats, urgent Wazuh alerts and self-check failures, so they are
delivered even when Zabbix is down.
"""

from __future__ import annotations

import logging

from .config import Config, Route
from .events import Event

log = logging.getLogger(__name__)


def matches(route: Route, event: Event) -> bool:
    if route.severity and event.severity not in route.severity:
        return False
    if route.category and event.category not in route.category:
        return False
    return True


def targets(config: Config, event: Event) -> list[str]:
    seen: list[str] = []
    for route in config.routes:
        if matches(route, event):
            for name in route.to:
                if name not in seen:
                    seen.append(name)
    return seen


def dispatch(config: Config, event: Event, only: list[str] | None = None) -> dict[str, str]:
    """Send to matching channels (or to `only`). Returns {channel: "ok" | error}."""
    names = only if only is not None else targets(config, event)
    results = {}
    for name in names:
        channel = config.channels[name]
        try:
            channel.send(event)
            results[name] = "ok"
        except Exception as e:  # one broken channel must not block the others
            log.error("channel %s failed: %s", name, e)
            results[name] = f"error: {e}"
    return results


class Notifier:
    """dispatch for a sender that sends again what a channel missed (findings.publish): only the channels configured,
    so one removed from kiz.toml since is not retried. keep_unknown (kiz.toml could not be read again, so config is
    the one kiz-core started with): a channel config does not have may have been added since, so it is answered as
    failed, and what it missed is kept."""

    def __init__(self, config: Config, keep_unknown: bool = False):
        self.config, self.keep_unknown = config, keep_unknown

    def __call__(self, event: Event, only: list[str] | None = None) -> dict[str, str]:
        if only is None:
            return dispatch(self.config, event, None)
        results = dispatch(self.config, event, [c for c in only if c in self.config.channels])
        if self.keep_unknown:
            results.update({c: "error: not in the kiz.toml kiz-core runs with" for c in only
                            if c not in self.config.channels})
        return results

    def targets(self, event: Event) -> list[str]:
        """the channels an event is routed to, each sent to on its own (findings.publish.send)"""
        return targets(self.config, event)


def notifier(config: Config, keep_unknown: bool = False) -> Notifier:
    return Notifier(config, keep_unknown)


def notifier_on_disk(path) -> tuple[Notifier | None, str | None]:
    """(the channels of the kiz.toml at path, None), or (None, the error's class) when it cannot be read: any error,
    not only ConfigError (a folder, a disk error). Only the class: the error may quote what is in kiz.toml."""
    from .config import load
    try:
        return Notifier(load(path)), None
    except Exception as e:   # noqa: BLE001 — told by its class; ./kiz update reads it again and says why
        return None, type(e).__name__

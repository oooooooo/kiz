"""Long-running loop, sent on the direct path (not through Zabbix):

* every WATCH_INTERVAL: watchdog on Zabbix itself (API + server trapper port), so a dead
  Zabbix is reported within minutes even though Zabbix cannot report its own death;
* every WATCH_INTERVAL too: the OS configuration checks wazuh-forward collected become findings (sca.py), and so
  do the kiz agents' host lines (agent_hosts.py) and their apps (agent_apps.py); new High ones are sent here, the container that holds the channels;
  what a channel missed of the PC scans' alerts is sent again (findings.publish.retry_scans);
* once a day: heartbeat (or a self-check failure).
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import logging
import os
import socket
import time
from pathlib import Path
from zoneinfo import ZoneInfo

from . import agent_apps, agent_hosts, metrics, otel_cards, router, sca
from .config import Config
from .events import Event
from .zabbix.api import ZabbixAPI, ZabbixError

log = logging.getLogger(__name__)

WATCH_INTERVAL = 300        # seconds between watchdog checks
STATE_DIR = Path(os.environ.get("KIZ_STATE_DIR", "/var/lib/kiz"))   # the volume kiz-state
WATCH_FAILURES = 2          # consecutive failures before alerting (avoids restarts/flaps)
ZABBIX_SERVER = ("zabbix-server", 10051)


def next_run(now: dt.datetime, hhmm: str) -> dt.datetime:
    hour, minute = (int(x) for x in hhmm.split(":"))
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return candidate if candidate > now else candidate + dt.timedelta(days=1)


def self_check(zabbix_url: str, server: tuple[str, int] = ZABBIX_SERVER) -> list[str]:
    problems = []
    try:
        ZabbixAPI(zabbix_url, timeout=10).version()
    except ZabbixError as e:
        problems.append(f"Zabbix API: {e}")
    try:
        socket.create_connection(server, timeout=10).close()
    except OSError as e:
        problems.append(f"Zabbix server {server[0]}:{server[1]}: {e}")
    return problems


class Watchdog:
    """Alert once when a part (Zabbix; the new monitoring's parts) stays broken, and once when it recovers. With
    state_path, what it has told is kept there over kiz-core's restarts (./kiz update, a reboot, a crash). The
    failures in a row are not: ./kiz update restarts Zabbix too, and a failure as it stops and one as it starts
    would make an alert."""

    def __init__(self, config: Config, check, failures: int = WATCH_FAILURES, title: str = "kiz: Zabbix is not working",
                 event_id: str = "kiz-watchdog", state_path: Path | None = None):
        self.config, self.check, self.failures = config, check, failures
        self.title, self.event_id, self.state_path = title, event_id, state_path
        self.streak = 0
        self.alerted = False
        self.unsent: list[str] = []        # channels that missed the last alert (or recovery): sent again
        self.last: Event | None = None
        if state_path is not None:
            self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.state_path.read_text())
        except FileNotFoundError:
            return                          # the first start: nothing told yet
        except (OSError, ValueError) as e:
            log.warning("watchdog %s: %s could not be read, starting over: %s", self.event_id, self.state_path, e)
            return
        try:
            alerted, unsent, last = data["alerted"], data["unsent"], data["last"]
            if not (isinstance(alerted, bool) and isinstance(unsent, list)
                    and all(isinstance(c, str) for c in unsent) and (last is None or isinstance(last, dict))):
                raise ValueError("not the shape kiz-core writes")
            event = Event(**last) if last is not None else None
        except (KeyError, TypeError, ValueError) as e:
            log.warning("watchdog %s: %s could not be read, starting over: %s", self.event_id, self.state_path, e)
            return
        self.alerted, self.unsent, self.last = alerted, unsent, event

    def _save(self) -> None:
        data = {"alerted": self.alerted, "unsent": self.unsent,
                "last": dataclasses.asdict(self.last) if self.last is not None else None}
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False))
            os.replace(tmp, self.state_path)
        except OSError as e:   # the watching goes on; only a restart would forget it
            log.warning("watchdog %s: %s not written: %s", self.event_id, self.state_path, e)

    def _send(self, event: Event) -> dict:
        self.last = event
        res = router.dispatch(self.config, event)
        self.unsent = [ch for ch, r in res.items() if r != "ok"]
        return res

    def _event(self, problems: list[str], resolved: bool) -> Event:
        return Event(severity="high", category="selfcheck", title=self.title,
                     message="\n".join(problems) or "Reachable again.",
                     host=self.config.site_name, event_id=self.event_id, resolved=resolved)

    def tick(self) -> dict | None:
        result = self._tick()
        if self.state_path is not None:
            self._save()
        return result

    def _tick(self) -> dict | None:
        problems = self.check()
        if problems:
            self.streak += 1
            if self.streak >= self.failures and not self.alerted:
                self.alerted = True
                log.warning("watchdog: %s", problems)
                return self._send(self._event(problems, resolved=False))
        else:
            self.streak = 0
            if self.alerted:
                self.alerted = False
                return self._send(self._event([], resolved=True))
        # only the channels still configured: one removed from kiz.toml since is not asked
        to = [c for c in self.unsent if c in self.config.channels]
        if to and self.last is not None and self.last.resolved == (not problems):
            res = router.dispatch(self.config, self.last, only=to)
            self.unsent = [ch for ch, r in res.items() if r != "ok"]
            return res
        return None


def heartbeat(config: Config, zabbix_url: str) -> dict:
    problems = self_check(zabbix_url)
    if problems:
        event = Event(severity="high", category="selfcheck", title="kiz self-check failed",
                      message="\n".join(problems), host=config.site_name)
    else:
        event = Event(severity="info", category="heartbeat", title="kiz is alive",
                      message="Daily heartbeat. If this message stops arriving, check kiz server.",
                      host=config.site_name)
    return router.dispatch(config, event)


def sync_sca(config: Config) -> None:
    try:
        sca.sync(notify=router.notifier(config), tz=ZoneInfo(config.timezone))
    except Exception as e:   # noqa: BLE001 — the watchdog must keep running
        log.warning("OS configuration checks not updated: %s: %s", type(e).__name__, e)


def sync_agent_hosts(config: Config) -> None:
    try:
        agent_hosts.sync(notify=router.notifier(config), tz=ZoneInfo(config.timezone))
    except Exception as e:   # noqa: BLE001 — the watchdog must keep running
        log.warning("the kiz agents' host lines not updated: %s: %s", type(e).__name__, e)


def sync_otel_cards(config: Config) -> None:
    try:
        otel_cards.sync(notify=router.notifier(config), tz=ZoneInfo(config.timezone))
    except Exception as e:   # noqa: BLE001 — the watchdog must keep running
        log.warning("the Collectors' cards not updated: %s: %s", type(e).__name__, e)


def sync_agent_apps(config: Config) -> None:
    try:
        agent_apps.sync(notify=router.notifier(config), tz=ZoneInfo(config.timezone))
    except Exception as e:   # noqa: BLE001 — the watchdog must keep running
        log.warning("the kiz agents' apps not updated: %s: %s", type(e).__name__, e)


def sync_scan_retries(config: Config, config_path: Path | None = None) -> None:
    """Send again what the scans' alerts owe, by the kiz.toml on disk (config_path), read for each list once it is
    read: a scan reads kiz.toml when it runs, so a channel added since kiz-core started keeps what it missed, and only
    one taken out is let go. While it cannot be read: by config, the one kiz-core started with, keeping what a channel
    it does not have missed (the error is not logged: it may quote what is in kiz.toml)."""
    from .findings import FINDINGS_DIR, publish
    said: list[str] = []

    def notifier():
        if config_path is None:
            return router.notifier(config)
        notify, why = router.notifier_on_disk(config_path)
        if notify is not None:
            return notify
        if not said:
            said.append(why)
            log.warning("%s could not be read again (%s; fix config/kiz.toml on kiz server): the scans' alerts a "
                        "channel missed are sent by the kiz.toml kiz-core started with", config_path, why)
        return router.notifier(config, keep_unknown=True)
    try:
        publish.retry_scans(FINDINGS_DIR, notifier)
    except Exception as e:   # noqa: BLE001 — the watchdog must keep running
        log.warning("the scans' alerts that a channel missed not sent again: %s: %s", type(e).__name__, e)


def sync_metrics() -> None:
    try:
        metrics.sync()
    except Exception as e:   # noqa: BLE001 — the watchdog must keep running
        log.warning("the new monitoring's cards not updated: %s: %s", type(e).__name__, e)


def parts_watchdogs(config: Config, state_dir: Path | None = None) -> list[Watchdog]:
    """VictoriaMetrics, vmalert and Alertmanager, each on its own: one that stops while another is down is told too."""
    return [Watchdog(config, lambda n=name: metrics.self_check([n]), title=f"kiz: {name} が動いていません",
                     event_id=f"kiz-watchdog-{name}",
                     state_path=state_dir / f"kiz-watchdog-{name}.json" if state_dir else None)
            for name in metrics.PARTS]


def watchdogs(config: Config, zabbix_url: str, state_dir: Path) -> list[Watchdog]:
    """Zabbix's watchdog and the new monitoring's, each keeping what it told in state_dir/<event_id>.json."""
    return [Watchdog(config, lambda: self_check(zabbix_url), state_path=state_dir / "kiz-watchdog.json"),
            *parts_watchdogs(config, state_dir)]


def serve(config: Config, zabbix_url: str, config_path: Path | None = None) -> None:
    """config: read from config_path (kiz.toml) when kiz-core started"""
    tz = ZoneInfo(config.timezone)
    # Zabbix, and VictoriaMetrics, vmalert and Alertmanager (docs/decisions.md 87.: Alertmanager posts its alerts here)
    watchdog, *parts = watchdogs(config, zabbix_url, STATE_DIR)
    metrics.start(config)
    target = next_run(dt.datetime.now(tz), config.heartbeat_time)
    log.info("next heartbeat at %s; watchdog every %ss", target.isoformat(), WATCH_INTERVAL)
    while True:
        now = dt.datetime.now(tz)
        if now >= target:
            log.info("heartbeat: %s", heartbeat(config, zabbix_url))
            target = next_run(now, config.heartbeat_time)
            log.info("next heartbeat at %s", target.isoformat())
        result = watchdog.tick()
        if result is not None:
            log.info("watchdog: %s", result)
        for part in parts:
            result = part.tick()
            if result is not None:
                log.info("watchdog (%s): %s", part.title, result)
        sync_metrics()
        sync_sca(config)
        sync_agent_hosts(config)
        sync_agent_apps(config)
        sync_otel_cards(config)
        sync_scan_retries(config, config_path)
        time.sleep(max(1.0, min(WATCH_INTERVAL, (target - dt.datetime.now(tz)).total_seconds())))

"""Load and validate config/kiz.toml. Secrets come from the environment via ${VAR}."""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .events import SEVERITIES
from .notify import CHANNEL_TYPES

DEFAULT_PATH = Path(os.environ.get("KIZ_CONFIG", "/etc/kiz/kiz.toml"))
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_CHANNEL_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_HH_MM = re.compile(r"^([01]?[0-9]|2[0-3]):[0-5][0-9]$")
# a file name to skip: it goes into Betterleaks' regular expressions, find(1) and the line run as root on each server
_SKIP_NAME = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9._+-]{1,128}$")
SKIP_MAX = 100
REGISTRIES_MAX = 100


class ConfigError(ValueError):
    pass


@dataclass
class Route:
    to: list[str]
    severity: list[str] = field(default_factory=list)
    category: list[str] = field(default_factory=list)


@dataclass
class Config:
    site_name: str
    timezone: str
    heartbeat_time: str
    channels: dict  # name -> Channel instance
    routes: list[Route]
    not_set_up: list[str] = field(default_factory=list)  # channels whose ${VAR} is empty in .env
    secrets_skip: list[str] = field(default_factory=list)  # file names not looked in for secret values (besides .env)
    lang: str = "ja"  # the dashboard's default language (i18n.LANGS); each viewer can switch
    # registries kiz server may pull a target's images from, besides findings.docker.DEFAULT_REGISTRIES
    image_registries: list[str] = field(default_factory=list)


def _expand(value, env, where):
    """Replace ${VAR} in strings (recursively). Missing variables are an error."""
    if isinstance(value, str):
        def sub(m):
            name = m.group(1)
            if name not in env or env[name] == "":  # parse() skips channels with an empty variable first
                raise ConfigError(f"{where}: environment variable {name} is not set (put it in .env and run ./kiz update)")
            return env[name]
        return _VAR.sub(sub, value)
    if isinstance(value, dict):
        return {k: _expand(v, env, f"{where}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v, env, f"{where}[{i}]") for i, v in enumerate(value)]
    return value


def _vars_in(value) -> set[str]:
    if isinstance(value, str):
        return set(_VAR.findall(value))
    if isinstance(value, dict):
        return set().union(*map(_vars_in, value.values()))
    if isinstance(value, list):
        return set().union(*map(_vars_in, value))
    return set()


def _as_list(value, where):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return value
    raise ConfigError(f"{where}: expected a string or a list of strings")


def _table(value, where: str) -> dict:
    """A table of kiz.toml, or a ConfigError that names its place (./dev fuzz, 2026-12-18: a value of another shape
    raised AttributeError)."""
    if not isinstance(value, dict):
        # the value is not repeated: it may be a secret pasted in the wrong place (the review, 2026-12-18)
        raise ConfigError(f"{where}: a table ([{where}]), not a {type(value).__name__}")
    return value


def parse(raw: dict, env: dict | None = None) -> Config:
    env = dict(os.environ) if env is None else env
    general = _table(raw.get("general", {}), "general")
    notify = _table(raw.get("notify", {}), "notify")

    channels, not_set_up = {}, []
    for name, ch in _table(notify.get("channels", {}), "notify.channels").items():
        where = f"notify.channels.{name}"
        _table(ch, where)
        if not isinstance(name, str) or not _CHANNEL_NAME.fullmatch(name):
            raise ConfigError(f"{where}: channel names use lowercase letters, digits and '-'")
        # Present but empty in .env (./kiz install when notifications are skipped): not set up yet.
        # A variable missing from .env is still an error, so a typo does not silence a channel.
        if any(env.get(v) == "" for v in _vars_in(ch)):
            not_set_up.append(name)
            continue
        raw_type = ch.get("type")
        ch = _expand(ch, env, where)
        ctype = ch.get("type")
        if not isinstance(ctype, str) or ctype not in CHANNEL_TYPES:
            # the type as written, never a value .env put there (it may be a secret: the review, 2026-12-18)
            said = repr(raw_type) if isinstance(raw_type, str) and "$" not in raw_type else f"a {type(raw_type).__name__}"
            if isinstance(raw_type, str) and "$" in raw_type:
                said = "a ${...} variable"
            raise ConfigError(f"{where}: unknown type {said}; available: {', '.join(sorted(CHANNEL_TYPES))}")
        try:
            channels[name] = CHANNEL_TYPES[ctype](name, ch)
        except ValueError as e:   # the channel's own checks (messages never include secrets)
            raise ConfigError(str(e)) from None

    if not channels and not not_set_up:
        raise ConfigError("notify.channels: define at least one channel")

    routes = []
    raw_routes = notify.get("routes", [])
    if not isinstance(raw_routes, list):
        raise ConfigError(f"notify.routes: a list of routes ([[notify.routes]]), not a {type(raw_routes).__name__}")
    for i, r in enumerate(raw_routes):
        where = f"notify.routes[{i}]"
        _table(r, where)
        to = _as_list(r.get("to"), f"{where}.to")
        route = Route(
            to=[c for c in to if c not in not_set_up],
            severity=_as_list(r.get("severity"), f"{where}.severity"),
            category=_as_list(r.get("category"), f"{where}.category"),
        )
        if not to:
            raise ConfigError(f"{where}.to: list at least one channel")
        for s in route.severity:
            if s not in SEVERITIES:
                raise ConfigError(f"{where}.severity: unknown {s!r}; use {', '.join(SEVERITIES)}")
        for c in route.to:
            if c not in channels:
                raise ConfigError(f"{where}.to: unknown channel {c!r}")
        if not route.severity and not route.category:
            raise ConfigError(f"{where}: set severity and/or category (a route that matches everything is not allowed)")
        if route.to:
            routes.append(route)

    if not routes and not not_set_up:
        raise ConfigError("notify.routes: define at least one route")

    # Checked here so that "check-config passed" means kiz-core starts (serve.py uses both).
    timezone = general.get("timezone", "UTC")
    try:
        ZoneInfo(str(timezone))
    except (ZoneInfoNotFoundError, ValueError) as e:
        raise ConfigError(f"general.timezone: unknown time zone {timezone!r} (e.g. \"Asia/Tokyo\", \"UTC\")") from e
    from .i18n import DEFAULT_LANG, LANGS
    lang = general.get("lang", DEFAULT_LANG)
    if not isinstance(lang, str) or lang not in LANGS:
        raise ConfigError(f"general.lang: {lang!r} is not a language of the dashboard: "
                          + " or ".join(f'"{x}"' for x in LANGS))
    heartbeat_time = general.get("heartbeat_time", "09:00")
    if not isinstance(heartbeat_time, str) or not _HH_MM.fullmatch(heartbeat_time):
        raise ConfigError(f"general.heartbeat_time: {heartbeat_time!r} is not a time of day as HH:MM (e.g. \"09:00\")")

    secrets = raw.get("secrets", {})
    if not isinstance(secrets, dict):
        raise ConfigError("secrets: a table ([secrets] with skip = [...]), not a value")
    skip = secrets.get("skip", [])
    if not isinstance(skip, list) or len(skip) > SKIP_MAX \
            or not all(isinstance(n, str) and _SKIP_NAME.fullmatch(n) for n in skip):
        raise ConfigError(f"secrets.skip: a list of up to {SKIP_MAX} file names (letters, digits and . _ + -, no folder "
                          f"and no pattern), e.g. [\".env.prd\", \"master.key\"]")

    site_name = general.get("site_name", "kiz")
    if not isinstance(site_name, str):
        raise ConfigError(f"general.site_name: a name in quotes (e.g. \"kiz\"), not a {type(site_name).__name__}")

    return Config(
        image_registries=image_registries(raw),
        site_name=site_name,
        timezone=timezone,
        heartbeat_time=heartbeat_time,
        channels=channels,
        routes=routes,
        not_set_up=not_set_up,
        secrets_skip=sorted(set(skip)),   # one list whatever the order (each agent reports its list's hash)
        lang=lang,
    )


def image_registries(raw: dict) -> list[str]:
    """[images] registries: each a registry's name[:port], as an image name starts with it (lowercase)."""
    from .findings.docker import is_registry
    images = raw.get("images", {})
    if not isinstance(images, dict):
        raise ConfigError("images: a table ([images] with registries = [...]), not a value")
    names = images.get("registries", [])
    if not isinstance(names, list) or len(names) > REGISTRIES_MAX \
            or not all(isinstance(n, str) and is_registry(n) for n in names):
        raise ConfigError(f"images.registries: a list of up to {REGISTRIES_MAX} registries, each a name with an optional "
                          f"port, without https:// or a path, e.g. [\"registry.example.com\", \"10.0.0.5:5000\"]")
    return sorted({n.lower() for n in names})


def load_image_registries(path: Path = DEFAULT_PATH) -> list[str]:
    """[images] registries alone: ./kiz scan-ingest lists the images in a container with no .env, where load() would
    stop at the channels' ${VAR}. Without kiz.toml, none (the well-known public registries only)."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    try:
        return image_registries(tomllib.loads(text))
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from e


def load(path: Path = DEFAULT_PATH, env: dict | None = None) -> Config:
    try:
        raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as e:
        raise ConfigError(f"config file not found: {path}") from e
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from e
    return parse(raw, env)

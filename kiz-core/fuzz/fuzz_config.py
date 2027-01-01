"""config/kiz.toml (kiz_core.config.parse): any TOML the user writes is a Config or a ConfigError that says why."""

import tomllib

from kiz_core import config


def one(data: bytes) -> None:
    try:
        raw = tomllib.loads(data.decode("utf-8", "surrogateescape"))
    except tomllib.TOMLDecodeError:
        return   # config.load says the file is not TOML
    try:
        config.parse(raw, env={"TEAMS_SEC_URL": "https://example.invalid/x"})
    except config.ConfigError:
        pass

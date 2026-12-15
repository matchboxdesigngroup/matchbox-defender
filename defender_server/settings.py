"""The dashboard's own config file: INI, every key optional.

Like the CLI, every path can be overridden with an environment variable
(MATCHBOX_DEFENDER_SERVER_<NAME>), so tests run without root.
"""

import configparser
import ipaddress
import os
from dataclasses import dataclass

from defender.common import parse_duration

ENV_PREFIX = "MATCHBOX_DEFENDER_SERVER_"
DEFAULT_CONFIG = "/etc/matchbox-defender-server/server.conf"

DEFAULTS = {
    "listen": "127.0.0.1",
    "port": "8640",
    "database": "/var/lib/matchbox-defender-server/defender.db",
    # Cookies are marked Secure unless this is false (only for plain-http
    # development on localhost).
    "secure_cookies": "true",
    "session_lifetime": "12h",
    "retention_days": "90",
    # Addresses of reverse proxies whose X-Forwarded-For is believed, e.g. 127.0.0.1.
    "trusted_proxy": "127.0.0.1 ::1",
    # Seconds without a sync before an agent is shown as stale / offline.
    "agent_stale_after": "2m",
    "agent_offline_after": "10m",
}


class SettingsError(Exception):
    pass


@dataclass(frozen=True)
class Settings:
    listen: str = DEFAULTS["listen"]
    port: int = 8640
    database: str = DEFAULTS["database"]
    secure_cookies: bool = True
    session_lifetime: int = 12 * 3600
    retention_days: int = 90
    trusted_proxy: tuple = ("127.0.0.1", "::1")
    agent_stale_after: int = 120
    agent_offline_after: int = 600


def config_path():
    return os.environ.get(ENV_PREFIX + "CONFIG", DEFAULT_CONFIG)


def _bool(key, value):
    v = value.strip().lower()
    if v in ("true", "yes", "on", "1"):
        return True
    if v in ("false", "no", "off", "0"):
        return False
    raise SettingsError("%s: %r is not a boolean" % (key, value))


def parse_settings(text, env=None):
    """Settings from file text, then MATCHBOX_DEFENDER_SERVER_<KEY> overrides."""
    env = os.environ if env is None else env
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";",))
    parser.optionxform = str
    try:
        parser.read_string(text or "")
    except configparser.Error as exc:
        raise SettingsError(str(exc).replace("\n", " "))
    raw = dict(DEFAULTS)
    for section in parser.sections():
        if section != "server":
            raise SettingsError("unknown section [%s]" % section)
        for key, value in parser.items(section):
            if key not in DEFAULTS:
                raise SettingsError("unknown key server.%s" % key)
            raw[key] = value.strip()
    for key in DEFAULTS:
        if ENV_PREFIX + key.upper() in env:
            raw[key] = env[ENV_PREFIX + key.upper()]
    try:
        port = int(raw["port"])
        retention = int(raw["retention_days"])
        durations = {k: parse_duration(raw[k]) for k in
                     ("session_lifetime", "agent_stale_after", "agent_offline_after")}
    except ValueError as exc:
        raise SettingsError(str(exc))
    if not 0 <= port <= 65535:
        raise SettingsError("port: %d is out of range" % port)
    if retention < 1:
        raise SettingsError("retention_days: must be at least 1")
    if raw["database"] in ("", ":memory:") or raw["database"].startswith("file:"):
        # Every request thread opens its own connection, so it must be a file.
        raise SettingsError("database: must be a file path")
    proxies = tuple(raw["trusted_proxy"].split())
    for p in proxies:
        try:
            ipaddress.ip_network(p, strict=False)
        except ValueError:
            raise SettingsError("trusted_proxy: %r is not an address or network" % p)
    return Settings(listen=raw["listen"], port=port, database=raw["database"],
                    secure_cookies=_bool("secure_cookies", raw["secure_cookies"]),
                    retention_days=retention, trusted_proxy=proxies, **durations)


def load_settings(path=None):
    path = path or config_path()
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        text = ""
    except OSError as exc:
        raise SettingsError("cannot read %s: %s" % (path, exc.strerror))
    return parse_settings(text)

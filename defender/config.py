"""The defender config file: INI, every key optional, validated strictly.

`parse_config(text)` is a pure function of the file text, so later modules
take a `Config` object, never a path. All defaults live in DEFAULTS below.
"""

import configparser
import fnmatch
import glob
import ipaddress
import os
import re
from dataclasses import dataclass, field

from defender.common import EXIT_USAGE, ToolError, env_path, human_duration, parse_duration

# The one place the defaults live. Values are written as they would appear in
# the file, so they go through the same parser as operator input.
DEFAULTS = {
    "detect": {
        "statuses": "404 410",
        "threshold": "2",
        "window": "60s",
        "min_clients": "1",
        "ignore_query": "true",
        "count_499": "conditional",
    },
    "block": {
        "duration": "6h",
        "response": "404",
        "max_paths": "500",
        "max_new_per_minute": "50",
        "reload_interval": "10s",
    },
    "guards": {
        "recent_success_window": "1h",
        "state_change_after": "5",
        "never_block": "/ /wp-admin/* /wp-login.php /wp-json/* /xmlrpc.php "
                       "/robots.txt /favicon.ico /.well-known/*",
    },
    "ip": {
        # Refused without --force, on top of this host's own addresses, the
        # SSH peer and every set_real_ip_from proxy (always protected).
        "never_block": "127.0.0.0/8 ::1/128 10.0.0.0/8 172.16.0.0/12 "
                       "192.168.0.0/16 fc00::/7",
        "v6_prefix": "64",
        "max_new_per_minute": "30",
    },
    "clients": {
        # Per-client flood detection across every site (clients.py). Starts in
        # observe: decisions are logged as "would block" until set to enforce.
        "mode": "observe",
        "window": "60s",
        "dynamic_threshold": "120",
        "error_threshold": "30",
        "unique_404": "10",
        # A short window for floods the minute-long counters average away.
        "burst_window": "10s",
        "dynamic_burst": "60",       # dynamic requests within burst_window
        "abandon_burst": "20",       # 499s (client gave up) within burst_window
        # Error responses that never count: [STATUS:]GLOB on the path (or the
        # raw request target). Editor REST calls, ACME/.well-known lookups and
        # known front-end bug URLs.
        # srcset fragments arrive decoded: "/a-300x200.jpg 300w". [!!-~] is
        # "not printable ASCII", the way to say a space in a space-separated list.
        "ignore": "401:/wp-json/* 404:/wp-json/wp/v2/* /.well-known/* */undefinedwc/store/* "
                  "*.jpg[!!-~][0-9]*w* *.jpeg[!!-~][0-9]*w* *.png[!!-~][0-9]*w* *.webp[!!-~][0-9]*w*",
        # From the error log: requests refused by a `deny` rule, and requests
        # shed by limit_req (site cap zones excepted).
        "deny_threshold": "20",
        "deny_window": "120s",
        "limit_req_threshold": "30",
        "limit_req_window": "60s",
        "duration": "1h",
        "static": "css js mjs map png jpg jpeg gif svg webp avif ico bmp tif tiff "
                  "woff woff2 ttf otf eot mp4 webm mp3 ogg wav pdf txt xml",
    },
    "load": {
        # Site-level pressure signals, for the load controller.
        "window": "60s",
        "unique_404": "50",       # distinct 404/410 paths on one site
        # The load controller: caps a site and raises the rate level while
        # the site keeps failing, and steps back once it is calm.
        "mode": "observe",
        "trigger": "20",          # 499/5xx/upstream timeouts per minute
        "sustain": "60s",
        "calm": "15m",
        "max_auto_level": "strict",
    },
    "signatures": {
        # Block clients on WordPress probe signatures. NAME = THRESHOLD/WINDOW
        # or off; custom ones add NAME.pattern (and NAME.methods).
        "mode": "observe",
        "duration": "1h",
        "site_factor": "5",       # site_pressure at threshold x this, from any clients
    },
    "escalation": {
        # An automatic block re-triggered within repeat_window of the last one
        # ending lasts repeat_factor times longer, up to max_duration.
        "repeat_window": "7d",
        "repeat_factor": "4",
        "max_duration": "7d",
        "history_days": "30",
    },
    "rate": {
        # Circuit breaker for automatic level changes; manual ones never count.
        "max_auto_changes_per_hour": "6",
    },
    "fleet": {
        # Share automatic IP blocks with the other servers through the
        # dashboard. share: send this server's blocks; mode: apply the
        # other servers' blocks here (off, observe or enforce).
        "share": "false",
        "mode": "off",
        "duration": "1h",
    },
    "logs": {
        "access": "/var/log/spinupwp/*/access.log",
        "error": "/var/log/spinupwp/*/error.log",
        "fpm": "/var/log/php*-fpm.log",
        "format": "combined",
        "host_from": "nginx",
        "host_regex": r"^(?P<host>.+?)[.-]access\.log$",
    },
}

ALLOWED_RESPONSES = (403, 404, 410, 444)
BROAD_V6_PREFIX = 48  # ip.v6_prefix may not widen an IPv6 block past this
COUNT_499_MODES = ("off", "conditional")
CLIENT_MODES = ("off", "observe", "enforce")
HOST_FROM_FIXED = ("nginx", "filename")


@dataclass(frozen=True)
class NeverBlock:
    """A shell glob on the normalised path, optionally scoped to one host."""
    pattern: str
    host: str = None

    def matches(self, host, path):
        if self.host is not None and self.host != host:
            return False
        return fnmatch.fnmatchcase(path, self.pattern)

    def __str__(self):
        return "%s:%s" % (self.host, self.pattern) if self.host else self.pattern


@dataclass(frozen=True)
class Config:
    statuses: tuple = (404, 410)
    threshold: int = 2
    window: int = 60
    min_clients: int = 1
    ignore_query: bool = True
    count_499: str = "conditional"
    duration: int = 21600
    response: int = 404
    max_paths: int = 500
    max_new_per_minute: int = 50
    reload_interval: int = 10
    recent_success_window: int = 3600
    state_change_after: int = 5
    never_block: tuple = field(default_factory=tuple)
    ip_never_block: tuple = ()
    ip_v6_prefix: int = 64
    ip_max_new_per_minute: int = 30
    clients_mode: str = "observe"
    clients_window: int = 60
    clients_dynamic_threshold: int = 120
    clients_error_threshold: int = 30
    clients_unique_404: int = 10
    clients_burst_window: int = 10
    clients_dynamic_burst: int = 60
    clients_abandon_burst: int = 20
    clients_ignore: tuple = ()
    clients_deny_threshold: int = 20
    clients_deny_window: int = 120
    clients_limit_req_threshold: int = 30
    clients_limit_req_window: int = 60
    clients_duration: int = 3600
    clients_static: frozenset = frozenset()
    load_window: int = 60
    load_unique_404: int = 50
    load_mode: str = "observe"
    load_trigger: int = 20
    load_sustain: int = 60
    load_calm: int = 900
    load_max_auto_level: str = "strict"
    signatures_mode: str = "observe"
    signatures_duration: int = 3600
    signatures_site_factor: int = 5
    signatures: tuple = ()
    escalation_repeat_window: int = 604800
    escalation_repeat_factor: int = 4
    escalation_max_duration: int = 604800
    escalation_history_days: int = 30
    rate_max_auto_changes_per_hour: int = 6
    fleet_share: bool = False
    fleet_mode: str = "off"
    fleet_duration: int = 3600
    access: tuple = ()
    error: tuple = ()
    fpm: tuple = ()
    format: str = "combined"
    host_from: str = "nginx"
    host_regex: str = DEFAULTS["logs"]["host_regex"]

    def is_never_block(self, host, path):
        return any(nb.matches(host, path) for nb in self.never_block)

    def access_logs(self):
        """Access log files on disk matching the configured globs, sorted."""
        return sorted({p for g in self.access for p in glob.glob(g)
                       if not p.endswith((".1", ".gz")) and os.path.isfile(p)})

    def fpm_logs(self):
        """PHP-FPM log files on disk matching logs.fpm, sorted."""
        return sorted({p for g in self.fpm for p in glob.glob(g)
                       if not p.endswith((".1", ".gz")) and os.path.isfile(p)})

    def error_logs(self):
        """Error log files on disk matching the configured globs, sorted."""
        return sorted({p for g in self.error for p in glob.glob(g)
                       if not p.endswith((".1", ".gz")) and os.path.isfile(p)})

    def _signatures_ini(self, d):
        from defender.signatures import BUILTIN
        out = {"mode": self.signatures_mode, "duration": d(self.signatures_duration),
               "site_factor": self.signatures_site_factor}
        on = {s.name: s for s in self.signatures}
        for name in sorted(set(BUILTIN) | set(on)):
            s = on.get(name)
            if s is None:
                out[name] = "off"
                continue
            out[name] = "%d/%s" % (s.threshold, d(s.window))
            builtin = BUILTIN.get(name)
            if builtin is None or builtin[0] != s.pattern:
                out[name + ".pattern"] = s.pattern
            if builtin is None or frozenset(builtin[1].split()) != s.methods:
                out[name + ".methods"] = " ".join(sorted(s.methods))
            if (builtin[3] if builtin else "") != s.exclude:
                out[name + ".exclude"] = s.exclude
            if (builtin[4] if builtin else False) != s.errors:
                out[name + ".errors"] = "yes" if s.errors else "no"
        return out

    def as_ini_dict(self):
        """Effective config in file vocabulary, for `config show`."""
        d = lambda s: human_duration(s)  # noqa: E731
        return {
            "detect": {
                "statuses": " ".join(map(str, self.statuses)),
                "threshold": self.threshold, "window": d(self.window),
                "min_clients": self.min_clients,
                "ignore_query": "true" if self.ignore_query else "false",
                "count_499": self.count_499,
            },
            "block": {
                "duration": d(self.duration), "response": self.response,
                "max_paths": self.max_paths,
                "max_new_per_minute": self.max_new_per_minute,
                "reload_interval": d(self.reload_interval),
            },
            "guards": {
                "recent_success_window": d(self.recent_success_window),
                "state_change_after": self.state_change_after,
                "never_block": " ".join(map(str, self.never_block)),
            },
            "ip": {
                "never_block": " ".join(map(str, self.ip_never_block)),
                "v6_prefix": self.ip_v6_prefix,
                "max_new_per_minute": self.ip_max_new_per_minute,
            },
            "clients": {
                "mode": self.clients_mode, "window": d(self.clients_window),
                "dynamic_threshold": self.clients_dynamic_threshold,
                "error_threshold": self.clients_error_threshold,
                "unique_404": self.clients_unique_404,
                "burst_window": d(self.clients_burst_window),
                "dynamic_burst": self.clients_dynamic_burst,
                "abandon_burst": self.clients_abandon_burst,
                "ignore": " ".join(("%d:%s" % (s, g)) if s else g for s, g in self.clients_ignore),
                "deny_threshold": self.clients_deny_threshold,
                "deny_window": d(self.clients_deny_window),
                "limit_req_threshold": self.clients_limit_req_threshold,
                "limit_req_window": d(self.clients_limit_req_window),
                "duration": d(self.clients_duration),
                "static": " ".join(sorted(self.clients_static)),
            },
            "load": {
                "window": d(self.load_window), "unique_404": self.load_unique_404,
                "mode": self.load_mode, "trigger": self.load_trigger,
                "sustain": d(self.load_sustain), "calm": d(self.load_calm),
                "max_auto_level": self.load_max_auto_level,
            },
            "signatures": self._signatures_ini(d),
            "escalation": {
                "repeat_window": d(self.escalation_repeat_window),
                "repeat_factor": self.escalation_repeat_factor,
                "max_duration": d(self.escalation_max_duration),
                "history_days": self.escalation_history_days,
            },
            "rate": {
                "max_auto_changes_per_hour": self.rate_max_auto_changes_per_hour,
            },
            "fleet": {
                "share": "true" if self.fleet_share else "false",
                "mode": self.fleet_mode, "duration": d(self.fleet_duration),
            },
            "logs": {
                "access": " ".join(self.access), "error": " ".join(self.error),
                "fpm": " ".join(self.fpm),
                "format": self.format, "host_from": self.host_from,
                "host_regex": self.host_regex,
            },
        }


class ConfigError(ToolError):
    def __init__(self, errors):
        super().__init__("invalid config: " + "; ".join(errors), EXIT_USAGE,
                         {"errors": errors})
        self.errors = errors


def _int(errors, key, value, minimum):
    try:
        n = int(value)
    except ValueError:
        errors.append("%s: %r is not an integer" % (key, value))
        return None
    if n < minimum:
        errors.append("%s: must be at least %d, got %d" % (key, minimum, n))
    return n


def _duration(errors, key, value, allow_zero=False):
    try:
        n = parse_duration(value)
    except ValueError as exc:
        errors.append("%s: %s" % (key, exc))
        return None
    if n < 0 or (n == 0 and not allow_zero):
        errors.append("%s: must be greater than zero" % key)
    return n


def _never_block(errors, value):
    entries = []
    for item in value.split():
        host, sep, pattern = item.partition(":")
        if not sep or item.startswith("/"):
            host, sep, pattern = None, "", item
        if not pattern.startswith("/") or (sep and not host):
            errors.append("guards.never_block: %r must be /glob or host:/glob" % item)
            continue
        entries.append(NeverBlock(pattern, host))
    return tuple(entries)


def _client_ignore(errors, value):
    out = []
    for item in value.split():
        status, sep, glob_ = item.partition(":")
        if sep and status.isdigit() and glob_:
            n = int(status)
            if not 400 <= n <= 599:
                errors.append("clients.ignore: %r: status must be 4xx or 5xx" % item)
                continue
            out.append((n, glob_))
        elif item.startswith(("/", "*")):
            out.append((None, item))
        else:
            errors.append("clients.ignore: %r must be /glob, *glob or STATUS:glob" % item)
    return tuple(out)


def _networks(errors, key, value):
    nets = []
    for item in value.split():
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            errors.append("%s: %r is not an IP address or CIDR" % (key, item))
    return tuple(nets)


def parse_config(text, source="<config>"):
    """Parse config file text into a Config. Raises ConfigError listing every problem."""
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";",),
                                       comment_prefixes=("#", ";"), empty_lines_in_values=False)
    parser.optionxform = str
    try:
        parser.read_string(text or "", source)
    except configparser.Error as exc:
        raise ConfigError([str(exc).replace("\n", " ")])

    errors = []
    raw = {s: dict(keys) for s, keys in DEFAULTS.items()}
    for section in parser.sections():
        if section not in DEFAULTS:
            errors.append("unknown section [%s]" % section)
            continue
        for key, value in parser.items(section):
            if section == "signatures":
                raw[section][key] = value.strip()   # names are checked by signatures.parse_section
            elif key not in DEFAULTS[section]:
                errors.append("unknown key %s.%s" % (section, key))
            else:
                raw[section][key] = value.strip()

    det, blk, grd, logs = raw["detect"], raw["block"], raw["guards"], raw["logs"]
    ipc = raw["ip"]
    v6_prefix = _int(errors, "ip.v6_prefix", ipc["v6_prefix"], BROAD_V6_PREFIX)
    if v6_prefix is not None and v6_prefix > 128:
        errors.append("ip.v6_prefix: must be at most 128, got %d" % v6_prefix)
    statuses = []
    for tok in det["statuses"].split():
        n = _int(errors, "detect.statuses", tok, 0)
        if n is None:
            continue
        if n == 499:
            errors.append("detect.statuses: 499 is handled by count_499, not statuses")
        elif not 400 <= n <= 499:
            errors.append("detect.statuses: %d is not a 4xx status" % n)
        else:
            statuses.append(n)
    if not det["statuses"].split():
        errors.append("detect.statuses: at least one status is required")

    ignore_query = det["ignore_query"].lower()
    if ignore_query not in ("true", "false", "yes", "no", "on", "off", "1", "0"):
        errors.append("detect.ignore_query: %r is not a boolean" % det["ignore_query"])
    count_499 = det["count_499"].lower()
    if count_499 not in COUNT_499_MODES:
        errors.append("detect.count_499: must be one of %s, got %r"
                      % ("/".join(COUNT_499_MODES), det["count_499"]))

    clients = raw["clients"]
    from defender import signatures as sigmod
    sigs_raw = raw["signatures"]
    signatures_mode = sigs_raw["mode"].lower()
    if signatures_mode not in CLIENT_MODES:
        errors.append("signatures.mode: must be one of %s, got %r"
                      % ("/".join(CLIENT_MODES), sigs_raw["mode"]))
    signatures = sigmod.parse_section(errors, sigs_raw, parse_duration)
    load = raw["load"]
    load_mode = load["mode"].lower()
    if load_mode not in CLIENT_MODES:
        errors.append("load.mode: must be one of %s, got %r" % ("/".join(CLIENT_MODES), load["mode"]))
    load_max_auto_level = load["max_auto_level"].lower()
    if load_max_auto_level not in ("relaxed", "normal", "strict"):
        errors.append("load.max_auto_level: must be relaxed, normal or strict (lockdown stays "
                      "manual), got %r" % load["max_auto_level"])
    clients_mode = clients["mode"].lower()
    fleet = raw["fleet"]
    fleet_mode = fleet["mode"].lower()
    if fleet_mode not in CLIENT_MODES:
        errors.append("fleet.mode: must be one of %s, got %r" % ("/".join(CLIENT_MODES), fleet["mode"]))
    fleet_share = fleet["share"].lower()
    if fleet_share not in ("true", "false", "yes", "no", "on", "off", "1", "0"):
        errors.append("fleet.share: %r is not a boolean" % fleet["share"])
    if clients_mode not in CLIENT_MODES:
        errors.append("clients.mode: must be one of %s, got %r"
                      % ("/".join(CLIENT_MODES), clients["mode"]))
    clients_static = frozenset(e.lower().lstrip(".") for e in clients["static"].split())
    clients_duration = _duration(errors, "clients.duration", clients["duration"])
    if clients_duration is not None and clients_duration > 30 * 86400:
        errors.append("clients.duration: must be at most 30d")

    response = _int(errors, "block.response", blk["response"], 0)
    if response is not None and response not in ALLOWED_RESPONSES:
        errors.append("block.response: must be one of %s, got %d"
                      % (" ".join(map(str, ALLOWED_RESPONSES)), response))

    host_from = logs["host_from"]
    if host_from not in HOST_FROM_FIXED and not re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", host_from):
        errors.append("logs.host_from: must be nginx, filename or a log variable like $host")
    try:
        if "host" not in re.compile(logs["host_regex"]).groupindex:
            errors.append("logs.host_regex: needs a (?P<host>...) group")
    except re.error as exc:
        errors.append("logs.host_regex: %s" % exc)
    if not logs["format"]:
        errors.append("logs.format: must not be empty")
    else:
        from defender.accesslog import AccessLogParser
        try:
            AccessLogParser(logs["format"])
        except (ValueError, re.error) as exc:
            errors.append("logs.format: %s" % exc)

    cfg = dict(
        statuses=tuple(statuses),
        threshold=_int(errors, "detect.threshold", det["threshold"], 2),
        window=_duration(errors, "detect.window", det["window"]),
        min_clients=_int(errors, "detect.min_clients", det["min_clients"], 1),
        ignore_query=ignore_query in ("true", "yes", "on", "1"),
        count_499=count_499,
        duration=_duration(errors, "block.duration", blk["duration"]),
        response=response,
        max_paths=_int(errors, "block.max_paths", blk["max_paths"], 1),
        max_new_per_minute=_int(errors, "block.max_new_per_minute", blk["max_new_per_minute"], 1),
        reload_interval=_duration(errors, "block.reload_interval", blk["reload_interval"]),
        recent_success_window=_duration(errors, "guards.recent_success_window",
                                        grd["recent_success_window"]),
        state_change_after=_int(errors, "guards.state_change_after", grd["state_change_after"], 1),
        never_block=_never_block(errors, grd["never_block"]),
        ip_never_block=_networks(errors, "ip.never_block", ipc["never_block"]),
        ip_v6_prefix=v6_prefix,
        ip_max_new_per_minute=_int(errors, "ip.max_new_per_minute", ipc["max_new_per_minute"], 1),
        clients_mode=clients_mode,
        clients_window=_duration(errors, "clients.window", clients["window"]),
        clients_dynamic_threshold=_int(errors, "clients.dynamic_threshold",
                                       clients["dynamic_threshold"], 2),
        clients_error_threshold=_int(errors, "clients.error_threshold",
                                     clients["error_threshold"], 2),
        clients_unique_404=_int(errors, "clients.unique_404", clients["unique_404"], 2),
        clients_burst_window=_duration(errors, "clients.burst_window", clients["burst_window"],
                                       allow_zero=True),
        clients_dynamic_burst=_int(errors, "clients.dynamic_burst", clients["dynamic_burst"], 2),
        clients_abandon_burst=_int(errors, "clients.abandon_burst", clients["abandon_burst"], 2),
        clients_ignore=_client_ignore(errors, clients["ignore"]),
        clients_deny_threshold=_int(errors, "clients.deny_threshold", clients["deny_threshold"], 2),
        clients_deny_window=_duration(errors, "clients.deny_window", clients["deny_window"]),
        clients_limit_req_threshold=_int(errors, "clients.limit_req_threshold",
                                         clients["limit_req_threshold"], 2),
        clients_limit_req_window=_duration(errors, "clients.limit_req_window",
                                           clients["limit_req_window"]),
        clients_duration=clients_duration,
        load_window=_duration(errors, "load.window", raw["load"]["window"]),
        load_unique_404=_int(errors, "load.unique_404", raw["load"]["unique_404"], 2),
        load_mode=load_mode,
        load_trigger=_int(errors, "load.trigger", load["trigger"], 2),
        load_sustain=_duration(errors, "load.sustain", load["sustain"]),
        load_calm=_duration(errors, "load.calm", load["calm"]),
        load_max_auto_level=load_max_auto_level,
        signatures_mode=signatures_mode,
        signatures_duration=_duration(errors, "signatures.duration", sigs_raw["duration"]),
        signatures_site_factor=_int(errors, "signatures.site_factor", sigs_raw["site_factor"], 0),
        signatures=signatures,
        clients_static=clients_static,
        escalation_repeat_window=_duration(errors, "escalation.repeat_window",
                                           raw["escalation"]["repeat_window"]),
        escalation_repeat_factor=_int(errors, "escalation.repeat_factor",
                                      raw["escalation"]["repeat_factor"], 1),
        escalation_max_duration=_duration(errors, "escalation.max_duration",
                                          raw["escalation"]["max_duration"]),
        escalation_history_days=_int(errors, "escalation.history_days",
                                     raw["escalation"]["history_days"], 1),
        rate_max_auto_changes_per_hour=_int(errors, "rate.max_auto_changes_per_hour",
                                            raw["rate"]["max_auto_changes_per_hour"], 1),
        fleet_share=fleet_share in ("true", "yes", "on", "1"),
        fleet_mode=fleet_mode,
        fleet_duration=_duration(errors, "fleet.duration", fleet["duration"]),
        access=tuple(logs["access"].split()),
        error=tuple(logs["error"].split()),
        fpm=tuple(logs["fpm"].split()),
        format=logs["format"],
        host_from=host_from,
        host_regex=logs["host_regex"],
    )
    if errors:
        raise ConfigError(errors)
    return Config(**cfg)


def config_path(args=None):
    return getattr(args, "config", None) or env_path("CONFIG")


def load_config(args=None):
    """Read the config file named by --config or the environment. Missing = defaults."""
    path = config_path(args)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        if getattr(args, "config", None):
            raise ToolError("config file %s does not exist" % path, EXIT_USAGE)
        text = ""
    except OSError as exc:
        raise ToolError("cannot read config %s: %s" % (path, exc.strerror), EXIT_USAGE)
    return parse_config(text, path)


def build_site_map(cfg):
    """Log file -> site attribution for this config. Raises ToolError if nginx fails."""
    from defender import sites
    from defender.common import nginx_dump
    if cfg.host_from == "nginx":
        return sites.from_nginx_dump(nginx_dump())
    if cfg.host_from == "filename":
        return sites.from_filenames(cfg.access_logs(), cfg.host_regex)
    return None  # the host comes from a field in each log line


def site_findings(cfg, site_map):
    """Human-readable problems with log attribution, for `config check`."""
    if site_map is None:
        return []
    problems = list(site_map.problems())
    for path in cfg.access_logs():
        real = os.path.realpath(path)
        if real not in site_map.sites and real not in site_map.ambiguous:
            problems.append("%s maps to no site; skipped" % path)
    return problems


def cmd_config(args, out):
    from defender.common import EXIT_OK
    cfg = load_config(args)
    if args.action == "show":
        effective = cfg.as_ini_dict()
        out.emit({"config_path": config_path(args), "config": effective})
        for section, keys in effective.items():
            out.say("[%s]" % section)
            for key, value in keys.items():
                out.say("%s = %s" % (key, value))
            out.say("")
        return EXIT_OK
    # check
    findings = []
    try:
        site_map = build_site_map(cfg)
        findings = site_findings(cfg, site_map)
        sites_ok = True
    except ToolError as exc:
        findings = ["site attribution unavailable: %s" % exc.message]
        sites_ok = False
    out.emit({"config_path": config_path(args), "valid": True,
              "site_attribution": sites_ok, "warnings": findings,
              "sites": {} if not sites_ok or site_map is None else site_map.sites})
    out.say("config %s is valid" % config_path(args))
    for line in findings:
        out.warn("warning: %s" % line)
    return EXIT_OK

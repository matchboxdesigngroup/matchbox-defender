"""Shared plumbing: exit codes, errors, output, and overridable paths.

Every filesystem path and the nginx binary can be overridden with a
MATCHBOX_DEFENDER_* environment variable, so the test suite exercises the real
code paths without root and without touching the system's nginx. Values are
read at call time, not import time, so tests can set them per case.
"""

import json
import os
import re
import shlex
import sys

EXIT_OK = 0
EXIT_USAGE = 1
EXIT_VALIDATION = 2
EXIT_NOT_ROOT = 3
EXIT_NO_NGINX = 4

ENV_PREFIX = "MATCHBOX_DEFENDER_"

# name -> default. Looked up as MATCHBOX_DEFENDER_<NAME>.
PATH_DEFAULTS = {
    "CONFIG": "/etc/matchbox-defender/defender.conf",
    "NEVER_BLOCK": "/etc/matchbox-defender/never-block",
    # http-context map wrapper, picked up by `include conf.d/*.conf;`.
    "MAP_CONF": "/etc/nginx/conf.d/matchbox-defender.conf",
    # map_hash_* sizes. setup includes it at the top of the http block, because
    # nginx fixes these sizes at the first `map` it parses (a site's own map in
    # nginx.conf or an earlier conf.d file would otherwise make ours "duplicate").
    "HASH_CONF": "/etc/nginx/matchbox-defender-hash.conf",
    # Generated map entries, included inside the map block (not in conf.d).
    "ENTRIES": "/etc/nginx/matchbox-defender-paths.conf",
    # server-context enforcement snippet.
    "SNIPPET": "/etc/nginx/snippets/matchbox-defender.conf",
    # Per-client IP blocks. Same paths as the standalone nginx-blocklist, so a
    # server it wired keeps working: geo wrapper (conf.d), its entries (inside
    # the geo only, so not in conf.d) and the server-context snippet.
    "IP_CONF": "/etc/nginx/conf.d/blocklist.conf",
    "IP_ENTRIES": "/etc/nginx/blocked_ips.conf",
    "IP_SNIPPET": "/etc/nginx/snippets/blocklist.conf",
    # Rate limit levels. Same file as the standalone nginx-ratelimit (ratectl),
    # so a server it manages keeps its zone; its state dir is read once, on
    # takeover, for the level and whitelist.
    "RATE_CONF": "/etc/nginx/conf.d/nginx-ratelimit.conf",
    "SITECAP_CONF": "/etc/nginx/conf.d/matchbox-defender-sitecap.conf",
    "RATE_LEGACY_STATE_DIR": "/var/lib/nginx-ratelimit",
    "STATE_DIR": "/var/lib/matchbox-defender",
    "LOG_DIR": "/var/log/nginx",
    "EVENT_LOG": "/var/log/matchbox-defender/events.log",
    # Dashboard enrollment: URL and this agent's key (mode 0600).
    "AGENT_CONF": "/etc/matchbox-defender/agent.json",
    "NGINX_BIN": "nginx",
}


def env_path(name):
    """Resolve a path or binary by name, honouring MATCHBOX_DEFENDER_<NAME>."""
    return os.environ.get(ENV_PREFIX + name, PATH_DEFAULTS[name])


def nginx_args():
    """Extra arguments for every nginx invocation (tests pass -p/-c here)."""
    return shlex.split(os.environ.get(ENV_PREFIX + "NGINX_ARGS", ""))


def skip_root_check():
    return os.environ.get(ENV_PREFIX + "SKIP_ROOT_CHECK", "") == "1"


class ToolError(Exception):
    """Fatal, user-facing error carrying an exit code."""

    def __init__(self, message, exit_code=EXIT_USAGE, detail=None):
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code
        self.detail = detail


# Paths from access logs keep non-UTF-8 bytes as lone surrogates
# (surrogateescape), which print() cannot encode on a UTF-8 terminal.
_ESCAPED_BYTE = re.compile("[\udc80-\udcff]")
_SURROGATE = re.compile("[\ud800-\udfff]")


def display(text):
    """Make text printable: escaped raw bytes become %XX, as in a URL.

    %XX is what nginx's own URI decoding undoes, so a path shown this way can be
    pasted back into `block`/`unblock`/`test` and names the same map key. A
    literal `%` is left as is (escaping it would also mangle prose), so a path
    that holds both is only exact in `--json` output.
    """
    text = str(text)
    if not _SURROGATE.search(text):
        return text
    text = _ESCAPED_BYTE.sub(lambda m: "%%%02X" % (ord(m.group()) - 0xDC00), text)
    return _SURROGATE.sub(lambda m: "\\u%04x" % ord(m.group()), text)


class Out:
    """Human output unless --json; --quiet silences human output only."""

    def __init__(self, json_mode=False, quiet=False, stream=None, err=None):
        self.json_mode = json_mode
        self.quiet = quiet
        self.stream = stream or sys.stdout
        self.err = err or sys.stderr

    def say(self, text):
        if not self.json_mode and not self.quiet:
            print(display(text), file=self.stream)

    def warn(self, text):
        if not self.json_mode:
            print(display(text), file=self.err)

    def emit(self, payload):
        if self.json_mode:
            print(json.dumps(payload, indent=2, sort_keys=True), file=self.stream)

    def emit_line(self, payload):
        """One compact JSON object per line (for streams like `analyze --json`)."""
        if self.json_mode:
            print(json.dumps(payload, sort_keys=True), file=self.stream)

    def error(self, exc, prog):
        if self.json_mode:
            payload = {"error": exc.message, "exit_code": exc.exit_code}
            if exc.detail:
                payload["detail"] = exc.detail
            print(json.dumps(payload, indent=2, sort_keys=True), file=self.stream)
            return
        print(display("%s: %s" % (prog, exc.message)), file=self.err)
        for key, value in sorted((exc.detail or {}).items()):
            if not value:
                continue
            if isinstance(value, (list, tuple)):
                value = "; ".join(str(v) for v in value)
            print(display("  %s: %s" % (key, value)), file=self.err)


DURATION_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_duration(text):
    """'30s', '5m', '6h', '1d', '3600' -> seconds. Raises ValueError."""
    import re
    match = re.match(r"^(\d+)\s*([smhdw]?)$", str(text).strip(), re.I)
    if not match:
        raise ValueError("unparseable duration %r (use e.g. 30s, 5m, 6h, 1d)" % text)
    return int(match.group(1)) * DURATION_UNITS[match.group(2).lower()]


def human_duration(seconds):
    seconds = int(seconds)
    for unit, size in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size and seconds % size == 0:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


def utcnow():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text):
    import datetime
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
    except (ValueError, TypeError):
        return None


def run(cmd, timeout=30):
    """Run a command, return (returncode, stdout, stderr). Never raises on exit."""
    import subprocess
    try:
        res = subprocess.run(cmd, capture_output=True, timeout=timeout, encoding="utf-8",
                             errors="surrogateescape")
    except FileNotFoundError:
        return 127, "", "%s: not found" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "%s: timed out" % cmd[0]
    return res.returncode, res.stdout, res.stderr


def nginx_cmd(*args):
    return [env_path("NGINX_BIN")] + nginx_args() + list(args)


def nginx_dump():
    """`nginx -T` output, or raise ToolError(EXIT_NO_NGINX)."""
    code, out, err = run(nginx_cmd("-T"))
    if code != 0:
        raise ToolError("nginx -T failed: %s" % (err.strip() or "exit %d" % code),
                        EXIT_NO_NGINX)
    return out

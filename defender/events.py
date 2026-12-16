"""Audit event log: one JSON object per line, for Wazuh and for humans.

Safe for concurrent writers (the watch daemon plus a manual command): the file
is opened with O_APPEND and each record is a single write() of one line, kept
under PIPE_BUF (4096) where possible so the kernel never interleaves it.
"""

import json
import os

from defender import __version__
from defender.common import env_path, iso, utcnow

EVENTS = ("block", "unblock", "expire", "suppressed", "circuit_breaker",
          "apply_failed", "config_reloaded", "ip_block", "ip_unblock", "ip_expire",
          "rate_level", "rate_allow", "rate_deny", "rate_auto", "site_pressure",
          "site_cap", "site_uncap")
FIELDS = ("ts", "event", "host", "path", "hits", "clients", "window", "duration",
          "source", "reason", "observe", "defender_version")
# IP block events (ip_*, and suppressed/circuit_breaker from ipblock) also
# carry "ip": the blocked network as CIDR. Rate events carry "level" (and
# rate_level, plus suppressed/circuit_breaker from ratelimit, "previous_level");
# rate_allow/rate_deny carry "ip". site_cap carries "rate" and "burst".
PIPE_BUF = 4096


def make_record(event, host=None, path=None, hits=None, clients=None, window=None,
                duration=None, source="auto", reason="", observe=False, ts=None, **extra):
    if event not in EVENTS:
        raise ValueError("unknown event %r" % event)
    record = {"ts": ts or iso(utcnow()), "event": event, "host": host, "path": path,
              "hits": hits, "clients": clients, "window": window, "duration": duration,
              "source": source, "reason": reason, "observe": bool(observe),
              "defender_version": __version__}
    record.update(extra)
    return record


def encode(record):
    dump = lambda r: json.dumps(r, sort_keys=True, ensure_ascii=True,  # noqa: E731
                                separators=(",", ":")) + "\n"
    line = dump(record)
    path = record.get("path") or ""
    while len(line) > PIPE_BUF and path:
        # Keep the line atomic: a multi-kilobyte path is truncated, never the event.
        path = path[:max(0, len(path) - (len(line) - PIPE_BUF) - 32)]
        line = dump(dict(record, path=path + "...", path_truncated=True))
    return line.encode("ascii")


def log_path():
    return env_path("EVENT_LOG")


def write(record, path=None):
    """Append one record. Never raises: an unwritable audit log must not stop a block."""
    path = path or log_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, encode(record))
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


def emit(event, **kw):
    return write(make_record(event, **kw))


def log_apply_result(result, cfg, source, reason="", observe=False, blocks=None):
    """Write block/unblock/expire records for what apply_blocks changed."""
    blocks = blocks or {}
    for key in result.get("added", []):
        meta = blocks.get(key, {})
        emit("block", host=meta.get("host"), path=meta.get("path"), hits=meta.get("hits"),
             clients=meta.get("clients"), window=cfg.window, duration=meta.get("duration"),
             source=meta.get("source") or source, reason=meta.get("reason") or reason,
             observe=observe, repeat=meta.get("repeat") or 0)
    for key in result.get("removed", []):
        host, _, path = key.partition("/")
        emit("unblock", host=host, path="/" + path, source=source, reason=reason, observe=observe)
    for key in result.get("expired", []):
        host, _, path = key.partition("/")
        emit("expire", host=host, path="/" + path, source="auto", observe=observe)

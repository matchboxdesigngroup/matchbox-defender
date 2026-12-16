"""Repeat-block escalation: an automatic block that re-triggers soon after the
last one ended lasts longer.

A flood can wait out a block and start again when it expires. So each
automatic block is remembered in a small history, per (host, path) and per IP
network. When a new automatic block for the same key starts within
`escalation.repeat_window` of the previous one expiring (or while it is still
active), its duration is multiplied by `repeat_factor` once per repeat, capped
at `max_duration`: a path goes 6h, 24h, 4d, 7d; an IP (base 1h) 1h, 4h, 16h,
64h, 7d.

Only automatic blocks escalate and are recorded. A manual unblock clears the
key's history, so a false positive is not punished twice. Entries older than
`history_days` are pruned. The history lives in history.json beside the other
state, so it survives restarts.
"""

import contextlib
import datetime
import fcntl
import json
import os

from defender import apply
from defender.common import ToolError, iso, parse_iso, utcnow

HISTORY_FILE = "history.json"
KINDS = ("paths", "ips")


def history_path():
    return os.path.join(apply.state_dir(), HISTORY_FILE)


def _valid(entry):
    if not isinstance(entry, dict):
        return None
    try:
        repeat = int(entry.get("repeat") or 0)
    except (TypeError, ValueError):
        return None
    added, expires = entry.get("last_added"), entry.get("last_expires")
    if not isinstance(added, str) or parse_iso(added) is None:
        return None
    if expires is not None and (not isinstance(expires, str) or parse_iso(expires) is None):
        return None
    return {"repeat": max(0, repeat), "last_added": added, "last_expires": expires}


def load():
    """The history; unreadable files and malformed entries count as no history."""
    try:
        with open(history_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = None
    data = data if isinstance(data, dict) else {}
    history = {}
    for kind in KINDS:
        raw = data.get(kind) if isinstance(data.get(kind), dict) else {}
        history[kind] = {k: v for k, v in ((k, _valid(v)) for k, v in raw.items()) if v}
    return history


@contextlib.contextmanager
def _locked():
    """Serialise read-modify-write of history.json between the watcher and an
    operator's unblock, so neither saves over the other's change."""
    os.makedirs(apply.state_dir(), exist_ok=True)
    with open(history_path() + ".lock", "a") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def save(history):
    os.makedirs(apply.state_dir(), exist_ok=True)
    apply.write_atomic(history_path(),
                       json.dumps(dict(history, version=1), indent=2, sort_keys=True) + "\n",
                       follow=False)


def prune(history, cfg, now):
    """Drop keys whose last block ended more than history_days ago."""
    horizon = now - datetime.timedelta(seconds=cfg.escalation_history_days * 86400)
    for kind in KINDS:
        for key, h in list(history[kind].items()):
            end = parse_iso(h.get("last_expires")) or parse_iso(h.get("last_added"))
            if end is None or end < horizon:
                del history[kind][key]
    return history


def repeat_for(history, kind, key, cfg, now):
    """How many times in a row this key has re-triggered, counting this one:
    0 for a first block, one more than last time if the last block ended no
    more than repeat_window before now, and the same as last time if that
    block has not ended yet (a re-trigger during a block is not a repeat)."""
    h = history[kind].get(key)
    if h is None:
        return 0
    last_end = parse_iso(h.get("last_expires"))
    if last_end is None or last_end > now:  # still blocked (or permanent)
        return h["repeat"]
    if (now - last_end).total_seconds() > cfg.escalation_repeat_window:
        return 0
    return h["repeat"] + 1


def escalated(base, repeat, cfg):
    """base * repeat_factor ** repeat, capped at max_duration. None stays None
    (permanent), and a base already over the cap is left alone."""
    if base is None or repeat <= 0:
        return base
    cap = max(base, cfg.escalation_max_duration)
    duration = base
    for _ in range(repeat):
        duration *= cfg.escalation_repeat_factor
        if duration >= cap:
            return cap
    return duration


def plan(kind, key, base, cfg, now=None, history=None):
    """-> (duration, repeat) for a new automatic block of `key`."""
    now = now or utcnow()
    history = history if history is not None else load()
    repeat = repeat_for(history, kind, key, cfg, now)
    return escalated(base, repeat, cfg), repeat


def record(kind, items, cfg, now=None):
    """Remember automatic blocks that went live: items = [(key, duration, repeat)]."""
    if not items:
        return
    now = now or utcnow()
    with _locked():
        history = prune(load(), cfg, now)
        for key, duration, repeat in items:
            history[kind][key] = {
                "repeat": int(repeat or 0), "last_added": iso(now),
                "last_expires": (iso(now + datetime.timedelta(seconds=duration))
                                 if duration else None),
            }
        save(history)


def clear(kind, keys=None):
    """Forget keys a person unblocked by hand (all of `kind` when keys is None,
    for a flush)."""
    with _locked():
        history = load()
        if keys is None:
            hit = bool(history[kind])
            history[kind] = {}
        else:
            hit = False
            for key in keys:
                hit = history[kind].pop(key, None) is not None or hit
        if hit:
            save(history)
    return hit


def clear_quietly(kind, keys, out=None):
    """clear(), turning a failure into a warning: the unblock already happened
    and must still be reported (and pinned)."""
    try:
        return clear(kind, keys)
    except (OSError, ToolError) as exc:
        if out is not None:
            out.warn("warning: could not reset repeat-block history: %s"
                     % getattr(exc, "message", exc))
        return False

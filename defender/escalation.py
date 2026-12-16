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

import datetime
import json
import os

from defender import apply
from defender.common import iso, parse_iso, utcnow

HISTORY_FILE = "history.json"
KINDS = ("paths", "ips")


def history_path():
    return os.path.join(apply.state_dir(), HISTORY_FILE)


def load():
    try:
        with open(history_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = None
    data = data if isinstance(data, dict) else {}
    return {kind: data[kind] if isinstance(data.get(kind), dict) else {} for kind in KINDS}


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
            end = parse_iso((h or {}).get("last_expires")) or parse_iso((h or {}).get("last_added"))
            if end is None or end < horizon:
                del history[kind][key]
    return history


def repeat_for(history, kind, key, cfg, now):
    """How many times in a row this key has re-triggered, counting this one:
    0 for a first block, or one more than last time if the last block ended
    (or ends) no more than repeat_window before now."""
    h = history[kind].get(key)
    if not isinstance(h, dict):
        return 0
    last_end = parse_iso(h.get("last_expires"))
    if last_end is None:  # last block was permanent: still a repeat
        return int(h.get("repeat") or 0) + 1
    if (now - last_end).total_seconds() > cfg.escalation_repeat_window:
        return 0
    return int(h.get("repeat") or 0) + 1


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
    history = prune(load(), cfg, now)
    for key, duration, repeat in items:
        history[kind][key] = {
            "repeat": int(repeat or 0), "last_added": iso(now),
            "last_expires": iso(now + datetime.timedelta(seconds=duration)) if duration else None,
        }
    save(history)


def clear(kind, keys, cfg=None, now=None):
    """Forget keys a person unblocked by hand."""
    history = load()
    hit = False
    for key in keys:
        hit = history[kind].pop(key, None) is not None or hit
    if hit:
        save(history)
    return hit

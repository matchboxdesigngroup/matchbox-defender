"""Apply IP blocks that other servers shared through the dashboard.

A server with `[fleet] share = true` marks its automatic IP blocks
`shared` in events.log; the agent ships them, and the dashboard hands them to
every other agent in its sync reply. Here they become ordinary IP blocks
with source `fleet`, through ipblock.block(): the same guards, never_block,
circuit breaker and observe mode as a local detector. A fleet block never
escalates and is never shared again, so nothing loops.

Nothing is asked for or applied while `[fleet] mode = off` (the default).
The agent keeps a cursor (the last fleet block id it has handled) in its
state, so each block is handled once.
"""

import ipaddress

from defender.common import ToolError, parse_iso, utcnow

MAX_PER_SYNC = 200
MIN_TTL = 60
# Never accept a shared network wider than these, whatever the sender says.
MIN_V4_PREFIX = 24
MIN_V6_PREFIX = 48
REASON_MAX = 160


def _cfg():
    from defender.config import load_config
    try:
        return load_config()
    except (ToolError, OSError):
        return None


def check_network(text):
    """-> normalised CIDR, or None for anything that is not a narrow network."""
    if not isinstance(text, str) or len(text) > 64:
        return None
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    if net.prefixlen < (MIN_V4_PREFIX if net.version == 4 else MIN_V6_PREFIX):
        return None
    return str(net)


def ttl_for(item, cfg, now):
    """Seconds to block for: fleet.duration, cut to what is left of the
    original block. None when the original has (almost) run out."""
    ttl = cfg.fleet_duration
    expires = parse_iso(item.get("expires")) if isinstance(item.get("expires"), str) else None
    if expires is not None:
        ttl = min(ttl, int((expires - now).total_seconds()))
    return ttl if ttl >= MIN_TTL else None


def _clean(text):
    text = text if isinstance(text, str) else ""
    return "".join(ch if ch.isprintable() else " " for ch in text)[:REASON_MAX]


# Statuses that mean "try this one again later": everything after it waits too.
RETRY = ("circuit_breaker", "failed")


def apply_blocks(items, cfg, out=None, now=None, block=None, reload_pending=None):
    """Apply a list of shared blocks, in order, stopping at the first one that
    hit the circuit breaker or failed. -> (results, that item or None)."""
    from defender import ipblock
    from defender.common import Out
    block = block or ipblock.block
    reload_pending = reload_pending or ipblock.reload_pending
    out, now = out or Out(quiet=True), now or utcnow()
    observe = cfg.fleet_mode == "observe"
    results, dump, staged, stopped = [], None, False, None
    for item in items[:MAX_PER_SYNC]:
        if not isinstance(item, dict):
            continue
        cidr = check_network(item.get("ip"))
        if cidr is None:
            results.append({"ip": _clean(item.get("ip"))[:64], "status": "refused"})
            continue
        ttl = ttl_for(item, cfg, now)
        if ttl is None:
            results.append({"ip": cidr, "status": "expired"})
            continue
        if dump is None:
            dump = ipblock._dump_for_guards()  # once per batch, for the guards
        origin = _clean(item.get("origin")) or "another server"
        reason = "fleet: from %s" % origin
        if item.get("reason"):
            reason += ": " + _clean(item.get("reason"))
        r = block(cidr, ttl=ttl, reason=reason, source="fleet", cfg=cfg, out=out,
                  observe=observe, defer=True, now=now, dump=dump)
        staged = staged or r.get("status") == "blocked"
        results.append({"ip": cidr, "status": r.get("status")})
        if r.get("status") in RETRY:
            stopped = item
            break
    if staged:
        try:
            reload_pending(cfg, out, source="fleet")
        except ToolError:
            pass  # apply_failed is in events.log; the blocks go live on the next reload
    return results, stopped


# ------------------------------------------------------------ agent hooks

def payload_hook(agent, payload):
    cfg = _cfg()
    if cfg is None or cfg.fleet_mode == "off":
        return
    payload["fleet"] = {"mode": cfg.fleet_mode,
                        "cursor": int(agent.state.get("fleet_cursor") or 0)}


def response_handler(agent, response):
    if not isinstance(response, dict):
        return
    items, cursor = response.get("fleet_blocks"), response.get("fleet_cursor")
    if not isinstance(items, list) or not isinstance(cursor, int) or isinstance(cursor, bool):
        return
    cfg = _cfg()
    if cfg is None or cfg.fleet_mode == "off":
        return
    stopped = apply_blocks(items, cfg)[1] if items else None
    if stopped is not None:
        # Ask again from the block that could not be applied yet (the breaker
        # resets within a minute); without its id, from where we were.
        sid = stopped.get("id")
        if isinstance(sid, int) and not isinstance(sid, bool) and sid > 0:
            cursor = sid - 1
        else:
            cursor = int(agent.state.get("fleet_cursor") or 0)
    # Otherwise the dashboard's cursor wins, even a lower one (its database was rebuilt).
    if cursor >= 0 and cursor != int(agent.state.get("fleet_cursor") or 0):
        agent.state["fleet_cursor"] = cursor
        agent.save_state()
    if response.get("fleet_more") and stopped is None:
        agent.sync_soon = True

"""Fleet IP blocks: relay one server's shared IP blocks to the other servers.

An agent ships `ip_block` events; the ones marked `shared` (automatic blocks
on a server with `[fleet] share = true`, or `ip add --share`) that were really
applied (not observe) and did not themselves come from the fleet are stored
here. Every other agent whose `[fleet] mode` is observe or enforce asks for
them with a cursor in its sync and applies them as `--source fleet` blocks.
Fleet blocks are never shared again, so a block cannot loop.

Cancelling a fleet block here stops it being handed out; servers that already
applied it keep it until it runs out (at most their fleet.duration).
"""

import datetime
import ipaddress
import json

from defender_server import agents as agents_mod
from defender_server import html
from defender_server.agents import as_text, parse_ts, post_button
from defender_server.db import audit, now
from defender_server.html import page, table, tag
from defender_server.web import HTTPError, Response, redirect

MAX_PER_SYNC = 200
MIN_V4_PREFIX = 24
MIN_V6_PREFIX = 48
FLEET_SOURCES = ("fleet",)
MODES = ("observe", "enforce")
KEEP_EXPIRED = 7 * 86400
PAGE_ROWS = 200


def network(text):
    """-> normalised CIDR when it is a narrow enough network, else None."""
    if not isinstance(text, str) or len(text) > 64:
        return None
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    if net.prefixlen < (MIN_V4_PREFIX if net.version == 4 else MIN_V6_PREFIX):
        return None
    return str(net)


def shared_block(record):
    """(cidr, ts, duration) for an event worth relaying, else None."""
    if not isinstance(record, dict) or record.get("event") != "ip_block":
        return None
    if record.get("shared") is not True or record.get("observe") is True:
        return None
    if record.get("source") in FLEET_SOURCES:
        return None
    cidr = network(record.get("ip"))
    if cidr is None:
        return None
    duration = record.get("duration")
    if isinstance(duration, bool) or not isinstance(duration, int) or duration <= 0:
        duration = None  # permanent: receivers cap it at their fleet.duration
    return cidr, parse_ts(record.get("ts")), duration


def _text(value, limit):
    if not isinstance(value, str):
        return None
    return "".join(ch if ch.isprintable() else " " for ch in value)[:limit]


def record_shared(db, agent, items, at=None):
    """Store the shared blocks in a sync's events. -> number of new fleet blocks."""
    at, added = at or now(), 0
    for item in items[:2000] if isinstance(items, list) else ():
        found = shared_block(item.get("record") if isinstance(item, dict) else None)
        if found is None:
            continue
        cidr, ts, duration = found
        ts = min(ts or at, at)
        expires = ts + duration if duration else None
        if expires is not None and expires <= at:
            continue  # a backlog of old events: already over
        live = db.one("SELECT MAX(COALESCE(expires, 1 << 62)) AS until FROM fleet_blocks "
                      "WHERE ip = ? AND cancelled_by IS NULL AND (expires IS NULL OR expires > ?)",
                      (cidr, at))
        if live and live["until"] is not None and live["until"] >= (expires or 1 << 62):
            continue  # already relayed for at least as long (or a resend)
        record = item["record"]
        # One row per shipped event: a resent batch (or one whose block was
        # cancelled here) is never relayed again.
        key = "%d:%s:%s" % (agent["id"], _text(item.get("stream"), 128), item.get("seq"))
        added += db.execute(
            "INSERT OR IGNORE INTO fleet_blocks (ip, origin_agent, origin_name, source, reason, "
            "created, expires, event_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (cidr, agent["id"], agent["name"], _text(record.get("source"), 32),
             _text(record.get("reason"), 200), at, expires, key)).rowcount
    return added


def _iso(epoch):
    if epoch is None:
        return None
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def blocks_for(db, agent, cursor, at=None):
    """-> (items, new cursor, more) for an agent that asks from `cursor`."""
    at = at or now()
    # The highest id ever given out (AUTOINCREMENT never reuses one, even after
    # prune), so a cursor above it means the database was rebuilt.
    top = db.scalar("SELECT seq FROM sqlite_sequence WHERE name = 'fleet_blocks'") or 0
    if cursor > top:
        cursor = top  # the dashboard's database is newer than the agent's cursor
    rows = db.all("SELECT * FROM fleet_blocks WHERE id > ? AND id <= ? "
                  "AND (origin_agent IS NULL OR origin_agent != ?) AND cancelled_by IS NULL "
                  "AND (expires IS NULL OR expires > ?) ORDER BY id LIMIT ?",
                  (cursor, top, agent["id"], at, MAX_PER_SYNC))
    more = len(rows) == MAX_PER_SYNC
    new_cursor = rows[-1]["id"] if more else top
    items = [{"id": r["id"], "ip": r["ip"], "expires": _iso(r["expires"]),
              "origin": r["origin_name"], "reason": r["reason"]} for r in rows]
    return items, new_cursor, more


def sync_hook(app, agent, payload, response):
    record_shared(app.db, agent, payload.get("events"))
    fleet = payload.get("fleet")
    mode = fleet.get("mode") if isinstance(fleet, dict) else None
    mode = mode if mode in MODES else None
    if mode != agent["fleet_mode"]:
        app.db.execute("UPDATE agents SET fleet_mode = ? WHERE id = ?", (mode, agent["id"]))
    if mode is None:
        return
    cursor = fleet.get("cursor")
    if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
        cursor = 0
    items, new_cursor, more = blocks_for(app.db, agent, cursor)
    response["fleet_blocks"] = items
    response["fleet_cursor"] = new_cursor
    if more:
        response["fleet_more"] = True


# ------------------------------------------------------------------- pages

def fleet_page(app, req):
    at = now()
    rows = app.db.all("SELECT * FROM fleet_blocks ORDER BY id DESC LIMIT ?", (PAGE_ROWS,))
    receivers = app.db.all("SELECT name, fleet_mode FROM agents WHERE revoked = 0 "
                           "AND fleet_mode IS NOT NULL ORDER BY name")

    def state(r):
        if r["cancelled_by"]:
            return tag("span", "cancelled", class_="badge muted")
        if r["expires"] is not None and r["expires"] <= at:
            return tag("span", "expired", class_="badge muted")
        return tag("span", "active", class_="badge warn")

    def actions(r):
        live = not r["cancelled_by"] and (r["expires"] is None or r["expires"] > at)
        return post_button("/fleet/%d/cancel" % r["id"], "Stop sharing", req, "secondary") \
            if live else ""

    body = tag("p", "IP blocks one server shared with the others. A server shares its "
                    "automatic IP blocks when its defender.conf has [fleet] share = true, "
                    "and applies the others' when [fleet] mode is observe or enforce.",
               class_="muted")
    body += tag("h2", "Receiving servers")
    body += table(["Agent", "Mode"], [[r["name"], r["fleet_mode"]] for r in receivers],
                  empty="No server applies fleet blocks ([fleet] mode = off everywhere).")
    body += tag("h2", "Shared blocks")
    body += table(["Network", "From", "Source", "Reason", "Shared", "Until", "State", ""],
                  [[r["ip"], as_text(r["origin_name"]), as_text(r["source"]),
                    as_text(r["reason"]), html.ts(r["created"]),
                    html.ts(r["expires"]) if r["expires"] else "permanent", state(r),
                    actions(r)] for r in rows],
                  empty="No server has shared a block yet.")
    return Response(page(req, "Fleet blocks", body))


def cancel_post(app, req):
    row = app.db.one("SELECT * FROM fleet_blocks WHERE id = ?", (req.params["id"],))
    if row is None:
        raise HTTPError(404)
    if not row["cancelled_by"]:
        app.db.execute("UPDATE fleet_blocks SET cancelled_by = ? WHERE id = ?",
                       (req.session["username"], row["id"]))
        audit(app.db, "fleet_block_cancelled", username=req.session["username"],
              target=row["ip"], detail=json.dumps({"id": row["id"],
                                                   "from": row["origin_name"]}),
              ip=req.client_ip)
    return redirect("/fleet")


def prune(app):
    """Housekeeping: forget fleet blocks a week after they ended."""
    app.db.execute("DELETE FROM fleet_blocks WHERE expires IS NOT NULL AND expires < ?",
                   (now() - KEEP_EXPIRED,))


def register(app):
    from defender_server import maintenance
    r = app.router
    r.add("GET", "/fleet", fleet_page)
    r.add("POST", "/fleet/<int:id>/cancel", cancel_post)
    if sync_hook not in agents_mod.SYNC_HOOKS:
        agents_mod.SYNC_HOOKS.append(sync_hook)
    if prune not in maintenance.TASKS:
        maintenance.TASKS.append(prune)
    if ("/fleet", "Fleet blocks") not in html.NAV:
        html.NAV.append(("/fleet", "Fleet blocks"))

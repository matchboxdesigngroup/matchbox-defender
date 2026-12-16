"""Overview: attack analytics across the fleet for a selectable time range.

Every count is built from the same EventFilter the Events page uses, and links
to that page with the same filter, so a number can always be explained by the
events behind it.
"""

import datetime

from defender_server import html
from defender_server.agents import agent_mode, agent_state, state_badge
from defender_server.db import now
from defender_server.events import RANGES, EventFilter, WOULD_BLOCK
from defender_server.html import Markup, join, link, page, table, tag
from defender_server.web import Response

# range -> bucket seconds
BUCKETS = {"1h": 300, "24h": 3600, "7d": 86400, "30d": 86400}
TOP_N = 10

# Functions f(app, at) -> list of attention items (see `item`) shown in "Needs attention".
ATTENTION_HOOKS = []


def item(severity, label, href, text):
    """One "Needs attention" line: `label` links to `href`, then `text` follows.

    Plain data, so the same item renders as HTML here and as JSON for the
    browser app. severity is "bad" or "warn".
    """
    return {"severity": severity, "label": label, "href": href, "text": text}


def _range(req):
    r = req.query.get("range", "24h")
    return r if r in RANGES else "24h"


def count(db, at, **filters):
    where, args = EventFilter(**filters).where(at)
    return db.scalar("SELECT COUNT(*) FROM events WHERE " + where, args)


def events_link(text, **filters):
    return link(html.url("/events", **EventFilter(**filters).params()), str(text))


def bucket_edges(rng, at):
    """Bucket start times (aligned to the bucket size, UTC) covering the range."""
    size = BUCKETS[rng]
    start = at - RANGES[rng]
    first = start - start % size
    return [first + i * size for i in range((at - first) // size + 1)], size


def timeline(db, rng, at):
    """[(bucket_start, auto, manual)] of enforced blocks per bucket."""
    edges, size = bucket_edges(rng, at)
    where, args = EventFilter(event="block", range=rng).where(at)
    rows = db.all("SELECT (ts - ts %% ?) AS b, SUM(source = 'auto' OR source IS NULL) AS auto, "
                  "SUM(NOT (source = 'auto' OR source IS NULL)) AS manual "
                  "FROM events WHERE %s GROUP BY b" % where, [size] + args)
    by_bucket = {r["b"]: (r["auto"] or 0, r["manual"] or 0) for r in rows}
    return [(b,) + by_bucket.get(b, (0, 0)) for b in edges], size


def _label(epoch, size):
    dt = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    return dt.strftime("%b %d" if size >= 86400 else "%H:%M")


def nice_max(n):
    """Round an axis maximum up to 1, 2 or 5 x 10^k."""
    if n <= 4:
        return 4
    mag = 10 ** (len(str(int(n))) - 1)
    for step in (1, 2, 5, 10):
        if n <= step * mag:
            return step * mag
    return n


def timeline_svg(series, size, rng):
    """Stacked bars (auto then manual) as inline SVG, one <title> tooltip per bar."""
    width, height, left, bottom, top = 1200, 220, 40, 24, 8
    plot_w, plot_h = width - left - 8, height - bottom - top
    peak = max([a + m for _, a, m in series] or [0])
    ymax = nice_max(peak)
    n = max(len(series), 1)
    slot = plot_w / n
    bar_w = max(2.0, min(28.0, slot * 0.7))
    parts = ['<svg class="chart" viewBox="0 0 %d %d" role="img" aria-label="Blocks over time">'
             % (width, height), '<g class="grid">']
    for i in range(5):
        v = ymax * i / 4
        y = top + plot_h - plot_h * i / 4
        parts.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f"/>' % (left, width - 8, y, y))
        parts.append('<text x="%d" y="%.1f" text-anchor="end">%s</text>'
                     % (left - 6, y + 4, ("%d" % v) if v == int(v) else "%.1f" % v))
    parts.append("</g>")
    label_every = max(1, n // 8)
    for i, (start, auto, manual) in enumerate(series):
        x = left + i * slot + (slot - bar_w) / 2
        base = top + plot_h
        tip = "%s: %d automatic, %d manual" % (_label(start, size), auto, manual)
        parts.append('<g><title>%s</title>' % html.escape(tip))
        # Hit target: the whole column, so thin bars are easy to hover.
        parts.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="transparent"/>'
                     % (left + i * slot, top, slot, plot_h))
        for value, cls in ((auto, "s1"), (manual, "s2")):
            if value <= 0:
                continue
            h = plot_h * value / ymax
            # 2px surface gap between stacked segments.
            draw_h = max(1.0, h - (2 if base < top + plot_h else 0))
            parts.append('<rect class="%s" x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="2"/>'
                         % (cls, x, base - h, bar_w, draw_h))
            base -= h
        parts.append("</g>")
        if i % label_every == 0:
            parts.append('<text x="%.1f" y="%d" text-anchor="middle">%s</text>'
                         % (left + i * slot + slot / 2, height - 6,
                            html.escape(_label(start, size))))
    parts.append("</svg>")
    return Markup("".join(parts))


def top_sites(db, rng, at):
    where, args = EventFilter(event="block", range=rng).where(at)
    return db.all("SELECT host, COUNT(*) AS n, COUNT(DISTINCT path) AS paths "
                  "FROM events WHERE %s AND host IS NOT NULL GROUP BY host "
                  "ORDER BY n DESC, host LIMIT ?" % where, args + [TOP_N])


def top_paths(db, rng, at):
    where, args = EventFilter(event="block", range=rng).where(at)
    return db.all("SELECT host, path, COUNT(*) AS n, MAX(hits) AS hits, MAX(clients) AS clients "
                  "FROM events WHERE %s AND path IS NOT NULL GROUP BY host, path "
                  "ORDER BY n DESC, hits DESC LIMIT ?" % where, args + [TOP_N])


def bar(value, peak):
    """A small horizontal bar as SVG (the CSP forbids inline style attributes)."""
    pct = 0 if not peak else max(2, round(100 * value / peak))
    return Markup('<svg class="minibar" viewBox="0 0 100 8" preserveAspectRatio="none" '
                  'aria-hidden="true"><rect class="s1" width="%d" height="8" rx="2"/></svg>' % pct)


def attention(app, rng, at):
    items = []
    for a in app.db.all("SELECT * FROM agents WHERE revoked = 0 ORDER BY name"):
        state = agent_state(app.settings, a, at)
        href = "/agents/%d" % a["id"]
        if state in ("offline", "stale"):
            items.append(item("bad" if state == "offline" else "warn", a["name"], href,
                              " is %s (last seen %s)" % (state, html.ago(a["last_seen"], at))))
        if a["check_worst"] == "fail":
            items.append(item("bad", a["name"], href, " reports a FAIL in its health check"))
        if state != "never" and agent_mode(a) == "stopped":
            items.append(item("warn", a["name"], href, ": the watch daemon is not running"))
    for event, label in (("circuit_breaker", "circuit-breaker trips"),
                         ("apply_failed", "failed nginx applies")):
        n = count(app.db, at, event=event, range=rng)
        if n:
            items.append(item("bad", "%d %s" % (n, label),
                              html.url("/events", **EventFilter(event=event, range=rng).params()),
                              " in the last %s" % rng))
    for hook in ATTENTION_HOOKS:
        items.extend(hook(app, at))
    return items


def overview(app, req):
    db, at, rng = app.db, now(), _range(req)
    agents = db.all("SELECT * FROM agents WHERE revoked = 0")
    online = sum(1 for a in agents if agent_state(app.settings, a, at) == "online")
    blocked_now = sum(a["blocked_count"] or 0 for a in agents)
    tiles = [
        ("Agents online", link("/agents", "%d / %d" % (online, len(agents)))),
        ("Paths blocked now", blocked_now),
        ("Blocks", events_link(count(db, at, event="block", range=rng), event="block", range=rng)),
        ("Would block (observe)", events_link(count(db, at, event=WOULD_BLOCK, range=rng),
                                              event=WOULD_BLOCK, range=rng)),
        ("Unblocks", events_link(count(db, at, event="unblock", range=rng),
                                 event="unblock", range=rng)),
        ("Circuit-breaker trips", events_link(count(db, at, event="circuit_breaker", range=rng),
                                              event="circuit_breaker", range=rng)),
        ("Failed applies", events_link(count(db, at, event="apply_failed", range=rng),
                                       event="apply_failed", range=rng)),
    ]
    ranges = join(link(html.url("/", range=k), "Last " + k,
                       class_="active" if k == rng else None) for k in RANGES)
    body = tag("div", ranges, class_="ranges")
    body += tag("div", join(tag("div", tag("div", label, class_="label") +
                                tag("div", value, class_="value"), class_="tile")
                            for label, value in tiles), class_="tiles")

    items = attention(app, rng, at)
    if items:
        body += tag("h2", "Needs attention")
        body += tag("ul", join(tag("li", join([
            tag("span", "BAD" if it["severity"] == "bad" else "WARN",
                class_="badge " + it["severity"]),
            " ", link(it["href"], it["label"]), it["text"]])) for it in items),
            class_="attention card")

    series, size = timeline(db, rng, at)
    per = "5 minutes" if size == 300 else "hour" if size == 3600 else "day"
    body += tag("h2", "Blocks per %s" % per)
    chart = timeline_svg(series, size, rng)
    legend = tag("div", join([tag("span", "Automatic", class_="s1"),
                              tag("span", "Manual or dashboard", class_="s2")]), class_="legend")
    data = table(["Starting (UTC)", "Automatic", "Manual"],
                 [[_label(b, size), a, m] for b, a, m in series if a or m],
                 empty="No blocks in this range.")
    body += tag("div", chart + legend + tag("details", tag("summary", "Show as table") + data),
                class_="card")

    sites, paths = top_sites(db, rng, at), top_paths(db, rng, at)
    site_peak = max([r["n"] for r in sites] or [0])
    left = tag("div", tag("h2", "Top sites") + table(
        ["Site", "Blocks", "", "Paths"],
        [[events_link(r["host"], host=r["host"], event="block", range=rng),
          events_link(r["n"], host=r["host"], event="block", range=rng),
          bar(r["n"], site_peak), r["paths"]] for r in sites],
        empty="No blocks in this range."))
    right = tag("div", tag("h2", "Top paths") + table(
        ["Site", "Path", "Blocks", "Peak hits", "Peak clients"],
        [[r["host"] or "-", link(html.url("/events", **EventFilter(
            host=r["host"] or "", q=r["path"], event="block", range=rng).params()),
            tag("code", r["path"])), r["n"],
          r["hits"] if r["hits"] is not None else "-",
          r["clients"] if r["clients"] is not None else "-"] for r in paths],
        empty="No blocks in this range."))
    body += tag("div", left + right, class_="grid")

    body += tag("h2", "Agents")
    where, args = EventFilter(event="block", range=rng).where(at)
    per_agent = {r["agent_id"]: r["n"] for r in db.all(
        "SELECT agent_id, COUNT(*) AS n FROM events WHERE %s GROUP BY agent_id" % where, args)}
    body += table(
        ["Agent", "State", "Mode", "Blocks in range", "Blocked now", "Last seen"],
        [[link("/agents/%d" % a["id"], a["name"]), state_badge(agent_state(app.settings, a, at)),
          agent_mode(a),
          events_link(per_agent.get(a["id"], 0), agent=str(a["id"]), event="block", range=rng),
          a["blocked_count"], html.ago(a["last_seen"], at)]
         for a in sorted(agents, key=lambda a: (-per_agent.get(a["id"], 0), a["name"]))],
        empty="No agents yet. Enroll a server from the Agents page.")
    return Response(page(req, "Overview", body))


def register(app):
    app.router.add("GET", "/", overview)

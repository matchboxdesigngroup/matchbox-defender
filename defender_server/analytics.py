"""Overview analytics across the fleet for a selectable time range.

Every count is built from the same EventFilter the Events page uses, and the
browser app links each number to that page with the same filter, so a number
can always be explained by the events behind it. uiapi.api_overview serves it.
"""

from urllib.parse import urlencode

from defender_server.agents import agent_mode, agent_state
from defender_server.events import RANGES, EventFilter

# range -> bucket seconds
BUCKETS = {"1h": 300, "24h": 3600, "7d": 86400, "30d": 86400}
TOP_N = 10

# Functions f(app, at) -> list of attention items (see `item`) shown in "Needs attention".
ATTENTION_HOOKS = []


def url(path, **params):
    clean = {k: v for k, v in params.items() if v not in (None, "")}
    return path + ("?" + urlencode(clean) if clean else "")


def ago(epoch, now):
    if not epoch:
        return "never"
    s = max(0, int(now) - int(epoch))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= size:
            return "%d%s ago" % (s // size, unit)
    return "%ds ago" % s


def item(severity, label, href, text):
    """One "Needs attention" line: `label` links to `href`, then `text` follows.

    Plain data, sent as JSON to the browser app. severity is "bad" or "warn".
    """
    return {"severity": severity, "label": label, "href": href, "text": text}


def count(db, at, **filters):
    where, args = EventFilter(**filters).where(at)
    return db.scalar("SELECT COUNT(*) FROM events WHERE " + where, args)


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


def attention(app, rng, at):
    items = []
    for a in app.db.all("SELECT * FROM agents WHERE revoked = 0 ORDER BY name"):
        state = agent_state(app.settings, a, at)
        href = "/agents/%d" % a["id"]
        if state in ("offline", "stale"):
            items.append(item("bad" if state == "offline" else "warn", a["name"], href,
                              " is %s (last seen %s)" % (state, ago(a["last_seen"], at))))
        if a["check_worst"] == "fail":
            items.append(item("bad", a["name"], href, " reports a FAIL in its health check"))
        if state != "never" and agent_mode(a) == "stopped":
            items.append(item("warn", a["name"], href, ": the watch daemon is not running"))
    for event, label in (("circuit_breaker", "circuit-breaker trips"),
                         ("apply_failed", "failed nginx applies")):
        n = count(app.db, at, event=event, range=rng)
        if n:
            items.append(item("bad", "%d %s" % (n, label),
                              url("/events", **EventFilter(event=event, range=rng).params()),
                              " in the last %s" % rng))
    for hook in ATTENTION_HOOKS:
        items.extend(hook(app, at))
    return items

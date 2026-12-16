"""Parse PHP-FPM's own log: the earliest sign PHP is saturated.

    [16-Dec-2026 09:00:00] WARNING: [pool shop] server reached pm.max_children setting (5), consider raising it
    [16-Dec-2026 09:00:00] WARNING: [pool shop] seems busy (you may need to increase pm.start_servers, ...), spawning 8 children, there are 0 idle, and 12 total children

A pool reaching pm.max_children queues every further request, often minutes
before 499s and 504s pile up. The load controller takes these as signals.
"""

import datetime
import re

LINE_RE = re.compile(
    r"^\[(?P<time>\d{1,2}-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d(?:\.\d+)?)\]\s+"
    r"(?P<level>[A-Z]+):\s+\[pool (?P<pool>[^\]]+)\]\s+(?P<message>.*)$")
MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug",
                                      "sep", "oct", "nov", "dec"), 1)}


class FpmEvent:
    __slots__ = ("time", "pool", "kind")

    def __init__(self, time, pool, kind):
        self.time, self.pool, self.kind = time, pool, kind

    def __repr__(self):
        return "FpmEvent(%s %s %s)" % (self.time, self.pool, self.kind)


def parse(line, tz=None):
    """-> FpmEvent (kind max_children | busy) or None for any other line.
    FPM writes local time with no zone, like nginx's error log."""
    m = LINE_RE.match(line.rstrip("\r\n"))
    if not m:
        return None
    msg = m.group("message").lower()
    if "reached pm.max_children" in msg or "reached max_children" in msg:
        kind = "max_children"
    elif "seems busy" in msg:
        kind = "busy"
    else:
        return None
    day, mon, rest = m.group("time").split("-", 2)
    year, clock = rest.split(" ", 1)
    try:
        hh, mm, ss = clock.split(":")
        t = datetime.datetime(int(year), MONTHS[mon.lower()], int(day), int(hh), int(mm),
                              int(float(ss)))
    except (KeyError, ValueError):
        return None
    t = t.replace(tzinfo=tz) if tz else t.astimezone()
    return FpmEvent(t, m.group("pool").strip(), kind)


def _squash(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def sites_for_pool(pool, sites):
    """The sites a pool serves, by name. A pool named after its site (shop,
    shop_example, shop-example-com, shopexamplecom) maps to that site; a pool
    whose name matches no site (www, a shared pool) counts toward every site."""
    sites = sorted(sites or ())
    p = _squash(pool)
    if not p or p == "www":        # FPM's default pool, shared by every site
        return sites
    exact = [s for s in sites if _squash(s) == p]
    if exact:
        return exact
    trimmed = [s for s in sites if _squash(s.rsplit(".", 1)[0]) == p
               or _squash(s.split(".", 1)[0]) == p
               or (s.startswith("www.") and _squash(s[4:]) == p)]
    if len(trimmed) == 1:
        return trimmed
    return sites

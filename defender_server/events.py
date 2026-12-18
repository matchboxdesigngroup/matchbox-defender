"""Event log viewer: every agent's events with filters, detail and export.

Filters live in the query string (bookmarkable). `EventFilter` builds the SQL
WHERE clause used by the list, the exports and the analytics pages, so every
number on the overview links to exactly the events it counts.
"""

import csv
import datetime
import io
import json
from dataclasses import dataclass, fields

from defender_server.db import now
from defender_server.web import Response

PAGE_SIZE = 50
MAX_PAGE = 2000
EXPORT_LIMIT = 100_000
RANGES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
WOULD_BLOCK = "would_block"
# Decisions a detector logs with observe=true instead of acting on them. All of
# them count as "would block": path blocks, client (IP) blocks, site caps and
# rate level changes. `suppressed` is not one: a guard refused it either way.
WOULD_EVENTS = ("block", "ip_block", "site_cap", "rate_level")


def parse_time(text, end=False):
    """'2026-12-15' or '2026-12-15T10:00[:00][Z]' (UTC) -> epoch, or None."""
    text = (text or "").strip().rstrip("Z")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.datetime.strptime(text, fmt).replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
        epoch = int(dt.timestamp())
        if end and fmt == "%Y-%m-%d":
            epoch += 86400 - 1  # a bare end date includes the whole day
        return epoch
    return None


@dataclass
class EventFilter:
    agent: str = ""
    host: str = ""
    event: str = ""
    source: str = ""
    mode: str = ""      # observe | enforce
    range: str = "24h"  # a RANGES key, "all", or "custom" (from/to)
    since: str = ""
    until: str = ""
    q: str = ""

    @classmethod
    def from_query(cls, query):
        values = {f.name: (query.get(f.name) or "").strip()[:500] for f in fields(cls)}
        if not values["range"]:
            values["range"] = "custom" if values["since"] or values["until"] else "24h"
        return cls(**values)

    def params(self, **override):
        d = {f.name: getattr(self, f.name) for f in fields(self)}
        d.update(override)
        if d.get("range") != "custom":
            d.pop("since", None)
            d.pop("until", None)
        return {k: v for k, v in d.items() if v not in ("", None)}

    def bounds(self, at=None):
        at = at or now()
        if self.range in RANGES:
            return at - RANGES[self.range], None
        if self.range == "custom":
            return parse_time(self.since), parse_time(self.until, end=True)
        return None, None

    def where(self, at=None):
        """(sql, args) for a WHERE clause over the events table."""
        clauses, args = [], []
        if self.agent:
            try:
                args.append(int(self.agent))
                clauses.append("agent_id = ?")
            except ValueError:
                clauses.append("0")
        if self.host:
            clauses.append("host = ?")
            args.append(self.host)
        if self.event == WOULD_BLOCK:
            clauses.append("event IN (%s) AND observe = 1" % ", ".join("?" * len(WOULD_EVENTS)))
            args += WOULD_EVENTS
        elif self.event:
            clauses.append("event = ?")
            args.append(self.event)
            if self.event in WOULD_EVENTS and not self.mode:
                clauses.append("observe = 0")
        if self.source:
            clauses.append("source = ?")
            args.append(self.source)
        if self.mode in ("observe", "enforce"):
            clauses.append("observe = ?")
            args.append(1 if self.mode == "observe" else 0)
        start, end = self.bounds(at)
        if start is not None:
            clauses.append("ts >= ?")
            args.append(start)
        if end is not None:
            clauses.append("ts <= ?")
            args.append(end)
        if self.q:
            like = "%" + self.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            clauses.append("(path LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' "
                           "OR host LIKE ? ESCAPE '\\')")
            args += [like, like, like]
        return (" AND ".join(clauses) or "1"), args


def agent_names(db):
    return {r["id"]: r["name"] for r in db.all("SELECT id, name FROM agents")}


EXPORT_FIELDS = ("id", "time", "agent", "event", "observe", "host", "path", "hits", "clients",
                 "duration", "source", "reason")


def _export_rows(app, req):
    f = EventFilter.from_query(req.query)
    where, args = f.where()
    names = agent_names(app.db)
    cur = app.db.execute("SELECT * FROM events WHERE %s ORDER BY ts DESC, id DESC LIMIT ?"
                         % where, args + [EXPORT_LIMIT])
    for r in cur:
        yield {"id": r["id"], "time": iso_utc(r["ts"]), "agent": names.get(r["agent_id"], r["agent_id"]),
               "event": r["event"], "observe": bool(r["observe"]), "host": r["host"],
               "path": r["path"], "hits": r["hits"], "clients": r["clients"],
               "duration": r["duration"], "source": r["source"], "reason": r["reason"]}


def iso_utc(epoch):
    if not epoch:
        return ""
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def csv_safe(value):
    """Neutralise spreadsheet formulas in exported cells (CSV injection)."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in "=+-@\t\r":
        return "'" + text
    return text


def _download(body, ctype, name):
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Response(body, 200, ctype, headers={
        "Content-Disposition": 'attachment; filename="defender-events-%s.%s"' % (stamp, name)})


def export_csv(app, req):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(EXPORT_FIELDS)
    for row in _export_rows(app, req):
        w.writerow([csv_safe(row[k]) for k in EXPORT_FIELDS])
    return _download(buf.getvalue(), "text/csv; charset=utf-8", "csv")


def export_ndjson(app, req):
    lines = (json.dumps(row, sort_keys=True) for row in _export_rows(app, req))
    return _download("".join(line + "\n" for line in lines), "application/x-ndjson", "ndjson")


def register(app):
    r = app.router
    r.add("GET", "/events.csv", export_csv)
    r.add("GET", "/events.ndjson", export_ndjson)


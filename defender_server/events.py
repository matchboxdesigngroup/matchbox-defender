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

from defender_server import html
from defender_server.agents import events_table, event_label, get_agent
from defender_server.db import now
from defender_server.html import join, link, page, tag
from defender_server.web import HTTPError, Response

PAGE_SIZE = 50
MAX_PAGE = 2000
EXPORT_LIMIT = 100_000
RANGES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
WOULD_BLOCK = "would_block"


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
            clauses.append("event = 'block' AND observe = 1")
        elif self.event:
            clauses.append("event = ?")
            args.append(self.event)
            if self.event == "block" and not self.mode:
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


def _options(name, label, choices, current):
    opts = join(tag("option", text, value=value, selected="selected" if value == current else None)
                for value, text in choices)
    return tag("label", join([label, tag("select", opts, name=name)]))


def filter_form(db, f):
    agents = [("", "All agents")] + [(str(i), n) for i, n in sorted(
        agent_names(db).items(), key=lambda kv: kv[1])]
    types = [r[0] for r in db.all("SELECT DISTINCT event FROM events ORDER BY event LIMIT 100")]
    event_choices = [("", "All events")] + [(t, t) for t in types]
    if "block" in types:
        event_choices.append((WOULD_BLOCK, "would block (observe)"))
    sources = [r[0] for r in db.all("SELECT DISTINCT source FROM events WHERE source IS NOT NULL "
                                    "ORDER BY source LIMIT 50")]
    ranges = [(k, "Last " + k) for k in RANGES] + [("all", "All time"), ("custom", "From / to")]
    return tag("form", join([
        _options("agent", "Agent", agents, f.agent),
        _options("event", "Event", event_choices, f.event),
        _options("source", "Source", [("", "Any")] + [(s, s) for s in sources], f.source),
        _options("mode", "Mode", [("", "Any"), ("enforce", "enforce"), ("observe", "observe")],
                 f.mode),
        tag("label", join(["Site", tag("input", "", name="host", value=f.host, size="22")])),
        tag("label", join(["Search path, reason, site",
                           tag("input", "", name="q", value=f.q, size="24")])),
        _options("range", "Time", ranges, f.range),
        tag("label", join(["From (UTC)", tag("input", "", name="since", value=f.since, size="16",
                                             placeholder="2026-12-15 08:00")])),
        tag("label", join(["To (UTC)", tag("input", "", name="until", value=f.until, size="16")])),
        tag("button", "Filter"),
        link("/events", "Reset"),
    ]), method="get", action="/events", class_="filters")


def _page_number(req):
    try:
        n = int(req.query.get("page", "1"))
    except ValueError:
        n = 1
    return min(max(n, 1), MAX_PAGE)


def events_list(app, req):
    f = EventFilter.from_query(req.query)
    where, args = f.where()
    n = _page_number(req)
    total = app.db.scalar("SELECT COUNT(*) FROM events WHERE " + where, args)
    rows = app.db.all("SELECT * FROM events WHERE %s ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
                      % where, args + [PAGE_SIZE, (n - 1) * PAGE_SIZE])
    body = filter_form(app.db, f)
    pages = max(1, -(-total // PAGE_SIZE))
    export = join([" Export: ", link(html.url("/events.csv", **f.params()), "CSV"), " · ",
                   link(html.url("/events.ndjson", **f.params()), "NDJSON")])
    body += tag("p", join(["%d event%s" % (total, "" if total == 1 else "s"), export]),
                class_="muted")
    body += events_table(rows, show_agent=True, agent_names=agent_names(app.db))
    nav = []
    if n > 1:
        nav.append(link(html.url("/events", page=n - 1, **f.params()), "← Newer"))
    nav.append("Page %d of %d" % (n, min(pages, MAX_PAGE)))
    if n < min(pages, MAX_PAGE):
        nav.append(link(html.url("/events", page=n + 1, **f.params()), "Older →"))
    body += tag("div", join(tag("span", x) for x in nav), class_="pager")
    return Response(page(req, "Events", body))


def event_detail(app, req):
    row = app.db.one("SELECT * FROM events WHERE id = ?", (req.params["id"],))
    if row is None:
        raise HTTPError(404, "no such event")
    agent = get_agent(app, row["agent_id"])
    try:
        pretty = json.dumps(json.loads(row["raw"]), indent=2, sort_keys=True)
    except ValueError:
        pretty = row["raw"]
    info = [("Time", html.ts(row["ts"])), ("Agent", link("/agents/%d" % agent["id"], agent["name"])),
            ("Event", event_label(row)), ("Site", row["host"] or "-"),
            ("Path", tag("code", row["path"] or "-")), ("Source", row["source"] or "-"),
            ("Reason", row["reason"] or "-"), ("Received", html.ts(row["received"]))]
    if row["host"]:
        info.append(("More", link(html.url("/events", host=row["host"], range="7d"),
                                  "this site's events, last 7 days")))
    body = tag("dl", join(tag("dt", k) + tag("dd", v) for k, v in info), class_="kv card")
    body += tag("h2", "Record") + tag("pre", pretty)
    return Response(page(req, "Event #%d" % row["id"], body))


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
    r.add("GET", "/events", events_list)
    r.add("GET", "/events.csv", export_csv)
    r.add("GET", "/events.ndjson", export_ndjson)
    r.add("GET", "/events/<int:id>", event_detail)
    if ("/events", "Events") not in html.NAV:
        html.NAV.append(("/events", "Events"))


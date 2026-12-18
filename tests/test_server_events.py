#!/usr/bin/env python3
"""Dashboard: event viewer filters, pagination, detail and export."""

import csv
import io
import json
import time
import unittest
from urllib.parse import urlencode as query

from server_helper import LiveServer

from defender_server import agents, events


def seed(db, name="web-01"):
    """An agent with a known mix of events; returns its id."""
    cur = db.execute("INSERT INTO agents (name, key_hash, enrolled) VALUES (?, ?, ?)",
                     (name, "h-" + name, int(time.time())))
    return cur.lastrowid


def add_event(db, agent_id, seq, ts, event="block", host="a.example", path="/x", source="auto",
              reason="", observe=False, hits=2):
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)), "event": event,
              "host": host, "path": path, "source": source, "reason": reason,
              "observe": observe, "hits": hits, "clients": 1}
    agents.store_events(db, agent_id, [{"stream": "s", "seq": seq, "record": record}])


class TestFilter(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        db = self.srv.db
        self.now = int(time.time())
        self.a1, self.a2 = seed(db, "web-01"), seed(db, "web-02")
        add_event(db, self.a1, 1, self.now - 60, path="/wp-old.php")
        add_event(db, self.a1, 2, self.now - 120, observe=True, path="/maybe")
        add_event(db, self.a1, 3, self.now - 7200, event="unblock", source="manual",
                  reason="false positive")
        add_event(db, self.a2, 1, self.now - 3 * 86400, host="b.example", path="/50%_off")
        add_event(db, self.a2, 2, self.now - 40 * 86400, host="b.example", event="expire")

    def tearDown(self):
        self.srv.stop()

    def count(self, **query):
        f = events.EventFilter.from_query(query)
        where, args = f.where(self.now)
        return self.srv.db.scalar("SELECT COUNT(*) FROM events WHERE " + where, args)

    def test_ranges(self):
        self.assertEqual(self.count(), 3)  # default 24h
        self.assertEqual(self.count(range="1h"), 2)
        self.assertEqual(self.count(range="7d"), 4)
        self.assertEqual(self.count(range="all"), 5)

    def test_custom_range(self):
        day = time.strftime("%Y-%m-%d", time.gmtime(self.now - 3 * 86400))
        self.assertEqual(self.count(since=day, until=day), 1)
        self.assertEqual(self.count(range="custom", since="garbage"), 5)

    def test_fields(self):
        self.assertEqual(self.count(range="all", agent=str(self.a2)), 2)
        self.assertEqual(self.count(range="all", agent="x"), 0)
        self.assertEqual(self.count(range="all", host="b.example"), 2)
        self.assertEqual(self.count(range="all", source="manual"), 1)
        self.assertEqual(self.count(range="all", event="unblock"), 1)

    def test_block_vs_would_block(self):
        self.assertEqual(self.count(range="all", event="block"), 2)
        self.assertEqual(self.count(range="all", event=events.WOULD_BLOCK), 1)
        self.assertEqual(self.count(range="all", mode="observe"), 1)
        self.assertEqual(self.count(range="all", mode="enforce"), 4)

    def test_would_block_covers_every_observed_decision(self):
        # Client, site cap and rate decisions in observe mode are would-blocks
        # too; a suppressed decision (refused by a guard) is not.
        db, t = self.srv.db, self.now - 30
        add_event(db, self.a2, 10, t, event="ip_block", path=None, observe=True)
        add_event(db, self.a2, 11, t, event="site_cap", path=None, observe=True)
        add_event(db, self.a2, 12, t, event="rate_level", host=None, path=None, observe=True)
        add_event(db, self.a2, 13, t, event="suppressed", path=None, observe=True)
        add_event(db, self.a2, 14, t, event="ip_block", path=None)
        self.assertEqual(self.count(range="all", event=events.WOULD_BLOCK), 4)
        self.assertEqual(self.count(range="all", event="ip_block"), 1)
        self.assertEqual(self.count(range="all", event="ip_block", mode="observe"), 1)
        labels = [agents.event_label(r) for r in db.all(
            "SELECT event, observe FROM events WHERE agent_id = ? ORDER BY seq", (self.a2,))]
        self.assertEqual(labels, ["block", "expire", "would block client", "would cap site",
                                  "would change rate", "suppressed", "ip_block"])

    def test_search_escapes_like(self):
        self.assertEqual(self.count(range="all", q="positive"), 1)
        self.assertEqual(self.count(range="all", q="50%_"), 1)
        self.assertEqual(self.count(range="all", q="%"), 1)
        self.assertEqual(self.count(range="all", q="_"), 1)
        self.assertEqual(self.count(range="all", q="b.example"), 2)

    def test_parse_time(self):
        self.assertEqual(events.parse_time("1970-01-02"), 86400)
        self.assertEqual(events.parse_time("1970-01-02", end=True), 2 * 86400 - 1)
        self.assertEqual(events.parse_time("1970-01-01T00:01Z"), 60)
        self.assertIsNone(events.parse_time("yesterday"))


class TestPages(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.srv.add_user()
        self.c = self.srv.client()
        self.c.login()
        self.now = int(time.time())
        self.aid = seed(self.srv.db)

    def tearDown(self):
        self.srv.stop()

    def test_list_and_pagination(self):
        for i in range(events.PAGE_SIZE + 5):
            add_event(self.srv.db, self.aid, i, self.now - i, path="/p%d" % i)
        res = self.c.api("GET", "/events")
        self.assertEqual(res.status, 200)
        got = res.json()
        self.assertEqual((got["total"], got["pages"]), (events.PAGE_SIZE + 5, 2))
        paths = [r["path"] for r in got["rows"]]
        self.assertEqual(paths[0], "/p0")
        self.assertNotIn("/p%d" % (events.PAGE_SIZE + 1), paths)
        paths = [r["path"] for r in self.c.api("GET", "/events?page=2").json()["rows"]]
        self.assertIn("/p%d" % (events.PAGE_SIZE + 1), paths)
        self.assertEqual(self.c.api("GET", "/events?page=-4").status, 200)
        self.assertEqual(self.c.api("GET", "/events?page=999999999").status, 200)

    def test_hostile_values_filter_as_text(self):
        add_event(self.srv.db, self.aid, 1, self.now, path="/<img src=x onerror=alert(1)>",
                  reason="<script>", host='"><b>')
        res = self.c.api("GET", "/events?" + query({"q": "<script>", "host": '"><b>'}))
        self.assertEqual(res.status, 200)
        self.assertEqual(res.headers["Content-Type"].split(";")[0], "application/json")
        self.assertEqual([r["path"] for r in res.json()["rows"]],
                         ["/<img src=x onerror=alert(1)>"])

    def test_detail(self):
        add_event(self.srv.db, self.aid, 1, self.now, observe=True, reason="r")
        eid = self.srv.db.scalar("SELECT id FROM events")
        res = self.c.api("GET", "/events/%d" % eid)
        self.assertEqual(res.status, 200)
        self.assertEqual(res.json()["label"], "would block")
        self.assertIs(res.json()["record"]["observe"], True)
        self.assertEqual(self.c.api("GET", "/events/999").status, 404)

    def test_csv_export(self):
        add_event(self.srv.db, self.aid, 1, self.now, path="/=HYPERLINK(1)", reason="+cmd")
        add_event(self.srv.db, self.aid, 2, self.now, host="other.example")
        res = self.c.get("/events.csv?host=a.example")
        self.assertEqual(res.status, 200)
        self.assertIn("attachment", res.headers["Content-Disposition"])
        rows = list(csv.DictReader(io.StringIO(res.text)))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["reason"], "'+cmd")
        self.assertEqual(rows[0]["path"], "/=HYPERLINK(1)")  # starts with "/", harmless
        self.assertEqual(rows[0]["agent"], "web-01")

    def test_csv_safe(self):
        for bad in ("=1+1", "+1", "-1", "@SUM(A1)", "\t=1"):
            self.assertTrue(events.csv_safe(bad).startswith("'"))
        self.assertEqual(events.csv_safe(None), "")
        self.assertEqual(events.csv_safe("/ok"), "/ok")

    def test_ndjson_export(self):
        add_event(self.srv.db, self.aid, 1, self.now)
        res = self.c.get("/events.ndjson")
        rows = [json.loads(line) for line in res.text.splitlines()]
        self.assertEqual(rows[0]["event"], "block")
        self.assertTrue(rows[0]["time"].endswith("Z"))

    def test_needs_login(self):
        c = self.srv.client()
        self.assertEqual(c.api("GET", "/events").status, 401)
        self.assertEqual(c.get("/events.csv").status, 303)


if __name__ == "__main__":
    unittest.main()

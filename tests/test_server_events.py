#!/usr/bin/env python3
"""Dashboard: event viewer filters, pagination, detail and export."""

import csv
import io
import json
import time
import unittest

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
        res = self.c.get("/events")
        self.assertEqual(res.status, 200)
        self.assertIn("%d events" % (events.PAGE_SIZE + 5), res.text)
        self.assertIn("/p0<", res.text)
        self.assertNotIn("/p%d<" % (events.PAGE_SIZE + 1), res.text)
        self.assertIn("Older", res.text)
        res = self.c.get("/events?page=2")
        self.assertIn("/p%d<" % (events.PAGE_SIZE + 1), res.text)
        self.assertIn("Newer", res.text)
        self.assertEqual(self.c.get("/events?page=-4").status, 200)
        self.assertEqual(self.c.get("/events?page=999999999").status, 200)

    def test_hostile_values_escaped(self):
        add_event(self.srv.db, self.aid, 1, self.now, path="/<img src=x onerror=alert(1)>",
                  reason="<script>", host='"><b>')
        res = self.c.get('/events?q=<script>&host="><b>')
        self.assertEqual(res.status, 200)
        self.assertNotIn("<script>", res.text)
        self.assertNotIn("<img", res.text)
        self.assertIn("&lt;img", res.text)

    def test_detail(self):
        add_event(self.srv.db, self.aid, 1, self.now, observe=True, reason="r")
        eid = self.srv.db.scalar("SELECT id FROM events")
        res = self.c.get("/events/%d" % eid)
        self.assertEqual(res.status, 200)
        self.assertIn("would block", res.text)
        self.assertIn("&quot;observe&quot;: true", res.text)
        self.assertEqual(self.c.get("/events/999").status, 404)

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
        self.assertEqual(c.get("/events").status, 303)
        self.assertEqual(c.get("/events.csv").status, 303)


if __name__ == "__main__":
    unittest.main()

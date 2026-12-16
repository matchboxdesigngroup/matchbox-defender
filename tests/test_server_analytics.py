#!/usr/bin/env python3
"""Dashboard: overview analytics, buckets, top lists, attention items."""

import time
import unittest

from server_helper import LiveServer
from test_server_events import add_event, seed

from defender_server import analytics


class TestAggregation(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.db = self.srv.db
        t = int(time.time())
        self.at = t - t % 86400 - 86400 + 12 * 3600 + 1800  # yesterday 12:30 UTC
        self.aid = seed(self.db)

    def tearDown(self):
        self.srv.stop()

    def test_bucket_edges_cover_range(self):
        edges, size = analytics.bucket_edges("24h", self.at)
        self.assertEqual(size, 3600)
        self.assertLessEqual(edges[0], self.at - 86400)
        self.assertGreater(edges[-1] + size, self.at)
        self.assertEqual(len(edges), 25)
        edges, size = analytics.bucket_edges("7d", self.at)
        self.assertEqual(size, 86400)
        self.assertEqual(len(edges), 8)

    def test_timeline_splits_auto_and_manual(self):
        add_event(self.db, self.aid, 1, self.at - 10)
        add_event(self.db, self.aid, 2, self.at - 20, source="manual")
        add_event(self.db, self.aid, 3, self.at - 30, source="dashboard")
        add_event(self.db, self.aid, 4, self.at - 7200)
        add_event(self.db, self.aid, 5, self.at - 40, observe=True)   # would block: excluded
        add_event(self.db, self.aid, 6, self.at - 50, event="expire")  # not a block
        add_event(self.db, self.aid, 7, self.at - 2 * 86400)           # out of range
        series, size = analytics.timeline(self.db, "24h", self.at)
        by_start = {b: (a, m) for b, a, m in series}
        self.assertEqual(by_start[self.at - self.at % 3600], (1, 2))
        self.assertEqual(by_start[self.at - 7200 - (self.at - 7200) % 3600], (1, 0))
        self.assertEqual(sum(a + m for _, a, m in series), 4)

    def test_bucket_boundary(self):
        start = self.at - self.at % 3600
        add_event(self.db, self.aid, 1, start)      # first second of the bucket
        add_event(self.db, self.aid, 2, start - 1)  # last second of the previous one
        series, _ = analytics.timeline(self.db, "24h", self.at)
        by_start = {b: a for b, a, _ in series}
        self.assertEqual(by_start[start], 1)
        self.assertEqual(by_start[start - 3600], 1)

    def test_top_lists(self):
        for i in range(5):
            add_event(self.db, self.aid, i, self.at - 100, host="a.example", path="/x", hits=i)
        for i in range(2):
            add_event(self.db, self.aid, 10 + i, self.at - 100, host="b.example", path="/y")
        sites = analytics.top_sites(self.db, "24h", self.at)
        self.assertEqual([(r["host"], r["n"]) for r in sites], [("a.example", 5), ("b.example", 2)])
        paths = analytics.top_paths(self.db, "24h", self.at)
        self.assertEqual((paths[0]["path"], paths[0]["n"], paths[0]["hits"]), ("/x", 5, 4))


class TestOverviewPage(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.srv.add_user()
        self.c = self.srv.client()
        self.c.login()

    def tearDown(self):
        self.srv.stop()

    def test_empty(self):
        res = self.c.api("GET", "/overview")
        self.assertEqual(res.status, 200)
        got = res.json()
        self.assertEqual(got["agents"], [])
        self.assertEqual(got["tiles"]["agents_total"], 0)
        self.assertTrue(got["timeline"]["series"])

    def test_with_data_and_attention(self):
        now = int(time.time())
        aid = seed(self.srv.db)
        self.srv.db.execute("UPDATE agents SET last_seen = ?, check_worst = 'fail', "
                            "blocked_count = 7 WHERE id = ?", (now - 3600, aid))
        add_event(self.srv.db, aid, 1, now - 60, host="<i>x</i>", path="/<b>")
        add_event(self.srv.db, aid, 2, now - 60, event="circuit_breaker")
        res = self.c.api("GET", "/overview?range=24h")
        self.assertEqual(res.status, 200)
        got = res.json()
        text = " ".join(i["label"] + i["text"] for i in got["attention"])
        self.assertIn("is offline", text)
        self.assertIn("FAIL in its health check", text)
        self.assertIn("1 circuit-breaker trips", text)
        hrefs = [i["href"] for i in got["attention"]]
        self.assertIn("/events?event=circuit_breaker&range=24h", hrefs)
        self.assertEqual(got["top_sites"][0]["host"], "<i>x</i>")
        self.assertEqual(got["tiles"]["blocked_now"], 7)

    def test_bad_range_falls_back(self):
        res = self.c.api("GET", "/overview?range=99y")
        self.assertEqual(res.status, 200)
        self.assertEqual(res.json()["range"], "24h")

    def test_attention_hook(self):
        hook = lambda app, at: [analytics.item("warn", "custom", "/x", " item")]  # noqa: E731
        analytics.ATTENTION_HOOKS.append(hook)
        try:
            items = self.c.api("GET", "/overview").json()["attention"]
            self.assertIn({"severity": "warn", "label": "custom", "href": "/x", "text": " item"},
                          items)
        finally:
            analytics.ATTENTION_HOOKS.remove(hook)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Wazuh's exclusions and burst windows in the client detector (#68)."""

import dataclasses
import datetime
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender.accesslog import Record, normalise_path  # noqa: E402
from defender.clients import ClientDetector  # noqa: E402
from defender.config import ConfigError, parse_config  # noqa: E402

T0 = datetime.datetime(2026, 12, 16, 9, 0, 0, tzinfo=datetime.timezone.utc)


def rec(t, target, status=200, client="203.0.113.7", host="shop.example", method="GET"):
    return Record(T0 + datetime.timedelta(seconds=t), client, host, method, target,
                  normalise_path(target), status, "ua")


def cfg(**over):
    return dataclasses.replace(parse_config(""), **over)


def run(det, recs):
    out = []
    for r in recs:
        out.extend(det.feed(r))
    return out


class TestExclusions(unittest.TestCase):
    def test_editor_session_blocks_nobody(self):
        rng = random.Random(68)
        recs = []
        for i in range(600):   # ten minutes in the block editor, a request a second
            kind = rng.random()
            if kind < 0.4:
                recs.append(rec(i, "/wp-json/wp/v2/posts/12?context=edit", 401))
            elif kind < 0.7:
                recs.append(rec(i, "/wp-json/wp/v2/block-renderer/x%d" % i, 404))
            elif kind < 0.8:
                recs.append(rec(i, "/wp-json/wp/v2/users/me", 401))
            else:
                recs.append(rec(i, "/wp-admin/post.php?post=12&action=edit", 200))
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_known_front_end_bug_pages_block_nobody(self):
        bugs = ["/product/x/undefinedwc/store/v1/cart", "/wp-content/uploads/a-300x200.jpg%20300w",
                "/wp-content/uploads/b-768x512.jpeg%20768w,", "/img/c.png 1024w",
                "/.well-known/assetlinks.json", "/.well-known/apple-app-site-association"]
        recs = [rec(i * 1.0, bugs[i % len(bugs)], 404) for i in range(200)]   # a page load a second
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_a_probe_cannot_dress_up_as_a_bug_url(self):
        targets = ["/.env?x.jpg%%20%d" % i for i in range(30)] + \
                  ["/wp-config.php.bak?a.jpg 1w&%d" % i for i in range(30)] + \
                  ["/.well-known/../xmlrpc%d.php" % i for i in range(30)]
        recs = [rec(i * 1.0, t, 404) for i, t in enumerate(targets)]
        rules = [b.rule for b in run(ClientDetector(cfg()), recs)]
        self.assertTrue(rules and rules[0] in ("unique_404", "errors"), rules)

    def test_ignored_499s_do_not_count_toward_bursts(self):
        c = parse_config("[clients]\nignore = 499:/wp-admin/admin-ajax.php\n")
        recs = [rec(i * 0.4, "/wp-admin/admin-ajax.php", 499) for i in range(25)]
        self.assertEqual(run(ClientDetector(c), recs), [])

    def test_unignored_errors_still_block(self):
        recs = [rec(i, "/wp-json/wc/v3/orders", 403) for i in range(30)]
        self.assertEqual([b.rule for b in run(ClientDetector(cfg()), recs)], ["errors"])
        recs = [rec(i, "/wp-json/wp/v2/posts", 500) for i in range(30)]   # 500 is not excluded
        self.assertEqual([b.rule for b in run(ClientDetector(cfg()), recs)], ["errors"])

    def test_config(self):
        c = parse_config("[clients]\nignore = 403:/private/* /health\n")
        self.assertEqual(c.clients_ignore, ((403, "/private/*"), (None, "/health")))
        self.assertEqual(c.as_ini_dict()["clients"]["ignore"], "403:/private/* /health")
        with self.assertRaises(ConfigError) as ctx:
            parse_config("[clients]\nignore = 200:/x nope\n")
        self.assertIn("clients.ignore", str(ctx.exception))


class TestBursts(unittest.TestCase):
    def test_sixty_dynamic_requests_in_ten_seconds_block(self):
        recs = [rec(i * 9.9 / 60, "/?p=%d" % i) for i in range(60)]
        got = run(ClientDetector(cfg()), recs)
        self.assertEqual([(b.rule, b.count, b.window) for b in got], [("dynamic_burst", 60, 10)])
        self.assertEqual(got[0].reason(), "60 dynamic requests in 10s")

    def test_fifty_nine_do_not(self):
        recs = [rec(i * 9.9 / 59, "/?p=%d" % i) for i in range(59)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_twenty_abandoned_in_ten_seconds_block(self):
        recs = [rec(i * 0.45, "/slow.css", 499) for i in range(20)]   # static: only 499s count
        got = run(ClientDetector(cfg()), recs)
        self.assertEqual([(b.rule, b.count) for b in got], [("abandon_burst", 20)])

    def test_nineteen_abandoned_do_not(self):
        self.assertEqual(run(ClientDetector(cfg()), [rec(i * 0.45, "/a.css", 499)
                                                      for i in range(19)]), [])

    def test_499s_count_toward_the_error_rate(self):
        recs = [rec(i * 1.9, "/a.css", 499) for i in range(30)]   # 30 in 57s, never 20 in 10s
        self.assertEqual([b.rule for b in run(ClientDetector(cfg()), recs)], ["errors"])

    def test_steady_page_traffic_is_not_a_burst(self):
        recs = [rec(i * 0.5, "/?p=%d" % i) for i in range(119)]   # 2/s for a minute
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_burst_off(self):
        recs = [rec(i * 0.1, "/?p=%d" % i) for i in range(70)]
        self.assertEqual(run(ClientDetector(parse_config("[clients]\nburst_window = 0s\n")), recs),
                         [])


if __name__ == "__main__":
    unittest.main()

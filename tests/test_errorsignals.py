#!/usr/bin/env python3
"""Client blocks from nginx error-log signals (#66): deny rules and limit_req."""

import dataclasses
import datetime
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender.clients import ClientDetector  # noqa: E402
from defender.config import parse_config  # noqa: E402
from defender.errorlog import ErrorLogParser  # noqa: E402

UTC = datetime.timezone.utc
P = ErrorLogParser(tz=UTC)

DENY = ('2026/12/16 09:%02d:%02d [error] 31337#31337: *1234 access forbidden by rule, client: %s, '
        'server: shop.example, request: "GET /xmlrpc.php HTTP/1.1", host: "shop.example"')
LIMIT = ('2026/12/16 09:%02d:%02d [warn] 31337#31337: *99 limiting requests, excess: 20.840 by zone '
         '"%s", client: %s, server: shop.example, request: "GET /?s=x HTTP/1.1", '
         'host: "shop.example", referrer: "https://shop.example/"')
DELAY = ('2026/12/16 09:00:01 [warn] 1#1: *2 delaying request, excess: 0.540, by zone "perip", '
         'client: 192.0.2.4, server: shop.example, request: "GET / HTTP/1.1", host: "shop.example"')


def at(t):
    return divmod(int(t), 60)


def deny(t, client="203.0.113.7"):
    return P.parse(DENY % (at(t) + (client,)))


def limit(t, client="203.0.113.7", zone="perip"):
    return P.parse(LIMIT % (at(t) + (zone, client)))


def cfg(**over):
    return dataclasses.replace(parse_config(""), **over)


def run(det, recs):
    out = []
    for r in recs:
        out.extend(det.feed_error(r))
    return out


class TestParser(unittest.TestCase):
    def test_deny_ipv4_and_ipv6(self):
        for client in ("203.0.113.7", "2001:db8::1:2"):
            r = deny(5, client)
            self.assertEqual((r.kind, r.client, r.server, r.path, r.method),
                             ("access_forbidden", client, "shop.example", "/xmlrpc.php", "GET"))
            self.assertEqual(r.time, datetime.datetime(2026, 12, 16, 9, 0, 5, tzinfo=UTC))

    def test_limit_req_ipv4_and_ipv6_with_zone(self):
        for client in ("198.51.100.20", "2001:db8:aa::9"):
            r = limit(3, client, "perip")
            self.assertEqual((r.kind, r.client, r.zone, r.level), ("limit_req", client, "perip", "warn"))
        self.assertEqual(limit(3, zone="sitecap20").zone, "sitecap20")

    def test_delaying_is_not_limiting(self):
        r = P.parse(DELAY)
        self.assertNotEqual(r.kind, "access_forbidden")
        self.assertEqual(run(ClientDetector(cfg()), [r] * 100), [])


class TestDetector(unittest.TestCase):
    def test_deny_threshold_edges(self):
        step = 119 / 20
        self.assertEqual(run(ClientDetector(cfg()), [deny(i * step) for i in range(19)]), [])
        got = run(ClientDetector(cfg()), [deny(i * step) for i in range(20)])
        self.assertEqual([(b.rule, b.count, b.window, b.client) for b in got],
                         [("denied", 20, 120, "203.0.113.7/32")])
        self.assertEqual(got[0].reason(), "20 requests denied by rule in 120s")
        slow = [deny(i * 6.4) for i in range(60)]   # 19 per 120s at most
        self.assertEqual(run(ClientDetector(cfg()), slow), [])

    def test_limit_req_threshold_edges(self):
        self.assertEqual(run(ClientDetector(cfg()), [limit(i * 1.9) for i in range(29)]), [])
        got = run(ClientDetector(cfg()), [limit(i * 1.9) for i in range(30)])
        self.assertEqual([(b.rule, b.count, b.window) for b in got], [("limit_req", 30, 60)])
        slow = [limit(i * 2.1) for i in range(100)]
        self.assertEqual(run(ClientDetector(cfg()), slow), [])

    def test_ipv6_is_counted_per_prefix(self):
        recs = [deny(i, "2001:db8::%x" % i) for i in range(20)]
        self.assertEqual([b.client for b in run(ClientDetector(cfg()), recs)], ["2001:db8::/64"])

    def test_dry_run_lines_do_not_count(self):
        line = LIMIT.replace("limiting requests, excess", "limiting requests, dry run, excess")
        recs = [P.parse(line % (at(i) + ("perip", "203.0.113.7"))) for i in range(60)]
        self.assertEqual(recs[0].kind, "limit_req_dry_run")
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_ignored_zones_do_not_count(self):
        det = ClientDetector(cfg())
        det.ignore_zones = frozenset(["perip"])
        self.assertEqual(run(det, [limit(i) for i in range(60)]), [])
        self.assertEqual(len(run(det, [limit(i, zone="login") for i in range(60)])), 1)

    def test_watch_ignores_perip_at_strict(self):
        from defender import watch
        w = watch.Watcher.__new__(watch.Watcher)
        w.cfg = cfg(clients_mode="enforce")
        w.cdet = ClientDetector(w.cfg)
        for level, ignored in (("normal", frozenset()), ("strict", frozenset(["perip"])),
                               ("lockdown", frozenset(["perip"]))):
            with mock.patch("defender.ipblock.load_state", return_value={"entries": {}}), \
                    mock.patch("defender.ratelimit.load_state",
                               return_value={"level": level, "whitelist": []}):
                w.sync_client_state()
            self.assertEqual(w.cdet.ignore_zones, ignored, level)

    def test_site_cap_zones_do_not_count(self):
        recs = [limit(i, "198.51.100.%d" % (i % 3), "sitecap20") for i in range(200)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_exempt_and_already_blocked(self):
        det = ClientDetector(cfg())
        det.set_exempt(["203.0.113.0/24"])
        self.assertEqual(run(det, [deny(i) for i in range(40)]), [])
        self.assertEqual(run(det, [deny(i, "127.0.0.1") for i in range(40)]), [])
        det = ClientDetector(cfg())
        self.assertEqual(len(run(det, [deny(i) for i in range(60)])), 1)

    def test_configurable(self):
        c = parse_config("[clients]\ndeny_threshold = 5\ndeny_window = 10s\n"
                         "limit_req_threshold = 3\nlimit_req_window = 5s\n")
        self.assertEqual(len(run(ClientDetector(c), [deny(i) for i in range(5)])), 1)
        self.assertEqual(len(run(ClientDetector(c), [limit(i) for i in range(3)])), 1)
        show = c.as_ini_dict()["clients"]
        self.assertEqual((show["deny_threshold"], show["limit_req_window"]), (5, "5s"))


class TestWatch(unittest.TestCase):
    def test_error_lines_reach_the_client_detector(self):
        from defender import watch
        w = watch.Watcher.__new__(watch.Watcher)
        w.cfg = cfg(clients_mode="enforce", load_mode="off")
        w.eparser = P
        w.cdet = ClientDetector(w.cfg)
        w.lctl = mock.Mock()
        w.handle = mock.Mock()
        w.feed_error_line(DENY % (0, 1, "203.0.113.7"))
        w.feed_error_line("  continuation line")
        self.assertEqual(w.handle.call_count, 1)
        w.lctl.feed_error.assert_not_called()
        self.assertTrue(w.wants_error_logs())
        w.cfg = cfg(clients_mode="off", load_mode="off")
        self.assertFalse(w.wants_error_logs())


if __name__ == "__main__":
    unittest.main()

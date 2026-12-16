#!/usr/bin/env python3
"""Unique-404 caps per client and per site (#40)."""

import dataclasses
import datetime
import os
import random
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender.accesslog import Record  # noqa: E402
from defender.clients import ClientBlock, ClientDetector  # noqa: E402
from defender.config import ConfigError, parse_config  # noqa: E402
from defender.pressure import SiteDetector, SitePressure  # noqa: E402

T0 = datetime.datetime(2026, 12, 16, 9, 0, 0, tzinfo=datetime.timezone.utc)
HOST = "shop.example"


def rec(t, path, status=404, client="203.0.113.7", host=HOST):
    return Record(T0 + datetime.timedelta(seconds=t), client, host, "GET", path, path, status, "ua")


def run(det, records):
    out = []
    for r in records:
        out.extend(det.feed(r))
    return out


def cfg(**over):
    return dataclasses.replace(parse_config(""), **over)


def rand_path(rng):
    return "/%08x/%04x.php" % (rng.getrandbits(32), rng.getrandbits(16))


class TestPerClient(unittest.TestCase):
    def test_single_client_random_path_scanner_is_blocked(self):
        rng = random.Random(40)
        ev = run(ClientDetector(cfg()), [rec(i * 2, rand_path(rng)) for i in range(20)])
        self.assertEqual([(e.rule, e.count) for e in ev], [("unique_404", 10)])
        self.assertEqual(ev[0].reason(), "10 distinct 404 paths in 60s")

    def test_nine_distinct_paths_do_not_block(self):
        # 25 misses stay under the error-rate rule (30), so only unique_404 could fire
        ev = run(ClientDetector(cfg()), [rec(i, "/p%d" % (i % 9)) for i in range(25)])
        self.assertEqual(ev, [])

    def test_same_path_repeated_is_one(self):
        self.assertEqual(run(ClientDetector(cfg()), [rec(i, "/gone") for i in range(25)]), [])

    def test_window_slides(self):
        # one new path every 7s: never 10 inside 60s
        self.assertEqual(run(ClientDetector(cfg()), [rec(i * 7, "/p%d" % i) for i in range(40)]), [])

    def test_never_block_paths_do_not_count(self):
        recs = [rec(i, "/wp-json/x/%d" % i) for i in range(20)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_410_counts_and_other_statuses_do_not(self):
        self.assertEqual(len(run(ClientDetector(cfg()), [rec(i, "/p%d" % i, 410) for i in range(10)])), 1)
        self.assertEqual(run(ClientDetector(cfg()), [rec(i, "/p%d" % i, 403) for i in range(20)]), [])

    def test_same_path_on_two_sites_is_two(self):
        recs = [rec(i, "/p%d" % (i // 2), host="s%d.example" % (i % 2)) for i in range(10)]
        self.assertEqual(len(run(ClientDetector(cfg()), recs)), 1)

    def test_missing_static_files_do_not_count(self):
        # a page with a dozen broken images is one visitor, not a scanner
        recs = [rec(i, "/wp-content/uploads/img%d.jpg" % i) for i in range(15)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_memory_per_client_is_bounded(self):
        det = ClientDetector(cfg(clients_unique_404=50, clients_error_threshold=10**6,
                                   clients_dynamic_threshold=10**6))
        det.decide_after = float("inf")      # count without deciding, so nothing is cleared
        rng = random.Random(1)
        for i in range(20000):
            det.feed(rec(i * 0.001, rand_path(rng)))
        c = next(iter(det.clients.values()))
        self.assertLessEqual(len(c.missing), 50)


class TestPerSite(unittest.TestCase):
    def test_static_files_and_exempt_clients_do_not_count(self):
        rng = random.Random(7)
        static = [rec(i * 0.1, "/img/%d.png" % i, client="198.51.100.%d" % (i % 200)) for i in range(100)]
        self.assertEqual(run(SiteDetector(cfg()), static), [])
        cdet = ClientDetector(cfg())
        cdet.set_exempt(["192.0.2.10"])
        monitor = [rec(i * 0.1, rand_path(rng), client="192.0.2.10") for i in range(100)]
        self.assertEqual(run(SiteDetector(cfg(), is_exempt=cdet.is_exempt), monitor), [])
        local = [rec(i * 0.1, rand_path(rng), client="127.0.0.1") for i in range(100)]
        self.assertEqual(run(SiteDetector(cfg(), is_exempt=cdet.is_exempt), local), [])

    def test_raised_is_bounded_by_sites(self):
        det = SiteDetector(cfg(load_unique_404=2), max_sites=5)
        rng = random.Random(9)
        for h in range(50):
            run(det, [rec(h, rand_path(rng), host="h%d.example" % h) for _ in range(2)])
        self.assertLessEqual(len(det.sites), 5)
        self.assertLessEqual(len(det.raised), 5)

    def test_distributed_random_path_flood_raises_pressure_in_first_window(self):
        rng = random.Random(300)
        recs = [rec(i * 0.1, rand_path(rng), client="198.51.%d.%d" % (i // 250, i % 250))
                for i in range(300)]
        clients = ClientDetector(cfg())
        site = SiteDetector(cfg())
        self.assertEqual(run(clients, recs), [])      # no client stands out
        ev = run(site, recs)
        self.assertEqual(len(ev), 1)
        self.assertIsInstance(ev[0], SitePressure)
        self.assertEqual((ev[0].host, ev[0].reason, ev[0].count), (HOST, "unique_404", 50))
        self.assertLess(ev[0].at - T0.timestamp(), 60)

    def test_one_signal_per_window_while_it_lasts(self):
        rng = random.Random(2)
        recs = [rec(i * 0.1, rand_path(rng), client="198.51.0.%d" % (i % 250)) for i in range(1500)]
        ev = run(SiteDetector(cfg()), recs)   # 150s of flood
        self.assertEqual(len(ev), 3)

    def test_sites_are_separate(self):
        recs = [rec(i * 0.1, "/p%d" % i, host="s%d.example" % (i % 2), client="198.51.0.%d" % i)
                for i in range(98)]
        self.assertEqual(run(SiteDetector(cfg()), recs), [])

    def test_memory_is_bounded_at_a_million_paths(self):
        det = SiteDetector(cfg())
        det.decide_after = float("inf")
        rng = random.Random(3)
        for i in range(1_000_000):
            r = Record(T0, "198.51.0.1", HOST, "GET", None, "/%x" % rng.getrandbits(48), 404, "")
            det.feed(r)
        self.assertLessEqual(len(det.sites[HOST]), 50)


class TestNormalTraffic(unittest.TestCase):
    def test_organic_404s_trigger_neither(self):
        rng = random.Random(41)
        broken = ["/old-page/", "/favicon.png", "/apple-touch-icon.png", "/missing.jpg",
                  "/wp-content/uploads/2019/01/gone.jpg", "/blog/typo/"]
        recs = []
        for v in range(500):
            ip = "198.51.%d.%d" % (v // 250, v % 250 + 1)
            t = rng.uniform(0, 600)
            for _ in range(rng.randint(2, 20)):
                recs.append(rec(t, "/page/%d/" % rng.randint(1, 300), 200, ip))
                if rng.random() < 0.15:
                    recs.append(rec(t + 0.2, rng.choice(broken), 404, ip))
                t += rng.uniform(3, 30)
        recs.sort(key=lambda r: r.time)
        self.assertEqual(run(ClientDetector(cfg()), recs), [])
        self.assertEqual(run(SiteDetector(cfg()), recs), [])


class TestConfigAndWiring(unittest.TestCase):
    def test_defaults_and_validation(self):
        c = parse_config("")
        self.assertEqual((c.clients_unique_404, c.load_unique_404, c.load_window), (10, 50, 60))
        with self.assertRaises(ConfigError) as ctx:
            parse_config("[clients]\nunique_404 = 1\n[load]\nunique_404 = x\n")
        self.assertIn("clients.unique_404", str(ctx.exception))
        self.assertIn("load.unique_404", str(ctx.exception))

    def test_watch_writes_site_pressure_event(self):
        from defender import watch
        w = watch.Watcher.__new__(watch.Watcher)
        w.observe, w.breaker_open = False, False
        w.cfg, w.lctl = cfg(), mock.Mock()
        with mock.patch("defender.events.emit") as emit:
            w.handle([SitePressure(HOST, "unique_404", 50, 60, 0.0)])
        args, kw = emit.call_args
        self.assertEqual(args, ("site_pressure",))
        self.assertEqual((kw["host"], kw["hits"], kw["reason"]), (HOST, 50, "unique_404"))

    def test_analyze_reports_site_pressure(self):
        import tempfile
        from defender.analyze import replay
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "access.log")
            with open(path, "w") as fh:
                for i in range(60):
                    t = (T0 + datetime.timedelta(seconds=i * 0.5)).strftime("%d/%b/%Y:%H:%M:%S +0000")
                    fh.write('198.51.0.%d - - [%s] "GET /r%d HTTP/1.1" 404 5 "-" "x"\n' % (i, t, i))
            events, _ = replay(cfg(), [path], lambda p: HOST)
        self.assertEqual([e.reason for e in events if isinstance(e, SitePressure)], ["unique_404"])
        self.assertFalse([e for e in events if isinstance(e, ClientBlock)])


if __name__ == "__main__":
    unittest.main()

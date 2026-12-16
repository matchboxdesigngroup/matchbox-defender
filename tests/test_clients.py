#!/usr/bin/env python3
"""ClientDetector tests: per-client dynamic-request and error-rate blocking (#39)."""

import dataclasses
import datetime
import os
import random
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender.accesslog import Record  # noqa: E402
from defender.clients import ClientBlock, ClientDetector, client_network, is_static  # noqa: E402
from defender.config import ConfigError, parse_config  # noqa: E402

T0 = datetime.datetime(2026, 12, 16, 9, 0, 0, tzinfo=datetime.timezone.utc)
HOST = "shop.example"


def rec(t, path="/product/x/", status=200, client="203.0.113.7", host=HOST, ua="ua"):
    return Record(T0 + datetime.timedelta(seconds=t), client, host, "GET", path, path, status, ua)


def run(det, records):
    out = []
    for r in records:
        out.extend(det.feed(r))
    return out


def cfg(**over):
    return dataclasses.replace(parse_config(""), **over)


class TestHelpers(unittest.TestCase):
    def test_client_network(self):
        self.assertEqual(client_network("203.0.113.7", 64), "203.0.113.7/32")
        self.assertEqual(client_network("2001:db8:1:2::5", 64), "2001:db8:1:2::/64")
        self.assertEqual(client_network("::ffff:203.0.113.7", 64), "203.0.113.7/32")
        self.assertIsNone(client_network("-", 64))
        self.assertIsNone(client_network("unix:", 64))

    def test_is_static(self):
        exts = parse_config("").clients_static
        for path in ("/a.css", "/wp-content/x/y.JPG", "/f.woff2", "/sitemap.xml"):
            self.assertTrue(is_static(path, exts), path)
        for path in ("/", "/shop/", "/?s=x", "/wp-json/wc/store/cart", "/index.php",
                     "/.env", "/product.v2/"):
            self.assertFalse(is_static(path, exts), path)


class TestDynamicRate(unittest.TestCase):
    def test_threshold_minus_one_does_not_block(self):
        self.assertEqual(run(ClientDetector(cfg()), [rec(i * 0.4) for i in range(119)]), [])

    def test_exactly_threshold_blocks(self):
        ev = run(ClientDetector(cfg()), [rec(i * 0.4, "/p/%d/" % i) for i in range(120)])
        self.assertEqual(len(ev), 1)
        d = ev[0]
        self.assertIsInstance(d, ClientBlock)
        self.assertEqual((d.client, d.rule, d.count), ("203.0.113.7/32", "dynamic", 120))
        self.assertEqual(d.hosts, [HOST])
        self.assertEqual(d.sample_paths, ["/p/0/", "/p/1/", "/p/2/"])
        self.assertEqual(d.reason(), "120 dynamic requests in 60s")

    def test_spread_beyond_window_does_not_block(self):
        # 120 requests 0.51s apart span 60.7s: never 120 inside one window
        self.assertEqual(run(ClientDetector(cfg()), [rec(i * 0.51) for i in range(200)]), [])

    def test_static_files_do_not_count(self):
        recs = [rec(i * 0.1, "/wp-content/img/%d.jpg" % i) for i in range(500)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_counts_across_sites(self):
        recs = [rec(i * 0.2, host="site%d.example" % (i % 3)) for i in range(120)]
        ev = run(ClientDetector(cfg()), recs)
        self.assertEqual(len(ev), 1)
        self.assertEqual(sorted(ev[0].hosts), ["site0.example", "site1.example", "site2.example"])

    def test_decided_once_then_quiet(self):
        det = ClientDetector(cfg())
        ev = run(det, [rec(i * 0.1) for i in range(1000)])
        self.assertEqual(len(ev), 1)


class TestErrorRate(unittest.TestCase):
    def test_threshold_edges(self):
        statics = ["/a/%d.png" % (i % 5) for i in range(30)]  # under the unique-404 cap
        self.assertEqual(run(ClientDetector(cfg()), [rec(i, statics[i], 404) for i in range(29)]), [])
        ev = run(ClientDetector(cfg()), [rec(i, statics[i], 404) for i in range(30)])
        self.assertEqual([(e.rule, e.count) for e in ev], [("errors", 30)])

    def test_5xx_and_403_count(self):
        recs = [rec(i, "/x.css", 503 if i % 2 else 403) for i in range(30)]
        self.assertEqual(len(run(ClientDetector(cfg()), recs)), 1)

    def test_mitigated_responses_never_count(self):
        recs = [rec(i * 0.1, "/p/", s) for i, s in enumerate([444, 429] * 300)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_redirects_are_not_errors(self):
        recs = [rec(i, "/x.css", 301) for i in range(100)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])


class TestGrouping(unittest.TestCase):
    def test_ipv6_grouped_by_64(self):
        recs = [rec(i * 0.4, client="2001:db8:1:2::%x" % (i + 1)) for i in range(120)]
        ev = run(ClientDetector(cfg()), recs)
        self.assertEqual([e.client for e in ev], ["2001:db8:1:2::/64"])

    def test_v6_prefix_follows_config(self):
        recs = [rec(i * 0.4, client="2001:db8:1:2::%x" % (i + 1)) for i in range(120)]
        self.assertEqual(run(ClientDetector(cfg(ip_v6_prefix=128)), recs), [])

    def test_separate_ipv4_clients_are_separate(self):
        recs = [rec(i * 0.4, client="203.0.113.%d" % (i % 4)) for i in range(400)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])


class TestSkips(unittest.TestCase):
    def test_never_block_is_skipped(self):
        recs = [rec(i * 0.1, client="10.1.2.3") for i in range(300)]
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_rate_whitelist_is_skipped(self):
        det = ClientDetector(cfg())
        det.set_exempt(["203.0.113.0/24", "not-a-net"])
        self.assertEqual(run(det, [rec(i * 0.1) for i in range(300)]), [])

    def test_already_blocked_is_skipped(self):
        det = ClientDetector(cfg())
        det.set_blocked({"203.0.113.0/24": None})
        self.assertEqual(run(det, [rec(i * 0.1) for i in range(300)]), [])

    def test_expired_block_counts_again(self):
        det = ClientDetector(cfg())
        det.set_blocked({"203.0.113.7/32": T0.timestamp() + 5})
        ev = run(det, [rec(5 + i * 0.1) for i in range(120)])
        self.assertEqual(len(ev), 1)

    def test_decision_survives_state_sync(self):
        # A client a guard refused must not be re-decided on the next request
        # just because the state sync found no block for it.
        det = ClientDetector(cfg())
        self.assertEqual(len(run(det, [rec(i * 0.1) for i in range(120)])), 1)
        det.set_blocked({})
        self.assertEqual(run(det, [rec(20 + i * 0.1) for i in range(300)]), [])
        # ...until clients.duration (1h) has passed
        self.assertEqual(len(run(det, [rec(3700 + i * 0.1) for i in range(120)])), 1)

    def test_backfill_seeds_but_does_not_decide(self):
        det = ClientDetector(cfg())
        det.decide_after = T0.timestamp() + 100
        self.assertEqual(run(det, [rec(i * 0.1) for i in range(300)]), [])


class TestNormalTraffic(unittest.TestCase):
    def test_busy_site_blocks_nobody(self):
        # 400 visitors over 10 minutes, each a page every few seconds with its
        # assets, a few 404s, and a 444/429 now and then.
        rng = random.Random(39)
        recs = []
        for v in range(400):
            ip = "198.51.%d.%d" % (v // 250, v % 250 + 1)
            t = rng.uniform(0, 540)
            for _ in range(rng.randint(3, 40)):
                recs.append(rec(t, "/page/%d/" % rng.randint(1, 500), 200, ip))
                for a in range(rng.randint(5, 25)):
                    recs.append(rec(t + 0.01 * a, "/wp-content/a/%d.js" % a, 200, ip))
                if rng.random() < 0.1:
                    recs.append(rec(t + 0.3, "/missing.png", 404, ip))
                t += rng.uniform(2, 20)
        recs.sort(key=lambda r: r.time)
        self.assertEqual(run(ClientDetector(cfg()), recs), [])

    def test_memory_is_bounded(self):
        det = ClientDetector(cfg(), max_clients=1000)
        run(det, [rec(i * 0.001, client="198.18.%d.%d" % (i // 250, i % 250))
                  for i in range(20000)])
        self.assertLessEqual(len(det.clients), 1000)
        self.assertGreater(det.evictions, 0)


class TestConfig(unittest.TestCase):
    def test_defaults(self):
        c = parse_config("")
        self.assertEqual((c.clients_mode, c.clients_window, c.clients_dynamic_threshold,
                          c.clients_error_threshold, c.clients_duration),
                         ("observe", 60, 120, 30, 3600))
        self.assertIn("css", c.clients_static)

    def test_overrides_and_show(self):
        c = parse_config("[clients]\nmode = enforce\nwindow = 2m\nstatic = .CSS js\n")
        self.assertEqual((c.clients_mode, c.clients_window), ("enforce", 120))
        self.assertEqual(c.clients_static, frozenset({"css", "js"}))
        self.assertEqual(c.as_ini_dict()["clients"]["mode"], "enforce")

    def test_invalid(self):
        with self.assertRaises(ConfigError) as ctx:
            parse_config("[clients]\nmode = maybe\ndynamic_threshold = 1\nduration = 0\n")
        msg = str(ctx.exception)
        for part in ("clients.mode", "clients.dynamic_threshold", "clients.duration"):
            self.assertIn(part, msg)


class TestWatchIntegration(unittest.TestCase):
    def _watcher(self, observe=False, mode="enforce"):
        from defender import watch
        w = watch.Watcher.__new__(watch.Watcher)
        w.cfg = cfg(clients_mode=mode)
        w.observe = observe
        w.cdet = ClientDetector(w.cfg)
        w.breaker_open = False
        w.pending = []
        w.client_pending = []
        w.last_client_apply = 0.0
        return w

    def _decision(self, client="203.0.113.7/32"):
        return ClientBlock(client, "dynamic", 120, 60, 0.0, 100.0, [HOST], ["/"], [])

    def _flush(self, w, statuses, now=1000.0):
        results = iter(statuses)
        with mock.patch("defender.ipblock.block",
                        side_effect=lambda *a, **k: {"status": next(results)}) as blk, \
                mock.patch("defender.ipblock._dump_for_guards", return_value="DUMP") as dump, \
                mock.patch("defender.ipblock.reload_pending") as reload_, \
                mock.patch.object(w, "sync_client_state") as sync:
            w.flush_clients(now)
        return blk, dump, reload_, sync

    def test_enforce_batches_into_one_reload(self):
        w = self._watcher()
        w.handle([self._decision(), self._decision("198.51.100.1/32")])
        blk, dump, reload_, sync = self._flush(w, ["blocked", "blocked"])
        self.assertEqual(blk.call_count, 2)
        dump.assert_called_once()
        args, kw = blk.call_args_list[0]
        self.assertEqual(args, ("203.0.113.7/32",))
        self.assertEqual((kw["ttl"], kw["source"], kw["observe"], kw["defer"], kw["dump"]),
                         (3600, "auto", False, True, "DUMP"))
        self.assertIn("120 dynamic requests in 60s", kw["reason"])
        reload_.assert_called_once()
        sync.assert_called_once()
        self.assertEqual(w.client_pending, [])

    def test_enforce_waits_for_reload_interval(self):
        w = self._watcher()
        w.last_client_apply = 995.0
        w.handle([self._decision()])
        blk, _, _, _ = self._flush(w, ["blocked"])
        blk.assert_not_called()
        self.assertEqual(len(w.client_pending), 1)

    def test_nothing_staged_means_no_reload(self):
        w = self._watcher()
        w.handle([self._decision()])
        _, _, reload_, _ = self._flush(w, ["refused"])
        reload_.assert_not_called()

    def test_observe_mode_and_flag(self):
        for observe, mode in ((False, "observe"), (True, "enforce")):
            w = self._watcher(observe=observe, mode=mode)
            w.handle([self._decision()])
            blk, _, reload_, _ = self._flush(w, ["observe"])
            self.assertTrue(blk.call_args[1]["observe"])
            self.assertFalse(blk.call_args[1]["defer"])
            reload_.assert_not_called()

    def test_failed_or_breaker_retries_after_a_window(self):
        for status in ("failed", "circuit_breaker"):
            w = self._watcher()
            w.handle([self._decision()])
            self._flush(w, [status])
            net = next(iter(w.cdet.decided))
            self.assertEqual(w.cdet.decided[net], 160.0, status)

    def test_off_mode_feeds_nothing(self):
        w = self._watcher(mode="off")
        w.det = SimpleNamespace(feed=lambda r: [])
        w.sdet = SimpleNamespace(feed=lambda r: [])
        w.sigdet = SimpleNamespace(feed=lambda r: [])
        w.cdet = mock.Mock()
        w.lctl = mock.Mock()
        w.feed(rec(0))
        w.cdet.feed.assert_not_called()


class TestReviewFixes(unittest.TestCase):
    def test_versioned_assets_are_static(self):
        exts = parse_config("").clients_static
        self.assertTrue(is_static("/wp-includes/js/jquery.min.js?ver=3.7.1", exts))
        self.assertFalse(is_static("/page/?file=x.css", exts))

    def test_expired_decisions_are_purged(self):
        det = ClientDetector(cfg(clients_duration=60))
        for n in range(50):
            det.mark_blocked("198.18.0.%d" % n, T0.timestamp() + 10)
        self.assertEqual(len(det.decided), 50)
        run(det, [rec(20)])
        self.assertEqual(len(det.decided), 0)

    def test_wide_block_covers_by_supernet_lookup(self):
        det = ClientDetector(cfg())
        det.set_blocked({"203.0.0.0/16": None, "2001:db8::/48": T0.timestamp() + 30})
        self.assertEqual(run(det, [rec(i * 0.1) for i in range(300)]), [])
        v6 = [rec(i * 0.1, client="2001:db8:0:5::%x" % (i + 1)) for i in range(150)]
        self.assertEqual(run(det, v6), [])
        later = [rec(40 + i * 0.1, client="2001:db8:0:5::%x" % (i + 1)) for i in range(150)]
        self.assertEqual(len(run(det, later)), 1)  # the /48 expired at +30s


class TestAnalyze(unittest.TestCase):
    def test_replay_reports_client_blocks(self):
        import tempfile
        from defender.analyze import replay
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "access.log")
            with open(path, "w") as fh:
                for i in range(130):
                    t = (T0 + datetime.timedelta(seconds=i * 0.3)).strftime("%d/%b/%Y:%H:%M:%S +0000")
                    fh.write('203.0.113.9 - - [%s] "GET /?s=%d HTTP/1.1" 200 5 "-" "bot"\n' % (t, i))
            events, _ = replay(cfg(), [path], lambda p: HOST)
        blocks = [e for e in events if isinstance(e, ClientBlock)]
        self.assertEqual([(b.client, b.rule) for b in blocks], [("203.0.113.9/32", "dynamic")])

    def test_replay_skips_clients_when_off(self):
        import tempfile
        from defender.analyze import replay
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "access.log")
            with open(path, "w") as fh:
                for i in range(130):
                    t = (T0 + datetime.timedelta(seconds=i * 0.3)).strftime("%d/%b/%Y:%H:%M:%S +0000")
                    fh.write('203.0.113.9 - - [%s] "GET / HTTP/1.1" 200 5 "-" "bot"\n' % t)
            events, _ = replay(cfg(clients_mode="off"), [path], lambda p: HOST)
        self.assertFalse([e for e in events if isinstance(e, ClientBlock)])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Detector tests, including a synthetic replay shaped like the Blueprint Coffee incident."""

import dataclasses
import datetime
import os
import random
import sys
import tracemalloc
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender.accesslog import Record  # noqa: E402
from defender.config import parse_config  # noqa: E402
from defender.detector import BlockDecision, Detector, StateChanged, Suppressed  # noqa: E402

T0 = datetime.datetime(2026, 12, 8, 5, 12, 0, tzinfo=datetime.timezone.utc)
HOST = "blueprintcoffee.com"


def rec(t, path, status, client="1.1.1.1", host=HOST, ua="ua"):
    return Record(T0 + datetime.timedelta(seconds=t), client, host, "GET", path, path, status, ua)


def run(det, records):
    events = []
    for r in records:
        events.extend(det.feed(r))
    return events


def kinds(events, cls):
    return [e for e in events if isinstance(e, cls)]


def cfg(**over):
    # The detector tests are written for threshold 5, whatever the shipped default.
    base = dataclasses.replace(parse_config(""), threshold=5)
    return dataclasses.replace(base, **over)


class TestThreshold(unittest.TestCase):
    def test_threshold_minus_one_does_not_block(self):
        ev = run(Detector(cfg()), [rec(i, "/gone", 404, "c%d" % i) for i in range(4)])
        self.assertEqual(ev, [])

    def test_exactly_threshold_blocks(self):
        ev = run(Detector(cfg()), [rec(i, "/gone", 404, "c%d" % i, ua="ua%d" % i) for i in range(5)])
        self.assertEqual(len(ev), 1)
        d = ev[0]
        self.assertIsInstance(d, BlockDecision)
        self.assertEqual((d.host, d.path, d.hits, d.clients), (HOST, "/gone", 5, 5))
        self.assertEqual(d.first_seen, T0.timestamp())
        self.assertEqual(d.triggered_at, T0.timestamp() + 4)
        self.assertEqual(d.sample_user_agents, ["ua0", "ua1", "ua2"])

    def test_hits_spread_just_outside_window(self):
        # 5 hits, 15s apart: the first falls out exactly at the 60s boundary
        ev = run(Detector(cfg()), [rec(i * 15, "/gone", 404) for i in range(5)])
        self.assertEqual(ev, [])
        ev = run(Detector(cfg()), [rec(i * 14.9, "/gone", 404) for i in range(5)])
        self.assertEqual(len(kinds(ev, BlockDecision)), 1)

    def test_min_clients(self):
        d = Detector(cfg(min_clients=3))
        self.assertEqual(run(d, [rec(i, "/gone", 404, "c%d" % (i % 2)) for i in range(8)]), [])
        self.assertEqual(len(kinds(d.feed(rec(9, "/gone", 404, "c9")), BlockDecision)), 1)

    def test_noisy_client_does_not_hide_others(self):
        d = Detector(cfg(min_clients=4, threshold=5))
        recs = [rec(0, "/g", 404, "a"), rec(0.1, "/g", 404, "b")] + \
               [rec(1 + i * 0.01, "/g", 404, "noisy") for i in range(100)]
        self.assertEqual(run(d, recs), [])  # only 3 distinct clients so far
        ev = run(d, [rec(3, "/g", 404, "d")])
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0].hits, ev[0].clients, ev[0].first_seen), (103, 4, T0.timestamp()))

    def test_only_configured_statuses_count(self):
        ev = run(Detector(cfg()), [rec(i, "/x", s) for i, s in enumerate([403, 401, 429, 444, 400, 500])])
        self.assertEqual(ev, [])
        ev = run(Detector(cfg()), [rec(i, "/x", 410) for i in range(5)])
        self.assertEqual(len(ev), 1)

    def test_hosts_are_separate(self):
        recs = [rec(i, "/gone", 404, host="a.com" if i % 2 else "b.com") for i in range(8)]
        self.assertEqual(run(Detector(cfg()), recs), [])

    def test_unattributed_records_ignored(self):
        self.assertEqual(run(Detector(cfg()), [rec(i, "/g", 404, host=None) for i in range(9)]), [])


class TestGuards(unittest.TestCase):
    def test_never_block(self):
        ev = run(Detector(cfg()), [rec(i, "/wp-admin/x.php", 404) for i in range(7)])
        self.assertEqual([(e.reason, e.hits) for e in ev], [("never_block", 5)])

    def test_pinned(self):
        d = Detector(cfg())
        d.pinned = {(HOST, "/p"): T0.timestamp() + 100}
        self.assertEqual([e.reason for e in run(d, [rec(i, "/p", 404) for i in range(5)])], ["pinned"])
        self.assertEqual(len(kinds(run(d, [rec(200 + i, "/p", 404) for i in range(5)]), BlockDecision)), 1)

    def test_sync_from_state(self):
        d = Detector(cfg())
        d.sync_from_state({"blocks": {HOST + "/b": {"host": HOST, "path": "/b",
                                                    "expires": "2999-01-01T00:00:00Z"}},
                           "pins": {HOST + "/p": "2999-01-01T00:00:00Z"}})
        self.assertTrue(d.is_blocked((HOST, "/b"), T0.timestamp()))
        self.assertEqual([e.reason for e in run(d, [rec(i, "/p", 404) for i in range(5)])], ["pinned"])

    def test_recent_success(self):
        recs = [rec(0, "/page", 200)] + [rec(1 + i, "/page", 404) for i in range(4)]
        ev = run(Detector(cfg(state_change_after=10)), recs + [rec(6, "/page", 404)])
        self.assertEqual([e.reason for e in kinds(ev, Suppressed)], ["recent_success"])
        self.assertEqual(kinds(ev, BlockDecision), [])

    def test_recent_success_expires(self):
        recs = [rec(0, "/page", 200)] + [rec(3601 + i, "/page", 404) for i in range(5)]
        ev = run(Detector(cfg(state_change_after=10)), recs)
        self.assertEqual(len(kinds(ev, BlockDecision)), 1)

    def test_circuit_breaker(self):
        d = Detector(cfg(max_new_per_minute=2))
        recs = [rec(p + i * 0.1, "/p%d" % p, 404) for p in range(4) for i in range(5)]
        ev = run(d, sorted(recs, key=lambda r: r.time))
        self.assertEqual(len(kinds(ev, BlockDecision)), 2)
        self.assertEqual({e.reason for e in kinds(ev, Suppressed)}, {"circuit_breaker"})

    def test_max_paths(self):
        d = Detector(cfg(max_paths=1))
        d.set_blocked({("x.com", "/old"): None})
        ev = run(d, [rec(i, "/new", 404) for i in range(5)])
        self.assertEqual([e.reason for e in ev], ["max_paths"])

    def test_suppressed_not_repeated_within_window(self):
        ev = run(Detector(cfg()), [rec(i, "/wp-login.php", 404) for i in range(30)])
        self.assertEqual(len(ev), 1)

    def test_self_caused_404s_do_not_count(self):
        d = Detector(cfg(duration=600))
        ev = run(d, [rec(i, "/gone", 404) for i in range(20)])
        self.assertEqual(len(ev), 1)  # blocked once, its own 404s ignored
        self.assertTrue(d.is_blocked((HOST, "/gone"), T0.timestamp() + 30))
        # after expiry the path can trip again
        ev = run(d, [rec(700 + i, "/gone", 404) for i in range(5)])
        self.assertEqual(len(kinds(ev, BlockDecision)), 1)

    def test_externally_blocked_path_ignored(self):
        d = Detector(cfg())
        d.set_blocked({(HOST, "/gone"): None})
        self.assertEqual(run(d, [rec(i, "/gone", 404) for i in range(10)]), [])


class TestConditional499(unittest.TestCase):
    def test_499_after_404_counts(self):
        recs = [rec(0, "/gone", 404)] + [rec(1 + i, "/gone", 499) for i in range(4)]
        self.assertEqual(len(kinds(run(Detector(cfg()), recs), BlockDecision)), 1)

    def test_499_without_prior_404_ignored(self):
        recs = [rec(i, "/slow", 499) for i in range(10)]
        self.assertEqual(run(Detector(cfg()), recs), [])

    def test_499_after_old_404_ignored(self):
        recs = [rec(0, "/gone", 404)] + [rec(61 + i, "/gone", 499) for i in range(10)]
        self.assertEqual(run(Detector(cfg()), recs), [])

    def test_499_on_recently_successful_path_ignored(self):
        recs = [rec(0, "/real", 200), rec(1, "/real", 404)] + \
               [rec(2 + i, "/real", 499) for i in range(10)]
        self.assertEqual(kinds(run(Detector(cfg()), recs), BlockDecision), [])

    def test_count_499_off(self):
        recs = [rec(0, "/gone", 404)] + [rec(1 + i, "/gone", 499) for i in range(10)]
        self.assertEqual(run(Detector(cfg(count_499="off")), recs), [])


class TestStateChange(unittest.TestCase):
    def test_removed_page_blocks_after_run(self):
        recs = [rec(0, "/removed", 200)] + [rec(10 + i, "/removed", 404) for i in range(5)]
        ev = run(Detector(cfg()), recs)
        sc = kinds(ev, StateChanged)
        self.assertEqual(len(sc), 1)
        self.assertEqual((sc[0].run_length, sc[0].last_success), (5, T0.timestamp()))
        self.assertEqual(len(kinds(ev, BlockDecision)), 1)

    def test_200_resets_run(self):
        recs = [rec(0, "/p", 200)] + [rec(1 + i, "/p", 404) for i in range(4)] + \
               [rec(6, "/p", 200)] + [rec(7 + i, "/p", 404) for i in range(4)]
        ev = run(Detector(cfg()), recs)
        self.assertEqual(kinds(ev, BlockDecision), [])
        self.assertEqual(kinds(ev, StateChanged), [])

    def test_alternating_never_blocks(self):
        recs = [rec(i, "/flaky", 200 if i % 2 else 404) for i in range(200)]
        self.assertEqual(kinds(run(Detector(cfg()), recs), BlockDecision), [])

    def test_499_does_not_lengthen_run(self):
        recs = [rec(0, "/p", 200)] + [rec(1 + i, "/p", 404) for i in range(4)] + \
               [rec(10 + i, "/p", 499) for i in range(10)]
        ev = run(Detector(cfg()), recs)
        self.assertEqual(kinds(ev, StateChanged), [])
        self.assertEqual(kinds(ev, BlockDecision), [])


class TestMemory(unittest.TestCase):
    def test_random_path_scanner(self):
        d = Detector(cfg(), max_keys=20_000)
        tracemalloc.start()
        for i in range(100_000):
            d.feed(rec(i * 0.0001, "/rand/%08x" % random.getrandbits(32), 404, "6.6.6.6"))
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertEqual(d.blocked, {})
        self.assertLessEqual(len(d.tracks), 20_000)
        self.assertGreater(d.evictions, 0)
        self.assertLess(peak, 64 * 1024 * 1024)

    def test_idle_keys_evicted(self):
        d = Detector(cfg())
        d.feed(rec(0, "/a", 404))
        d.feed(rec(120, "/b", 404))
        self.assertEqual(list(d.tracks), [(HOST, "/b")])


class TestIncidentReplay(unittest.TestCase):
    """247 clients, <=6 requests each, ~30 dead paths, 296 404s over ~4 minutes,
    then a saturation phase where the dead paths log only 499s, all mixed with
    normal traffic to real pages and the odd organic 404."""

    def build(self):
        rnd = random.Random(1208)
        dead = ["/product/dead-%02d/" % i for i in range(30)]
        real = ["/", "/shop/", "/product/espresso/", "/product/beans/", "/cart/"]
        clients = ["10.%d.%d.%d" % (i // 65536, (i // 256) % 256, i % 256 + 1) for i in range(247)]
        budget = {c: rnd.randint(1, 6) for c in clients}
        recs = []
        # Background traffic for 10 minutes before and during the flood.
        for s in range(-300, 600, 2):
            recs.append(rec(s, rnd.choice(real), 200, "192.0.2.%d" % rnd.randint(1, 50)))
        for s in range(-300, 600, 45):  # organic 404s, scattered over many paths
            recs.append(rec(s, "/typo-%d" % s, 404, "198.51.100.%d" % rnd.randint(1, 9)))
        # The flood: 296 404s, front-loaded as a botnet ramps up (workers
        # saturated within seconds), spread over ~4 minutes.
        pool = [c for c in clients for _ in range(budget[c])]
        rnd.shuffle(pool)
        n404 = 296
        for i in range(n404):
            t = 240 * (i / n404) ** 2.2   # dense at the start, thinning out
            recs.append(rec(t, dead[i % 30], 404, pool[i % len(pool)], ua="bot/%d" % (i % 7)))
        # Saturation: 404s stop, dead paths show only 499s.
        for i in range(300):
            recs.append(rec(250 + i, dead[i % 30], 499, pool[(i * 7) % len(pool)]))
        recs.sort(key=lambda r: r.time)
        per_client = {}
        for r in recs:
            if r.path in dead:
                per_client[r.client] = per_client.get(r.client, 0) + (r.status == 404)
        self.assertLessEqual(max(per_client.values()), 6)
        return dead, real, recs

    def test_replay(self):
        dead, real, recs = self.build()
        ev = run(Detector(parse_config("")), recs)
        blocks = {d.path: d.triggered_at - T0.timestamp() for d in kinds(ev, BlockDecision)}
        self.assertEqual(set(blocks), set(dead))
        self.assertLess(max(blocks.values()), 60, blocks)
        for path in real:
            self.assertNotIn(path, blocks)
        self.assertFalse(any(p.startswith("/typo") for p in blocks))

    def test_saturation_499s_count(self):
        dead, _, recs = self.build()
        # Drop most 404s: each dead path logs one 404 then only 499s.
        seen, trimmed = set(), []
        for r in recs:
            if r.path in dead and r.status == 404:
                if r.path in seen:
                    continue
                seen.add(r.path)
                trimmed.append(r)
                for k in range(4):
                    trimmed.append(rec(r.time.timestamp() - T0.timestamp() + 1 + k, r.path, 499,
                                       "203.0.113.%d" % k))
            else:
                trimmed.append(r)
        trimmed.sort(key=lambda r: r.time)
        ev = run(Detector(parse_config("")), trimmed)
        self.assertEqual({d.path for d in kinds(ev, BlockDecision)}, set(dead))


if __name__ == "__main__":
    unittest.main(verbosity=1)

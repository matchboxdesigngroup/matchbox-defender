#!/usr/bin/env python3
"""PHP-FPM saturation as a load signal (#67)."""

import dataclasses
import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender import fpmlog  # noqa: E402
from defender.config import parse_config  # noqa: E402
from defender.loadctl import LoadController  # noqa: E402

UTC = datetime.timezone.utc
T0 = datetime.datetime(2026, 12, 16, 9, 0, 0, tzinfo=UTC)
MAX = ("[16-Dec-2026 %s] WARNING: [pool %s] server reached pm.max_children setting (5), "
       "consider raising it")
BUSY = ("[16-Dec-2026 %s] WARNING: [pool %s] seems busy (you may need to increase "
        "pm.start_servers, or pm.min/max_spare_servers), spawning 8 children, there are 0 idle, "
        "and 12 total children")
OTHER = "[16-Dec-2026 09:00:00] NOTICE: [pool www] child 1234 started"


def clock(t):
    d = T0 + datetime.timedelta(seconds=t)
    return d.strftime("%H:%M:%S")


def cfg(**over):
    return dataclasses.replace(parse_config(""), **over)


class TestParser(unittest.TestCase):
    def test_real_lines(self):
        e = fpmlog.parse(MAX % ("09:00:05", "shop_example"), UTC)
        self.assertEqual((e.pool, e.kind, e.time), ("shop_example", "max_children",
                                                    T0 + datetime.timedelta(seconds=5)))
        e = fpmlog.parse(BUSY % ("09:00:05", "www"), UTC)
        self.assertEqual((e.pool, e.kind), ("www", "busy"))
        self.assertIsNone(fpmlog.parse(OTHER, UTC))
        self.assertIsNone(fpmlog.parse("garbage", UTC))
        # FPM 8 can log fractions of a second
        e = fpmlog.parse("[16-Dec-2026 09:00:05.123] WARNING: [pool a] server reached "
                         "pm.max_children setting (5), consider raising it", UTC)
        self.assertEqual(e.kind, "max_children")

    def test_pool_to_site(self):
        sites = {"shop.example", "blog.example", "www.coffee.example"}
        for pool, want in (("shop_example", ["shop.example"]), ("shopexample", ["shop.example"]),
                           ("shop", ["shop.example"]), ("blog-example", ["blog.example"]),
                           ("coffee_example", ["www.coffee.example"]),
                           ("www", sorted(sites)), ("shared", sorted(sites))):
            self.assertEqual(fpmlog.sites_for_pool(pool, sites), want, pool)

    def test_config(self):
        c = parse_config("[logs]\nfpm = /var/log/php8.2-fpm.log /var/log/php8.3-fpm.log\n")
        self.assertEqual(c.fpm, ("/var/log/php8.2-fpm.log", "/var/log/php8.3-fpm.log"))
        self.assertEqual(parse_config("").fpm, ("/var/log/php*-fpm.log",))


class TestReplay(unittest.TestCase):
    def replay(self, ctl, seconds, lines_at):
        steps = []
        for t in range(seconds):
            for line in lines_at(t):
                ctl.feed_fpm(fpmlog.parse(line, UTC))
            steps += [(t + 1, s.action, s.host) for s in ctl.tick(T0.timestamp() + t + 1)]
        return steps

    def test_max_children_alone_escalates_and_absence_calms(self):
        c = cfg()
        ctl = LoadController(c)
        ctl.names = ({"shop.example", "blog.example"}, {})

        def lines(t):   # FPM warns once per episode: saturated at 09:00:00 and 09:02:00
            return [MAX % (clock(t), "shop_example")] if t in (0, 120) else []
        steps = self.replay(ctl, 300 + 2 * c.load_calm + 300, lines)
        self.assertEqual([(a, h) for _, a, h in steps],
                         [("cap", "shop.example"), ("level_up", "shop.example"),
                          ("level_down", "shop.example"), ("uncap", "shop.example")])
        cap_t, up_t, down_t, uncap_t = [t for t, _, _ in steps]
        self.assertEqual(cap_t, c.load_sustain + 1)
        self.assertEqual(up_t - cap_t, c.load_sustain)
        last = 120 + ctl.fpm_hold()      # last warning + the hold
        self.assertGreaterEqual(down_t, last + c.load_calm)
        self.assertLessEqual(down_t, last + c.load_calm + 2)
        self.assertEqual(uncap_t - down_t, c.load_calm)

    def test_shared_pool_counts_for_the_busiest_site_only(self):
        from defender.accesslog import Record
        ctl = LoadController(cfg())
        ctl.names = ({"a.example", "b.example", "c.example"}, {})
        for i in range(50):
            ctl.feed(Record(T0 + datetime.timedelta(seconds=i * 0.1), "192.0.2.1", "b.example",
                            "GET", "/", "/", 200, "ua"))
        ctl.feed(Record(T0, "192.0.2.1", "a.example", "GET", "/", "/", 200, "ua"))
        ctl.feed_fpm(fpmlog.parse(MAX % ("09:00:05", "www"), UTC))
        now = T0.timestamp() + 6
        self.assertEqual([ctl.signals(h, now) for h in ("a.example", "b.example", "c.example")],
                         [0, 20, 0])

    def test_no_site_names_no_signal(self):
        ctl = LoadController(cfg())
        ctl.feed_fpm(fpmlog.parse(MAX % ("09:00:00", "www"), UTC))
        self.assertEqual(dict(ctl.sites), {})

    def test_busy_alone_does_not_escalate(self):
        ctl = LoadController(cfg())
        ctl.names = ({"shop.example"}, {})
        steps = self.replay(ctl, 1200, lambda t: [BUSY % (clock(t), "shop")] * 3)   # 3 a second
        self.assertEqual(steps, [])


if __name__ == "__main__":
    unittest.main()

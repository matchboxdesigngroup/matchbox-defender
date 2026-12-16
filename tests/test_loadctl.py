#!/usr/bin/env python3
"""The load controller (#42): replayed floods and peaks, and watch's steps."""

import dataclasses
import datetime
import os
import random
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender.accesslog import Record  # noqa: E402
from defender.config import ConfigError, parse_config  # noqa: E402
from defender.errorlog import ErrorLogParser  # noqa: E402
from defender.loadctl import LoadController, LoadStep  # noqa: E402
from defender.pressure import SitePressure  # noqa: E402

T0 = datetime.datetime(2026, 12, 16, 9, 0, 0, tzinfo=datetime.timezone.utc)
HOST = "shop.example"


def cfg(**over):
    return dataclasses.replace(parse_config(""), **over)


def rec(t, status, client="203.0.113.7", host=HOST, path="/"):
    return Record(T0 + datetime.timedelta(seconds=t), client, host, "GET", path, path, status, "ua")


def replay(ctl, seconds, per_second):
    """per_second(t) -> records for second t. Ticks once a second like watch.
    -> [(seconds since T0, LoadStep)]."""
    steps = []
    for t in range(seconds):
        for r in per_second(t):
            ctl.feed(r)
        steps += [(round(s.at - T0.timestamp()), s) for s in ctl.tick(T0.timestamp() + t + 1)]
    return steps


def flood(start, end, rng):
    """Normal traffic, plus 300 clients hammering uncached pages between start
    and end. PHP saturates: most flood requests end 499 (gave up) or 504."""
    def per_second(t):
        recs = [rec(t, 200, "198.51.100.%d" % rng.randint(1, 50)) for _ in range(10)]
        if start <= t < end:
            for i in range(60):
                client = "192.0.2.%d" % (i * 5 % 250) if i < 50 else "10.9.%d.1" % (i % 300)
                status = rng.choice((200, 200, 499, 499, 504, 502))
                recs.append(rec(t, status, client, path="/?p=%d" % rng.randint(1, 10**6)))
        return recs
    return per_second


class TestReplay(unittest.TestCase):
    def test_flood_is_capped_within_two_minutes_and_released_after_calm(self):
        c = cfg()
        ctl = LoadController(c)
        steps = replay(ctl, 3600, flood(300, 900, random.Random(42)))
        actions = [(t, s.action) for t, s in steps]
        self.assertEqual([a for _, a in actions], ["cap", "level_up", "level_down", "uncap"])
        cap_t = actions[0][0]
        self.assertLessEqual(cap_t - 300, 120)
        self.assertEqual(actions[1][0] - cap_t, c.load_sustain)
        down_t, uncap_t = actions[2][0], actions[3][0]
        self.assertGreaterEqual(down_t, 900 + c.load_calm)
        self.assertLessEqual(down_t, 900 + c.load_calm + 120)
        self.assertEqual(uncap_t - down_t, c.load_calm)
        self.assertEqual(ctl.stage(HOST), 0)
        self.assertIn("bad responses/min", steps[0][1].reason(c))
        self.assertIn("calm", steps[3][1].reason(c))

    def test_normal_peak_does_not_escalate(self):
        rng = random.Random(7)

        def peak(t):
            # 40 req/s at the peak, 0.3% errors (about 7/min), a few 499s
            n = 40 if 600 <= t < 2400 else 10
            return [rec(t, 500 if rng.random() < 0.002 else 499 if rng.random() < 0.001
                        else 200, "198.51.100.%d" % rng.randint(1, 250)) for _ in range(n)]
        self.assertEqual(replay(LoadController(cfg()), 3600, peak), [])

    def test_brief_spike_under_sustain_does_not_escalate(self):
        rng = random.Random(3)
        steps = replay(LoadController(cfg()), 600, flood(100, 140, rng))
        self.assertEqual(steps, [])

    def test_upstream_timeouts_and_pressure_count(self):
        ctl = LoadController(cfg())
        p = ErrorLogParser(tz=datetime.timezone.utc)
        line = ("2026/12/16 09:00:%02d [error] 123#0: *9 upstream timed out (110: Connection "
                "timed out) while reading response header from upstream, client: 192.0.2.1, "
                "server: shop.example, request: \"GET / HTTP/1.1\", upstream: "
                "\"fastcgi://unix:/run/php.sock\", host: \"shop.example\"")
        for s in range(25):
            ctl.feed_error(p.parse(line % s))
        # the last 15s window holds 14 of them (seconds 11-24): 56/min
        self.assertEqual(ctl.signals(HOST, T0.timestamp() + 25), 56)
        ctl.feed_error(p.parse(line.replace("upstream timed out", "open() failed") % 24))
        self.assertEqual(ctl.signals(HOST, T0.timestamp() + 25), 56)
        ctl2 = LoadController(cfg())
        ctl2.feed_pressure(SitePressure("b.example", "unique_404", 50, 60, T0.timestamp()))
        self.assertEqual(ctl2.signals("b.example", T0.timestamp() + 59), 20)
        self.assertEqual(ctl2.signals("b.example", T0.timestamp() + 76), 0)

    def test_pressure_alone_escalates_while_it_lasts(self):
        ctl = LoadController(cfg())
        steps = []
        for t in range(400):
            if t % 60 == 0 and t < 200:
                ctl.feed_pressure(SitePressure(HOST, "unique_404", 50, 60, T0.timestamp() + t))
            steps += [s.action for s in ctl.tick(T0.timestamp() + t + 1)]
        self.assertEqual(steps[:2], ["cap", "level_up"])

    def test_only_499_and_5xx_count(self):
        ctl = LoadController(cfg())
        for s in (200, 301, 404, 429, 444, 499, 500, 503, 504):
            ctl.feed(rec(0, s))
        self.assertEqual(ctl.signals(HOST, T0.timestamp() + 1), 16)   # 4 in 15s = 16/min
        self.assertEqual(ctl.signals(HOST, T0.timestamp() + 16), 0)

    def test_only_known_sites_count_and_aliases_fold_in(self):
        ctl = LoadController(cfg())
        ctl.names = ({HOST}, {"www.shop.example": HOST})
        ctl.feed(rec(0, 500, host="www.shop.example"))
        ctl.feed(rec(0, 500, host="1.2.3.4"))
        ctl.feed(rec(0, 500, host="_"))
        self.assertEqual(list(ctl.sites), [HOST])

    def test_504_not_counted_twice_when_error_logs_are_followed(self):
        ctl = LoadController(cfg())
        ctl.count_504 = False
        ctl.feed(rec(0, 504))
        ctl.feed(rec(0, 502))
        self.assertEqual(ctl.signals(HOST, T0.timestamp() + 1), 4)

    def test_memory_is_bounded_and_escalated_sites_are_kept(self):
        ctl = LoadController(cfg(), max_sites=10)
        ctl._site("hot.example").stage = 2
        for i in range(100):
            ctl.feed(rec(i, 500, host="s%d.example" % i))
        self.assertLessEqual(len(ctl.sites), 10)
        self.assertEqual(ctl.stage("hot.example"), 2)


class TestConfig(unittest.TestCase):
    def test_defaults_and_validation(self):
        c = parse_config("")
        self.assertEqual((c.load_mode, c.load_trigger, c.load_sustain, c.load_calm,
                          c.load_max_auto_level), ("observe", 20, 60, 900, "strict"))
        with self.assertRaises(ConfigError) as ctx:
            parse_config("[load]\nmax_auto_level = lockdown\nmode = on\n")
        self.assertIn("load.max_auto_level", str(ctx.exception))
        self.assertIn("load.mode", str(ctx.exception))


class TestWatchSteps(unittest.TestCase):
    """watch carries steps out through sitecap and ratelimit (mocked here)."""

    def setUp(self):
        from defender import watch
        self.w = watch.Watcher.__new__(watch.Watcher)
        self.w.observe = False
        self.w.cfg = cfg(load_mode="enforce")
        self.w.out = mock.Mock()
        self.w.lctl = LoadController(self.w.cfg)
        self.w.load_capped, self.w.load_base, self.w.load_level = set(), None, None
        self.w.err_files = {}
        self.w.sync_client_state = mock.Mock()
        self.level = "normal"
        self.cap = mock.patch("defender.sitecap.change", side_effect=self._cap)
        self.lv = mock.patch("defender.ratelimit.apply_level", side_effect=self._level)
        self.cur = mock.patch("defender.ratelimit.current_level", side_effect=lambda: self.level)
        self.capped = self.cap.start()
        self.levelled = self.lv.start()
        self.cur.start()
        self.cap_status = "set"
        self.cap_host = None
        self.level_status = "set"

    def tearDown(self):
        self.cap.stop()
        self.lv.stop()
        self.cur.stop()

    def _cap(self, host, rate, **kw):
        return {"status": self.cap_status, "host": self.cap_host or host}

    def _level(self, level, **kw):
        if self.level_status == "set":
            self.level = level
        return {"status": self.level_status}

    def step(self, action, stage, host=HOST):
        self.w.lctl._site(host).stage = stage
        self.w.take_step(LoadStep(host, action, stage, 30, 0.0))

    def test_full_cycle(self):
        self.step("cap", 1)
        self.capped.assert_called_with(HOST, 20, source="load", reason=mock.ANY, cfg=self.w.cfg,
                                       out=self.w.out, observe=False)
        self.step("level_up", 2)
        self.assertEqual(self.level, "strict")
        self.assertEqual(self.w.load_base, "normal")
        self.step("level_down", 1)
        self.assertEqual(self.level, "normal")
        self.assertIsNone(self.w.load_base)
        self.step("uncap", 0)
        self.assertEqual(self.capped.call_args[0][:2], (HOST, None))
        self.assertEqual(self.w.load_capped, set())

    def test_never_past_max_auto_level(self):
        self.level = "strict"
        self.step("level_up", 2)
        self.levelled.assert_not_called()

    def test_observe_mode_passes_observe(self):
        self.w.cfg = cfg(load_mode="observe")
        self.cap_status = "observe"
        self.step("cap", 1)
        self.assertTrue(self.capped.call_args[1]["observe"])

    def test_pinned_level_is_left_and_stage_undone(self):
        self.level_status = "pinned"
        self.step("level_up", 2)
        self.assertEqual(self.w.lctl.stage(HOST), 1)
        self.assertIsNone(self.w.load_base)

    def test_manual_cap_is_never_uncapped(self):
        self.cap_status = "unchanged"     # already capped by a person
        self.step("cap", 1)
        self.capped.reset_mock()
        self.step("uncap", 0)
        self.capped.assert_not_called()

    def test_level_stays_up_while_another_site_needs_it(self):
        self.step("level_up", 2, "a.example")
        self.step("level_up", 2, "b.example")
        self.assertEqual(self.level, "strict")
        self.levelled.reset_mock()
        self.step("level_down", 1, "a.example")
        self.levelled.assert_not_called()
        self.step("level_down", 1, "b.example")
        self.assertEqual(self.level, "normal")

    def test_alias_cap_is_remembered_by_the_name_actually_capped(self):
        self.cap_host = "shop.example"
        self.step("cap", 1, "www.shop.example")
        self.assertEqual(self.w.load_capped, {"shop.example"})

    def test_level_moved_by_someone_else_is_not_undone(self):
        self.step("level_up", 2)
        self.level = "lockdown"
        self.levelled.reset_mock()
        self.step("level_down", 1)
        self.levelled.assert_not_called()
        self.assertIsNone(self.w.load_base)

    def test_observe_caps_are_not_remembered(self):
        self.w.cfg = cfg(load_mode="observe")
        self.cap_status = "observe"
        self.step("cap", 1)
        self.assertEqual(self.w.load_capped, set())

    def test_state_survives_a_restart(self):
        import tempfile
        from defender import watch
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"MATCHBOX_DEFENDER_STATE_DIR": d}):
            self.step("cap", 1)
            self.step("level_up", 2)
            self.w.save_load()
            w2 = watch.Watcher.__new__(watch.Watcher)
            w2.lctl = LoadController(self.w.cfg)
            w2.load_capped, w2.load_base, w2.load_level = set(), None, None
            w2.restore_load()
            self.assertEqual(w2.load_capped, {HOST})
            self.assertEqual((w2.load_base, w2.load_level), ("normal", "strict"))
            self.assertEqual(w2.lctl.stage(HOST), 2)

    def test_stand_down_undoes_everything(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, {"MATCHBOX_DEFENDER_STATE_DIR": d}):
            self.step("cap", 1)
            self.step("level_up", 2)
            self.capped.reset_mock()
            self.w.stand_down()
            self.assertEqual(self.capped.call_args[0][:2], (HOST, None))
            self.assertEqual(self.level, "normal")
            self.assertEqual((self.w.load_capped, self.w.lctl.stages()), (set(), {}))

    def test_breaker_undoes_the_stage(self):
        self.cap_status = "circuit_breaker"
        self.step("cap", 1)
        self.assertEqual(self.w.lctl.stage(HOST), 0)


if __name__ == "__main__":
    unittest.main()

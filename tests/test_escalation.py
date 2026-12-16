#!/usr/bin/env python3
"""Repeat-block escalation tests (#38)."""

import dataclasses
import datetime
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender import escalation  # noqa: E402
from defender.common import iso  # noqa: E402
from defender.config import ConfigError, parse_config  # noqa: E402

T0 = datetime.datetime(2026, 12, 16, 9, 0, 0, tzinfo=datetime.timezone.utc)
H, D = 3600, 86400


def at(seconds):
    return T0 + datetime.timedelta(seconds=seconds)


class StateDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"MATCHBOX_DEFENDER_STATE_DIR": self.tmp.name})
        self.env.start()
        self.cfg = parse_config("")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def block(self, kind, key, base, now):
        """Plan and record one automatic block, as watch/ipblock do."""
        duration, repeat = escalation.plan(kind, key, base, self.cfg, now)
        escalation.record(kind, [(key, duration, repeat)], self.cfg, now)
        return duration, repeat


class TestLadder(StateDir):
    def test_path_ladder(self):
        # 6h, 24h, 4d, 7d (16d capped), 7d; each re-trigger an hour after the last expiry
        t, seen = 0, []
        for _ in range(5):
            duration, repeat = self.block("paths", "a.test/x", 6 * H, at(t))
            seen.append((duration, repeat))
            t += duration + H
        self.assertEqual(seen, [(6 * H, 0), (24 * H, 1), (4 * D, 2), (7 * D, 3), (7 * D, 4)])

    def test_ip_ladder(self):
        t, seen = 0, []
        for _ in range(5):
            duration, _ = self.block("ips", "203.0.113.7/32", H, at(t))
            seen.append(duration)
            t += duration + 60
        self.assertEqual(seen, [H, 4 * H, 16 * H, 64 * H, 7 * D])

    def test_outside_window_resets(self):
        d1, _ = self.block("paths", "a.test/x", 6 * H, at(0))
        d2, r2 = self.block("paths", "a.test/x", 6 * H, at(d1 + 7 * D + 1))
        self.assertEqual((d2, r2), (6 * H, 0))

    def test_exactly_at_window_edge_escalates(self):
        d1, _ = self.block("paths", "a.test/x", 6 * H, at(0))
        self.assertEqual(self.block("paths", "a.test/x", 6 * H, at(d1 + 7 * D))[1], 1)

    def test_keys_are_independent(self):
        self.block("paths", "a.test/x", 6 * H, at(0))
        self.assertEqual(self.block("paths", "a.test/y", 6 * H, at(10))[1], 0)
        self.assertEqual(self.block("ips", "a.test/x", H, at(10))[1], 0)

    def test_base_over_cap_is_kept(self):
        cfg = dataclasses.replace(self.cfg, escalation_max_duration=H)
        self.assertEqual(escalation.escalated(6 * H, 2, cfg), 6 * H)

    def test_permanent_stays_permanent(self):
        self.assertIsNone(escalation.escalated(None, 3, self.cfg))

    def test_factor_one_disables(self):
        cfg = dataclasses.replace(self.cfg, escalation_repeat_factor=1)
        self.assertEqual(escalation.escalated(6 * H, 5, cfg), 6 * H)


class TestHistory(StateDir):
    def test_clear_resets(self):
        d1, _ = self.block("paths", "a.test/x", 6 * H, at(0))
        self.assertTrue(escalation.clear("paths", ["a.test/x"]))
        self.assertEqual(self.block("paths", "a.test/x", 6 * H, at(d1 + 60))[1], 0)
        self.assertFalse(escalation.clear("paths", ["never/seen"]))

    def test_survives_restart(self):
        self.block("ips", "203.0.113.7/32", H, at(0))
        path = escalation.history_path()
        self.assertTrue(os.path.isfile(path))
        self.assertIn("203.0.113.7/32", escalation.load()["ips"])

    def test_pruned_after_history_days(self):
        self.block("paths", "old.test/x", 6 * H, at(0))
        self.block("paths", "new.test/x", 6 * H, at(31 * D))
        h = escalation.load()["paths"]
        self.assertNotIn("old.test/x", h)
        self.assertIn("new.test/x", h)

    def test_corrupt_history_is_empty(self):
        os.makedirs(self.tmp.name, exist_ok=True)
        with open(escalation.history_path(), "w") as fh:
            fh.write("{not json")
        self.assertEqual(escalation.load(), {"paths": {}, "ips": {}})


class TestReviewFixes(StateDir):
    def test_retrigger_during_block_does_not_escalate(self):
        d1, _ = self.block("ips", "203.0.113.7/32", H, at(0))
        self.assertEqual(self.block("ips", "203.0.113.7/32", H, at(600)), (H, 0))
        self.assertEqual(self.block("ips", "203.0.113.7/32", H, at(1200)), (H, 0))
        # after it ends, the next one is the first repeat
        self.assertEqual(self.block("ips", "203.0.113.7/32", H, at(1200 + H + 60))[1], 1)

    def test_clear_all_for_flush(self):
        self.block("paths", "a.test/x", 6 * H, at(0))
        self.block("ips", "203.0.113.7/32", H, at(0))
        self.assertTrue(escalation.clear("paths", None))
        h = escalation.load()
        self.assertEqual(h["paths"], {})
        self.assertIn("203.0.113.7/32", h["ips"])

    def test_malformed_entries_are_ignored(self):
        import json
        with open(escalation.history_path(), "w") as fh:
            json.dump({"paths": {"h/x": {"repeat": "x", "last_added": iso(T0)},
                                 "h/y": "oops",
                                 "h/z": {"repeat": 2, "last_added": iso(T0),
                                         "last_expires": iso(at(H))}},
                       "ips": ["not", "a", "dict"]}, fh)
        h = escalation.load()
        self.assertEqual(list(h["paths"]), ["h/z"])
        self.assertEqual(h["ips"], {})
        self.assertEqual(escalation.plan("paths", "h/x", 6 * H, self.cfg, at(2 * H)), (6 * H, 0))
        escalation.record("paths", [("h/y", 6 * H, 0)], self.cfg, at(2 * H))

    def test_clear_quietly_warns_instead_of_failing(self):
        out = mock.Mock()
        with mock.patch.object(escalation, "save", side_effect=OSError("read-only")):
            self.block_raw = escalation.record  # unaffected
            escalation.record("paths", [], self.cfg)
            with open(escalation.history_path(), "w") as fh:
                fh.write('{"paths": {"a/x": {"repeat": 1, "last_added": "%s"}}}' % iso(T0))
            self.assertFalse(escalation.clear_quietly("paths", ["a/x"], out))
        out.warn.assert_called_once()

    def test_clear_and_record_do_not_lose_each_other(self):
        # record and clear both re-read inside the lock, so a clear between
        # two records is never overwritten by a stale copy.
        self.block("paths", "a.test/x", 6 * H, at(0))
        escalation.clear("paths", ["a.test/x"])
        escalation.record("paths", [("a.test/y", 6 * H, 0)], self.cfg, at(10))
        self.assertEqual(sorted(escalation.load()["paths"]), ["a.test/y"])


class TestConfig(unittest.TestCase):
    def test_defaults(self):
        c = parse_config("")
        self.assertEqual((c.escalation_repeat_window, c.escalation_repeat_factor,
                          c.escalation_max_duration, c.escalation_history_days),
                         (7 * D, 4, 7 * D, 30))
        self.assertEqual(c.as_ini_dict()["escalation"]["repeat_factor"], 4)

    def test_invalid(self):
        with self.assertRaises(ConfigError) as ctx:
            parse_config("[escalation]\nrepeat_factor = 0\nmax_duration = 0\n")
        self.assertIn("escalation.repeat_factor", str(ctx.exception))
        self.assertIn("escalation.max_duration", str(ctx.exception))


class TestWatchPaths(StateDir):
    def _watcher(self, observe=False):
        from defender import watch
        w = watch.Watcher.__new__(watch.Watcher)
        w.cfg = self.cfg
        w.observe = observe
        w.pending, w.retry_at, w.last_apply, w.out = [], 0.0, 0.0, None
        w.backoff = 0.0
        w.det = mock.Mock(evictions=0)
        w.evictions_at_start = 0
        return w

    def _decision(self):
        from defender.detector import BlockDecision
        return BlockDecision("a.test", "/x", 0, 0, 3, 2)

    def test_repeat_block_escalates_and_is_recorded(self):
        escalation.record("paths", [("a.test/x", 6 * H, 0)], self.cfg,
                          datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=7))
        w = self._watcher()
        w.pending = [self._decision()]
        with mock.patch("defender.apply.apply_blocks",
                        return_value={"added": ["a.test/x"], "extended": [], "expired": [],
                                      "count": 1}) as ab, \
                mock.patch.object(w, "sync_state"):
            w.flush_pending(10_000.0)
        rec = ab.call_args[1]["add"][0]
        self.assertEqual((rec["duration"], rec["repeat"]), (24 * H, 1))
        self.assertEqual(escalation.load()["paths"]["a.test/x"]["repeat"], 1)

    def test_observe_reports_but_records_nothing(self):
        w = self._watcher(observe=True)
        w.pending = [self._decision()]
        with mock.patch("defender.events.emit") as emit:
            w.flush_pending(10_000.0)
        self.assertEqual(emit.call_args[1]["repeat"], 0)
        self.assertEqual(escalation.load()["paths"], {})


class TestIpBlock(StateDir):
    def _block(self, source="auto", now=None):
        from defender import ipblock
        with mock.patch.object(ipblock, "load_state", return_value={"entries": {}}), \
                mock.patch.object(ipblock, "safety_findings", return_value=[]), \
                mock.patch.object(ipblock, "change", return_value={"reloaded": True}) as ch:
            r = ipblock.block("203.0.113.7", ttl=H, source=source, cfg=self.cfg,
                              dump="", now=now or T0)
        return r, ch

    def test_auto_blocks_escalate(self):
        r1, _ = self._block(now=T0)
        r2, ch = self._block(now=at(H + 60))
        self.assertEqual((r1["duration"], r1["repeat"]), (H, 0))
        self.assertEqual((r2["duration"], r2["repeat"]), (4 * H, 1))
        self.assertEqual(ch.call_args[1]["durations"], {"203.0.113.7/32": 4 * H})

    def test_fleet_and_manual_blocks_never_escalate(self):
        for source in ("fleet", "manual", "dashboard"):
            self._block(source, T0)
            r, _ = self._block(source, at(H + 60))
            self.assertEqual((r["duration"], r["repeat"]), (H, 0), source)
        self.assertEqual(escalation.load()["ips"], {})

    def test_entry_carries_repeat(self):
        from defender import ipblock
        self._block(now=T0)
        captured = {}

        def fake_change(cfg, out, mutate, *a, **k):
            captured.update(mutate({})[0])
            return {"reloaded": True}
        with mock.patch.object(ipblock, "load_state", return_value={"entries": {}}), \
                mock.patch.object(ipblock, "safety_findings", return_value=[]), \
                mock.patch.object(ipblock, "change", side_effect=fake_change):
            ipblock.block("203.0.113.7", ttl=H, cfg=self.cfg, dump="", now=at(H + 60))
        self.assertEqual(captured["203.0.113.7/32"]["repeat"], 1)
        self.assertEqual(captured["203.0.113.7/32"]["expires"], iso(at(H + 60 + 4 * H)))


if __name__ == "__main__":
    unittest.main()

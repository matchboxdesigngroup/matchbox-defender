#!/usr/bin/env python3
"""Rate limit levels (`rate` commands): ported from ratectl's unit tests, plus
takeover, pinning, the circuit breaker, observe mode and events. Needs neither
root nor a running nginx: a stub nginx stands in for the change path, and the
standalone `nginx -t` cases are skipped when nginx is absent."""

import datetime
import difflib
import glob
import json
import os
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from defender import apply, cli, config, ratelimit as rl
from defender.common import EXIT_NO_NGINX, EXIT_VALIDATION, Out, ToolError, utcnow

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures", "ratectl")
NGINX = shutil.which("nginx")
T1 = datetime.datetime(2026, 9, 17, 10, 0, 0, tzinfo=datetime.timezone.utc)
MIXED = ["2001:db8::/32", "10.0.0.0/8", "127.0.0.1/32", "192.168.0.0/16"]

# A stand-in nginx: `-t` fails while FAIL_T exists, `-s reload` fails while
# FAIL_RELOAD exists, `-T` lists the rate file as read unless NOT_READ exists.
STUB = """#!/bin/sh
D="%(d)s"
for a in "$@"; do
  case "$a" in
    -t) [ -e "$D/FAIL_T" ] && { echo "nginx: [emerg] simulated" >&2; exit 1; }
        echo "nginx: configuration file test is successful" >&2; exit 0 ;;
    -T) echo "# configuration file $D/nginx.conf:"
        [ -e "$D/NOT_READ" ] || echo "# configuration file %(conf)s:"; exit 0 ;;
    reload) echo reload >> "$D/reloads"
            [ -e "$D/FAIL_RELOAD" ] && { echo "nginx: [emerg] limit_req \\"perip\\" uses the \\"\\$x\\" key" >&2; exit 1; }
            exit 0 ;;
    -v|-V) echo "nginx version: nginx/stub" >&2; exit 0 ;;
  esac
done
exit 0
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rate-test-")
        self.conf = os.path.join(self.tmp, "conf.d", "nginx-ratelimit.conf")
        self.legacy = os.path.join(self.tmp, "legacy")
        self.events = os.path.join(self.tmp, "events.log")
        self.stub = os.path.join(self.tmp, "nginx-stub")
        with open(self.stub, "w") as fh:
            fh.write(STUB % {"d": self.tmp, "conf": self.conf})
        os.chmod(self.stub, os.stat(self.stub).st_mode | stat.S_IEXEC)
        env = {"MATCHBOX_DEFENDER_STATE_DIR": os.path.join(self.tmp, "state"),
               "MATCHBOX_DEFENDER_EVENT_LOG": self.events,
               "MATCHBOX_DEFENDER_CONFIG": os.path.join(self.tmp, "defender.conf"),
               "MATCHBOX_DEFENDER_RATE_CONF": self.conf,
               "MATCHBOX_DEFENDER_RATE_LEGACY_STATE_DIR": self.legacy,
               "MATCHBOX_DEFENDER_NGINX_BIN": self.stub,
               "MATCHBOX_DEFENDER_NGINX_ARGS": "",
               "MATCHBOX_DEFENDER_SKIP_ROOT_CHECK": "1"}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        self.running = mock.patch.object(apply, "nginx_running", return_value=True)
        self.running.start()
        # The reload throttle sleeps; record it instead.
        self.sleep = mock.patch.object(apply.time, "sleep")
        self.slept = self.sleep.start()
        # No error log to watch here; TestReloadRefusal covers it.
        self.refusal = mock.patch.object(rl, "reload_refusal", return_value=None)
        self.refused = self.refusal.start()
        self.cfg = config.parse_config("[block]\nreload_interval = 1s\n")

    def tearDown(self):
        self.refusal.stop()
        self.sleep.stop()
        self.running.stop()
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)

    def flag(self, name, on=True):
        path = os.path.join(self.tmp, name)
        if on:
            open(path, "w").close()
        elif os.path.exists(path):
            os.unlink(path)

    def reloads(self):
        try:
            with open(os.path.join(self.tmp, "reloads")) as fh:
                return len(fh.read().split())
        except OSError:
            return 0

    def events_of(self, kind=None):
        try:
            with open(self.events) as fh:
                recs = [json.loads(line) for line in fh if line.strip()]
        except OSError:
            return []
        return [r for r in recs if kind is None or r["event"] == kind]

    def set(self, level, source="manual", **kw):
        return rl.apply_level(level, source=source, cfg=self.cfg, out=Out(quiet=True), **kw)

    def conf_text(self):
        with open(self.conf) as fh:
            return fh.read()


# ---------------------------------------------------------------- ported from ratectl

class TestLevelOrdering(Base):
    def test_order_is_loosest_to_strictest(self):
        self.assertEqual(rl.LEVEL_NAMES, ["off", "relaxed", "normal", "strict", "lockdown"])

    def test_rates_and_bursts_decrease_monotonically(self):
        rates = [float(lv.rate.replace("r/s", "")) for lv in rl.LEVELS if lv.enforcing]
        bursts = [lv.burst for lv in rl.LEVELS if lv.enforcing]
        self.assertEqual(rates, sorted(rates, reverse=True))
        self.assertEqual(bursts, sorted(bursts, reverse=True))

    def test_only_lockdown_queues(self):
        for lv in rl.LEVELS:
            if lv.name == "lockdown":
                self.assertFalse(lv.nodelay)
            elif lv.enforcing:
                self.assertTrue(lv.nodelay, lv.name)

    def test_table_matches_ratectl(self):
        expected = {"off": (None, None), "relaxed": ("30r/s", 60), "normal": ("10r/s", 20),
                    "strict": ("3r/s", 10), "lockdown": ("1r/s", 2)}
        for name, pair in expected.items():
            lv = rl.LEVEL_BY_NAME[name]
            self.assertEqual((lv.rate, lv.burst), pair, name)


class TestZoneInvariant(Base):
    def test_byte_identical_to_ratectl_at_every_level_and_whitelist(self):
        """The file ratectl wrote is the file we write: zone line, key, header, all."""
        fixtures = sorted(glob.glob(os.path.join(FIXTURES, "*.conf")))
        self.assertEqual(len(fixtures), 10)
        for path in fixtures:
            level, wl = os.path.basename(path)[:-5].split("-")
            with open(path) as fh:
                expected = fh.read()
            got = rl.generate_config(rl.LEVEL_BY_NAME[level], MIXED if wl == "mixed" else [], T1)
            self.assertEqual(got, expected, os.path.basename(path))

    def test_zone_declaration_identical_across_levels(self):
        decls = set()
        for lv in rl.LEVELS:
            for wl in ([], MIXED):
                lines = [l for l in rl.generate_config(lv, wl).splitlines()
                         if l.startswith("limit_req_zone")]
                self.assertEqual(len(lines), 1)
                decls.add(lines[0].split(" rate=")[0])
        self.assertEqual(decls, {"limit_req_zone $rl_key zone=perip:10m"})

    def test_off_declares_zone_without_limit_req(self):
        text = rl.generate_config(rl.LEVEL_BY_NAME["off"], [])
        self.assertIn("limit_req_zone", text)
        self.assertNotIn("\nlimit_req zone=", text)

    def test_lockdown_omits_nodelay(self):
        text = rl.generate_config(rl.LEVEL_BY_NAME["lockdown"], [])
        self.assertIn("limit_req zone=perip burst=2;", text)
        self.assertNotIn("nodelay", text)

    def test_geo_map_status_always_present(self):
        for lv in rl.LEVELS:
            text = rl.generate_config(lv, [])
            for needle in ("geo $rl_exempt {", "map $rl_exempt $rl_key {",
                           "limit_req_status 429;", "limit_req_log_level warn;"):
                self.assertEqual(text.count(needle), 1, (lv.name, needle))


class TestGenerationAndDiff(Base):
    def test_whitelist_sorted_and_deduplicated(self):
        text = rl.generate_config(rl.LEVEL_BY_NAME["normal"],
                                  ["192.168.0.0/16", "10.0.0.0/8", "10.0.0.0/8", "2001:db8::/32"])
        order = [l.strip() for l in text.splitlines() if l.endswith(" 1;")]
        self.assertEqual(order, ["10.0.0.0/8 1;", "192.168.0.0/16 1;", "2001:db8::/32 1;"])

    def test_regeneration_identical_modulo_timestamp(self):
        lv = rl.LEVEL_BY_NAME["normal"]
        a = rl.generate_config(lv, ["127.0.0.1/32"], T1)
        b = rl.generate_config(lv, ["127.0.0.1/32"], T1 + datetime.timedelta(hours=1))
        self.assertNotEqual(a, b)
        self.assertTrue(rl.same_config(a, b))

    def test_level_change_diff_touches_only_the_limit_lines(self):
        a = rl.generate_config(rl.LEVEL_BY_NAME["normal"], [])
        b = rl.generate_config(rl.LEVEL_BY_NAME["strict"], [])
        changed = [l for l in difflib.unified_diff(a.splitlines(), b.splitlines(), n=0)
                   if l[:1] in "+-" and not l.startswith(("+++", "---"))
                   and not l[1:].startswith("# level:")]
        self.assertEqual(sorted(changed), sorted([
            "-limit_req_zone $rl_key zone=perip:10m rate=10r/s;",
            "+limit_req_zone $rl_key zone=perip:10m rate=3r/s;",
            "-limit_req zone=perip burst=20 nodelay;",
            "+limit_req zone=perip burst=10 nodelay;"]))

    def test_whitelist_change_diff_is_one_line(self):
        a = rl.generate_config(rl.LEVEL_BY_NAME["normal"], [])
        b = rl.generate_config(rl.LEVEL_BY_NAME["normal"], ["127.0.0.1/32"])
        added = [l for l in difflib.unified_diff(a.splitlines(), b.splitlines(), n=0)
                 if l.startswith("+") and not l.startswith("+++") and "# level:" not in l]
        self.assertEqual(added, ["+    127.0.0.1/32 1;"])

    def test_parse_config_round_trips_and_handles_garbage(self):
        text = rl.generate_config(rl.LEVEL_BY_NAME["strict"], MIXED)
        self.assertEqual(rl.parse_config(text), ("strict", rl.sort_whitelist(MIXED)))
        self.assertEqual(rl.parse_config("not an nginx config"), (None, []))


class TestWhitelistValidation(Base):
    def test_normalises(self):
        self.assertEqual(rl.normalise_cidr("127.0.0.1"), "127.0.0.1/32")
        self.assertEqual(rl.normalise_cidr("10.1.2.3/8"), "10.0.0.0/8")
        self.assertEqual(rl.normalise_cidr("2001:db8::/32"), "2001:db8::/32")

    def test_rejects_nonsense(self):
        for bad in ("not-an-ip", "999.1.1.1", "10.0.0.0/99", ""):
            with self.assertRaises(ToolError, msg=bad):
                rl.normalise_cidr(bad)

    def test_ipv4_sorts_before_ipv6(self):
        self.assertEqual(rl.sort_whitelist(["2001:db8::/32", "10.0.0.0/8"]),
                         ["10.0.0.0/8", "2001:db8::/32"])


class TestStateRecovery(Base):
    def test_nothing_anywhere_is_off_and_unpinned(self):
        state = rl.load_state()
        self.assertEqual((state["level"], state["pinned"], state["_recovered"]),
                         ("off", False, "default"))

    def test_recovers_level_and_whitelist_from_config(self):
        self.write(self.conf, rl.generate_config(rl.LEVEL_BY_NAME["strict"], ["10.0.0.0/8"]))
        state = rl.load_state()
        self.assertEqual((state["level"], state["whitelist"]), ("strict", ["10.0.0.0/8"]))
        self.assertEqual(state["_recovered"], "config file")

    def test_corrupt_or_unknown_state_falls_back_to_config(self):
        self.write(self.conf, rl.generate_config(rl.LEVEL_BY_NAME["relaxed"], []))
        for bad in ("{not json", json.dumps({"level": "apocalypse"}), json.dumps(["a", "list"])):
            self.write(rl.state_path(), bad)
            self.assertEqual(rl.load_state()["level"], "relaxed", bad)

    def test_save_then_load_round_trips(self):
        state = rl.load_state()
        state.update(level="strict", whitelist=["192.0.2.0/24"], pinned=True)
        rl.save_state(state)
        again = rl.load_state()
        self.assertEqual((again["level"], again["whitelist"], again["pinned"], again["_recovered"]),
                         ("strict", ["192.0.2.0/24"], True, None))

    def test_history_is_capped(self):
        state = rl.load_state()
        state["history"] = [{"ts": "2026-01-01T00:00:00Z"}] * (rl.HISTORY_KEEP + 50)
        rl.save_state(state)
        self.assertEqual(len(rl.load_state()["history"]), rl.HISTORY_KEEP)


class TestTakeover(Base):
    """A server running the standalone nginx-ratelimit keeps its level and whitelist."""

    def standalone(self, level="strict", whitelist=("203.0.113.0/24",), state=True):
        self.write(self.conf, rl.generate_config(rl.LEVEL_BY_NAME[level], list(whitelist), T1))
        if state:
            self.write(os.path.join(self.legacy, "state.json"), json.dumps({
                "level": level, "whitelist": list(whitelist), "pinned": False,
                "last_change": "2026-09-17T10:00:00Z", "reload_count": 9}))

    def test_legacy_state_is_read_and_pinned(self):
        self.standalone()
        state = rl.load_state()
        self.assertEqual((state["level"], state["whitelist"]), ("strict", ["203.0.113.0/24"]))
        self.assertEqual(state["last_change"], "2026-09-17T10:00:00Z")
        self.assertTrue(state["pinned"])
        self.assertEqual(state["_recovered"], "nginx-ratelimit state")

    def test_first_change_keeps_whitelist_and_rewrites_only_what_moved(self):
        self.standalone()
        before = self.conf_text()
        result = rl.change(self.cfg, Out(quiet=True),
                           lambda s: (rl.LEVEL_BY_NAME[s["level"]], s["whitelist"] + ["198.51.100.7/32"], None),
                           "allow")
        self.assertTrue(result["reloaded"])
        after = self.conf_text()
        zone = lambda t: [l for l in t.splitlines() if l.startswith("limit_req_zone")]  # noqa: E731
        self.assertEqual(zone(before), zone(after))
        self.assertIn("203.0.113.0/24 1;", after)
        self.assertIn("198.51.100.7/32 1;", after)
        state = rl.load_state()
        self.assertEqual((state["level"], state["pinned"], state["_recovered"]), ("strict", True, None))

    def test_same_level_set_is_a_no_op_that_adopts_state(self):
        self.standalone(state=False)
        before = self.conf_text()
        result = self.set("strict")
        self.assertEqual(result["status"], "unchanged")
        self.assertEqual(self.conf_text(), before)
        self.assertEqual(self.reloads(), 0)
        self.assertIsNone(rl.load_state()["_recovered"])

    def test_automation_leaves_a_taken_over_level_alone(self):
        self.standalone()
        self.assertEqual(self.set("normal", source="auto")["status"], "pinned")
        self.assertEqual(rl.current_level(), "strict")


class TestChangePath(Base):
    def test_set_writes_reloads_records_and_logs(self):
        result = self.set("strict", reason="incident")
        self.assertEqual((result["status"], result["previous"], result["level"]),
                         ("set", "off", "strict"))
        self.assertIn("limit_req zone=perip burst=10 nodelay;", self.conf_text())
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(apply.load_state()["reload_count"], 1)
        state = rl.load_state()
        self.assertEqual((state["level"], state["pinned"], state["source"]),
                         ("strict", True, "manual"))
        ev = self.events_of("rate_level")
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0]["level"], ev[0]["previous_level"], ev[0]["source"],
                          ev[0]["reason"]), ("strict", "off", "manual", "incident"))

    def test_set_level_returns_previous(self):
        self.assertEqual(rl.set_level("normal", cfg=self.cfg), "off")
        self.assertEqual(rl.set_level("lockdown", cfg=self.cfg), "normal")
        self.assertEqual(rl.current_level(), "lockdown")

    def test_repeat_set_does_not_reload(self):
        self.set("normal")
        self.assertEqual(self.set("normal")["status"], "unchanged")
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(len(self.events_of("rate_level")), 1)

    def test_rejected_config_rolls_back(self):
        self.set("normal")
        original = self.conf_text()
        self.flag("FAIL_T")
        with self.assertRaises(ToolError) as ctx:
            self.set("strict")
        self.assertEqual(ctx.exception.exit_code, EXIT_VALIDATION)
        self.assertEqual(self.conf_text(), original)
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(rl.current_level(), "normal")
        self.assertEqual(len(self.events_of("apply_failed")), 1)

    def test_unread_file_is_rolled_back(self):
        self.flag("NOT_READ")
        with self.assertRaises(ToolError) as ctx:
            self.set("strict")
        self.assertEqual(ctx.exception.exit_code, EXIT_NO_NGINX)
        self.assertIn("would limit nothing", ctx.exception.message)
        self.assertFalse(os.path.exists(self.conf))
        self.assertEqual(self.reloads(), 0)

    def test_refused_reload_reports_the_split(self):
        self.set("normal")
        self.flag("FAIL_RELOAD")
        with self.assertRaises(ToolError) as ctx:
            self.set("strict")
        self.assertEqual(ctx.exception.exit_code, EXIT_VALIDATION)
        self.assertIn("still has the previous configuration", ctx.exception.message)
        self.assertIn("perip", ctx.exception.detail["reload_output"])
        # Disk, state and the running nginx all stay at normal: a later reload
        # by any command cannot make an unrecorded level live.
        self.assertIn("rate=10r/s", self.conf_text())
        self.assertEqual(rl.current_level(), "normal")
        self.assertIsNone(rl.status()["drift"])

    def test_pending_reload_is_not_already_active(self):
        self.set("normal")
        state = apply.load_state()
        state["pending_reload"] = True
        apply.save_state(state)
        result = self.set("normal")
        self.assertTrue(result["reloaded"])
        self.assertEqual(self.reloads(), 2)
        self.assertFalse(apply.load_state()["pending_reload"])

    def test_dry_run_changes_nothing(self):
        self.set("normal")
        before = self.conf_text()
        with mock.patch.object(rl, "validate_standalone", return_value=(0, "ok")):
            result = self.set("lockdown", dry_run=True)
        self.assertEqual(result["status"], "dry_run")
        self.assertIn("+limit_req zone=perip burst=2;", result["diff"])
        self.assertEqual(self.conf_text(), before)
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(rl.current_level(), "normal")

    def test_observe_logs_without_writing(self):
        result = self.set("strict", observe=True)
        self.assertEqual(result["status"], "observe")
        self.assertFalse(os.path.exists(self.conf))
        ev = self.events_of("rate_level")
        self.assertEqual(len(ev), 1)
        self.assertTrue(ev[0]["observe"])

    def test_reload_interval_is_shared_with_blocks(self):
        cfg = config.parse_config("[block]\nreload_interval = 5s\n")
        rl.apply_level("normal", cfg=cfg, out=Out(quiet=True))
        self.slept.reset_mock()
        rl.apply_level("strict", cfg=cfg, out=Out(quiet=True))
        self.assertTrue(self.slept.called)
        # time.sleep is patched process-wide, so a thread left running by
        # another test can call it; check the reload-window wait itself.
        with mock.patch.object(apply, "wait_for_reload_window",
                               wraps=apply.wait_for_reload_window) as waited:
            rl.apply_level("lockdown", cfg=cfg, out=Out(quiet=True), force=True)
        waited.assert_not_called()


class TestReloadRefusal(Base):
    """`nginx -s reload` exits 0 even when the master refuses the new config;
    the refusal only shows up as an [emerg] in the error log."""

    def test_emerg_after_reload_restores_and_fails(self):
        self.set("normal")
        original = self.conf_text()
        self.refused.return_value = ('[emerg] limit_req "perip" uses the "$rl_key" key while '
                                     'previously it used the "$binary_remote_addr" key')
        with self.assertRaises(ToolError) as ctx:
            self.set("strict")
        self.assertEqual(ctx.exception.exit_code, EXIT_VALIDATION)
        self.assertIn("refused the reload", ctx.exception.message)
        self.assertEqual(self.conf_text(), original)
        self.assertEqual(rl.current_level(), "normal")
        self.assertEqual(len(self.events_of("apply_failed")), 1)

    def test_only_master_logs_are_watched(self):
        main, site = os.path.join(self.tmp, "main.log"), os.path.join(self.tmp, "site.log")
        self.write(main, "")
        self.write(site, "")
        dump = ("# configuration file /etc/nginx/nginx.conf:\nerror_log %s;\nhttp {\n"
                "    server {\n        error_log %s;\n    }\n}\n" % (main, site))
        offsets = rl.error_log_offsets(dump)
        self.assertIn(main, offsets)
        self.assertNotIn(site, offsets)

    def test_reload_refusal_reads_past_a_busy_log(self):
        self.refusal.stop()
        try:
            log = os.path.join(self.tmp, "error.log")
            self.write(log, "")
            offsets = {log: 0}
            with open(log, "a") as fh:
                fh.write("2026/01/01 00:00:01 [warn] limiting requests, by zone \"perip\"\n"
                         * 3000)
                fh.write("2026/01/01 00:00:02 [emerg] 1#1: the one that matters\n")
            self.assertIn("matters", rl.reload_refusal(offsets, wait=0))
        finally:
            self.refusal.start()

    def test_reload_refusal_reads_only_new_lines(self):
        self.refusal.stop()
        try:
            log = os.path.join(self.tmp, "error.log")
            self.write(log, "2026/01/01 00:00:00 [emerg] old news\n")
            dump = "# configuration file /x:\nerror_log %s warn;\n" % log
            offsets = rl.error_log_offsets(dump)
            self.assertIn(log, offsets)
            self.assertIsNone(rl.reload_refusal(offsets, wait=0))
            with open(log, "a") as fh:
                fh.write("2026/01/01 00:00:01 [emerg] 1#1: limit_req \"perip\" uses ...\n")
            self.assertIn("perip", rl.reload_refusal(offsets, wait=0))
        finally:
            self.refusal.start()


class TestPinAndBreaker(Base):
    def test_manual_pins_auto_is_refused_until_released(self):
        self.set("strict")
        self.assertEqual(self.set("normal", source="auto")["status"], "pinned")
        self.assertEqual(rl.current_level(), "strict")
        self.assertEqual(len(self.events_of("suppressed")), 1)
        rl.release()
        self.assertFalse(rl.load_state()["pinned"])
        self.assertEqual(len(self.events_of("rate_auto")), 1)
        self.assertEqual(self.set("normal", source="auto")["status"], "set")
        state = rl.load_state()
        self.assertEqual((state["level"], state["pinned"], state["source"]),
                         ("normal", False, "auto"))

    def test_pin_is_rechecked_under_the_lock(self):
        """An operator's pin that lands after the detector decided, but before
        it got the lock, wins."""
        self.set("normal", source="auto")
        real_enter = apply.Lock.__enter__

        def operator_gets_there_first(lock):
            got = real_enter(lock)
            state = rl.load_state()
            state.update(level="lockdown", pinned=True, source="manual")
            rl.save_state(state)
            return got
        with mock.patch.object(apply.Lock, "__enter__", operator_gets_there_first):
            result = self.set("strict", source="auto")
        self.assertEqual(result["status"], "pinned")
        self.assertEqual(rl.current_level(), "lockdown")

    def test_refusal_happens_inside_change(self):
        self.set("lockdown")
        seen = []
        real_change = rl.change

        def spy(cfg, out, target, *a, **kw):
            seen.append(target)
            return real_change(cfg, out, target, *a, **kw)
        with mock.patch.object(rl, "change", side_effect=spy):
            self.assertEqual(self.set("strict", source="auto")["status"], "pinned")
        self.assertEqual(len(seen), 1)  # the check ran in the target, under the lock

    def test_dashboard_counts_as_a_person(self):
        self.set("normal", source="dashboard")
        self.assertTrue(rl.load_state()["pinned"])

    def test_circuit_breaker_stops_automatic_flapping(self):
        cfg = config.parse_config("[block]\nreload_interval = 1s\n"
                                  "[rate]\nmax_auto_changes_per_hour = 2\n")
        go = lambda lv: rl.apply_level(lv, source="auto", cfg=cfg, out=Out(quiet=True))  # noqa
        self.assertEqual(go("normal")["status"], "set")
        self.assertEqual(go("strict")["status"], "set")
        self.assertEqual(go("normal")["status"], "circuit_breaker")
        self.assertEqual(rl.current_level(), "strict")
        self.assertEqual(len(self.events_of("circuit_breaker")), 1)
        # Manual changes neither count nor are stopped.
        self.assertEqual(rl.apply_level("lockdown", source="manual", cfg=cfg,
                                        out=Out(quiet=True))["status"], "set")

    def test_breaker_window_is_an_hour(self):
        state = rl.load_state()
        old = (utcnow() - datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        state["history"] = [{"ts": old, "source": "auto", "from": "off", "to": "normal"}] * 10
        rl.save_state(state)
        self.assertEqual(rl.auto_changes(rl.load_state(), utcnow()), 0)

    def test_unknown_level_raises(self):
        with self.assertRaises(ToolError):
            self.set("apocalypse")


class TestCommands(Base):
    def cli(self, *argv):
        return cli.main(["--quiet"] + list(argv))

    def test_up_down_and_edges(self):
        self.write(os.environ["MATCHBOX_DEFENDER_CONFIG"], "[block]\nreload_interval = 1s\n")
        self.assertEqual(self.cli("rate", "set", "relaxed"), 0)
        self.assertEqual(self.cli("rate", "down"), 0)
        self.assertEqual(rl.current_level(), "off")
        self.assertEqual(self.cli("rate", "down"), 0)
        self.assertEqual(rl.current_level(), "off")
        self.assertEqual(self.cli("rate", "up"), 0)
        self.assertEqual(rl.current_level(), "relaxed")
        self.assertEqual(self.cli("rate", "set", "lockdown"), 0)
        self.assertEqual(self.cli("rate", "up"), 0)
        self.assertEqual(rl.current_level(), "lockdown")
        self.assertEqual(self.cli("rate", "off"), 0)
        self.assertEqual(rl.current_level(), "off")

    def test_allow_deny(self):
        self.write(os.environ["MATCHBOX_DEFENDER_CONFIG"], "[block]\nreload_interval = 1s\n")
        self.cli("rate", "set", "normal")
        self.assertEqual(self.cli("rate", "allow", "127.0.0.1", "--reason", "office"), 0)
        self.assertIn("127.0.0.1/32 1;", self.conf_text())
        self.assertEqual(self.cli("rate", "allow", "127.0.0.1"), 0)
        self.assertEqual(self.conf_text().count("127.0.0.1/32 1;"), 1)
        self.assertEqual(self.events_of("rate_allow")[0]["ip"], "127.0.0.1/32")
        self.assertEqual(self.cli("rate", "deny", "127.0.0.1"), 0)
        self.assertNotIn("127.0.0.1/32", self.conf_text())
        self.assertEqual(len(self.events_of("rate_deny")), 1)
        self.assertEqual(self.cli("rate", "deny", "127.0.0.1"), 0)   # not present: no-op
        self.assertEqual(self.cli("rate", "allow", "nonsense"), 1)
        self.assertEqual(self.cli("rate", "allow", "203.0.113.7/8"), 1)   # 16M addresses
        self.assertNotIn("203.0.0.0/8", self.conf_text())
        self.assertEqual(self.cli("rate", "allow", "0.0.0.0/0"), 1)
        self.assertEqual(self.cli("rate", "allow", "2001:db8::/32"), 1)
        self.assertEqual(self.cli("rate", "allow", "203.0.113.0/24"), 0)
        self.assertEqual(self.cli("rate", "allow", "10.0.0.0/8", "--force"), 0)
        self.assertIn("10.0.0.0/8 1;", self.conf_text())

    def test_set_rejects_unknown_level(self):
        with self.assertRaises(SystemExit) as ctx:
            self.cli("rate", "set", "apocalypse")
        self.assertEqual(ctx.exception.code, 1)

    def test_observe_flag(self):
        self.assertEqual(self.cli("rate", "set", "strict", "--observe"), 0)
        self.assertFalse(os.path.exists(self.conf))
        self.assertTrue(self.events_of("rate_level")[0]["observe"])

    def test_status_json(self):
        self.write(os.environ["MATCHBOX_DEFENDER_CONFIG"], "[block]\nreload_interval = 1s\n")
        self.cli("rate", "set", "strict")
        s = rl.status()
        self.assertEqual((s["level"], s["rate"], s["burst"], s["pinned"], s["drift"]),
                         ("strict", "3r/s", 10, True, None))
        self.assertEqual(self.cli("rate", "status"), 0)
        self.assertEqual(self.cli("rate", "levels"), 0)

    def test_not_root(self):
        with mock.patch.dict(os.environ, {"MATCHBOX_DEFENDER_SKIP_ROOT_CHECK": ""}), \
                mock.patch.object(os, "geteuid", return_value=1000):
            self.assertEqual(self.cli("rate", "set", "strict"), 3)

    def test_config_section(self):
        cfg = config.parse_config("[rate]\nmax_auto_changes_per_hour = 4\n")
        self.assertEqual(cfg.rate_max_auto_changes_per_hour, 4)
        self.assertEqual(config.parse_config("").rate_max_auto_changes_per_hour, 6)
        with self.assertRaises(config.ConfigError):
            config.parse_config("[rate]\nmax_auto_changes_per_hour = 0\n")
        with self.assertRaises(config.ConfigError):
            config.parse_config("[rate]\nbogus = 1\n")


class TestCheck(Base):
    def collect(self, dump=""):
        found, details = [], {}
        rl.check_findings(self.cfg, dump, lambda *f: found.append(f), details)
        return {name: (status, msg) for status, name, msg in found}, details

    def test_unused_is_ok(self):
        found, _ = self.collect()
        self.assertEqual(found["rate"][0], "ok")

    def test_unread_file_fails(self):
        self.write(self.conf, rl.generate_config(rl.LEVEL_BY_NAME["normal"], []))
        found, _ = self.collect("# configuration file /etc/nginx/nginx.conf:\nhttp {}\n")
        self.assertEqual(found["rate_included"][0], "fail")

    def test_duplicate_zone_warns_until_rate_is_used_then_fails(self):
        dump = ("# configuration file /etc/nginx/conf.d/old.conf:\n"
                "limit_req_zone $binary_remote_addr zone=perip:10m rate=5r/s;\n")
        found, _ = self.collect(dump)
        self.assertEqual(found["rate_zone"][0], "warn")
        self.assertIn("old.conf", found["rate_zone"][1])
        self.write(self.conf, rl.generate_config(rl.LEVEL_BY_NAME["normal"], []))
        found, _ = self.collect(dump)
        self.assertEqual(found["rate_zone"][0], "fail")

    def test_counts_429s_from_access_logs(self):
        now = utcnow()
        fmt = lambda t: t.strftime("%d/%b/%Y:%H:%M:%S +0000")  # noqa: E731
        lines = ['1.2.3.%d - - [%s] "GET / HTTP/1.1" %d 5 "-" "ua"' % (i, fmt(now), st)
                 for i, st in enumerate((200, 429, 429, 200))]
        lines.append('9.9.9.9 - - [%s] "GET / HTTP/1.1" 429 5 "-" "ua"'
                     % fmt(now - datetime.timedelta(hours=3)))
        log = os.path.join(self.tmp, "site-access.log")
        self.write(log, "\n".join(lines) + "\n")
        self.cfg = config.parse_config("[logs]\naccess = %s\n" % log)
        self.write(self.conf, rl.generate_config(rl.LEVEL_BY_NAME["normal"], []))
        found, details = self.collect("# configuration file %s:\n" % self.conf)
        self.assertEqual((details["rate_429_last_hour"], details["rate_requests_last_hour"]),
                         (2, 4))
        self.assertEqual(details["rate_unique_clients_sampled"], 5)
        self.assertEqual(found["rate_zone_size"][0], "ok")

    def test_capacity_is_for_128_byte_states(self):
        self.assertEqual(rl.zone_capacity(), 80000)

    def test_counts_delays_from_error_logs(self):
        now = datetime.datetime.now()
        stamp = now.strftime("%Y/%m/%d %H:%M:%S")
        old = (now - datetime.timedelta(hours=3)).strftime("%Y/%m/%d %H:%M:%S")
        log = os.path.join(self.tmp, "site-error.log")
        self.write(log, "\n".join([
            '%s [error] 1#1: *1 limiting requests, excess: 10.5 by zone "perip", client: 1.2.3.4' % stamp,
            '%s [warn] 1#1: *2 delaying request, excess: 0.5, by zone "perip", client: 1.2.3.4' % stamp,
            '%s [error] 1#1: *3 limiting requests, excess: 10.5 by zone "perip", client: 1.2.3.4' % old,
            '%s [error] 1#1: *4 limiting requests, excess: 1 by zone "other", client: 1.2.3.4' % stamp,
        ]) + "\n")
        self.assertEqual(rl.error_log_counts([log], now), (1, 1))


@unittest.skipIf(NGINX is None, "nginx not installed")
class TestNginxAcceptsEveryLevel(Base):
    def setUp(self):
        super().setUp()
        os.environ["MATCHBOX_DEFENDER_NGINX_BIN"] = NGINX

    def test_every_level_passes_nginx_t_without_warnings(self):
        for lv in rl.LEVELS:
            for wl in ([], MIXED):
                code, output = rl.validate_standalone(rl.generate_config(lv, wl))
                self.assertEqual(code, 0, "%s: %s" % (lv.name, output))
                self.assertNotIn("[warn]", output)

    def test_corrupted_config_is_rejected(self):
        code, _ = rl.validate_standalone("limit_req_zone $rl_key zone=;\n")
        self.assertNotEqual(code, 0)


if __name__ == "__main__":
    unittest.main()

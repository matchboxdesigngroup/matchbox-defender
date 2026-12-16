#!/usr/bin/env python3
"""Fleet IP blocks: shared events from one server, relayed by the dashboard,
applied on another as `fleet` blocks that are never shared again."""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from server_helper import LiveServer

from defender import agentfleet, apply, config, ipblock
from defender.common import iso, parse_iso, utcnow
from defender_server import agents, fleet
from defender_server.db import now


def item(seq, stream="s1", **record):
    rec = {"event": "ip_block", "ts": iso(utcnow()), "source": "clients", "observe": False,
           "duration": 3600, "ip": "192.0.2.7/32", "shared": True, "reason": "dynamic flood"}
    rec.update(record)
    return {"stream": stream, "seq": seq, "record": rec}


class TestSharedEvents(unittest.TestCase):
    """What ipblock writes to events.log."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fleet-test-")
        env = {"MATCHBOX_DEFENDER_STATE_DIR": os.path.join(self.tmp, "state"),
               "MATCHBOX_DEFENDER_EVENT_LOG": os.path.join(self.tmp, "events.log"),
               "MATCHBOX_DEFENDER_SKIP_ROOT_CHECK": "1"}
        self.patches = [mock.patch.dict(os.environ, env),
                        mock.patch.object(ipblock, "local_addresses", return_value=set()),
                        mock.patch.object(ipblock, "_dump_for_guards", return_value=""),
                        mock.patch.object(ipblock, "require_setup"),
                        mock.patch.object(apply, "Lock", mock.MagicMock()),
                        mock.patch.object(ipblock, "apply_entries", side_effect=self.fake_apply)]
        for p in self.patches:
            p.start()

    @staticmethod
    def fake_apply(cfg, out, entries, action, dry_run, force, defer, now, extra):
        ipblock.save_state({"entries": entries})   # nginx is not touched
        return dict(extra, reloaded=True)

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def logged(self):
        with open(os.environ["MATCHBOX_DEFENDER_EVENT_LOG"]) as fh:
            return [json.loads(line) for line in fh if '"ip_block"' in line]

    def test_automatic_blocks_are_shared_only_when_configured(self):
        on = config.parse_config("[fleet]\nshare = true\n")
        ipblock.block("192.0.2.1", ttl=600, source="clients", cfg=config.parse_config(""))
        ipblock.block("192.0.2.2", ttl=600, source="clients", cfg=on)
        ipblock.block("192.0.2.3", ttl=600, source="fleet", cfg=on)
        ipblock.block("192.0.2.4", ttl=600, source="manual", cfg=on)
        ipblock.block("192.0.2.5", ttl=600, source="signature:login", cfg=on, observe=True)
        shared = {e["ip"]: e.get("shared") for e in self.logged()}
        self.assertEqual(shared, {"192.0.2.1/32": None, "192.0.2.2/32": True,
                                  "192.0.2.3/32": None, "192.0.2.4/32": None,
                                  "192.0.2.5/32": True})

    def test_fleet_block_is_not_relayed_again(self):
        on = config.parse_config("[fleet]\nshare = true\n")
        ipblock.block("192.0.2.3", ttl=600, source="fleet", cfg=on)
        rec = self.logged()[-1]
        self.assertIsNone(fleet.shared_block(rec))
        rec["shared"] = True  # even if something marked it
        self.assertIsNone(fleet.shared_block(rec))

    def test_local_detection_takes_over_a_fleet_entry(self):
        on = config.parse_config("[fleet]\nshare = true\n")
        ipblock.block("192.0.2.3", ttl=600, source="fleet", reason="fleet: from web-01", cfg=on)
        ipblock.block("192.0.2.3", ttl=7200, source="clients", reason="dynamic", cfg=on)
        rec = self.logged()[-1]
        self.assertEqual((rec["source"], rec.get("shared")), ("clients", True))
        self.assertIsNotNone(fleet.shared_block(rec))
        entry = ipblock.load_state()["entries"]["192.0.2.3/32"]
        self.assertEqual((entry["source"], entry["reason"]), ("clients", "dynamic"))

    def test_fleet_and_local_breakers_are_separate(self):
        cfg = config.parse_config("[ip]\nmax_new_per_minute = 2\n")
        for i in (1, 2):
            self.assertEqual(ipblock.block("192.0.2.%d" % i, ttl=600, source="fleet",
                                           cfg=cfg)["status"], "blocked")
        self.assertEqual(ipblock.block("192.0.2.3", ttl=600, source="fleet", cfg=cfg)["status"],
                         "circuit_breaker")
        self.assertEqual(ipblock.block("192.0.2.4", ttl=600, source="clients", cfg=cfg)["status"],
                         "blocked")

    def test_ip_add_share_flag(self):
        from defender import cli
        parser, _ = cli.build_parser()
        self.assertTrue(parser.parse_args(["ip", "add", "192.0.2.9", "--share"]).share)
        self.assertFalse(parser.parse_args(["ip", "add", "192.0.2.9"]).share)


class TestServerRelay(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.srv.add_user()
        self.api = self.srv.client()
        self.keys = {}
        for name in ("web-01", "web-02", "web-03"):
            token = agents.create_token(self.srv.db, 3600, 1, "t", "admin")
            res = self.api.request("POST", "/api/v1/enroll", json_body={
                "token": token, "name": name, "hostname": name, "version": "1"})
            self.keys[name] = res.json()["agent_key"]

    def tearDown(self):
        self.srv.stop()

    def sync(self, name, **payload):
        res = self.api.request("POST", "/api/v1/sync", json_body=payload,
                               headers={"Authorization": "Bearer " + self.keys[name]})
        self.assertEqual(res.status, 200, res.text)
        return res.json()

    def test_round_trip(self):
        self.sync("web-01", events=[item(1)])
        # web-02 applies fleet blocks; web-03 has fleet mode off and asks for nothing.
        got = self.sync("web-02", events=[], fleet={"mode": "enforce", "cursor": 0})
        self.assertEqual([(b["ip"], b["origin"]) for b in got["fleet_blocks"]],
                         [("192.0.2.7/32", "web-01")])
        self.assertIsNotNone(parse_iso(got["fleet_blocks"][0]["expires"]))
        self.assertNotIn("fleet_blocks", self.sync("web-03", events=[]))
        # The origin never gets its own block back.
        self.assertEqual(self.sync("web-01", events=[], fleet={"mode": "enforce", "cursor": 0})
                         ["fleet_blocks"], [])
        # The cursor moves on: nothing is handed out twice.
        again = self.sync("web-02", events=[], fleet={"mode": "enforce",
                                                      "cursor": got["fleet_cursor"]})
        self.assertEqual(again["fleet_blocks"], [])
        # web-02's own fleet block event is not relayed onwards.
        self.sync("web-02", events=[item(1, source="fleet", shared=True)],
                  fleet={"mode": "enforce", "cursor": again["fleet_cursor"]})
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM fleet_blocks"), 1)
        modes = dict((r["name"], r["fleet_mode"]) for r in
                     self.srv.db.all("SELECT name, fleet_mode FROM agents"))
        self.assertEqual(modes, {"web-01": "enforce", "web-02": "enforce", "web-03": None})

    def test_only_real_shared_narrow_blocks(self):
        old = iso(utcnow().replace(year=2020))
        self.sync("web-01", events=[
            item(1, shared=False), item(2, observe=True), item(3, ip="192.0.2.0/16"),
            item(4, ip="2001:db8::/32"), item(5, ts=old), item(6, event="ip_unblock"),
            item(7, ip="nonsense"), item(8, ip="2001:db8:1:2::/64", duration=None)])
        rows = self.srv.db.all("SELECT ip, expires FROM fleet_blocks")
        self.assertEqual([(r["ip"], r["expires"]) for r in rows], [("2001:db8:1:2::/64", None)])

    def test_resend_and_duplicates(self):
        self.sync("web-01", events=[item(1)])
        self.sync("web-01", events=[item(1)])                    # a resent batch
        self.sync("web-01", events=[item(2, duration=600)])     # shorter: already covered
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM fleet_blocks"), 1)
        self.sync("web-01", events=[item(3, duration=7200)])    # longer: relayed again
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM fleet_blocks"), 2)

    def test_cancel_stops_sharing(self):
        self.sync("web-01", events=[item(1)])
        c = self.srv.client()
        c.login()
        rows = c.api("GET", "/fleet").json()["blocks"]
        self.assertEqual(rows[0]["ip"], "192.0.2.7/32")
        fid = self.srv.db.scalar("SELECT id FROM fleet_blocks")
        self.assertEqual(c.api("POST", "/fleet/%d/cancel" % fid).status, 200)
        self.assertEqual(c.api("GET", "/fleet").json()["blocks"][0]["state"], "cancelled")
        got = self.sync("web-02", events=[], fleet={"mode": "observe", "cursor": 0})
        self.assertEqual(got["fleet_blocks"], [])
        actions = [r["action"] for r in c.api("GET", "/audit").json()["rows"]]
        self.assertIn("fleet_block_cancelled", actions)
        # A resend of the cancelled event does not bring it back.
        self.sync("web-01", events=[item(1)])
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM fleet_blocks"), 1)

    def test_paging_and_cursor_reset(self):
        self.sync("web-01", events=[item(i, ip="198.51.100.%d" % i) for i in range(1, 251)])
        got = self.sync("web-02", events=[], fleet={"mode": "enforce", "cursor": 0})
        self.assertEqual((len(got["fleet_blocks"]), got.get("fleet_more")), (200, True))
        rest = self.sync("web-02", events=[], fleet={"mode": "enforce",
                                                     "cursor": got["fleet_cursor"]})
        self.assertEqual((len(rest["fleet_blocks"]), rest.get("fleet_more")), (50, None))
        # A cursor from a bigger, older database is brought back to this one.
        reset = self.sync("web-02", events=[], fleet={"mode": "enforce", "cursor": 10 ** 6})
        self.assertEqual((reset["fleet_blocks"], reset["fleet_cursor"]),
                         ([], rest["fleet_cursor"]))

    def test_ids_never_reused_after_prune(self):
        self.sync("web-01", events=[item(1)])
        got = self.sync("web-02", events=[], fleet={"mode": "enforce", "cursor": 0})
        self.srv.db.execute("UPDATE fleet_blocks SET expires = ?",
                            (now() - fleet.KEEP_EXPIRED - 10,))
        fleet.prune(self.srv.app)
        self.sync("web-01", events=[item(2, ip="192.0.2.8/32")])
        again = self.sync("web-02", events=[], fleet={"mode": "enforce",
                                                      "cursor": got["fleet_cursor"]})
        self.assertEqual([b["ip"] for b in again["fleet_blocks"]], ["192.0.2.8/32"])

    def test_prune(self):
        self.srv.db.execute("INSERT INTO fleet_blocks (ip, created, expires) VALUES (?, ?, ?)",
                            ("192.0.2.1/32", 0, now() - fleet.KEEP_EXPIRED - 10))
        fleet.prune(self.srv.app)
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM fleet_blocks"), 0)


class TestAgentApply(unittest.TestCase):
    def setUp(self):
        self.calls = []

        def fake_block(cidr, **kw):
            self.calls.append((cidr, kw))
            return {"status": "blocked", "network": cidr}
        self.block = fake_block
        self.reloads = []
        self.dump = mock.patch.object(ipblock, "_dump_for_guards", return_value="")
        self.dump.start()

    def tearDown(self):
        self.dump.stop()

    def run_apply(self, items, conf="[fleet]\nmode = enforce\n", at=None):
        cfg = config.parse_config(conf)
        return agentfleet.apply_blocks(items, cfg, now=at or utcnow(), block=self.block,
                                       reload_pending=lambda *a, **k: self.reloads.append(1))

    def test_applies_as_fleet_with_capped_ttl(self):
        at = utcnow()
        soon = iso(at.replace(microsecond=0) + __import__("datetime").timedelta(minutes=20))
        res, _ = self.run_apply([{"ip": "192.0.2.7/32", "expires": soon, "origin": "web-01",
                               "reason": "dynamic\nflood"},
                              {"ip": "198.51.100.1", "expires": None, "origin": "web-01"}], at=at)
        self.assertEqual([r["status"] for r in res], ["blocked", "blocked"])
        (c1, k1), (c2, k2) = self.calls
        self.assertEqual((c1, k1["source"], k1["observe"], k1["defer"]),
                         ("192.0.2.7/32", "fleet", False, True))
        self.assertTrue(1190 <= k1["ttl"] <= 1200)              # what is left of the original
        self.assertEqual(k1["reason"], "fleet: from web-01: dynamic flood")
        self.assertEqual((c2, k2["ttl"]), ("198.51.100.1/32", 3600))  # fleet.duration
        self.assertEqual(self.reloads, [1])                      # one reload for the batch

    def test_observe_mode(self):
        self.run_apply([{"ip": "192.0.2.7"}], conf="[fleet]\nmode = observe\nduration = 10m\n")
        self.assertEqual((self.calls[0][1]["observe"], self.calls[0][1]["ttl"]), (True, 600))

    def test_refuses_broad_and_expired(self):
        past = iso(utcnow().replace(year=2020))
        res, _ = self.run_apply([{"ip": "192.0.2.0/16"}, {"ip": "2001:db8::/40"}, {"ip": "x"},
                              {"ip": "192.0.2.9", "expires": past}, "junk"])
        self.assertEqual([r["status"] for r in res], ["refused", "refused", "refused", "expired"])
        self.assertEqual((self.calls, self.reloads), ([], []))

    def test_stops_at_breaker_and_retries(self):
        def breaker_on_second(cidr, **kw):
            self.calls.append(cidr)
            return {"status": "circuit_breaker" if len(self.calls) == 2 else "blocked"}
        self.block = breaker_on_second
        items = [{"id": 4, "ip": "192.0.2.1"}, {"id": 7, "ip": "192.0.2.2"},
                 {"id": 9, "ip": "192.0.2.3"}]
        res, stopped = self.run_apply(items)
        self.assertEqual(([r["status"] for r in res], stopped["id"], self.reloads),
                         (["blocked", "circuit_breaker"], 7, [1]))

        class FakeAgent:
            state = {"fleet_cursor": 3}
            sync_soon = False

            def save_state(self):
                pass
        a = FakeAgent()
        with mock.patch.object(agentfleet, "_cfg",
                               return_value=config.parse_config("[fleet]\nmode = enforce\n")), \
                mock.patch.object(agentfleet, "apply_blocks", return_value=([], items[1])):
            agentfleet.response_handler(a, {"fleet_blocks": items, "fleet_cursor": 9,
                                            "fleet_more": True})
        self.assertEqual((a.state["fleet_cursor"], a.sync_soon), (6, False))

    def test_hooks(self):
        class FakeAgent:
            state = {}
            sync_soon = False

            def save_state(self):
                pass
        a, payload = FakeAgent(), {}
        off, on = config.parse_config(""), config.parse_config("[fleet]\nmode = enforce\n")
        with mock.patch.object(agentfleet, "_cfg", return_value=off):
            agentfleet.payload_hook(a, payload)
            self.assertNotIn("fleet", payload)
            agentfleet.response_handler(a, {"fleet_blocks": [{"ip": "192.0.2.1"}],
                                            "fleet_cursor": 5})
            self.assertEqual(a.state, {})
        with mock.patch.object(agentfleet, "_cfg", return_value=on), \
                mock.patch.object(agentfleet, "apply_blocks") as applied:
            applied.return_value = ([], None)
            agentfleet.payload_hook(a, payload)
            self.assertEqual(payload["fleet"], {"mode": "enforce", "cursor": 0})
            agentfleet.response_handler(a, {"fleet_blocks": [{"ip": "192.0.2.1"}],
                                            "fleet_cursor": 5, "fleet_more": True})
            self.assertEqual((a.state["fleet_cursor"], a.sync_soon), (5, True))
            self.assertEqual(applied.call_args[0][0], [{"ip": "192.0.2.1"}])
            agentfleet.response_handler(a, {"fleet_blocks": [], "fleet_cursor": 2})
            self.assertEqual(a.state["fleet_cursor"], 2)   # the dashboard's cursor wins


class TestConfig(unittest.TestCase):
    def test_defaults_and_show(self):
        cfg = config.parse_config("")
        self.assertEqual((cfg.fleet_share, cfg.fleet_mode, cfg.fleet_duration),
                         (False, "off", 3600))
        self.assertEqual(cfg.as_ini_dict()["fleet"], {"share": "false", "mode": "off",
                                                      "duration": "1h"})

    def test_bad_values(self):
        with self.assertRaises(config.ConfigError) as ctx:
            config.parse_config("[fleet]\nmode = yes\nshare = maybe\n")
        self.assertEqual(len(ctx.exception.errors), 2)


if __name__ == "__main__":
    unittest.main()

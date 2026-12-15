#!/usr/bin/env python3
"""Remote commands: dashboard validation and lifecycle, agent checks and execution, audit page."""

import json
import time
import unittest
from unittest import mock

from server_helper import LiveServer
from test_agent import STUB_COLLECTORS, TempEnv

from defender import agent, agentcommands, cli
from defender_server import commands


class TestBuildArgs(unittest.TestCase):
    def test_block(self):
        args = commands.build_args("block", {"host": "Example.com", "path": "/x.php",
                                             "ttl": "6h", "reason": "flood"}, "alice")
        self.assertEqual(args, ["example.com", "/x.php", "--ttl", "6h", "--reason",
                                "dashboard:alice: flood"])

    def test_unblock_pin(self):
        args = commands.build_args("unblock", {"host": "a.example", "path": "/x", "pin": "1"}, "bob")
        self.assertEqual(args, ["a.example", "/x", "--reason", "dashboard:bob", "--pin"])

    def test_refusals(self):
        bad = [{"host": "-rf", "path": "/x"}, {"host": "a b", "path": "/x"},
               {"host": "a.example", "path": "x"}, {"host": "a.example", "path": "/a\tb"},
               {"host": "a.example", "path": "/a\nb"}, {"host": "a..b", "path": "/x"},
               {"host": "a.example", "path": "/x", "ttl": "99y"}, {"host": "", "path": "/x"}]
        for form in bad:
            with self.assertRaises(commands.CommandError, msg=form):
                commands.build_args("block", form, "u")
        with self.assertRaises(commands.CommandError):
            commands.build_args("flush", {}, "u")

    def test_real_keys_accepted(self):
        args = commands.build_args("unblock", {"host": "my_site.example", "path": "/old file.php"},
                                   "u")
        self.assertEqual(args[:2], ["my_site.example", "/old file.php"])

    def test_reason_control_chars(self):
        args = commands.build_args("block", {"host": "a.example", "path": "/x",
                                             "reason": "a\x00b\nc"}, "u")
        self.assertEqual(args[-1], "dashboard:u: a b c")

    def test_cli_accepts_source(self):
        parser, _ = cli.build_parser()
        args = parser.parse_args(["block", "a.example", "/x", "--source", "dashboard"])
        self.assertEqual(args.source, "dashboard")
        args = parser.parse_args(["unblock", "a.example", "/x"])
        self.assertEqual(args.source, "manual")


class TestAgentChecks(unittest.TestCase):
    def test_allowed(self):
        self.assertEqual(agentcommands.check_args("block", ["a", "/x", "--ttl", "1h", "--reason", "r"]),
                         ["block", "a", "/x", "--ttl", "1h", "--reason", "r", "--source", "dashboard"])
        self.assertEqual(agentcommands.check_args("unblock", ["a", "/x", "--pin"])[-3], "--pin")
        self.assertEqual(agentcommands.check_args("prune", []), ["prune", "--source", "dashboard"])

    def test_refused(self):
        for action, args in (("flush", []), ("block", ["a", "/x", "--force"]),
                             ("block", ["a", "/x", "--config", "/tmp/x"]),
                             ("block", ["a"]), ("block", ["a", "x"]), ("block", "a /x"),
                             ("unblock", ["a", "/x", "--ttl", "1h"]), ("prune", ["--yes"]),
                             ("block", ["a", "/x", "--reason"]), ("block", ["a", "/x", 3])):
            with self.assertRaises(agentcommands.Refused, msg=(action, args)):
                agentcommands.check_args(action, args)


class TestLifecycle(TempEnv):
    def setUp(self):
        super().setUp()
        self.srv = LiveServer()
        self.srv.add_user()
        from defender_server import agents as srv_agents
        token = srv_agents.create_token(self.srv.db, 3600, 1, "t", "admin")
        self.assertEqual(cli.main(["--quiet", "agent", "enroll", self.srv.url, token]), 0)
        self.a = agent.Agent(agent.load_agent_conf(), collectors=STUB_COLLECTORS)
        self.a.sync_once()
        self.aid = self.srv.db.scalar("SELECT id FROM agents")
        self.c = self.srv.client()
        self.c.login()
        self.ran = []

        def fake_cli(argv):
            self.ran.append(argv)
            return (0, {"count": 1}) if argv[0] != "unblock" else (1, {"error": "nginx -t failed"})
        self.patch = mock.patch.object(agent, "run_cli_json", side_effect=fake_cli)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.srv.stop()
        super().tearDown()

    def state(self, cid):
        return self.srv.db.one("SELECT * FROM commands WHERE id = ?", (cid,))

    def test_block_round_trip(self):
        self.c.get("/agents/%d" % self.aid)
        res = self.c.post("/agents/%d/commands/block" % self.aid,
                          {"host": "a.example", "path": "/old.php", "ttl": "1h", "reason": "x"})
        self.assertEqual(res.status, 303)
        cid = self.srv.db.scalar("SELECT id FROM commands")
        self.assertEqual(self.state(cid)["state"], "queued")
        self.a.sync_once()                       # delivered and run
        self.assertEqual(self.state(cid)["state"], "sent")
        self.assertEqual(self.ran, [["block", "a.example", "/old.php", "--ttl", "1h", "--reason",
                                     "dashboard:admin: x", "--source", "dashboard"]])
        self.assertTrue(self.a.sync_soon)
        self.a.sync_once()                       # result reported
        row = self.state(cid)
        self.assertEqual((row["state"], row["exit_code"]), ("done", 0))
        self.a.sync_once()                       # nothing runs twice
        self.assertEqual(len(self.ran), 1)
        self.assertEqual(self.a.state["commands"]["unacked"], [])
        page = self.c.get("/agents/%d" % self.aid).text
        self.assertIn("1 paths blocked now", page)
        audit = self.c.get("/audit?action=command_queued").text
        self.assertIn("block a.example /old.php", audit)

    def test_failed_unblock(self):
        self.c.get("/agents/%d" % self.aid)
        self.c.post("/agents/%d/commands/unblock" % self.aid, {"host": "a.example", "path": "/x"})
        self.a.sync_once()
        self.a.sync_once()
        row = self.srv.db.one("SELECT * FROM commands")
        self.assertEqual(row["state"], "failed")
        self.assertIn("nginx -t failed", self.c.get("/agents/%d" % self.aid).text)

    def test_lost_result_is_resent_not_rerun(self):
        self.c.get("/agents/%d" % self.aid)
        self.c.post("/agents/%d/commands/prune" % self.aid)
        self.a.sync_once()
        with mock.patch.object(self.a.transport, "post", side_effect=agent.ToolError("down")):
            with self.assertRaises(agent.ToolError):
                self.a.sync_once()
        # The dashboard re-sends it after RESEND_AFTER; the agent must not run it again.
        self.srv.db.execute("UPDATE commands SET sent_at = sent_at - 1000")
        self.a.sync_once()
        self.a.sync_once()
        self.assertEqual(len(self.ran), 1)
        self.assertEqual(self.srv.db.scalar("SELECT state FROM commands"), "done")

    def test_sent_but_unanswered_expires(self):
        self.c.get("/agents/%d" % self.aid)
        self.c.post("/agents/%d/commands/prune" % self.aid)
        self.srv.db.execute("UPDATE commands SET state = 'sent', sent_at = 1, created = created - ?",
                            (commands.EXPIRE_AFTER + 1,))
        self.a.sync_once()
        self.assertEqual(self.ran, [])
        self.assertEqual(self.srv.db.scalar("SELECT state FROM commands"), "expired")

    def test_late_result_updates_expired_command(self):
        self.c.get("/agents/%d" % self.aid)
        self.c.post("/agents/%d/commands/prune" % self.aid)
        self.a.sync_once()                     # delivered and run
        self.srv.db.execute("UPDATE commands SET state = 'expired'")
        self.a.sync_once()                     # result arrives late
        self.assertEqual(self.srv.db.scalar("SELECT state FROM commands"), "done")

    def test_crash_mid_command_is_not_rerun(self):
        self.c.get("/agents/%d" % self.aid)
        self.c.post("/agents/%d/commands/prune" % self.aid)
        with mock.patch.object(agent, "run_cli_json", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.a.sync_once()
        restarted = agent.Agent(agent.load_agent_conf(), collectors=STUB_COLLECTORS)
        self.srv.db.execute("UPDATE commands SET sent_at = sent_at - 1000")
        restarted.sync_once()
        restarted.sync_once()
        self.assertEqual(self.ran, [])
        row = self.srv.db.one("SELECT * FROM commands")
        self.assertEqual(row["state"], "failed")
        self.assertIn("not re-run", row["output"])

    def test_expiry(self):
        self.c.get("/agents/%d" % self.aid)
        self.c.post("/agents/%d/commands/prune" % self.aid)
        self.srv.db.execute("UPDATE commands SET created = created - ?",
                            (commands.EXPIRE_AFTER + 1,))
        self.a.sync_once()
        self.assertEqual(self.ran, [])
        self.assertEqual(self.srv.db.scalar("SELECT state FROM commands"), "expired")

    def test_refused_by_agent(self):
        self.srv.db.execute("INSERT INTO commands (agent_id, action, args, state, created) "
                            "VALUES (?, 'block', ?, 'queued', ?)",
                            (self.aid, json.dumps(["a.example", "/", "--force"]), int(time.time())))
        self.a.sync_once()
        self.a.sync_once()
        row = self.srv.db.one("SELECT * FROM commands")
        self.assertEqual(row["state"], "failed")
        self.assertIn("refused by the agent", row["output"])
        self.assertEqual(self.ran, [])

    def test_bad_input_and_revoked(self):
        self.c.get("/agents/%d" % self.aid)
        res = self.c.post("/agents/%d/commands/block" % self.aid, {"host": "-x", "path": "/x"})
        self.assertEqual(res.status, 400)
        self.assertEqual(self.c.post("/agents/%d/commands/flush" % self.aid).status, 404)
        self.srv.db.execute("UPDATE agents SET revoked = 1")
        self.assertEqual(self.c.post("/agents/%d/commands/prune" % self.aid).status, 400)
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM commands"), 0)

    def test_results_for_other_agents_ignored(self):
        other = self.srv.db.execute("INSERT INTO agents (name, key_hash, enrolled) "
                                    "VALUES ('x', 'kx', 0)").lastrowid
        cid = self.srv.db.execute("INSERT INTO commands (agent_id, action, args, state, created) "
                                  "VALUES (?, 'prune', '[]', 'sent', ?)",
                                  (other, int(time.time()))).lastrowid
        self.a.outbox["command_results"] = [{"id": cid, "exit_code": 0, "output": "{}"}]
        self.a.sync_once()
        self.assertEqual(self.state(cid)["state"], "sent")

    def test_unblock_button_on_blocks(self):
        page = self.c.get("/agents/%d" % self.aid).text
        self.assertIn('action="/agents/%d/commands/unblock"' % self.aid, page)
        self.assertIn('name="path" value="/p0"', page)


class TestAuditPage(unittest.TestCase):
    def test_filters_and_paging(self):
        srv = LiveServer()
        try:
            srv.add_user()
            c = srv.client()
            c.login()
            for i in range(commands.AUDIT_PAGE + 3):
                srv.db.execute("INSERT INTO audit (ts, username, action, target) VALUES (?,?,?,?)",
                               (i, "bot", "token_created", "<t%d>" % i))
            res = c.get("/audit?user=bot")
            self.assertIn("%d entries" % (commands.AUDIT_PAGE + 3), res.text)
            self.assertIn("Older", res.text)
            self.assertIn("&lt;t0&gt;", c.get("/audit?user=bot&page=2").text)
            self.assertIn("login", c.get("/audit?action=login").text)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()

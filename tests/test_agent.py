#!/usr/bin/env python3
"""`matchbox-defender agent`: event shipping, rotation, and syncing a live dashboard."""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from server_helper import LiveServer

from defender import agent, events
from defender.common import ToolError


def write_events(path, n, start=0, event="block"):
    for i in range(start, start + n):
        events.write(events.make_record(event, host="a.example", path="/p%d" % i, hits=2,
                                        clients=1), path)


class TempEnv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agent-test-")
        self.log = os.path.join(self.tmp, "log", "events.log")
        env = {"MATCHBOX_DEFENDER_EVENT_LOG": self.log,
               "MATCHBOX_DEFENDER_STATE_DIR": os.path.join(self.tmp, "state"),
               "MATCHBOX_DEFENDER_AGENT_CONF": os.path.join(self.tmp, "agent.json"),
               "MATCHBOX_DEFENDER_CONFIG": os.path.join(self.tmp, "defender.conf"),
               "MATCHBOX_DEFENDER_IP_CONF": os.path.join(self.tmp, "blocklist.conf"),
               "MATCHBOX_DEFENDER_IP_ENTRIES": os.path.join(self.tmp, "blocked_ips.conf"),
               "MATCHBOX_DEFENDER_IP_SNIPPET": os.path.join(self.tmp, "blocklist-snippet.conf"),
               "MATCHBOX_DEFENDER_SKIP_ROOT_CHECK": "1"}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestUrl(unittest.TestCase):
    def test_check_url(self):
        self.assertEqual(agent.check_url("https://d.example/"), "https://d.example")
        self.assertEqual(agent.check_url("http://127.0.0.1:8640"), "http://127.0.0.1:8640")
        self.assertEqual(agent.check_url("http://localhost:1/x/"), "http://localhost:1/x")
        for bad in ("http://d.example", "ftp://d.example", "d.example", "",
                    "https://u:p@d.example", "https://d.example/?q=1"):
            with self.assertRaises(ToolError, msg=bad):
                agent.check_url(bad)


class TestEventReader(TempEnv):
    def test_reads_complete_lines_only(self):
        write_events(self.log, 3)
        with open(self.log, "ab") as fh:
            fh.write(b'{"event": "half')
        r = agent.EventReader(self.log, {})
        items, state = r.read_batch()
        self.assertEqual(len(items), 3)
        self.assertEqual([i["seq"] for i in items][0], 0)
        r.state = state
        self.assertEqual(r.read_batch()[0], [])
        with open(self.log, "ab") as fh:
            fh.write(b'"}\n')
        items, _ = r.read_batch()
        self.assertEqual([i["record"]["event"] for i in items], ["half"])

    def test_batches(self):
        write_events(self.log, 25)
        r = agent.EventReader(self.log, {})
        items, state = r.read_batch(max_lines=10)
        self.assertEqual(len(items), 10)
        r.state = state
        items2, state = r.read_batch(max_lines=100)
        self.assertEqual(len(items2), 15)
        self.assertGreater(items2[0]["seq"], items[-1]["seq"])

    def test_skips_garbage(self):
        os.makedirs(os.path.dirname(self.log))
        with open(self.log, "wb") as fh:
            fh.write(b"not json\n[1]\n")
        write_events(self.log, 1)
        items, state = agent.EventReader(self.log, {}).read_batch()
        self.assertEqual(len(items), 1)
        self.assertEqual(state["offset"], os.path.getsize(self.log))

    def test_rotation_reads_old_tail_first(self):
        write_events(self.log, 5)
        r = agent.EventReader(self.log, {})
        items, r.state = r.read_batch(max_lines=2)
        old_stream = r.state["stream"]
        os.rename(self.log, self.log + ".1")
        write_events(self.log, 4, start=100)
        items, r.state = r.read_batch()
        self.assertEqual([i["record"]["path"] for i in items], ["/p2", "/p3", "/p4"])
        self.assertTrue(all(i["stream"] == old_stream for i in items))
        items, r.state = r.read_batch()
        self.assertEqual([i["record"]["path"] for i in items], ["/p100", "/p101", "/p102", "/p103"])
        self.assertNotEqual(items[0]["stream"], old_stream)

    def test_rotation_after_file_was_seen_empty(self):
        os.makedirs(os.path.dirname(self.log))
        open(self.log, "w").close()
        r = agent.EventReader(self.log, {})
        _, r.state = r.read_batch()
        self.assertFalse(r.state.get("stream"))
        write_events(self.log, 2)            # written while the dashboard was away
        os.rename(self.log, self.log + ".1")
        write_events(self.log, 1, start=9)
        items, r.state = r.read_batch()
        self.assertEqual([i["record"]["path"] for i in items], ["/p0", "/p1"])
        self.assertTrue(all(i["stream"] for i in items))

    def test_rotation_without_old_file(self):
        write_events(self.log, 3)
        r = agent.EventReader(self.log, {})
        _, r.state = r.read_batch()
        os.remove(self.log)
        write_events(self.log, 1, start=50)
        items, _ = r.read_batch()
        self.assertEqual([i["record"]["path"] for i in items], ["/p50"])

    def test_truncation(self):
        write_events(self.log, 3)
        r = agent.EventReader(self.log, {})
        _, r.state = r.read_batch()
        with open(self.log, "w"):
            pass
        write_events(self.log, 1, start=9)
        items, _ = r.read_batch()
        self.assertEqual([i["record"]["path"] for i in items], ["/p9"])
        self.assertEqual(items[0]["seq"], 0)

    def test_oversized_line_is_skipped(self):
        os.makedirs(os.path.dirname(self.log))
        with open(self.log, "wb") as fh:
            fh.write(b'{"event": "big", "reason": "' + b"x" * 200000 + b'"}\n')
        write_events(self.log, 1, start=7)
        items, state = agent.EventReader(self.log, {}).read_batch()
        self.assertEqual([i["record"]["path"] for i in items], ["/p7"])
        self.assertEqual(state["offset"], os.path.getsize(self.log))

    def test_empty_new_file_gets_identity_from_first_line(self):
        os.makedirs(os.path.dirname(self.log))
        open(self.log, "w").close()
        r = agent.EventReader(self.log, {})
        items, r.state = r.read_batch()
        self.assertEqual(items, [])
        self.assertFalse(r.state.get("stream"))
        write_events(self.log, 1)
        items, r.state = r.read_batch()
        self.assertEqual(len(items), 1)
        empty = "%d:%d:" % (os.stat(self.log).st_dev, os.stat(self.log).st_ino)
        import hashlib
        self.assertNotEqual(items[0]["stream"], empty + hashlib.sha256(b"").hexdigest()[:16])

    def test_reused_inode_with_new_content(self):
        write_events(self.log, 3)
        r = agent.EventReader(self.log, {})
        _, r.state = r.read_batch()
        old = r.state["stream"]
        # Rewrite in place (same inode) with different, longer content.
        with open(self.log, "r+b") as fh:
            fh.truncate(0)
        write_events(self.log, 5, start=40)
        items, r.state = r.read_batch()
        self.assertEqual([i["record"]["path"] for i in items][0], "/p40")
        self.assertEqual(len(items), 5)
        self.assertNotEqual(items[0]["stream"], old)

    def test_missing_log(self):
        self.assertEqual(agent.EventReader(self.log, {}).read_batch(), ([], {}))

    def test_pending_bytes(self):
        write_events(self.log, 2)
        r = agent.EventReader(self.log, {})
        self.assertEqual(r.pending_bytes(), os.path.getsize(self.log))
        _, r.state = r.read_batch()
        self.assertEqual(r.pending_bytes(), 0)


STUB_COLLECTORS = {
    "status": lambda: {"count": 1, "mode": "observe", "per_host": {"a.example": 1}},
    "blocks": lambda: [{"host": "a.example", "path": "/p0", "source": "auto"}],
    "check": lambda: {"findings": [{"status": "ok", "check": "config", "message": "ok"}]},
}


class TestAgentAgainstDashboard(TempEnv):
    def setUp(self):
        super().setUp()
        self.srv = LiveServer()
        from defender_server import agents as srv_agents
        self.token = srv_agents.create_token(self.srv.db, 3600, 5, "t", "admin")

    def tearDown(self):
        self.srv.stop()
        super().tearDown()

    def enroll(self):
        from defender.cli import main
        code = main(["--quiet", "agent", "enroll", self.srv.url, self.token, "--name", "web-01"])
        self.assertEqual(code, 0)
        return agent.load_agent_conf()

    def test_enroll_writes_private_conf(self):
        conf = self.enroll()
        self.assertEqual(conf["name"], "web-01")
        self.assertTrue(conf["agent_key"].startswith("mda_"))
        mode = os.stat(os.environ["MATCHBOX_DEFENDER_AGENT_CONF"]).st_mode & 0o777
        self.assertEqual(mode, 0o600)
        from defender.cli import main
        self.assertEqual(main(["--quiet", "agent", "enroll", self.srv.url, self.token]), 1)

    def test_bad_token(self):
        from defender.cli import main
        self.assertEqual(main(["--quiet", "agent", "enroll", self.srv.url, "mdt_bad"]), 1)
        self.assertFalse(os.path.exists(os.environ["MATCHBOX_DEFENDER_AGENT_CONF"]))

    def test_sync_ships_everything_once(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        write_events(self.log, 3)
        a.sync_once()
        db = self.srv.db
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM events"), 3)
        row = db.one("SELECT * FROM agents")
        self.assertEqual(row["blocked_count"], 1)
        self.assertEqual(json.loads(row["status_json"])["mode"], "observe")
        self.assertEqual(row["check_worst"], "ok")
        # A restarted agent resumes from the saved offset.
        b = agent.Agent(agent.load_agent_conf(), collectors=STUB_COLLECTORS)
        write_events(self.log, 2, start=10)
        b.sync_once()
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM events"), 5)

    def test_failed_sync_keeps_events(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        write_events(self.log, 3)
        with mock.patch.object(a.transport, "post", side_effect=ToolError("down")):
            with self.assertRaises(ToolError):
                a.sync_once()
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM events"), 0)
        a.sync_once()
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM events"), 3)

    def test_resend_after_lost_reply_is_harmless(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        write_events(self.log, 3)
        real_post = a.transport.post

        def post_then_fail(path, payload):
            real_post(path, payload)
            raise ToolError("reply lost")
        with mock.patch.object(a.transport, "post", side_effect=post_then_fail):
            with self.assertRaises(ToolError):
                a.sync_once()
        a.sync_once()
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM events"), 3)

    def test_revoked_key(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        self.srv.db.execute("UPDATE agents SET revoked = 1")
        with self.assertRaises(ToolError) as cm:
            a.sync_once()
        self.assertIn("401", cm.exception.message)

    def test_collectors_are_rate_limited(self):
        calls = []
        clock = [1000.0]
        cols = {"status": lambda: calls.append("status") or {"count": 0},
                "check": lambda: calls.append("check") or {"findings": []},
                "blocks": lambda: calls.append("blocks") or []}
        a = agent.Agent(self.enroll(), collectors=cols, clock=lambda: clock[0])
        a.sync_once()
        clock[0] += 15
        a.sync_once()
        clock[0] += 60
        a.sync_once()
        self.assertEqual(calls.count("blocks"), 3)
        self.assertEqual(calls.count("status"), 2)
        self.assertEqual(calls.count("check"), 1)

    def test_blocks_sent_only_when_changed(self):
        sent = []
        clock = [1000.0]
        a = agent.Agent(self.enroll(), collectors=dict(STUB_COLLECTORS), clock=lambda: clock[0])
        real_post = a.transport.post

        def spy(path, payload):
            sent.append("blocks" in payload)
            return real_post(path, payload)
        a.transport.post = spy
        a.sync_once()
        clock[0] += 15
        a.sync_once()
        a.collectors["blocks"] = lambda: []
        clock[0] += 15
        a.sync_once()
        clock[0] += agent.BLOCKS_EVERY + 1
        a.sync_once()
        self.assertEqual(sent, [True, False, True, True])
        self.assertEqual(self.srv.db.scalar("SELECT blocks_json FROM agents"), "[]")

    def test_413_shrinks_batches(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        err = ToolError("too big", detail={"status": 413})
        with mock.patch.object(a.transport, "post", side_effect=err):
            with self.assertRaises(ToolError):
                a.sync_once()
        self.assertEqual(a.max_lines, agent.MAX_BATCH_LINES // 2)

    def test_enroll_stores_absolute_ca_file(self):
        from defender.cli import main
        ca = os.path.join(self.tmp, "ca.pem")
        open(ca, "w").close()
        cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            self.assertEqual(main(["--quiet", "agent", "enroll", self.srv.url, self.token,
                                   "--ca-file", "missing.pem"]), 1)
            self.assertEqual(main(["--quiet", "agent", "enroll", self.srv.url, self.token,
                                   "--ca-file", "ca.pem"]), 0)
        finally:
            os.chdir(cwd)
        self.assertEqual(agent.load_agent_conf()["ca_file"], ca)

    def test_enroll_dry_run_uses_no_token(self):
        from defender.cli import main
        self.assertEqual(main(["--quiet", "agent", "enroll", self.srv.url, self.token,
                               "--dry-run"]), 0)
        self.assertFalse(os.path.exists(os.environ["MATCHBOX_DEFENDER_AGENT_CONF"]))
        self.assertEqual(self.srv.db.scalar("SELECT uses_left FROM enroll_tokens"), 5)

    def test_redirects_refused(self):
        import http.server
        import threading

        class Redirect(http.server.BaseHTTPRequestHandler):
            seen = []

            def do_POST(self):
                Redirect.seen.append(self.headers.get("Authorization"))
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:%d/elsewhere" % self.server.server_port)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST

            def log_message(self, *a):
                pass
        httpd = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            t = agent.Transport("http://127.0.0.1:%d" % httpd.server_port, key="mda_secret")
            with self.assertRaises(ToolError):
                t.post("/api/v1/sync", {})
            self.assertEqual(Redirect.seen, ["Bearer mda_secret"])  # never re-sent
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_unexpected_error_does_not_kill_loop(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        clock = [0.0]

        def fake_sleep(s):
            clock[0] += s
            if clock[0] > 60:
                a.stop = True
        a.sleep, a.clock = fake_sleep, lambda: clock[0]
        import http.client
        with mock.patch.object(a.transport, "post", side_effect=http.client.IncompleteRead(b"")), \
                mock.patch("signal.signal"):
            a.run()
        self.assertGreaterEqual(a.failures, 1)

    def test_reenroll_starts_fresh_and_stops_old_process(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        write_events(self.log, 2)
        a.sync_once()
        import time as _t
        _t.sleep(0.01)
        from defender.cli import main
        self.assertEqual(main(["--quiet", "--force", "agent", "enroll", self.srv.url, self.token,
                               "--name", "web-01b"]), 0)
        # The old process must not write its offsets over the new enrollment.
        a.sync_once()
        self.assertFalse(os.path.exists(agent.agent_state_path()))
        with mock.patch("signal.signal"):
            self.assertEqual(a.run(), 0)  # exits at once so systemd restarts it
        b = agent.Agent(agent.load_agent_conf(), collectors=STUB_COLLECTORS)
        b.sync_once()
        new_id = agent.load_agent_conf()["agent_id"]
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM events WHERE agent_id = ?",
                                            (new_id,)), 2)

    def test_413_at_min_batch_trims_blocks_and_recovers(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        a.max_lines = 10
        err = ToolError("too big", detail={"status": 413})
        with mock.patch.object(a.transport, "post", side_effect=err):
            with self.assertRaises(ToolError):
                a.sync_once()
        self.assertEqual(a.blocks_limit, agent.MAX_BLOCKS // 2)
        a.sync_once()
        self.assertEqual(a.max_lines, 20)

    def test_broken_collector_does_not_stop_sync(self):
        cols = dict(STUB_COLLECTORS, check=lambda: 1 / 0)
        a = agent.Agent(self.enroll(), collectors=cols)
        a.sync_once()
        self.assertIsNotNone(self.srv.db.one("SELECT last_seen FROM agents")["last_seen"])

    def test_run_loop_backs_off_and_stops(self):
        a = agent.Agent(self.enroll(), collectors=STUB_COLLECTORS)
        sleeps = []
        clock = [0.0]

        def fake_sleep(s):
            sleeps.append(s)
            clock[0] += s
            if clock[0] > 100:
                a.stop = True
        a.sleep, a.clock = fake_sleep, lambda: clock[0]
        with mock.patch.object(a.transport, "post", side_effect=ToolError("down")), \
                mock.patch("signal.signal"):
            a.run()
        self.assertGreaterEqual(a.failures, 2)
        with open(agent.agent_state_path()) as fh:
            self.assertEqual(json.load(fh)["last_error"], "down")

    def test_status_command(self):
        from defender.cli import main
        import contextlib
        import io
        self.enroll()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["--json", "agent", "status"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["name"], "web-01")

    def test_real_collectors_produce_payload(self):
        # status/list work without nginx; check reports its FAILs as findings.
        with mock.patch.dict(os.environ, {"MATCHBOX_DEFENDER_NGINX_BIN": "/nonexistent"}):
            status = agent.collect_status()
            self.assertIsInstance(status, dict)
            self.assertEqual(status["mode"], "stopped")
            self.assertEqual(agent.collect_blocks(), [])
            self.assertIn("findings", agent.collect_check())


if __name__ == "__main__":
    unittest.main()

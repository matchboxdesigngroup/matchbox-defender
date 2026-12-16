#!/usr/bin/env python3
"""Dashboard: enrollment tokens, enroll and sync API, agents pages."""

import time
import unittest

from server_helper import LiveServer

from defender_server import agents


def event(seq, event="block", host="a.example", path="/dead", ts="2026-12-15T10:00:00Z", **kw):
    record = {"ts": ts, "event": event, "host": host, "path": path, "hits": 3, "clients": 2,
              "source": "auto", "reason": "", "observe": False}
    record.update(kw)
    return {"stream": "inode-1", "seq": seq, "record": record}


class AgentApiBase(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.srv.add_user()
        self.c = self.srv.client()
        self.api = self.srv.client()

    def tearDown(self):
        self.srv.stop()

    def token(self, ttl=3600, uses=1):
        return agents.create_token(self.srv.db, ttl, uses, "test", "admin")

    def enroll(self, token=None, name="web-01"):
        return self.api.request("POST", "/api/v1/enroll", json_body={
            "token": token or self.token(), "name": name, "hostname": name + ".internal",
            "version": "1.0.0"})

    def sync(self, key, payload):
        return self.api.request("POST", "/api/v1/sync", json_body=payload,
                                headers={"Authorization": "Bearer " + key})


class TestEnroll(AgentApiBase):
    def test_enroll_ok(self):
        res = self.enroll()
        self.assertEqual(res.status, 201, res.text)
        body = res.json()
        self.assertTrue(body["agent_key"].startswith("mda_"))
        row = self.srv.db.one("SELECT * FROM agents WHERE id = ?", (body["agent_id"],))
        self.assertEqual(row["name"], "web-01")
        self.assertNotIn(body["agent_key"], row["key_hash"])

    def test_single_use(self):
        tok = self.token(uses=1)
        self.assertEqual(self.enroll(tok).status, 201)
        self.assertEqual(self.enroll(tok, name="web-02").status, 401)

    def test_multi_use(self):
        tok = self.token(uses=10)
        for i in range(3):
            self.assertEqual(self.enroll(tok, name="web-%d" % i).status, 201)

    def test_expired(self):
        tok = self.token()
        self.srv.db.execute("UPDATE enroll_tokens SET expires = ?", (int(time.time()) - 1,))
        self.assertEqual(self.enroll(tok).status, 401)

    def test_revoked(self):
        tok = self.token()
        self.srv.db.execute("UPDATE enroll_tokens SET revoked = 1")
        self.assertEqual(self.enroll(tok).status, 401)

    def test_bad_token_and_name(self):
        self.assertEqual(self.enroll("mdt_nope").status, 401)
        self.assertEqual(self.enroll(name="../evil").status, 400)
        res = self.api.request("POST", "/api/v1/enroll", json_body={"name": "x"})
        self.assertEqual(res.status, 401)

    def test_requires_json(self):
        res = self.api.request("POST", "/api/v1/enroll", data={"token": "x"})
        self.assertEqual(res.status, 415)
        self.assertEqual(res.json()["error"], "expected application/json")


class TestSync(AgentApiBase):
    def setUp(self):
        super().setUp()
        body = self.enroll().json()
        self.key, self.agent_id = body["agent_key"], body["agent_id"]

    def test_auth(self):
        self.assertEqual(self.sync("mda_wrong", {}).status, 401)
        res = self.api.request("POST", "/api/v1/sync", json_body={})
        self.assertEqual(res.status, 401)
        self.assertEqual(self.sync(self.key, {}).status, 200)

    def test_revoked_agent(self):
        self.srv.db.execute("UPDATE agents SET revoked = 1")
        self.assertEqual(self.sync(self.key, {}).status, 401)

    def test_stores_status_and_events(self):
        res = self.sync(self.key, {
            "version": "1.0.1", "status": {"count": 2, "mode": "enforce", "per_host": {"a": 2}},
            "blocks": [{"host": "a.example", "path": "/x"}, {"host": "a.example", "path": "/y"}],
            "check": {"findings": [{"status": "ok", "check": "config", "message": "ok"},
                                   {"status": "warn", "check": "logs", "message": "hm"}]},
            "events": [event(0), event(120, event="unblock", source="manual")]})
        self.assertEqual(res.status, 200, res.text)
        self.assertEqual(res.json()["stored"], 2)
        row = self.srv.db.one("SELECT * FROM agents WHERE id = ?", (self.agent_id,))
        self.assertEqual(row["version"], "1.0.1")
        self.assertEqual(row["blocked_count"], 2)
        self.assertEqual(row["check_worst"], "warn")
        self.assertIsNotNone(row["last_seen"])
        ev = self.srv.db.all("SELECT * FROM events ORDER BY seq")
        self.assertEqual([e["event"] for e in ev], ["block", "unblock"])
        self.assertEqual(ev[0]["ts"], 1797328800)
        self.assertEqual(ev[0]["hits"], 3)

    def test_resend_is_idempotent(self):
        self.sync(self.key, {"events": [event(0), event(100)]})
        res = self.sync(self.key, {"events": [event(0), event(100), event(200)]})
        self.assertEqual(res.json()["stored"], 1)
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM events"), 3)

    def test_bad_events_skipped(self):
        res = self.sync(self.key, {"events": [
            "nope", {"stream": "s", "seq": 1}, {"stream": "s", "seq": "x", "record": {"event": "a"}},
            {"stream": "s", "seq": 2, "record": {"event": ""}},
            {"stream": "s", "seq": 3, "record": {"event": "block", "hits": "lots", "ts": "bad"}}]})
        self.assertEqual(res.status, 200)
        rows = self.srv.db.all("SELECT * FROM events")
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["hits"])

    def test_too_many_events(self):
        res = self.sync(self.key, {"events": [event(i) for i in range(agents.MAX_EVENTS_PER_SYNC + 1)]})
        self.assertEqual(res.status, 400)

    def test_not_an_object(self):
        self.assertEqual(self.sync(self.key, [1, 2]).status, 400)

    def test_huge_event_truncated(self):
        self.sync(self.key, {"events": [event(0, path="/" + "a" * 40000)]})
        row = self.srv.db.one("SELECT raw, path FROM events")
        self.assertLessEqual(len(row["raw"]), agents.MAX_RAW_EVENT)
        self.assertEqual(len(row["path"]), 4096)

    def test_sync_hook(self):
        def hook(app, agent, payload, response):
            response["commands"].append({"agent": agent["name"]})
        agents.SYNC_HOOKS.append(hook)
        try:
            self.assertEqual(self.sync(self.key, {}).json()["commands"], [{"agent": "web-01"}])
        finally:
            agents.SYNC_HOOKS.remove(hook)


class TestState(unittest.TestCase):
    def test_thresholds(self):
        from defender_server.settings import Settings
        s = Settings(agent_stale_after=120, agent_offline_after=600)
        row = lambda seen, revoked=0: {"last_seen": seen, "revoked": revoked}  # noqa: E731
        self.assertEqual(agents.agent_state(s, row(None), 1000), "never")
        self.assertEqual(agents.agent_state(s, row(900), 1000), "online")
        self.assertEqual(agents.agent_state(s, row(800), 1000), "stale")
        self.assertEqual(agents.agent_state(s, row(100), 1000), "offline")
        self.assertEqual(agents.agent_state(s, row(999, 1), 1000), "revoked")


class TestPages(AgentApiBase):
    def test_agents_page_and_token_flow(self):
        self.c.login()
        self.assertEqual(self.c.api("GET", "/agents").json()["agents"], [])
        res = self.c.api("POST", "/agents/tokens",
                         {"note": "<b>rollout</b>", "ttl": "1h", "uses": "10"})
        self.assertEqual(res.status, 201)
        token = res.json()["token"]
        self.assertTrue(token.startswith("mdt_"))
        self.assertIn("matchbox-defender agent enroll http://127.0.0.1", res.json()["commands"][0])
        listing = self.c.api("GET", "/agents")
        self.assertEqual(listing.json()["tokens"][0]["note"], "<b>rollout</b>")
        self.assertEqual(listing.json()["tokens"][0]["uses_left"], 10)
        self.assertNotIn(token, listing.text)  # shown once
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM enroll_tokens"), 1)
        self.assertEqual(self.enroll(token).status, 201)
        names = [a["name"] for a in self.c.api("GET", "/agents").json()["agents"]]
        self.assertEqual(names, ["web-01"])
        tid = self.srv.db.scalar("SELECT id FROM enroll_tokens")
        self.assertEqual(self.c.api("POST", "/agents/tokens/%d/revoke" % tid).status, 200)
        self.assertEqual(self.enroll(token, name="web-02").status, 401)

    def test_detail_revoke_delete(self):
        body = self.enroll().json()
        self.sync(body["agent_key"], {
            "status": {"count": 1, "mode": "observe"},
            "blocks": [{"host": "a.example", "path": "/<script>", "source": "auto"}],
            "check": {"findings": [{"status": "fail", "check": "running", "message": "no nginx"}]},
            "events": [event(0, path="/<script>")]})
        self.c.login()
        path = "/agents/%d" % body["agent_id"]
        res = self.c.api("GET", path)
        self.assertEqual(res.status, 200)
        got = res.json()
        self.assertEqual(got["mode"], "observe")
        self.assertEqual(got["check"][0]["message"], "no nginx")
        self.assertEqual(got["blocks"][0]["path"], "/<script>")
        self.assertEqual(self.c.api("POST", path + "/delete").status, 400)
        self.c.api("POST", path + "/revoke")
        self.assertEqual(self.sync(body["agent_key"], {}).status, 401)
        self.assertEqual(self.c.api("POST", path + "/delete").status, 200)
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM events"), 0)
        self.assertEqual(self.c.api("GET", path).status, 404)
        actions = {r["action"] for r in self.srv.db.all("SELECT action FROM audit")}
        self.assertTrue({"agent_enrolled", "agent_revoked", "agent_deleted"} <= actions)

    def test_hostile_agent_json_does_not_break_pages(self):
        body = self.enroll().json()
        res = self.sync(body["agent_key"], {
            "status": {"watch_heartbeat": "up", "per_host": 7, "drift": "x", "mode": ["a"],
                       "count": {"x": 1}},
            "blocks": [{"path": "/x", "expires": 1700000000, "expired": True}, 5, None],
            "check": {"findings": [{"status": 1, "check": [], "message": {}}, "x"]}})
        self.assertEqual(res.status, 200, res.text)
        self.assertEqual(self.sync(body["agent_key"], {"check": {"findings": 1}}).status, 200)
        self.c.login()
        self.assertEqual(self.c.api("GET", "/agents").status, 200)
        res = self.c.api("GET", "/agents/%d" % body["agent_id"])
        self.assertEqual(res.status, 200, res.text)
        block = res.json()["blocks"][0]
        self.assertEqual((block["expires"], block["expired"]), ("1700000000", True))

    def test_retention(self):
        from defender_server import maintenance
        body = self.enroll().json()
        self.sync(body["agent_key"], {"events": [event(0, ts="2001-01-01T00:00:00Z"), event(1, ts=None)]})
        maintenance.run_once(self.srv.app)
        # Pruned by arrival: an old backlog that just arrived is kept.
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM events"), 2)
        self.srv.db.execute("UPDATE events SET received = 1000 WHERE seq = 0")
        maintenance.run_once(self.srv.app)
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM events"), 1)

    def test_future_timestamps_clamped_and_count_from_status(self):
        body = self.enroll().json()
        self.sync(body["agent_key"], {"events": [event(0, ts="2099-01-01T00:00:00Z")],
                                      "status": {"count": 8000},
                                      "blocks": [{"host": "a", "path": "/x"}]})
        self.assertLessEqual(self.srv.db.scalar("SELECT ts FROM events"), int(time.time()))
        self.assertEqual(self.srv.db.scalar("SELECT blocked_count FROM agents"), 8000)

    def test_enroll_command_uses_forwarded_host(self):
        self.c.login()
        res = self.c.api("POST", "/agents/tokens", {"ttl": "1h", "uses": "1"},
                         headers={"X-Forwarded-Host": "dash.example"})
        self.assertIn("agent enroll http://dash.example mdt_", res.json()["commands"][0])

    def test_pages_need_login(self):
        self.assertEqual(self.c.api("GET", "/agents").status, 401)
        self.assertEqual(self.c.api("POST", "/agents/tokens", csrf=False).status, 401)



if __name__ == "__main__":
    unittest.main()

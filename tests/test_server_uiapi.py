#!/usr/bin/env python3
"""Dashboard: the browser app's JSON API under /api/ui/."""

import time
import unittest

from server_helper import LiveServer
from test_server_agents import event
from test_server_events import add_event, seed

from defender_server import agents, configs


class UiApiBase(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.srv.add_user()
        self.c = self.srv.client()
        self.c.api_login()
        self.db = self.srv.db

    def tearDown(self):
        self.srv.stop()

    def get(self, path):
        res = self.c.api("GET", path)
        self.assertEqual(res.status, 200, res.text)
        self.assertTrue(res.headers["Content-Type"].startswith("application/json"))
        return res.json()

    def post(self, path, body=None, status=200):
        res = self.c.api("POST", path, body)
        self.assertEqual(res.status, status, res.text)
        return res.json()

    def enrolled(self, name="web-01"):
        """A real enrolled agent that has synced once; returns (id, key)."""
        api = self.srv.client()
        res = api.request("POST", "/api/v1/enroll", json_body={
            "token": agents.create_token(self.db, 3600, 1, "t", "admin"), "name": name})
        body = res.json()
        api.request("POST", "/api/v1/sync", headers={"Authorization": "Bearer " +
                                                     body["agent_key"]}, json_body={
            "version": "1.2.3", "events": [event(1), event(2, event="unblock")],
            "status": {"mode": "enforce", "count": 1, "per_host": {"a.example": {}},
                       "watch_heartbeat": {"at": "2026-12-15T10:00:00Z"}},
            "blocks": [{"host": "a.example", "path": "/dead", "hits": 3, "source": "auto"}],
            "check": {"findings": [{"status": "warn", "check": "nginx", "message": "<b>hi"}]}})
        return body["agent_id"], body["agent_key"]


class TestAuth(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.srv.add_user()
        self.c = self.srv.client()

    def tearDown(self):
        self.srv.stop()

    def test_needs_login(self):
        for path in ("/session", "/overview", "/agents", "/events", "/config", "/audit"):
            res = self.c.api("GET", path)
            self.assertEqual(res.status, 401, path)
            self.assertEqual(res.json()["error"], "login required")

    def test_login_logout(self):
        res = self.c.api("POST", "/login", {"username": "admin", "password": "nope"}, csrf=False)
        self.assertEqual(res.status, 401)
        self.assertIn("Wrong username", res.json()["error"])
        res = self.c.api_login()
        self.assertIn("mds_session=", res.headers["Set-Cookie"])
        self.assertIn("HttpOnly", res.headers["Set-Cookie"])
        session = self.c.api("GET", "/session").json()
        self.assertEqual(session["username"], "admin")
        self.assertEqual(session["csrf"], self.c.api_csrf)
        self.assertEqual(self.c.api("POST", "/logout").status, 200)
        self.assertEqual(self.c.api("GET", "/session").status, 401)
        actions = [r["action"] for r in self.srv.db.all("SELECT action FROM audit ORDER BY id")]
        self.assertEqual(actions, ["user_added", "login_failed", "login", "logout"])

    def test_login_throttled(self):
        for _ in range(10):
            self.c.api("POST", "/login", {"username": "admin", "password": "x"}, csrf=False)
        res = self.c.api("POST", "/login", {"username": "admin", "password": "x"}, csrf=False)
        self.assertEqual(res.status, 429)
        self.assertIn("too many", res.json()["error"])

    def test_login_refuses_cross_site_and_non_json(self):
        res = self.c.api("POST", "/login", {"username": "admin", "password": "x"}, csrf=False,
                         headers={"Origin": "https://evil.example"})
        self.assertEqual(res.status, 403)
        res = self.c.request("POST", "/api/ui/login", data={"username": "admin",
                                                            "password": "x"})
        self.assertEqual(res.status, 415)
        res = self.c.request("POST", "/api/ui/login", json_body=["admin"])
        self.assertEqual(res.status, 400)

    def test_csrf_header_required(self):
        self.c.api_login()
        res = self.c.api("POST", "/agents/tokens", {"note": "x"}, csrf=False)
        self.assertEqual(res.status, 403)
        res = self.c.api("POST", "/agents/tokens", {"note": "x"},
                         headers={"X-CSRF-Token": "wrong"})
        self.assertEqual(res.status, 403)
        res = self.c.api("POST", "/agents/tokens", {"note": "x"},
                         headers={"Origin": "https://evil.example"})
        self.assertEqual(res.status, 403)
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM enroll_tokens"), 0)
        self.assertEqual(self.c.api("POST", "/agents/tokens", {"note": "x"}).status, 201)

    def test_unknown_route_is_json(self):
        self.c.api_login()
        res = self.c.api("GET", "/nope")
        self.assertEqual(res.status, 404)
        self.assertIn("error", res.json())


class TestOverview(UiApiBase):
    def test_empty(self):
        data = self.get("/overview")
        self.assertEqual(data["range"], "24h")
        self.assertEqual(data["tiles"]["agents_total"], 0)
        self.assertEqual(data["agents"], [])
        self.assertEqual(len(data["timeline"]["series"]), 25)
        self.assertEqual(data["timeline"]["bucket"], 3600)

    def test_with_data(self):
        now = int(time.time())
        aid = seed(self.db)
        self.db.execute("UPDATE agents SET last_seen = ?, check_worst = 'fail', "
                        "blocked_count = 7 WHERE id = ?", (now - 3600, aid))
        add_event(self.db, aid, 1, now - 60, host="<i>x</i>", path="/<b>")
        add_event(self.db, aid, 2, now - 60, observe=True)
        add_event(self.db, aid, 3, now - 60, event="circuit_breaker")
        data = self.get("/overview?range=7d")
        self.assertEqual(data["range"], "7d")
        self.assertEqual(data["tiles"]["blocks"], 1)
        self.assertEqual(data["tiles"]["would_block"], 1)
        self.assertEqual(data["tiles"]["circuit_breaker"], 1)
        self.assertEqual(data["tiles"]["blocked_now"], 7)
        self.assertEqual(data["top_sites"], [{"host": "<i>x</i>", "blocks": 1, "paths": 1}])
        self.assertEqual(data["top_paths"][0]["path"], "/<b>")
        self.assertEqual(data["agents"][0]["state"], "offline")
        self.assertEqual(data["agents"][0]["blocks_in_range"], 1)
        texts = [(i["severity"], i["label"], i["text"]) for i in data["attention"]]
        self.assertIn(("bad", "web-01", " reports a FAIL in its health check"), texts)
        trip = [i for i in data["attention"] if "circuit" in i["label"]][0]
        self.assertEqual(trip["href"], "/events?event=circuit_breaker&range=7d")

    def test_bad_range_falls_back(self):
        self.assertEqual(self.get("/overview?range=99y")["range"], "24h")


class TestAgents(UiApiBase):
    def test_list_and_tokens(self):
        aid, _ = self.enrolled()
        made = self.post("/agents/tokens", {"note": "rollout", "ttl": "7d", "uses": 10},
                         status=201)
        self.assertTrue(made["token"].startswith("mdt_"))
        self.assertIn(made["token"], made["commands"][0])
        self.assertTrue(made["commands"][0].startswith("matchbox-defender agent enroll http://"))
        data = self.get("/agents")
        self.assertEqual([a["name"] for a in data["agents"]], ["web-01"])
        self.assertEqual(data["agents"][0]["state"], "online")
        self.assertEqual(data["agents"][0]["sites"], 1)
        live = [t for t in data["tokens"] if t["note"] == "rollout"][0]
        self.assertEqual(live["uses_left"], 10)
        self.assertNotIn("token", live)
        self.post("/agents/tokens/%d/revoke" % live["id"])
        self.assertNotIn("rollout", [t["note"] for t in self.get("/agents")["tokens"]])
        self.assertEqual(self.c.api("POST", "/agents/tokens/%d/revoke" % live["id"]).status,
                         404)

    def test_token_bad_values_fall_back(self):
        self.post("/agents/tokens", {"ttl": "99y", "uses": 7}, status=201)
        self.post("/agents/tokens", {"uses": True}, status=201)
        rows = self.db.all("SELECT * FROM enroll_tokens")
        self.assertEqual([r["uses_left"] for r in rows], [1, 1])
        self.assertEqual(self.c.api("POST", "/agents/tokens", {"note": 5}).status, 400)

    def test_detail(self):
        aid, _ = self.enrolled()
        data = self.get("/agents/%d" % aid)
        self.assertEqual(data["name"], "web-01")
        self.assertEqual(data["version"], "1.2.3")
        self.assertEqual(data["mode"], "enforce")
        self.assertEqual(data["site_names"], ["a.example"])
        self.assertEqual(data["sites"], 1)
        self.assertEqual(data["blocks"][0]["path"], "/dead")
        self.assertEqual(data["check"][0]["message"], "<b>hi")
        self.assertEqual([e["event"] for e in data["recent_events"]], ["unblock", "block"])
        self.assertEqual(data["status"]["watch_heartbeat"], "2026-12-15T10:00:00Z")
        self.assertEqual(data["config"]["state"], "unmanaged")
        self.assertEqual(self.c.api("GET", "/agents/999").status, 404)

    def test_commands(self):
        aid, _ = self.enrolled()
        made = self.post("/agents/%d/commands/block" % aid,
                         {"host": "a.example", "path": "/x.php", "ttl": "1h", "reason": "probe"},
                         status=201)
        row = self.db.one("SELECT * FROM commands WHERE id = ?", (made["id"],))
        self.assertEqual(row["action"], "block")
        self.assertIn("dashboard:admin: probe", row["args"])
        self.post("/agents/%d/commands/unblock" % aid,
                  {"host": "a.example", "path": "/x.php", "pin": True}, status=201)
        self.post("/agents/%d/commands/prune" % aid, status=201)
        res = self.c.api("POST", "/agents/%d/commands/block" % aid, {"host": "-x", "path": "/"})
        self.assertEqual(res.status, 400)
        self.assertIn("site must be", res.json()["error"])
        self.assertEqual(self.c.api("POST", "/agents/%d/commands/rm" % aid).status, 404)
        res = self.c.api("POST", "/agents/%d/commands/block" % aid,
                         {"host": "a.example", "path": "/x", "ttl": 3600})
        self.assertEqual(res.status, 400)
        cmds = self.get("/agents/%d" % aid)["commands"]
        self.assertEqual([c["action"] for c in cmds], ["prune", "unblock", "block"])
        self.assertIn("--pin", cmds[1]["args"])

    def test_revoke_then_delete(self):
        aid, key = self.enrolled()
        res = self.c.api("POST", "/agents/%d/delete" % aid)
        self.assertEqual(res.status, 400)
        self.post("/agents/%d/revoke" % aid)
        self.assertTrue(self.get("/agents/%d" % aid)["revoked"])
        self.assertEqual(self.c.api("POST", "/agents/%d/commands/prune" % aid).status, 400)
        self.post("/agents/%d/delete" % aid)
        self.assertEqual(self.c.api("GET", "/agents/%d" % aid).status, 404)
        self.assertEqual(self.db.scalar("SELECT COUNT(*) FROM events"), 0)


class TestEvents(UiApiBase):
    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.a1, self.a2 = seed(self.db, "web-01"), seed(self.db, "web-02")
        add_event(self.db, self.a1, 1, now - 60, path="/wp-old.php")
        add_event(self.db, self.a1, 2, now - 120, observe=True, path="/maybe")
        add_event(self.db, self.a2, 1, now - 3 * 86400, host="b.example", source="manual")

    def test_list_and_filters(self):
        data = self.get("/events")
        self.assertEqual(data["total"], 2)
        self.assertEqual(data["filter"], {"range": "24h"})
        self.assertEqual(data["rows"][0]["path"], "/wp-old.php")
        self.assertEqual(data["rows"][0]["agent"], "web-01")
        self.assertEqual(data["rows"][1]["label"], "would block")
        self.assertEqual([a["name"] for a in data["options"]["agents"]], ["web-01", "web-02"])
        self.assertTrue(data["options"]["would_block"])
        self.assertIn("custom", data["options"]["ranges"])
        self.assertEqual(self.get("/events?range=7d&host=b.example")["total"], 1)
        self.assertEqual(self.get("/events?range=all&event=would_block")["total"], 1)
        self.assertEqual(self.get("/events?range=all&agent=%d" % self.a2)["total"], 1)
        self.assertEqual(self.get("/events?range=all&q=old")["total"], 1)

    def test_pagination(self):
        now = int(time.time())
        for i in range(60):
            add_event(self.db, self.a1, 100 + i, now - 200 - i)
        first = self.get("/events")
        self.assertEqual((first["total"], first["pages"], len(first["rows"])), (62, 2, 50))
        second = self.get("/events?page=2")
        self.assertEqual(len(second["rows"]), 12)
        self.assertEqual(self.get("/events?page=abc")["page"], 1)

    def test_detail(self):
        row = self.get("/events")["rows"][0]
        data = self.get("/events/%d" % row["id"])
        self.assertEqual(data["agent"], "web-01")
        self.assertEqual(data["record"]["path"], "/wp-old.php")
        self.assertEqual(self.c.api("GET", "/events/99999").status, 404)

    def test_non_finite_numbers_become_null(self):
        agents.store_events(self.db, self.a1, [{"stream": "s", "seq": 9, "record": {
            "event": "block", "duration": float("inf"), "hits": float("nan")}}])
        rid = self.db.scalar("SELECT id FROM events WHERE seq = 9")
        res = self.c.api("GET", "/events/%d" % rid)
        self.assertEqual(res.status, 200)
        self.assertNotIn("Infinity", res.text)
        self.assertIsNone(res.json()["record"]["duration"])


class TestConfig(UiApiBase):
    def test_fleet_save_history_diff_restore(self):
        data = self.get("/config")
        self.assertIsNone(data["version"])
        self.assertIn("[block]", data["text"])
        text = configs.default_text()
        v1 = self.post("/config", {"text": text, "comment": "first"}, status=201)["version"]
        again = self.post("/config", {"text": text})
        self.assertEqual(again, {"version": v1, "changed": False})
        v2 = self.post("/config", {"text": text + "# two\n"}, status=201)["version"]
        for missing in ({}, {"comment": "x"}, {"text": None}, {"text": 5}):
            self.assertEqual(self.c.api("POST", "/config", missing).status, 400)
        bad = self.c.api("POST", "/config", {"text": "[nope]\nx = 1\n"})
        self.assertEqual(bad.status, 400)
        self.assertTrue(bad.json()["errors"])
        data = self.get("/config")
        self.assertEqual(data["version"], v2)
        self.assertEqual([h["id"] for h in data["history"]], [v2, v1])
        ver = self.get("/config/versions/%d" % v2)
        self.assertEqual(ver["previous"]["id"], v1)
        self.assertIn("+# two", ver["previous"]["diff"])
        restored = self.post("/config/versions/%d/restore" % v1, status=201)
        self.assertIsNone(restored["agent_id"])
        self.assertEqual(self.get("/config")["text"], text)
        self.assertEqual(self.c.api("GET", "/config/versions/999").status, 404)

    def test_agent_override_and_managed(self):
        aid, _ = self.enrolled()
        data = self.get("/agents/%d/config" % aid)
        self.assertFalse(data["managed"])
        self.assertEqual(data["state"], "unmanaged")
        self.assertFalse(data["has_override"])
        self.assertEqual(self.post("/agents/%d/config/managed" % aid, {"managed": True}),
                         {"managed": True})
        self.assertEqual(self.c.api("POST", "/agents/%d/config/managed" % aid,
                                    {"managed": "yes"}).status, 400)
        self.post("/config", {"text": configs.default_text()}, status=201)
        v = self.post("/agents/%d/config" % aid,
                      {"text": configs.default_text() + "# mine\n"}, status=201)["version"]
        data = self.get("/agents/%d/config" % aid)
        self.assertTrue(data["has_override"])
        self.assertEqual((data["source"], data["desired"], data["state"]),
                         ("override", v, "pending"))
        self.assertTrue(data["text"].endswith("# mine\n"))
        self.assertEqual(self.post("/agents/%d/config/override/remove" % aid)["changed"], True)
        self.assertEqual(self.post("/agents/%d/config/override/remove" % aid)["changed"], False)
        data = self.get("/agents/%d/config" % aid)
        self.assertEqual(data["source"], "fleet")
        self.assertTrue(data["history"][0]["removed"])
        fleet = self.get("/config")
        self.assertEqual(fleet["agents"][0]["source"], "fleet")
        self.assertTrue(fleet["agents"][0]["managed"])


class TestFleet(UiApiBase):
    def test_list_and_cancel(self):
        aid, _ = self.enrolled()
        now = int(time.time())
        self.db.execute("UPDATE agents SET fleet_mode = 'enforce' WHERE id = ?", (aid,))
        for ip, expires in (("203.0.113.0/24", now + 3600), ("198.51.100.7", now - 60)):
            self.db.execute("INSERT INTO fleet_blocks (ip, origin_agent, origin_name, source, "
                            "created, expires) VALUES (?, ?, 'web-01', 'auto', ?, ?)",
                            (ip, aid, now - 100, expires))
        data = self.get("/fleet")
        self.assertEqual(data["receivers"], [{"id": aid, "name": "web-01", "mode": "enforce"}])
        self.assertEqual([(b["ip"], b["state"]) for b in data["blocks"]],
                         [("198.51.100.7", "expired"), ("203.0.113.0/24", "active")])
        live = data["blocks"][1]["id"]
        self.assertEqual(self.post("/fleet/%d/cancel" % live), {"changed": True})
        self.assertEqual(self.post("/fleet/%d/cancel" % live), {"changed": False})
        self.assertEqual(self.get("/fleet")["blocks"][1]["state"], "cancelled")
        self.assertEqual(self.c.api("POST", "/fleet/999/cancel").status, 404)
        self.assertEqual(self.db.scalar("SELECT COUNT(*) FROM audit WHERE action = "
                                        "'fleet_block_cancelled'"), 1)


class TestAudit(UiApiBase):
    def test_filter_and_page(self):
        self.post("/agents/tokens", {"note": "a"}, status=201)
        data = self.get("/audit")
        self.assertEqual([r["action"] for r in data["rows"]][:2], ["token_created", "login"])
        self.assertIn("token_created", data["actions"])
        only = self.get("/audit?action=login")
        self.assertEqual(only["total"], 1)
        self.assertEqual(only["filter"], {"user": "", "action": "login"})
        self.assertEqual(self.get("/audit?user=nobody")["total"], 0)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Managed config: dashboard versions/overrides/validation, agent apply and rollback."""

import json
import os
import re
import unittest
from unittest import mock

from server_helper import LiveServer
from test_agent import STUB_COLLECTORS, TempEnv

from defender import agent, agentconfig
from defender.config import ConfigError
from defender_server import configs

GOOD = "[detect]\nthreshold = 3\n"
GOOD2 = "[detect]\nthreshold = 4\n"
BAD = "[detect]\nthreshold = lots\n"


class TestServerModel(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.db = self.srv.db
        self.aid = self.db.execute("INSERT INTO agents (name, key_hash, enrolled) "
                                   "VALUES ('web-01', 'k', 0)").lastrowid

    def tearDown(self):
        self.srv.stop()

    def test_validation(self):
        self.assertEqual(configs.validate(GOOD), [])
        self.assertTrue(configs.validate(BAD))
        self.assertTrue(configs.validate("[nope]\n"))
        self.assertTrue(configs.validate("x" * (configs.MAX_CONFIG + 1)))
        with self.assertRaises(ConfigError):
            configs.save_version(self.db, BAD, "admin", "")
        self.assertIsNone(configs.latest(self.db))

    def test_override_resolution(self):
        self.assertEqual(configs.effective(self.db, self.aid), (None, None))
        v1 = configs.save_version(self.db, GOOD, "admin", "fleet")
        self.assertEqual(configs.effective(self.db, self.aid)[0]["id"], v1)
        v2 = configs.save_version(self.db, GOOD2, "admin", "mine", self.aid)
        row, source = configs.effective(self.db, self.aid)
        self.assertEqual((row["id"], source), (v2, "override"))
        configs.save_version(self.db, None, "admin", "removed", self.aid)
        row, source = configs.effective(self.db, self.aid)
        self.assertEqual((row["id"], source), (v1, "fleet"))

    def test_apply_state(self):
        configs.save_version(self.db, GOOD, "admin", "")
        a = lambda: self.db.one("SELECT * FROM agents")  # noqa: E731
        self.assertEqual(configs.apply_state(self.db, a())[0], "unmanaged")
        self.db.execute("UPDATE agents SET config_managed = 1")
        self.assertEqual(configs.apply_state(self.db, a())[0], "pending")
        v = configs.latest(self.db)["id"]
        self.db.execute("UPDATE agents SET config_report = ?",
                        (json.dumps({"version": v, "status": "failed", "error": "x"}),))
        self.assertEqual(configs.apply_state(self.db, a())[0], "failed")
        self.db.execute("UPDATE agents SET config_report = ?",
                        (json.dumps({"version": v, "status": "applied"}),))
        self.assertEqual(configs.apply_state(self.db, a())[0], "applied")


class TestPages(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.srv.add_user()
        self.c = self.srv.client()
        self.c.login()
        self.aid = self.srv.db.execute("INSERT INTO agents (name, key_hash, enrolled) "
                                       "VALUES ('web-01', 'k', 0)").lastrowid

    def tearDown(self):
        self.srv.stop()

    def test_fleet_save_invalid_keeps_nothing(self):
        res = self.c.api("POST", "/config", {"text": BAD + "# <mine>", "comment": "c"})
        self.assertEqual(res.status, 400)
        self.assertIn("Not saved", res.json()["error"])
        self.assertTrue(res.json()["errors"])
        self.assertIsNone(configs.latest(self.srv.db))

    def test_fleet_save_history_diff_restore(self):
        res = self.c.api("POST", "/config", {"text": GOOD, "comment": "first"})
        self.assertEqual(res.status, 201)
        res = self.c.api("POST", "/config", {"text": GOOD2, "comment": "second"})
        self.assertEqual(res.status, 201)
        comments = [h["comment"] for h in self.c.api("GET", "/config").json()["history"]]
        self.assertIn("first", comments)
        self.assertIn("second", comments)
        v2 = configs.latest(self.srv.db)["id"]
        diff = self.c.api("GET", "/config/versions/%d" % v2).text
        self.assertIn("-threshold = 3", diff)
        self.assertIn("+threshold = 4", diff)
        res = self.c.api("POST", "/config/versions/%d/restore" % (v2 - 1))
        self.assertEqual(res.status, 201)
        self.assertEqual(configs.latest(self.srv.db)["text"], GOOD)
        actions = [r["action"] for r in self.srv.db.all("SELECT action FROM audit")]
        self.assertIn("config_restored", actions)

    def test_unchanged_not_saved_twice(self):
        self.c.api("POST", "/config", {"text": GOOD})
        res = self.c.api("POST", "/config", {"text": GOOD.replace("\n", "\r\n")})
        self.assertEqual(res.status, 200)
        self.assertFalse(res.json()["changed"])
        self.assertEqual(self.srv.db.scalar("SELECT COUNT(*) FROM config_versions"), 1)

    def test_agent_override_and_managed_toggle(self):
        base = "/agents/%d/config" % self.aid
        self.assertEqual(self.c.api("GET", base).status, 200)
        self.c.api("POST", base + "/managed", {"managed": True})
        self.assertEqual(self.srv.db.scalar("SELECT config_managed FROM agents"), 1)
        self.assertEqual(self.c.api("POST", base, {"text": GOOD2}).status, 201)
        self.assertEqual(configs.effective(self.srv.db, self.aid)[1], "override")
        self.c.api("POST", base + "/override/remove")
        self.assertEqual(configs.effective(self.srv.db, self.aid), (None, None))
        detail = self.c.api("GET", "/agents/%d" % self.aid).json()
        self.assertIn("config", detail)

    def test_needs_login(self):
        c = self.srv.client()
        self.assertEqual(c.api("GET", "/config").status, 401)
        self.assertEqual(c.api("POST", "/config", {"text": GOOD}, csrf=False).status, 401)


class FakeAgent:
    def __init__(self):
        self.conf = {}
        self.state = {}
        self.saved = 0

    def save_state(self):
        self.saved += 1

    def clock(self):
        return 0


class TestApplier(TempEnv):
    def setUp(self):
        super().setUp()
        self.conf = os.environ["MATCHBOX_DEFENDER_CONFIG"]
        os.makedirs(os.path.dirname(self.log), exist_ok=True)
        with open(self.conf, "w") as fh:
            fh.write("# hand tuned\n")
        self.fa = FakeAgent()
        self.confirm = ["sh", "-c", "printf '%s\\n' '{\"event\":\"config_reloaded\"}' >> " + self.log]

    def applier(self, reload_cmd=None, active=True, timeout=2):
        return agentconfig.Applier(self.fa, reload_cmd=reload_cmd or self.confirm,
                                   is_active_cmd=["true"] if active else ["false"],
                                   timeout=timeout, sleep=lambda s: None)

    def desired(self, text, version=1):
        return {"version": version, "sha256": agentconfig.sha256(text), "text": text}

    def read(self):
        with open(self.conf) as fh:
            return fh.read()

    def test_apply_and_confirm(self):
        self.applier().handle(self.desired(GOOD))
        self.assertEqual(self.read(), GOOD)
        self.assertEqual(self.fa.state["config"]["status"], "applied")
        with open(self.conf + ".prev") as fh:
            self.assertEqual(fh.read(), "# hand tuned\n")

    def test_same_version_not_reapplied(self):
        calls = []
        ap = self.applier()
        ap.handle(self.desired(GOOD))
        with mock.patch.object(agentconfig, "write_file", side_effect=calls.append):
            ap.handle(self.desired(GOOD))
        self.assertEqual(calls, [])

    def test_invalid_rejected_file_untouched(self):
        self.applier().handle(self.desired(BAD))
        self.assertEqual(self.read(), "# hand tuned\n")
        self.assertEqual(self.fa.state["config"]["status"], "failed")
        self.assertIn("invalid", self.fa.state["config"]["error"])

    def test_checksum_mismatch(self):
        d = self.desired(GOOD)
        d["sha256"] = "0" * 64
        self.applier().handle(d)
        self.assertEqual(self.read(), "# hand tuned\n")
        self.assertEqual(self.fa.state["config"]["status"], "failed")

    def test_reload_failure_rolls_back(self):
        self.applier(reload_cmd=["false"]).handle(self.desired(GOOD))
        self.assertEqual(self.read(), "# hand tuned\n")
        rep = self.fa.state["config"]
        self.assertEqual(rep["status"], "failed")
        self.assertIn("previous config restored", rep["error"])

    def test_unconfirmed_reload_rolls_back(self):
        self.applier(reload_cmd=["true"], timeout=0.2).handle(self.desired(GOOD))
        self.assertEqual(self.read(), "# hand tuned\n")
        self.assertIn("did not confirm", self.fa.state["config"]["error"])

    def test_transient_failure_retried_later(self):
        self.applier(reload_cmd=["false"]).handle(self.desired(GOOD))
        self.applier().handle(self.desired(GOOD))
        self.assertEqual(self.read(), "# hand tuned\n")  # not on the very next sync
        self.fa.state["config"]["tried"] -= agentconfig.RETRY_AFTER + 1
        self.applier().handle(self.desired(GOOD))
        self.assertEqual(self.read(), GOOD)
        self.assertEqual(self.fa.state["config"]["status"], "applied")

    def test_invalid_version_never_retried_but_next_is(self):
        self.applier().handle(self.desired(BAD))
        self.fa.state["config"]["tried"] -= agentconfig.RETRY_AFTER + 1
        self.applier().handle(self.desired(BAD))
        self.assertEqual(self.read(), "# hand tuned\n")
        self.applier().handle(self.desired(GOOD2, version=2))
        self.assertEqual(self.read(), GOOD2)

    def test_drift_is_corrected(self):
        ap = self.applier()
        ap.handle(self.desired(GOOD))
        with open(self.conf, "w") as fh:
            fh.write("# edited by hand while managed\n")
        ap.handle(self.desired(GOOD))
        self.assertEqual(self.read(), GOOD)
        self.assertIn("re-applied", self.fa.state["config"]["note"])

    def test_watch_not_running(self):
        self.applier(reload_cmd=["false"], active=False).handle(self.desired(GOOD))
        self.assertEqual(self.read(), GOOD)
        self.assertIn("not running", self.fa.state["config"]["note"])

    def test_no_previous_file(self):
        os.remove(self.conf)
        self.applier(reload_cmd=["false"]).handle(self.desired(GOOD))
        self.assertFalse(os.path.exists(self.conf))


class TestEndToEnd(TempEnv):
    def setUp(self):
        super().setUp()
        self.srv = LiveServer()
        from defender_server import agents as srv_agents
        token = srv_agents.create_token(self.srv.db, 3600, 1, "t", "admin")
        from defender.cli import main
        self.assertEqual(main(["--quiet", "agent", "enroll", self.srv.url, token]), 0)
        self.conf_path = os.environ["MATCHBOX_DEFENDER_CONFIG"]
        with open(self.conf_path, "w") as fh:
            fh.write("# local\n")
        self.a = agent.Agent(agent.load_agent_conf(), collectors=STUB_COLLECTORS)
        self.a.conf["reload_command"] = ["true"]
        self.a.conf["is_active_command"] = ["false"]  # watch not running in tests

    def tearDown(self):
        self.srv.stop()
        super().tearDown()

    def test_unmanaged_agent_reports_local_file_only(self):
        configs.save_version(self.srv.db, GOOD, "admin", "")
        self.a.sync_once()
        with open(self.conf_path) as fh:
            self.assertEqual(fh.read(), "# local\n")
        local = json.loads(self.srv.db.scalar("SELECT config_local FROM agents"))
        self.assertEqual(local["text"], "# local\n")

    def test_managed_agent_applies_and_reports(self):
        v = configs.save_version(self.srv.db, GOOD, "admin", "")
        self.srv.db.execute("UPDATE agents SET config_managed = 1")
        self.a.sync_once()   # receives and applies
        with open(self.conf_path) as fh:
            self.assertEqual(fh.read(), GOOD)
        self.a.sync_once()   # reports
        agent_row = self.srv.db.one("SELECT * FROM agents")
        self.assertEqual(configs.apply_state(self.srv.db, agent_row), ("applied", mock.ANY))
        self.assertEqual(json.loads(agent_row["config_report"])["version"], v)
        self.assertEqual(json.loads(agent_row["config_local"])["text"], GOOD)

    def test_agent_status_shows_config(self):
        import contextlib
        import io
        configs.save_version(self.srv.db, GOOD, "admin", "")
        self.srv.db.execute("UPDATE agents SET config_managed = 1")
        self.a.sync_once()
        from defender.cli import main
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main(["agent", "status"])
        self.assertTrue(re.search(r"config status:\s+applied", buf.getvalue()), buf.getvalue())


if __name__ == "__main__":
    unittest.main()

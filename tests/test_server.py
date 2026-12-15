#!/usr/bin/env python3
"""Dashboard scaffold: settings, schema, auth, sessions, CSRF, escaping, routing."""

import io
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from server_helper import PASSWORD, ROOT, LiveServer

from defender_server import auth, cli, db as dbmod, html, settings, web


class TestSettings(unittest.TestCase):
    def test_defaults(self):
        s = settings.parse_settings("", env={})
        self.assertEqual(s.port, 8640)
        self.assertTrue(s.secure_cookies)
        self.assertEqual(s.session_lifetime, 12 * 3600)

    def test_file_and_env(self):
        s = settings.parse_settings("[server]\nport = 9000\nsecure_cookies = false\n",
                                    env={"MATCHBOX_DEFENDER_SERVER_PORT": "9100"})
        self.assertEqual(s.port, 9100)
        self.assertFalse(s.secure_cookies)

    def test_rejects_unknown_and_bad(self):
        for text in ("[server]\nbogus = 1\n", "[other]\n", "[server]\nport = x\n",
                     "[server]\ntrusted_proxy = not-an-ip\n", "[server]\ndatabase = :memory:\n", "[server]\nretention_days = 0\n"):
            with self.assertRaises(settings.SettingsError, msg=text):
                settings.parse_settings(text, env={})


class TestSchema(unittest.TestCase):
    def test_migrate_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = dbmod.Database(os.path.join(tmp, "x.db"))
            self.assertEqual(d.migrate(), len(dbmod.MIGRATIONS))
            self.assertEqual(d.migrate(), len(dbmod.MIGRATIONS))
            self.assertEqual(d.version(), len(dbmod.MIGRATIONS))
            d.close()

    def test_failed_migration_rolls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = dbmod.Database(os.path.join(tmp, "x.db"))
            d.migrate()
            with mock.patch.object(dbmod, "MIGRATIONS",
                                   dbmod.MIGRATIONS + ["CREATE TABLE t1 (a); BROKEN SQL"]):
                with self.assertRaises(sqlite3.Error):
                    d.migrate()
            self.assertEqual(d.version(), len(dbmod.MIGRATIONS))
            self.assertIsNone(d.one("SELECT name FROM sqlite_master WHERE name = 't1'"))
            d.close()


class TestPasswords(unittest.TestCase):
    def test_roundtrip(self):
        h = auth.hash_password("hunter2hunter2", iterations=1000)
        self.assertTrue(h.startswith("pbkdf2_sha256$1000$"))
        self.assertTrue(auth.verify_password("hunter2hunter2", h))
        self.assertFalse(auth.verify_password("hunter2hunter3", h))

    def test_garbage_hash(self):
        for bad in ("", "x", "md5$1$a$b", "pbkdf2_sha256$x$y$z"):
            self.assertFalse(auth.verify_password("pw", bad))

    def test_policy(self):
        with self.assertRaises(auth.AuthError):
            auth.check_password("short")
        with self.assertRaises(auth.AuthError):
            auth.check_username("bad name")


class TestEscaping(unittest.TestCase):
    def test_render_escapes(self):
        out = html.render("<p>${x}</p>", x='<script>"&')
        self.assertEqual(out, "<p>&lt;script&gt;&quot;&amp;</p>")

    def test_markup_passes(self):
        self.assertEqual(html.render("${x}", x=html.Markup("<b>")), "<b>")

    def test_markup_concat_escapes_plain(self):
        self.assertEqual(html.Markup("<b>") + "<i>", "<b>&lt;i&gt;")

    def test_tag_attrs(self):
        self.assertEqual(html.tag("a", "x<", href='"/q', class_="c"),
                         '<a href="&quot;/q" class="c">x&lt;</a>')

    def test_surrogates_display(self):
        self.assertEqual(html.escape("/a\udcc0"), "/a%C0")


class TestRouterAndProxy(unittest.TestCase):
    def test_router(self):
        r = web.Router()
        r.add("GET", "/agents/<int:id>", "h")
        handler, params, _, _ = r.match("GET", "/agents/12")
        self.assertEqual((handler, params), ("h", {"id": 12}))
        with self.assertRaises(web.HTTPError) as cm:
            r.match("POST", "/agents/12")
        self.assertEqual(cm.exception.status, 405)
        with self.assertRaises(web.HTTPError) as cm:
            r.match("GET", "/agents/x")
        self.assertEqual(cm.exception.status, 404)

    def test_safe_next(self):
        for bad in ("//evil.example", "/\\evil", "/\t/evil.com", "/\r\nSet-Cookie: x=1",
                    "/\u20ac", "http://evil", "", None):
            self.assertEqual(web.safe_next(bad), "/", repr(bad))
        self.assertEqual(web.safe_next("/events?agent=3&type=block"), "/events?agent=3&type=block")

    def test_lenient_cookies(self):
        self.assertEqual(web.parse_cookies('other=a b"; mds_session=TOKEN')["mds_session"], "TOKEN")
        self.assertEqual(web.parse_cookies(""), {})

    def test_client_ip(self):
        trusted = ("127.0.0.1",)
        self.assertEqual(web.client_ip("10.0.0.5", "1.2.3.4", trusted), "10.0.0.5")
        self.assertEqual(web.client_ip("127.0.0.1", "1.2.3.4", trusted), "1.2.3.4")
        self.assertEqual(web.client_ip("127.0.0.1", "6.6.6.6, 1.2.3.4", trusted), "1.2.3.4")
        self.assertEqual(web.client_ip("127.0.0.1", None, trusted), "127.0.0.1")
        self.assertEqual(web.client_ip("::ffff:127.0.0.1", "1.2.3.4", trusted), "1.2.3.4")
        self.assertEqual(web.client_ip("::ffff:10.0.0.9", None, trusted), "10.0.0.9")


class TestLive(unittest.TestCase):
    def setUp(self):
        self.srv = LiveServer()
        self.srv.add_user()
        self.c = self.srv.client()

    def tearDown(self):
        self.srv.stop()

    def test_redirects_to_login(self):
        res = self.c.get("/")
        self.assertEqual(res.status, 303)
        self.assertTrue(res.headers["Location"].startswith("/login?next=%2F"))

    def test_security_headers(self):
        res = self.c.get("/login")
        self.assertEqual(res.status, 200)
        self.assertIn("default-src 'self'", res.headers["Content-Security-Policy"])
        self.assertEqual(res.headers["X-Frame-Options"], "DENY")
        self.assertEqual(res.headers["X-Content-Type-Options"], "nosniff")

    def test_login_logout(self):
        res = self.c.login()
        cookie = res.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertEqual(self.c.get("/").status, 200)
        self.assertEqual(self.c.post("/logout").status, 303)
        self.assertEqual(self.c.get("/").status, 303)
        actions = [r["action"] for r in self.srv.db.all("SELECT action FROM audit ORDER BY id")]
        self.assertEqual(actions[-2:], ["login", "logout"])

    def test_secure_cookie_flag(self):
        srv = LiveServer(secure_cookies=True)
        try:
            srv.add_user()
            res = srv.client().post("/login", {"username": "admin", "password": PASSWORD},
                                    csrf=False)
            self.assertIn("Secure", res.headers["Set-Cookie"])
        finally:
            srv.stop()

    def test_wrong_password(self):
        res = self.c.post("/login", {"username": "admin", "password": "nope"}, csrf=False)
        self.assertEqual(res.status, 401)
        self.assertIn("Wrong username or password", res.text)
        res = self.c.post("/login", {"username": "ghost", "password": "nope"}, csrf=False)
        self.assertEqual(res.status, 401)

    def test_disabled_user_cannot_login(self):
        auth.set_disabled(self.srv.db, "admin", True)
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD}, csrf=False)
        self.assertEqual(res.status, 401)

    def test_throttle(self):
        for _ in range(auth.THROTTLE_PER_USER):
            self.c.post("/login", {"username": "admin", "password": "nope"}, csrf=False)
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD}, csrf=False)
        self.assertEqual(res.status, 429)

    def test_user_throttle_is_per_ip(self):
        for _ in range(auth.THROTTLE_PER_USER):
            auth.authenticate(self.srv.db, "admin", "wrong", "6.6.6.6")
        with self.assertRaises(auth.AuthError):
            auth.authenticate(self.srv.db, "admin", PASSWORD, "6.6.6.6")
        self.assertIsNotNone(auth.authenticate(self.srv.db, "admin", PASSWORD, "10.1.1.1"))

    def test_cross_site_login_refused(self):
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD}, csrf=False,
                          headers={"Origin": "https://evil.example"})
        self.assertEqual(res.status, 403)
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD}, csrf=False,
                          headers={"Origin": "null"})
        self.assertEqual(res.status, 403)
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD}, csrf=False,
                          headers={"Origin": self.srv.url})
        self.assertEqual(res.status, 303)

    def test_origin_behind_proxy_with_rewritten_host(self):
        # The test client connects from 127.0.0.1, a trusted proxy by default.
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD}, csrf=False,
                          headers={"Origin": "https://dash.example", "Host": "127.0.0.1:1",
                                   "X-Forwarded-Host": "dash.example"})
        self.assertEqual(res.status, 303)

    def test_forwarded_host_ignored_from_untrusted_peer(self):
        srv = LiveServer(trusted_proxy=("10.9.9.9",))
        try:
            srv.add_user()
            res = srv.client().post("/login", {"username": "admin", "password": PASSWORD},
                                    csrf=False, headers={"Origin": "https://evil.example",
                                                         "X-Forwarded-Host": "evil.example"})
            self.assertEqual(res.status, 403)
        finally:
            srv.stop()

    def test_throttled_audit_is_rate_limited_and_short(self):
        for _ in range(auth.THROTTLE_PER_IP + 10):
            try:
                auth.authenticate(self.srv.db, "x" * 100000, "wrong", "7.7.7.7")
            except auth.AuthError:
                pass
        self.assertEqual(self.srv.db.scalar(
            "SELECT COUNT(*) FROM audit WHERE action = 'login_throttled'"), 1)
        self.assertLessEqual(self.srv.db.scalar("SELECT MAX(LENGTH(username)) FROM audit"), 64)

    def test_csrf_required(self):
        self.c.login()
        self.assertEqual(self.c.post("/logout", {"csrf": "wrong"}).status, 403)
        self.assertEqual(self.c.post("/logout", csrf=False).status, 403)
        self.assertEqual(self.c.get("/").status, 200)  # still logged in

    def test_open_redirect_blocked(self):
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD,
                                     "next": "//evil.example/"}, csrf=False)
        self.assertEqual(res.headers["Location"], "/")

    def test_next_kept(self):
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD,
                                     "next": "/agents"}, csrf=False)
        self.assertEqual(res.headers["Location"], "/agents")

    def test_password_change_ends_sessions(self):
        self.c.login()
        auth.set_password(self.srv.db, "admin", "another long password")
        self.assertEqual(self.c.get("/").status, 303)

    def test_expired_session(self):
        self.c.login()
        self.srv.db.execute("UPDATE sessions SET expires = ?", (int(time.time()) - 1,))
        self.assertEqual(self.c.get("/").status, 303)

    def test_static_and_traversal(self):
        self.assertEqual(self.c.get("/static/style.css").status, 200)
        self.assertEqual(self.c.get("/static/../db.py").status, 404)
        self.assertEqual(self.c.get("/static/%2e%2e%2fdb.py").status, 404)

    def test_404_and_405(self):
        self.c.login()
        self.assertEqual(self.c.get("/nope").status, 404)
        self.assertEqual(self.c.get("/logout").status, 405)

    def test_header_injection_in_next(self):
        res = self.c.post("/login", {"username": "admin", "password": PASSWORD,
                                     "next": "/\r\nSet-Cookie: mds_session=x"}, csrf=False)
        self.assertEqual(res.headers["Location"], "/")
        self.assertEqual(len(res.headers.get_all("Set-Cookie")), 1)

    def test_throttle_counts_parallel_attempts(self):
        import threading
        from defender_server import auth as a
        results = []

        def guess():
            try:
                results.append(a.authenticate(self.srv.db, "admin", "wrong", "9.9.9.9"))
            except a.AuthError:
                results.append("throttled")
        threads = [threading.Thread(target=guess) for _ in range(a.THROTTLE_PER_USER + 5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("throttled"), 5)

    def test_chunked_refused(self):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.httpd.server_port, timeout=5)
        conn.putrequest("POST", "/login")
        conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        conn.send(b"0\r\n\r\n")
        self.assertEqual(conn.getresponse().status, 411)
        conn.close()

    def test_db_file_private(self):
        mode = os.stat(self.srv.settings.database).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_body_limit(self):
        # The oversized body is drained, so the client reads a clean 413.
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.httpd.server_port, timeout=5)
        conn.request("POST", "/login", body=b"a" * (web.MAX_BODY + 10),
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()
        # Beyond 4x the limit it is not drained: the connection is just closed.
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.httpd.server_port, timeout=5)
        conn.putrequest("POST", "/login")
        conn.putheader("Content-Length", str(web.MAX_BODY * 10))
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 413)
        conn.close()


class TestCli(unittest.TestCase):
    def run_cli(self, *argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch("sys.stdin", io.StringIO(stdin)):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_init_and_users(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"MATCHBOX_DEFENDER_SERVER_DATABASE": os.path.join(tmp, "d.db"),
                   "MATCHBOX_DEFENDER_SERVER_CONFIG": os.path.join(tmp, "none.conf")}
            with mock.patch.dict(os.environ, env):
                code, out, _ = self.run_cli("init")
                self.assertEqual(code, 0)
                self.assertIn("no users yet", out)
                self.assertEqual(os.stat(env["MATCHBOX_DEFENDER_SERVER_DATABASE"]).st_mode & 0o777,
                                 0o600)
                code, _, _ = self.run_cli("user", "add", "alice", "--password-stdin",
                                          stdin="a very long password\n")
                self.assertEqual(code, 0)
                code, _, err = self.run_cli("user", "add", "bob", "--password-stdin",
                                            stdin="short\n")
                self.assertEqual(code, 1)
                self.assertIn("at least", err)
                code, out, _ = self.run_cli("user", "list")
                self.assertEqual(out.strip(), "alice")

    def test_token_create(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"MATCHBOX_DEFENDER_SERVER_DATABASE": os.path.join(tmp, "d.db"),
                   "MATCHBOX_DEFENDER_SERVER_CONFIG": os.path.join(tmp, "none.conf")}
            with mock.patch.dict(os.environ, env):
                code, out, _ = self.run_cli("token", "create", "--ttl", "1h", "--uses", "5")
                self.assertEqual(code, 0)
                self.assertTrue(out.strip().startswith("mdt_"))
                self.assertEqual(self.run_cli("token", "create", "--ttl", "90d")[0], 1)
                self.assertEqual(self.run_cli("token", "create", "--uses", "0")[0], 1)

    def test_launcher(self):
        res = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "matchbox-defender-server"),
                              "--help"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("serve", res.stdout)


if __name__ == "__main__":
    unittest.main()

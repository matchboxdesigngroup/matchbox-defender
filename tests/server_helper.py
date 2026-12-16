"""A live dashboard on a free port with a temporary database, and an HTTP client.

Used by the test_server*.py files. Nothing here needs root or network access
beyond 127.0.0.1.
"""

import http.cookiejar
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from defender_server import auth  # noqa: E402
from defender_server.db import Database  # noqa: E402
from defender_server.settings import Settings  # noqa: E402
from defender_server.web import App, make_server  # noqa: E402

# Fast hashes keep the suite quick; production uses auth.PBKDF2_ITERATIONS.
auth.PBKDF2_ITERATIONS = 1000

PASSWORD = "correct horse battery"


class LiveServer:
    def __init__(self, **overrides):
        self.tmp = tempfile.mkdtemp(prefix="mds-test-")
        opts = dict(database=os.path.join(self.tmp, "db.sqlite"), secure_cookies=False,
                    listen="127.0.0.1", port=0)
        opts.update(overrides)
        self.settings = Settings(**opts)
        self.db = Database(self.settings.database)
        self.db.migrate()
        self.app = App(self.settings, self.db)
        self.app.log_requests = False
        self.httpd = make_server(self.app, "127.0.0.1", 0)
        self.url = "http://127.0.0.1:%d" % self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def add_user(self, username="admin", password=PASSWORD):
        auth.add_user(self.db, username, password)

    def client(self):
        return Client(self.url)

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Result:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body
        self.text = body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)


class Client:
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect())
        self.csrf = None

    def request(self, method, path, data=None, json_body=None, headers=None):
        headers = dict(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode()
            headers.setdefault("Content-Type", "application/json")
        elif data is not None:
            body = urllib.parse.urlencode(data).encode()
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        req = urllib.request.Request(self.base + path, data=body, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=10) as resp:
                result = Result(resp.status, resp.headers, resp.read())
        except urllib.error.HTTPError as exc:
            result = Result(exc.code, exc.headers, exc.read())
        m = re.search(r'name="csrf" value="([^"]+)"', result.text)
        if m:
            self.csrf = m.group(1)
        return result

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, data=None, csrf=True, **kw):
        data = dict(data or {})
        if csrf and self.csrf and "csrf" not in data:
            data["csrf"] = self.csrf
        return self.request("POST", path, data=data, **kw)

    # The browser app's JSON API: /api/ui/..., CSRF token in a header.

    def api(self, method, path, body=None, csrf=True, headers=None):
        headers = dict(headers or {})
        if method == "POST":
            if body is None:
                body = {}
            if csrf and self.api_csrf:
                headers.setdefault("X-CSRF-Token", self.api_csrf)
        return self.request(method, "/api/ui" + path, json_body=body, headers=headers)

    api_csrf = None

    def api_login(self, username="admin", password=PASSWORD):
        res = self.api("POST", "/login", {"username": username, "password": password},
                       csrf=False)
        if res.status != 200:
            raise AssertionError("login failed: %d %s" % (res.status, res.text[:200]))
        self.api_csrf = res.json()["csrf"]
        return res

    def login(self, username="admin", password=PASSWORD):
        res = self.post("/login", {"username": username, "password": password, "next": "/"},
                        csrf=False)
        if res.status != 303:
            raise AssertionError("login failed: %d %s" % (res.status, res.text[:200]))
        self.get("/")  # picks up the session's CSRF token
        return res

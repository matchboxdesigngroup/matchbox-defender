"""HTTP plumbing: request/response objects, a router, and the threaded server.

Handlers take a Request and return a Response. Every response gets the
security headers below; every state-changing request from a browser must carry
the session's CSRF token (agent API routes authenticate with a bearer key
instead and are exempt).
"""

import ipaddress
import json
import os
import re
import socket
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from defender_server import auth

MAX_BODY = 1024 * 1024          # forms and normal API calls
MAX_API_BODY = 8 * 1024 * 1024  # agent sync batches
SESSION_COOKIE = "mds_session"
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC_TYPES = {".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
                ".js": "text/javascript; charset=utf-8", ".woff2": "font/woff2",
                ".woff": "font/woff", ".png": "image/png", ".ico": "image/x-icon"}
# The browser app's files: app/index.html and app/assets/<name>-<hash>.<ext>.
STATIC_NAME = re.compile(r"(?:app/(?:assets/)?)?[A-Za-z0-9_-][A-Za-z0-9_.-]*\.[a-z0-9]+")

# Scripts only from this origin, never inline. Styles may be inline: Astryx
# (the browser app's design system) adds <style> elements at runtime for theme
# overrides, popover positioning and code highlighting, and has no nonce hook.
# React renders every value as text, so there is no markup to inject a style
# into, and inline styles cannot run code.
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; "
                               "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "object-src 'none'; frame-ancestors 'none'; form-action 'self'; "
                               "base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class HTTPError(Exception):
    def __init__(self, status, message=""):
        super().__init__(message)
        self.status = status
        self.message = message


class Request:
    def __init__(self, method, target, headers, body, client_ip):
        parts = urlsplit(target)
        self.method = method
        self.path = parts.path or "/"
        self.query = {k: v[-1] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        self.query_multi = parse_qs(parts.query)
        self.headers = headers
        self.body = body
        self.client_ip = client_ip
        self.via_trusted_proxy = False
        self.params = {}
        self.session = None
        self.session_token = None
        self._form = None
        self.cookies = parse_cookies(headers.get("Cookie", ""))

    @property
    def form(self):
        if self._form is None:
            ctype = self.headers.get("Content-Type", "")
            if self.body and ctype.startswith("application/x-www-form-urlencoded"):
                text = self.body.decode("utf-8", "replace")
                self._form = {k: v[-1] for k, v in parse_qs(text, keep_blank_values=True).items()}
            else:
                self._form = {}
        return self._form

    def json(self):
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            raise HTTPError(415, "expected application/json")
        try:
            return json.loads(self.body or b"null")
        except (ValueError, UnicodeDecodeError):
            raise HTTPError(400, "invalid JSON")


class Response:
    def __init__(self, body=b"", status=200, content_type="text/html; charset=utf-8",
                 headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.body = body
        self.status = status
        self.headers = {"Content-Type": content_type}
        self.headers.update(headers or {})
        self.cookies = []

    def set_cookie(self, name, value, max_age=None, secure=True):
        parts = ["%s=%s" % (name, value), "Path=/", "HttpOnly", "SameSite=Strict"]
        if secure:
            parts.append("Secure")
        if max_age is not None:
            parts.append("Max-Age=%d" % max_age)
        self.cookies.append("; ".join(parts))


def redirect(location, status=303):
    return Response(b"", status, headers={"Location": location})


def json_response(payload, status=200):
    return Response(json.dumps(payload, sort_keys=True), status, "application/json")


class Router:
    def __init__(self):
        self.routes = []

    def add(self, method, pattern, handler, login=True, csrf=True):
        """pattern: '/agents/<int:id>'. login=False for public routes."""
        ints = set()

        def param(m):
            if m.group(1):
                ints.add(m.group(2))
                return "(?P<%s>[0-9]{1,18})" % m.group(2)
            return "(?P<%s>[^/]+)" % m.group(2)
        regex = re.sub(r"<(int:)?(\w+)>", param, pattern)
        self.routes.append((method, re.compile("^" + regex + "$"), handler, login, csrf,
                            frozenset(ints)))

    def get(self, pattern, login=True):
        return lambda fn: (self.add("GET", pattern, fn, login), fn)[1]

    def post(self, pattern, login=True, csrf=True):
        return lambda fn: (self.add("POST", pattern, fn, login, csrf), fn)[1]

    def match(self, method, path):
        allowed = False
        for m, regex, handler, login, csrf, ints in self.routes:
            found = regex.match(path)
            if found:
                if m == method or (m == "GET" and method == "HEAD"):
                    params = {k: int(v) if k in ints else v
                              for k, v in found.groupdict().items()}
                    return handler, params, login, csrf
                allowed = True
        raise HTTPError(405 if allowed else 404)


class App:
    def __init__(self, settings, db):
        self.settings = settings
        self.db = db
        self.router = Router()
        self.log_requests = True
        from defender_server import views
        views.register(self)

    def handle(self, req):
        try:
            if req.path.startswith("/static/"):
                return self.static(req.path[len("/static/"):])
            handler, params, login, csrf = self.router.match(req.method, req.path)
            req.params = params
            req.session_token = req.cookies.get(SESSION_COOKIE)
            req.session = auth.load_session(self.db, req.session_token)
            if login and req.session is None:
                if req.path.startswith("/api/"):
                    raise HTTPError(401, "login required")
                return redirect("/login?next=" + _safe_next(req.path))
            # Agents call /api/v1/ with a bearer key and send no Origin; every
            # other POST comes from a browser and must be same-origin.
            if req.method == "POST" and not req.path.startswith("/api/v1/") \
                    and not same_origin(req):
                raise HTTPError(403, "cross-site request refused")
            if req.method == "POST" and csrf and login:
                # Forms send the token as a field, the browser app as a header.
                submitted = req.headers.get("X-CSRF-Token") or req.form.get("csrf")
                if not auth.csrf_ok(req.session, submitted):
                    raise HTTPError(403, "invalid or missing CSRF token; reload the page")
            return handler(self, req)
        except HTTPError as exc:
            return self.error(req, exc.status, exc.message)

    def error(self, req, status, message):
        titles = {400: "Bad request", 401: "Unauthorized", 403: "Forbidden", 404: "Not found",
                  405: "Method not allowed", 413: "Request too large", 415: "Unsupported type",
                  429: "Too many requests", 500: "Server error"}
        title = titles.get(status, "Error")
        if req.path.startswith("/api/"):
            return json_response({"error": message or title}, status)
        if status == 404 and req.method in ("GET", "HEAD") and not req.path.startswith("/static/"):
            # The browser app shows its own "not found" for an unknown page.
            from defender_server import views
            try:
                return views.app_page(404)
            except HTTPError:
                pass
        return Response(message or title, status, "text/plain; charset=utf-8")

    def static(self, name):
        if not STATIC_NAME.fullmatch(name) or ".." in name:
            raise HTTPError(404)
        ext = os.path.splitext(name)[1]
        path = os.path.join(STATIC_DIR, *name.split("/"))
        if ext not in STATIC_TYPES or not os.path.isfile(path):
            raise HTTPError(404)
        with open(path, "rb") as fh:
            resp = Response(fh.read(), 200, STATIC_TYPES[ext])
        # Built assets carry a content hash in their name, so they never change.
        resp.headers["Cache-Control"] = "public, max-age=31536000, immutable" \
            if name.startswith("app/assets/") else "public, max-age=300"
        return resp


_SAFE_TARGET = re.compile(r"^/(?![/\\])[A-Za-z0-9/_.~%?=&+:@,;!*'()-]*$")


def safe_next(target):
    """A same-site path to redirect to after login, or '/'.

    Only printable ASCII path characters pass, so nothing can break out of the
    Location header or be read by a browser as another host (//x, /\\x, tabs).
    """
    target = target or "/"
    return target if _SAFE_TARGET.match(target) and len(target) <= 2000 else "/"


def _safe_next(path):
    from urllib.parse import quote
    return quote(safe_next(path), safe="")


def parse_cookies(header):
    """Lenient Cookie header parsing: one bad cookie must not hide the others."""
    cookies = {}
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name and name not in cookies:
            cookies[name] = value.strip().strip('"')
    return cookies


def is_trusted(addr, trusted):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return any(ip in ipaddress.ip_network(t, strict=False) for t in trusted)


def client_ip(peer, forwarded, trusted):
    """The peer address, or the last untrusted X-Forwarded-For hop behind a trusted proxy."""
    peer = unmap(peer)
    if not forwarded or not is_trusted(peer, trusted):
        return peer
    hops = [h.strip() for h in forwarded.split(",") if h.strip()]
    for hop in reversed(hops):
        if not is_trusted(hop, trusted):
            return hop
    return hops[0] if hops else peer


def unmap(addr):
    """'::ffff:127.0.0.1' (a dual-stack socket) -> '127.0.0.1'."""
    try:
        mapped = ipaddress.ip_address(addr).ipv4_mapped
    except (ValueError, AttributeError):
        return addr
    return str(mapped) if mapped else addr


def same_origin(req):
    """False if the browser says this request came from another site.

    Browsers send Origin on every cross-site POST, so this covers requests
    that cannot carry a session CSRF token yet (sign-in).
    """
    origin = req.headers.get("Origin")
    if not origin:
        return True
    hosts = {req.headers.get("Host", "")}
    if req.via_trusted_proxy and req.headers.get("X-Forwarded-Host"):
        # nginx without `proxy_set_header Host $host` sends its upstream address.
        hosts.add(req.headers["X-Forwarded-Host"].split(",")[0].strip())
    return urlsplit(origin).netloc in hosts


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        server_version = "matchbox-defender-server"
        # Idle or stalled connections are dropped instead of pinning a thread.
        timeout = 30
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def _serve(self):
            ip = client_ip(self.client_address[0], self.headers.get("X-Forwarded-For"),
                           app.settings.trusted_proxy)
            if self.headers.get("Transfer-Encoding"):
                # Only Content-Length bodies are read; anything else would leave
                # unread bytes on a keep-alive connection.
                self.close_connection = True
                return self._send(Response(b"chunked bodies are not supported", 411,
                                           "text/plain"))
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            limit = MAX_API_BODY if self.path.startswith("/api/v1/") else MAX_BODY
            if length < 0 or length > limit:
                self.close_connection = True
                if 0 < length <= 4 * limit:
                    # Read and drop the body so the client sees the 413 instead
                    # of a connection reset mid-upload.
                    remaining = length
                    while remaining > 0:
                        chunk = self.rfile.read(min(65536, remaining))
                        if not chunk:
                            break
                        remaining -= len(chunk)
                resp = json_response({"error": "request too large"}, 413) \
                    if self.path.startswith("/api/") else Response(b"request too large", 413,
                                                                   "text/plain")
                return self._send(resp)
            body = self.rfile.read(length) if length else b""
            req = Request(self.command, self.path, self.headers, body, ip)
            req.via_trusted_proxy = is_trusted(self.client_address[0], app.settings.trusted_proxy)
            try:
                resp = app.handle(req)
            except Exception:  # noqa: BLE001 - never leak a traceback to the client
                traceback.print_exc(file=sys.stderr)
                resp = app.error(req, 500, "")
            finally:
                # One thread per connection: its database handle goes with it.
                app.db.close()
            self._send(resp, head=self.command == "HEAD")

        def _send(self, resp, head=False):
            self.send_response(resp.status)
            headers = dict(SECURITY_HEADERS)
            headers.update(resp.headers)
            for k, v in headers.items():
                self.send_header(k, v)
            for c in resp.cookies:
                self.send_header("Set-Cookie", c)
            self.send_header("Content-Length", str(len(resp.body)))
            self.end_headers()
            if not head:
                self.wfile.write(resp.body)

        do_GET = do_POST = do_HEAD = _serve

        def log_message(self, fmt, *args):
            if app.log_requests:
                sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Server6(Server):
    address_family = socket.AF_INET6


def make_server(app, host, port):
    cls = Server6 if ":" in host else Server
    return cls((host, port), make_handler(app))

"""Login, logout and the overview page, plus registration of every feature."""

from defender_server import auth
from defender_server.html import Markup, csrf_field, page, render
from defender_server.web import SESSION_COOKIE, HTTPError, Response, redirect

LOGIN_FORM = """
<form method="post" action="/login" class="card narrow">
  <input type="hidden" name="next" value="${next}">
  <label>Username <input name="username" autocomplete="username" required autofocus></label>
  <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
  <button>Sign in</button>
</form>
"""


def login_form(app, req):
    if req.session:
        return redirect("/")
    return Response(page(req, "Sign in", render(LOGIN_FORM, next=req.query.get("next", "/"))))


def login_submit(app, req):
    username = req.form.get("username", "").strip()
    password = req.form.get("password", "")
    target = req.form.get("next") or "/"
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        target = "/"
    try:
        user = auth.authenticate(app.db, username, password, req.client_ip)
    except auth.AuthError as exc:
        body = render(LOGIN_FORM, next=target)
        return Response(page(req, "Sign in", body, flash=("error", str(exc))), 429)
    if user is None:
        body = render(LOGIN_FORM, next=target)
        return Response(page(req, "Sign in", body,
                             flash=("error", "Wrong username or password.")), 401)
    token, _ = auth.create_session(app.db, user["id"], app.settings.session_lifetime,
                                   req.client_ip)
    resp = redirect(target)
    resp.set_cookie(SESSION_COOKIE, token, max_age=app.settings.session_lifetime,
                    secure=app.settings.secure_cookies)
    return resp


def logout(app, req):
    from defender_server.db import audit
    auth.end_session(app.db, req.session_token)
    audit(app.db, "logout", username=req.session["username"], ip=req.client_ip)
    resp = redirect("/login")
    resp.set_cookie(SESSION_COOKIE, "", max_age=0, secure=app.settings.secure_cookies)
    return resp


def overview(app, req):
    return Response(page(req, "Overview", Markup(
        "<p class=\"empty\">No agents have reported yet.</p>")))


def not_found(app, req):
    raise HTTPError(404)


def register(app):
    r = app.router
    r.add("GET", "/login", login_form, login=False)
    # The login form cannot carry a session CSRF token yet; SameSite=Strict
    # cookies and the form-action CSP cover login CSRF.
    r.add("POST", "/login", login_submit, login=False, csrf=False)
    r.add("POST", "/logout", logout)
    r.add("GET", "/", overview)
    for module in feature_modules():
        module.register(app)


def feature_modules():
    """Feature modules, each with register(app). Later issues add to this list."""
    return []


__all__ = ["register", "csrf_field"]

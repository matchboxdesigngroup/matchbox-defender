"""JSON API for the dashboard's browser app, under /api/ui/.

Every route except login needs a session cookie. Every POST must be
same-origin, have a JSON body, and carry the session's CSRF token in the
X-CSRF-Token header (App.handle checks all three before a handler runs).

Handlers return plain data built from the same model functions the rest of
the server uses: EventFilter for every count and list, apply_state for config,
agent_state for liveness. Times are Unix seconds (UTC); each page payload
carries `now` so the browser computes "5m ago" against the server's clock.
Agent-supplied values are passed through as text, never as markup; the browser
renders them as text.
"""

import difflib
import json
import math

from defender.common import display
from defender.config import ConfigError
from defender_server import agents as agents_mod
from defender_server import analytics, auth, commands, configs, events, fleet
from defender_server.agents import (MAX_BLOCKS_STORED, TOKEN_TTLS, TOKEN_USES, agent_mode,
                                    agent_state, as_dict, as_list, as_text, get_agent, loads)
from defender_server.db import audit, now
from defender_server.events import PAGE_SIZE, MAX_PAGE, RANGES, WOULD_BLOCK, WOULD_EVENTS, EventFilter
from defender_server.web import SESSION_COOKIE, HTTPError, Response

PREFIX = "/api/ui"


def clean(value):
    """Make a value safe for the browser's JSON.parse.

    Every string becomes printable (see defender.common.display), and NaN or
    Infinity (which Python's json accepts from agents) becomes null.
    """
    if isinstance(value, str):
        return display(value)
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v) for v in value]
    return value


def ok(payload=None, status=200):
    return Response(json.dumps(clean(payload if payload is not None else {"ok": True}),
                               sort_keys=True, allow_nan=False), status, "application/json")


def body(req):
    data = req.json()
    if not isinstance(data, dict):
        raise HTTPError(400, "expected a JSON object")
    return data


def text_field(data, name, limit=None):
    value = data.get(name)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise HTTPError(400, "%s must be text" % name)
    return value[:limit] if limit else value


def _page(req, cap):
    try:
        n = int(req.query.get("page", "1"))
    except ValueError:
        n = 1
    return min(max(n, 1), cap)


def _range(req):
    r = req.query.get("range", "24h")
    return r if r in RANGES else "24h"


# ---------------------------------------------------------------- session

def session_info(req):
    return {"username": req.session["username"], "csrf": req.session["csrf"]}


def api_session(app, req):
    return ok(session_info(req))


def api_login(app, req):
    data = body(req)
    username = text_field(data, "username", 64).strip()
    password = text_field(data, "password", 1024)
    try:
        user = auth.authenticate(app.db, username, password, req.client_ip)
    except auth.AuthError as exc:
        raise HTTPError(429, str(exc))
    if user is None:
        raise HTTPError(401, "Wrong username or password.")
    token, csrf = auth.create_session(app.db, user["id"], app.settings.session_lifetime,
                                      req.client_ip)
    resp = ok({"username": user["username"], "csrf": csrf})
    resp.set_cookie(SESSION_COOKIE, token, max_age=app.settings.session_lifetime,
                    secure=app.settings.secure_cookies)
    return resp


def api_logout(app, req):
    auth.end_session(app.db, req.session_token)
    audit(app.db, "logout", username=req.session["username"], ip=req.client_ip)
    resp = ok()
    resp.set_cookie(SESSION_COOKIE, "", max_age=0, secure=app.settings.secure_cookies)
    return resp


# --------------------------------------------------------------- overview

def agent_summary(app, row, at):
    return {"id": row["id"], "name": row["name"], "state": agent_state(app.settings, row, at),
            "mode": agent_mode(row), "blocked_count": row["blocked_count"],
            "last_seen": row["last_seen"], "version": row["version"],
            "check_worst": row["check_worst"],
            "sites": len(as_dict(loads(row["status_json"], {}).get("per_host"))),
            "revoked": bool(row["revoked"])}


def api_overview(app, req):
    db, at, rng = app.db, now(), _range(req)
    agents = db.all("SELECT * FROM agents WHERE revoked = 0")
    online = sum(1 for a in agents if agent_state(app.settings, a, at) == "online")

    def n(event):
        return analytics.count(db, at, event=event, range=rng)

    series, size = analytics.timeline(db, rng, at)
    where, args = EventFilter(event="block", range=rng).where(at)
    per_agent = {r["agent_id"]: r["n"] for r in db.all(
        "SELECT agent_id, COUNT(*) AS n FROM events WHERE %s GROUP BY agent_id" % where, args)}
    agent_rows = []
    for a in sorted(agents, key=lambda a: (-per_agent.get(a["id"], 0), a["name"])):
        row = agent_summary(app, a, at)
        row["blocks_in_range"] = per_agent.get(a["id"], 0)
        agent_rows.append(row)
    return ok({
        "now": at, "range": rng, "ranges": list(RANGES),
        "tiles": {"agents_online": online, "agents_total": len(agents),
                  "blocked_now": sum(a["blocked_count"] or 0 for a in agents),
                  "blocks": n("block"), "would_block": n(WOULD_BLOCK), "unblocks": n("unblock"),
                  "circuit_breaker": n("circuit_breaker"), "apply_failed": n("apply_failed")},
        "attention": analytics.attention(app, rng, at),
        "timeline": {"bucket": size,
                     "series": [{"start": b, "auto": a, "manual": m} for b, a, m in series]},
        "top_sites": [{"host": r["host"], "blocks": r["n"], "paths": r["paths"]}
                      for r in analytics.top_sites(db, rng, at)],
        "top_paths": [{"host": r["host"], "path": r["path"], "blocks": r["n"],
                       "hits": r["hits"], "clients": r["clients"]}
                      for r in analytics.top_paths(db, rng, at)],
        "agents": agent_rows,
    })


# ----------------------------------------------------------------- agents

def api_agents(app, req):
    t = now()
    rows = app.db.all("SELECT * FROM agents ORDER BY revoked, name")
    tokens = app.db.all("SELECT * FROM enroll_tokens WHERE revoked = 0 AND expires > ? "
                        "AND uses_left > 0 ORDER BY created DESC", (t,))
    return ok({
        "now": t,
        "agents": [agent_summary(app, r, t) for r in rows],
        "tokens": [{"id": tk["id"], "note": tk["note"], "created_by": tk["created_by"],
                    "expires": tk["expires"], "uses_left": tk["uses_left"]} for tk in tokens],
        "token_ttls": list(TOKEN_TTLS), "token_uses": list(TOKEN_USES),
    })


def api_token_create(app, req):
    data = body(req)
    ttl = TOKEN_TTLS.get(text_field(data, "ttl"), TOKEN_TTLS["24h"])
    uses = data.get("uses", 1)
    if isinstance(uses, str) and uses.isdigit():
        uses = int(uses)
    if isinstance(uses, bool) or uses not in TOKEN_USES:
        uses = 1
    note = text_field(data, "note").strip()[:200]
    token = agents_mod.create_token(app.db, ttl, uses, note, req.session["username"])
    base = agents_mod._base_url(app, req)
    # Shown once: only its hash is stored, so this response is the only copy.
    return ok({"token": token, "base_url": base,
               "commands": ["matchbox-defender agent enroll %s %s" % (base, token),
                            "systemctl enable --now matchbox-defender-agent"]}, 201)


def api_token_revoke(app, req):
    cur = app.db.execute("UPDATE enroll_tokens SET revoked = 1 WHERE id = ? AND revoked = 0",
                         (req.params["id"],))
    if not cur.rowcount:
        raise HTTPError(404, "no such token")
    audit(app.db, "token_revoked", username=req.session["username"],
          target="token #%d" % req.params["id"], ip=req.client_ip)
    return ok()


def event_row(r, names=None):
    row = {"id": r["id"], "ts": r["ts"], "agent_id": r["agent_id"], "event": r["event"],
           "label": agents_mod.event_label(r), "observe": bool(r["observe"]), "host": r["host"],
           "path": r["path"], "hits": r["hits"], "clients": r["clients"], "source": r["source"],
           "reason": r["reason"]}
    if names is not None:
        row["agent"] = names.get(r["agent_id"], "#%d" % r["agent_id"])
    return row


def command_row(r):
    return {"id": r["id"], "created": r["created"], "created_by": r["created_by"],
            "action": r["action"], "args": json.loads(r["args"]), "state": r["state"],
            "exit_code": r["exit_code"], "summary": commands._summary(r)}


def block_row(b):
    return {"host": as_text(b.get("host"), None), "path": as_text(b.get("path"), None),
            "added": as_text(b.get("added"), None), "expires": as_text(b.get("expires"), None),
            "expired": b.get("expired") is True, "hits": as_text(b.get("hits"), None),
            "clients": as_text(b.get("clients"), None), "source": as_text(b.get("source"), "auto"),
            "reason": as_text(b.get("reason"), "")}


def api_agent_detail(app, req):
    a = get_agent(app, req.params["id"])
    t = now()
    status = loads(a["status_json"], {})
    hb = as_dict(status.get("watch_heartbeat"))
    drift = as_dict(status.get("drift"))
    check = loads(a["check_json"], {})
    blocks = [block_row(b) for b in loads(a["blocks_json"], [])[:MAX_BLOCKS_STORED]
              if isinstance(b, dict)]
    recent = app.db.all("SELECT * FROM events WHERE agent_id = ? ORDER BY ts DESC, id DESC "
                        "LIMIT 25", (a["id"],))
    cmds = app.db.all("SELECT * FROM commands WHERE agent_id = ? ORDER BY id DESC LIMIT 15",
                      (a["id"],))
    cfg_state, want = configs.apply_state(app.db, a)
    out = agent_summary(app, a, t)
    out.update({
        "now": t, "hostname": a["hostname"], "last_ip": a["last_ip"], "enrolled": a["enrolled"],
        "status": {
            "count": as_text(status.get("count"), None),
            "next_expiry": as_text(status.get("next_expiry"), None),
            "last_reload": as_text(status.get("last_reload"), None),
            "reload_count": as_text(status.get("reload_count"), "0"),
            "pending_reload": status.get("pending_reload") is True,
            "watch_heartbeat": as_text(hb.get("at"), None),
            "drift": {"only_in_state": len(as_list(drift.get("only_in_state"))),
                      "only_in_file": len(as_list(drift.get("only_in_file")))},
        },
        "site_names": sorted(as_dict(status.get("per_host")).keys()),
        "check": [{"status": as_text(f.get("status"), None), "check": as_text(f.get("check")),
                   "message": as_text(f.get("message"), "")}
                  for f in as_list(check.get("findings")) if isinstance(f, dict)],
        "blocks": blocks,
        "recent_events": [event_row(r) for r in recent],
        "commands": [command_row(r) for r in cmds],
        "command_ttls": list(commands.TTLS),
        "config": {"state": cfg_state, "desired": want["id"] if want else None},
    })
    return ok(out)


def api_agent_revoke(app, req):
    a = get_agent(app, req.params["id"])
    app.db.execute("UPDATE agents SET revoked = 1 WHERE id = ?", (a["id"],))
    audit(app.db, "agent_revoked", username=req.session["username"],
          target="%s (#%d)" % (a["name"], a["id"]), ip=req.client_ip)
    return ok()


def api_agent_delete(app, req):
    a = get_agent(app, req.params["id"])
    if not a["revoked"]:
        raise HTTPError(400, "revoke the agent before deleting it")
    app.db.execute("DELETE FROM agents WHERE id = ?", (a["id"],))
    audit(app.db, "agent_deleted", username=req.session["username"],
          target="%s (#%d)" % (a["name"], a["id"]), ip=req.client_ip)
    return ok()


def api_command(app, req):
    agent = get_agent(app, req.params["id"])
    action = req.params["action"]
    if action not in commands.ACTIONS:
        raise HTTPError(404)
    if agent["revoked"]:
        raise HTTPError(400, "this agent is revoked")
    data = body(req)
    # A missing or null field is empty; any other non-text value is refused,
    # so a numeric ttl cannot fall through to "" (no expiry).
    form = {k: text_field(data, k) for k in ("host", "path", "ttl", "reason")}
    form["pin"] = data.get("pin") is True
    try:
        args = commands.build_args(action, form, req.session["username"])
    except commands.CommandError as exc:
        raise HTTPError(400, str(exc))
    cid = commands.queue(app.db, agent, action, args, req.session["username"], req.client_ip)
    return ok({"id": cid}, 201)


# ----------------------------------------------------------------- events

def api_events(app, req):
    f = EventFilter.from_query(req.query)
    where, args = f.where()
    n = _page(req, MAX_PAGE)
    total = app.db.scalar("SELECT COUNT(*) FROM events WHERE " + where, args)
    rows = app.db.all("SELECT * FROM events WHERE %s ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
                      % where, args + [PAGE_SIZE, (n - 1) * PAGE_SIZE])
    names = events.agent_names(app.db)
    types = [r[0] for r in app.db.all("SELECT DISTINCT event FROM events ORDER BY event "
                                      "LIMIT 100")]
    sources = [r[0] for r in app.db.all("SELECT DISTINCT source FROM events WHERE source IS NOT "
                                        "NULL ORDER BY source LIMIT 50")]
    return ok({
        "now": now(), "filter": f.params(), "total": total, "page": n, "page_size": PAGE_SIZE,
        "pages": min(max(1, -(-total // PAGE_SIZE)), MAX_PAGE),
        "rows": [event_row(r, names) for r in rows],
        "options": {
            "agents": [{"id": i, "name": nm} for i, nm in sorted(names.items(),
                                                                 key=lambda kv: kv[1])],
            "events": types, "would_block": any(e in types for e in WOULD_EVENTS), "sources": sources,
            "ranges": list(RANGES) + ["all", "custom"],
        },
    })


def api_event_detail(app, req):
    row = app.db.one("SELECT * FROM events WHERE id = ?", (req.params["id"],))
    if row is None:
        raise HTTPError(404, "no such event")
    agent = get_agent(app, row["agent_id"])
    try:
        record = json.loads(row["raw"])
    except ValueError:
        record = row["raw"]
    out = event_row(row)
    out.update({"agent": agent["name"], "received": row["received"], "duration": row["duration"],
                "record": record})
    return ok(out)


# ----------------------------------------------------------------- config

def version_row(r, name=None):
    return {"id": r["id"], "agent_id": r["agent_id"], "agent": name, "created": r["created"],
            "author": r["author"], "comment": r["comment"], "removed": r["text"] is None}


def history(db, agent_id=None, limit=50):
    if agent_id is None:
        rows = db.all("SELECT v.*, a.name FROM config_versions v LEFT JOIN agents a "
                      "ON a.id = v.agent_id ORDER BY v.id DESC LIMIT ?", (limit,))
        return [version_row(r, r["name"]) for r in rows]
    rows = db.all("SELECT * FROM config_versions WHERE agent_id = ? ORDER BY id DESC LIMIT ?",
                  (agent_id, limit))
    return [version_row(r) for r in rows]


def config_agent_row(db, a):
    state, want = configs.apply_state(db, a)
    _, source = configs.effective(db, a["id"])
    rep = configs.report(a)
    return {"id": a["id"], "name": a["name"], "managed": bool(a["config_managed"]),
            "source": source, "desired": want["id"] if want else None,
            "applied": rep.get("version"), "applied_at": as_text(rep.get("at"), None),
            "state": state, "error": as_text(rep.get("error"), None),
            "note": as_text(rep.get("note"), None)}


def api_config(app, req):
    current = configs.latest(app.db)
    return ok({
        "version": current["id"] if current else None,
        "text": current["text"] if current else configs.default_text(),
        "agents": [config_agent_row(app.db, a) for a in
                   app.db.all("SELECT * FROM agents WHERE revoked = 0 ORDER BY name")],
        "history": history(app.db),
    })


def _save(app, req, agent=None):
    data = body(req)
    if not isinstance(data.get("text"), str):
        # Never save an empty config because the field was left out.
        raise HTTPError(400, "text must be the config as text")
    text = configs.normalise(data["text"])
    comment = text_field(data, "comment").strip()
    agent_id = agent["id"] if agent else None
    current = configs.latest(app.db, agent_id)
    if current is not None and current["text"] == text:
        return ok({"version": current["id"], "changed": False})
    try:
        version = configs.save_version(app.db, text, req.session["username"], comment, agent_id)
    except ConfigError as exc:
        return ok({"error": "Not saved. " + "; ".join(exc.errors), "errors": list(exc.errors)},
                  400)
    audit(app.db, "config_saved", username=req.session["username"],
          target="%s (#%d)" % (agent["name"], agent["id"]) if agent else "fleet",
          detail="v%d %s" % (version, comment), ip=req.client_ip)
    return ok({"version": version, "changed": True}, 201)


def api_config_save(app, req):
    return _save(app, req)


def api_version(app, req):
    v = app.db.one("SELECT * FROM config_versions WHERE id = ?", (req.params["id"],))
    if v is None:
        raise HTTPError(404, "no such version")
    prev = app.db.one("SELECT * FROM config_versions WHERE id < ? AND agent_id IS ? "
                      "ORDER BY id DESC LIMIT 1", (v["id"], v["agent_id"]))
    name = None
    if v["agent_id"] is not None:
        a = app.db.one("SELECT name FROM agents WHERE id = ?", (v["agent_id"],))
        name = a["name"] if a else None
    out = version_row(v, name)
    out["text"] = v["text"]
    out["previous"] = None
    if prev is not None:
        out["previous"] = {"id": prev["id"], "diff": "".join(difflib.unified_diff(
            (prev["text"] or "").splitlines(True), (v["text"] or "").splitlines(True),
            "v%d" % prev["id"], "v%d" % v["id"]))}
    return ok(out)


def api_version_restore(app, req):
    v = app.db.one("SELECT * FROM config_versions WHERE id = ?", (req.params["id"],))
    if v is None or v["text"] is None:
        raise HTTPError(404, "no such version")
    try:
        new = configs.save_version(app.db, v["text"], req.session["username"],
                                   "restored v%d" % v["id"], v["agent_id"])
    except ConfigError as exc:
        raise HTTPError(400, "v%d no longer validates: %s" % (v["id"], "; ".join(exc.errors)))
    audit(app.db, "config_restored", username=req.session["username"],
          target="fleet" if v["agent_id"] is None else "agent #%d" % v["agent_id"],
          detail="v%d from v%d" % (new, v["id"]), ip=req.client_ip)
    return ok({"version": new, "agent_id": v["agent_id"]}, 201)


def api_agent_config(app, req):
    a = get_agent(app, req.params["id"])
    state, want = configs.apply_state(app.db, a)
    own = configs.latest(app.db, a["id"])
    has_override = own is not None and own["text"] is not None
    local = as_dict(loads(a["config_local"], {}))
    if has_override:
        text = own["text"]
    elif want is not None:
        text = want["text"]
    else:
        text = local.get("text") if isinstance(local.get("text"), str) \
            else configs.default_text()
    out = config_agent_row(app.db, a)
    out.update({
        "revoked": bool(a["revoked"]), "has_override": has_override, "text": text,
        "local": {"text": local["text"], "at": local.get("at")}
        if isinstance(local.get("text"), str) else None,
        "history": history(app.db, a["id"]),
    })
    return ok(out)


def api_agent_config_save(app, req):
    return _save(app, req, get_agent(app, req.params["id"]))


def api_agent_managed(app, req):
    a = get_agent(app, req.params["id"])
    data = body(req)
    managed = data.get("managed")
    if not isinstance(managed, bool):
        raise HTTPError(400, "managed must be true or false")
    if bool(a["config_managed"]) != managed:
        app.db.execute("UPDATE agents SET config_managed = ? WHERE id = ?",
                       (1 if managed else 0, a["id"]))
        audit(app.db, "config_managed_on" if managed else "config_managed_off",
              username=req.session["username"], target="%s (#%d)" % (a["name"], a["id"]),
              ip=req.client_ip)
    return ok({"managed": managed})


def api_agent_override_remove(app, req):
    a = get_agent(app, req.params["id"])
    own = configs.latest(app.db, a["id"])
    if own is None or own["text"] is None:
        return ok({"changed": False})
    version = configs.save_version(app.db, None, req.session["username"], "override removed",
                                   a["id"])
    audit(app.db, "config_override_removed", username=req.session["username"],
          target="%s (#%d)" % (a["name"], a["id"]), detail="v%d" % version, ip=req.client_ip)
    return ok({"changed": True, "version": version})


# ------------------------------------------------------------ fleet blocks

def api_fleet(app, req):
    at = now()
    rows = app.db.all("SELECT * FROM fleet_blocks ORDER BY id DESC LIMIT ?", (fleet.PAGE_ROWS,))
    receivers = app.db.all("SELECT id, name, fleet_mode FROM agents WHERE revoked = 0 "
                           "AND fleet_mode IS NOT NULL ORDER BY name")

    def state(r):
        if r["cancelled_by"]:
            return "cancelled"
        if r["expires"] is not None and r["expires"] <= at:
            return "expired"
        return "active"
    return ok({
        "now": at,
        "receivers": [{"id": r["id"], "name": r["name"], "mode": r["fleet_mode"]}
                      for r in receivers],
        "blocks": [{"id": r["id"], "ip": r["ip"], "origin_agent": r["origin_agent"],
                    "origin_name": r["origin_name"], "source": r["source"],
                    "reason": r["reason"], "created": r["created"], "expires": r["expires"],
                    "cancelled_by": r["cancelled_by"], "state": state(r)} for r in rows],
    })


def api_fleet_cancel(app, req):
    row = app.db.one("SELECT * FROM fleet_blocks WHERE id = ?", (req.params["id"],))
    if row is None:
        raise HTTPError(404, "no such fleet block")
    if row["cancelled_by"]:
        return ok({"changed": False})
    app.db.execute("UPDATE fleet_blocks SET cancelled_by = ? WHERE id = ?",
                   (req.session["username"], row["id"]))
    audit(app.db, "fleet_block_cancelled", username=req.session["username"],
          target=row["ip"], detail=json.dumps({"id": row["id"], "from": row["origin_name"]}),
          ip=req.client_ip)
    return ok({"changed": True})


# ------------------------------------------------------------------ audit

def api_audit(app, req):
    user = (req.query.get("user") or "").strip()[:64]
    action = (req.query.get("action") or "").strip()[:64]
    n = _page(req, 1000)
    clauses, args = [], []
    if user:
        clauses.append("username = ?")
        args.append(user)
    if action:
        clauses.append("action = ?")
        args.append(action)
    where = " AND ".join(clauses) or "1"
    total = app.db.scalar("SELECT COUNT(*) FROM audit WHERE " + where, args)
    rows = app.db.all("SELECT * FROM audit WHERE %s ORDER BY id DESC LIMIT ? OFFSET ?" % where,
                      args + [commands.AUDIT_PAGE, (n - 1) * commands.AUDIT_PAGE])
    return ok({
        "total": total, "page": n, "page_size": commands.AUDIT_PAGE,
        "pages": max(1, -(-total // commands.AUDIT_PAGE)),
        "filter": {"user": user, "action": action},
        "actions": [r[0] for r in app.db.all("SELECT DISTINCT action FROM audit "
                                             "ORDER BY action")],
        "rows": [{"id": r["id"], "ts": r["ts"], "username": r["username"],
                  "action": r["action"], "target": r["target"], "detail": r["detail"],
                  "ip": r["ip"]} for r in rows],
    })


def register(app):
    r = app.router
    p = PREFIX
    r.add("GET", p + "/session", api_session)
    # No session yet, so no CSRF token: App.handle refuses cross-site POSTs
    # to /api/ui/ by Origin, and a JSON body cannot be sent cross-site by a
    # plain form, which together cover login CSRF.
    r.add("POST", p + "/login", api_login, login=False, csrf=False)
    r.add("POST", p + "/logout", api_logout)
    r.add("GET", p + "/overview", api_overview)
    r.add("GET", p + "/agents", api_agents)
    r.add("POST", p + "/agents/tokens", api_token_create)
    r.add("POST", p + "/agents/tokens/<int:id>/revoke", api_token_revoke)
    r.add("GET", p + "/agents/<int:id>", api_agent_detail)
    r.add("POST", p + "/agents/<int:id>/revoke", api_agent_revoke)
    r.add("POST", p + "/agents/<int:id>/delete", api_agent_delete)
    r.add("POST", p + "/agents/<int:id>/commands/<action>", api_command)
    r.add("GET", p + "/agents/<int:id>/config", api_agent_config)
    r.add("POST", p + "/agents/<int:id>/config", api_agent_config_save)
    r.add("POST", p + "/agents/<int:id>/config/managed", api_agent_managed)
    r.add("POST", p + "/agents/<int:id>/config/override/remove", api_agent_override_remove)
    r.add("GET", p + "/events", api_events)
    r.add("GET", p + "/events/<int:id>", api_event_detail)
    r.add("GET", p + "/config", api_config)
    r.add("POST", p + "/config", api_config_save)
    r.add("GET", p + "/config/versions/<int:id>", api_version)
    r.add("POST", p + "/config/versions/<int:id>/restore", api_version_restore)
    r.add("GET", p + "/fleet", api_fleet)
    r.add("POST", p + "/fleet/<int:id>/cancel", api_fleet_cancel)
    r.add("GET", p + "/audit", api_audit)

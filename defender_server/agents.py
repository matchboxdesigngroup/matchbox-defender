"""Agents: enrollment tokens, the agent API (enroll, sync) and the agent pages.

An agent enrolls once with a short-lived enrollment token and receives its own
random key. Every sync authenticates with that key. Only SHA-256 hashes of
tokens and keys are stored, so a copy of the database cannot impersonate an
agent or enroll a new one.
"""

import datetime
import json
import re
import secrets

from defender_server import html
from defender_server.auth import token_hash
from defender_server.db import audit, now
from defender_server.html import Markup, csrf_field, join, link, page, render, table, tag
from defender_server.web import HTTPError, Response, json_response, redirect

API_VERSION = 1
SYNC_INTERVAL = 15
MAX_EVENTS_PER_SYNC = 5000
MAX_RAW_EVENT = 16 * 1024
MAX_BLOCKS_STORED = 5000
MAX_CLOCK_SKEW = 300
TOKEN_TTLS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
TOKEN_USES = (1, 10, 100)
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")

# Functions f(app, agent_row, payload, response_dict) run on every sync, after
# the built-in fields are stored. Config management and remote commands
# register here and add their parts to the response.
SYNC_HOOKS = []
# Functions f(app, req, agent_row) -> Markup, rendered on the agent page
# between the status and the blocks.
DETAIL_SECTIONS = []


# ------------------------------------------------------------------ model

def create_token(db, ttl, uses, note, username):
    token = "mdt_" + secrets.token_urlsafe(32)
    db.execute("INSERT INTO enroll_tokens (token_hash, note, created, created_by, expires, "
               "uses_left) VALUES (?, ?, ?, ?, ?, ?)",
               (token_hash(token), note, now(), username, now() + ttl, uses))
    audit(db, "token_created", username=username, target=note or None,
          detail="ttl=%ds uses=%d" % (ttl, uses))
    return token


def enroll(db, token, name, hostname, version, ip):
    """Consume one use of `token` and create an agent. Returns (agent_id, key)."""
    if not isinstance(token, str) or not token:
        raise HTTPError(401, "enrollment token required")
    key = "mda_" + secrets.token_urlsafe(32)
    with db.transaction():
        row = db.one("SELECT * FROM enroll_tokens WHERE token_hash = ?", (token_hash(token),))
        if row is None or row["revoked"] or row["expires"] <= now() or row["uses_left"] < 1:
            raise HTTPError(401, "enrollment token is invalid, expired or used up")
        db.execute("UPDATE enroll_tokens SET uses_left = uses_left - 1 WHERE id = ?", (row["id"],))
        cur = db.execute("INSERT INTO agents (name, hostname, key_hash, enrolled, token_id, "
                         "last_ip, version) VALUES (?, ?, ?, ?, ?, ?, ?)",
                         (name, hostname, token_hash(key), now(), row["id"], ip, version))
        agent_id = cur.lastrowid
    audit(db, "agent_enrolled", target="%s (#%d)" % (name, agent_id), ip=ip,
          detail="hostname=%s version=%s" % (hostname, version))
    return agent_id, key


def agent_for_key(db, key):
    if not key:
        return None
    return db.one("SELECT * FROM agents WHERE key_hash = ? AND revoked = 0", (token_hash(key),))


def agent_state(settings, row, at=None):
    """'online' | 'stale' | 'offline' | 'never' | 'revoked'."""
    if row["revoked"]:
        return "revoked"
    if not row["last_seen"]:
        return "never"
    age = (at or now()) - row["last_seen"]
    if age <= settings.agent_stale_after:
        return "online"
    return "stale" if age <= settings.agent_offline_after else "offline"


def parse_ts(text):
    if not isinstance(text, str):
        return None
    try:
        dt = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return int(dt.replace(tzinfo=datetime.timezone.utc).timestamp())


def _str(value, limit):
    if value is None:
        return None
    return str(value)[:limit]


def _int(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value) if abs(value) < 2 ** 62 else None


def normalise_event(item, received):
    """One shipped event -> column dict, or None if it is unusable."""
    if not isinstance(item, dict) or not isinstance(item.get("record"), dict):
        return None
    record, stream, seq = item["record"], item.get("stream"), item.get("seq")
    if not isinstance(stream, str) or not stream or _int(seq) is None:
        return None
    event = record.get("event")
    if not isinstance(event, str) or not event:
        return None
    raw = json.dumps(record, sort_keys=True)
    if len(raw) > MAX_RAW_EVENT:
        # The columns below keep the long values; only the stored JSON is cut.
        short = {k: (v[:1024] + "..." if isinstance(v, str) and len(v) > 1024 else v)
                 for k, v in record.items()}
        raw = json.dumps(dict(short, truncated=True), sort_keys=True)
        if len(raw) > MAX_RAW_EVENT:  # many keys: keep valid JSON, drop the rest
            raw = json.dumps({"event": event[:64], "ts": record.get("ts"), "truncated": True})
    ts = parse_ts(record.get("ts")) or received
    if ts > received + MAX_CLOCK_SKEW:
        ts = received  # an agent clock far in the future must not pin events to the top
    return {"ts": ts, "event": event[:64],
            "host": _str(record.get("host"), 255), "path": _str(record.get("path"), 4096),
            "source": _str(record.get("source"), 32), "reason": _str(record.get("reason"), 1024),
            "observe": 1 if record.get("observe") is True else 0,
            "hits": _int(record.get("hits")), "clients": _int(record.get("clients")),
            "duration": _int(record.get("duration")), "raw": raw,
            "stream": stream[:128], "seq": _int(seq), "received": received}


EVENT_COLUMNS = ("ts", "event", "host", "path", "source", "reason", "observe", "hits",
                 "clients", "duration", "raw", "stream", "seq", "received")


def store_events(db, agent_id, items):
    """Insert events; resends of an (agent, stream, seq) are ignored. Returns count stored."""
    received, stored = now(), 0
    rows = [e for e in (normalise_event(i, received) for i in items) if e]
    sql = ("INSERT OR IGNORE INTO events (agent_id, %s) VALUES (?, %s)"
           % (", ".join(EVENT_COLUMNS), ", ".join("?" * len(EVENT_COLUMNS))))
    with db.transaction() as conn:
        for e in rows:
            stored += conn.execute(sql, [agent_id] + [e[c] for c in EVENT_COLUMNS]).rowcount
    return stored


def _json_or_none(value, limit=None):
    if value is None:
        return None
    if limit is not None and isinstance(value, list):
        value = value[:limit]
    return json.dumps(value, sort_keys=True)


def _blocked_count(status, blocks):
    """The agent's own total (its block list may be truncated), else the list length."""
    count = (status or {}).get("count")
    if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
        return count
    return len(blocks) if blocks is not None else None


def sync(app, agent, payload, ip):
    if not isinstance(payload, dict):
        raise HTTPError(400, "expected a JSON object")
    events = payload.get("events") or []
    if not isinstance(events, list) or len(events) > MAX_EVENTS_PER_SYNC:
        raise HTTPError(400, "events must be a list of at most %d items" % MAX_EVENTS_PER_SYNC)
    status = payload.get("status") if isinstance(payload.get("status"), dict) else None
    blocks = payload.get("blocks") if isinstance(payload.get("blocks"), list) else None
    check = payload.get("check") if isinstance(payload.get("check"), dict) else None
    worst = None
    if check is not None:
        states = {f.get("status") for f in as_list(check.get("findings")) if isinstance(f, dict)}
        worst = "fail" if "fail" in states else "warn" if "warn" in states else "ok"
    stored = store_events(app.db, agent["id"], events)
    app.db.execute(
        "UPDATE agents SET last_seen = ?, last_ip = ?, version = COALESCE(?, version), "
        "hostname = COALESCE(?, hostname), "
        "status_json = COALESCE(?, status_json), blocks_json = COALESCE(?, blocks_json), "
        "check_json = COALESCE(?, check_json), "
        "blocked_count = COALESCE(?, blocked_count), check_worst = COALESCE(?, check_worst) "
        "WHERE id = ?",
        (now(), ip, _str(payload.get("version"), 64), _str(payload.get("hostname"), 255),
         _json_or_none(status), _json_or_none(blocks, MAX_BLOCKS_STORED), _json_or_none(check),
         _blocked_count(status, blocks), worst, agent["id"]))
    response = {"ok": True, "received": len(events), "stored": stored,
                "sync_interval": SYNC_INTERVAL, "config": None, "commands": []}
    agent = app.db.one("SELECT * FROM agents WHERE id = ?", (agent["id"],))
    for hook in SYNC_HOOKS:
        hook(app, agent, payload, response)
    return response


# -------------------------------------------------------------------- API

def _bearer(req):
    value = req.headers.get("Authorization", "")
    return value[7:].strip() if value.startswith("Bearer ") else ""


def api_enroll(app, req):
    body = req.json()
    if not isinstance(body, dict):
        raise HTTPError(400, "expected a JSON object")
    hostname = _str(body.get("hostname"), 255) or ""
    name = body.get("name") or hostname
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise HTTPError(400, "name must be 1-128 letters, digits or . _ : - "
                             "(starting with a letter or digit)")
    agent_id, key = enroll(app.db, body.get("token"), name, hostname,
                           _str(body.get("version"), 64), req.client_ip)
    return json_response({"agent_id": agent_id, "agent_key": key, "name": name,
                          "api_version": API_VERSION, "sync_interval": SYNC_INTERVAL}, 201)


def api_sync(app, req):
    agent = agent_for_key(app.db, _bearer(req))
    if agent is None:
        raise HTTPError(401, "unknown or revoked agent key")
    return json_response(sync(app, agent, req.json(), req.client_ip))


# ------------------------------------------------------------------ pages

STATE_BADGE = {"online": "ok", "stale": "warn", "offline": "bad", "never": "muted",
               "revoked": "muted"}


def state_badge(state):
    return tag("span", state, class_="badge " + STATE_BADGE.get(state, "muted"))


def loads(text, default):
    """Stored agent JSON, or `default` if it is missing or not the same type."""
    try:
        value = json.loads(text) if text else default
    except ValueError:
        return default
    return value if isinstance(value, type(default)) else default


def as_dict(value):
    return value if isinstance(value, dict) else {}


def as_list(value):
    return value if isinstance(value, list) else []


def as_text(value, default="-"):
    """Agent-supplied scalar for display; anything else shows as `default`."""
    if value is None or isinstance(value, (dict, list)):
        return default
    return str(value)


def agent_mode(row):
    return as_text(loads(row["status_json"], {}).get("mode"), "unknown")


def agents_page(app, req, flash=None, token=None):
    rows = app.db.all("SELECT * FROM agents ORDER BY revoked, name")
    t = now()
    body = table(
        ["Agent", "State", "Last seen", "Version", "Mode", "Blocked paths", "Sites", "Check"],
        [[link("/agents/%d" % r["id"], r["name"]),
          state_badge(agent_state(app.settings, r, t)),
          html.ago(r["last_seen"], t), r["version"] or "-", agent_mode(r),
          r["blocked_count"],
          len(as_dict(loads(r["status_json"], {}).get("per_host"))),
          check_badge(r["check_worst"])] for r in rows],
        empty="No agents yet. Create an enrollment token below and run the command on a server.")
    body += tag("h2", "Enroll a server")
    if token:
        body += render(ENROLL_DONE, token=token, base=_base_url(app, req))
    body += render(TOKEN_FORM, csrf=csrf_field(req))
    tokens = app.db.all("SELECT * FROM enroll_tokens WHERE revoked = 0 AND expires > ? "
                        "AND uses_left > 0 ORDER BY created DESC", (t,))
    if tokens:
        body += tag("h2", "Active enrollment tokens")
        body += table(["Note", "Created by", "Expires", "Uses left", ""],
                      [[tk["note"] or "-", tk["created_by"] or "-", html.ts(tk["expires"]),
                        tk["uses_left"],
                        post_button("/agents/tokens/%d/revoke" % tk["id"], "Revoke", req,
                                    "secondary")] for tk in tokens])
    return Response(page(req, "Agents", body, flash=flash))


def check_badge(worst):
    if not isinstance(worst, str) or not worst:
        return Markup("-")
    return tag("span", worst.upper(), class_="badge " + {"ok": "ok", "warn": "warn"}.get(worst, "bad"))


def post_button(action, label, req, kind=""):
    return render('<form method="post" action="${action}" class="inline">${csrf}'
                  '<button class="${kind}">${label}</button></form>',
                  action=action, csrf=csrf_field(req), kind=kind, label=label)


def _base_url(app, req):
    host = req.headers.get("Host", "dashboard.example")
    if req.via_trusted_proxy and req.headers.get("X-Forwarded-Host"):
        host = req.headers["X-Forwarded-Host"].split(",")[0].strip()
    if not re.fullmatch(r"[A-Za-z0-9.:\[\]-]+", host):
        host = "dashboard.example"
    return ("https://" if app.settings.secure_cookies else "http://") + host


TOKEN_FORM = """
<form method="post" action="/agents/tokens" class="card filters">${csrf}
  <label>Note <input name="note" maxlength="200" placeholder="e.g. web-03 rollout"></label>
  <label>Valid for <select name="ttl"><option>1h</option><option selected>24h</option>
    <option>7d</option></select></label>
  <label>Servers <select name="uses"><option>1</option><option>10</option>
    <option>100</option></select></label>
  <button>Create enrollment token</button>
</form>
"""

ENROLL_DONE = """
<div class="card">
<p>Token created. It is shown only once. On each server, as root:</p>
<pre>matchbox-defender agent enroll ${base} ${token}
systemctl enable --now matchbox-defender-agent</pre>
</div>
"""


def token_create(app, req):
    ttl = TOKEN_TTLS.get(req.form.get("ttl"), TOKEN_TTLS["24h"])
    try:
        uses = int(req.form.get("uses", "1"))
    except ValueError:
        uses = 1
    if uses not in TOKEN_USES:
        uses = 1
    note = (req.form.get("note") or "").strip()[:200]
    token = create_token(app.db, ttl, uses, note, req.session["username"])
    # Post/redirect/get: a refresh must not create another token. The new
    # token is held in memory for this session's next page view only.
    with _SHOW_ONCE_LOCK:
        _SHOW_ONCE[req.session["token_hash"]] = (token, now() + 300)
    return redirect("/agents")


_SHOW_ONCE = {}
_SHOW_ONCE_LOCK = __import__("threading").Lock()


def _pop_new_token(req):
    with _SHOW_ONCE_LOCK:
        for key in [k for k, (_, exp) in _SHOW_ONCE.items() if exp < now()]:
            del _SHOW_ONCE[key]
        entry = _SHOW_ONCE.pop(req.session["token_hash"], None)
    return entry[0] if entry else None


def agents_list(app, req):
    token = _pop_new_token(req)
    if token:
        return agents_page(app, req, flash=("ok", "Enrollment token created."), token=token)
    return agents_page(app, req)


def token_revoke(app, req):
    cur = app.db.execute("UPDATE enroll_tokens SET revoked = 1 WHERE id = ?", (req.params["id"],))
    if cur.rowcount:
        audit(app.db, "token_revoked", username=req.session["username"],
              target="token #%d" % req.params["id"], ip=req.client_ip)
    return redirect("/agents")


def get_agent(app, agent_id):
    row = app.db.one("SELECT * FROM agents WHERE id = ?", (agent_id,))
    if row is None:
        raise HTTPError(404, "no such agent")
    return row


def agent_detail(app, req):
    a = get_agent(app, req.params["id"])
    t = now()
    status = loads(a["status_json"], {})
    hb = as_dict(status.get("watch_heartbeat"))
    info = [("State", state_badge(agent_state(app.settings, a, t))),
            ("Hostname", a["hostname"] or "-"),
            ("Last seen", join([html.ts(a["last_seen"]), " (", html.ago(a["last_seen"], t), ")"])),
            ("Last address", a["last_ip"] or "-"),
            ("Defender version", a["version"] or "-"),
            ("Mode", agent_mode(a)),
            ("Enrolled", html.ts(a["enrolled"])),
            ("Paths blocked", as_text(status.get("count"), a["blocked_count"])),
            ("Next expiry", as_text(status.get("next_expiry"))),
            ("Last nginx reload", "%s (%s total)" % (as_text(status.get("last_reload"), "never"),
                                                     as_text(status.get("reload_count"), "0"))),
            ("Pending reload", "yes" if status.get("pending_reload") is True else "no"),
            ("watch heartbeat", as_text(hb.get("at"), "not running"))]
    drift = as_dict(status.get("drift"))
    only_state, only_file = as_list(drift.get("only_in_state")), as_list(drift.get("only_in_file"))
    if only_state or only_file:
        info.append(("Drift", "%d only in state, %d only in file" % (
            len(only_state), len(only_file))))
    body = tag("dl", join(tag("dt", k) + tag("dd", v) for k, v in info), class_="kv card")
    if not a["revoked"]:
        body += tag("div", join([
            post_button("/agents/%d/revoke" % a["id"], "Revoke agent key", req, "secondary"),
        ]), class_="actions")
    else:
        body += tag("div", post_button("/agents/%d/delete" % a["id"],
                                       "Delete agent and its events", req, "danger"),
                    class_="actions")
    for section in DETAIL_SECTIONS:
        body += section(app, req, a)
    check = loads(a["check_json"], {})
    body += tag("h2", "Health check")
    body += table(["Status", "Check", "Message"],
                  [[check_badge(f.get("status")), as_text(f.get("check")),
                    as_text(f.get("message"), "")]
                   for f in as_list(check.get("findings")) if isinstance(f, dict)],
                  empty="No check results reported yet.")
    blocks = loads(a["blocks_json"], [])
    body += tag("h2", "Blocked paths (%d)" % len(blocks))
    body += blocks_table(app, req, a, blocks)
    events = app.db.all("SELECT * FROM events WHERE agent_id = ? ORDER BY ts DESC, id DESC "
                        "LIMIT 25", (a["id"],))
    body += tag("h2", join(["Recent events ", link("/events?agent=%d" % a["id"], "(all)")]))
    body += events_table(events, show_agent=False)
    return Response(page(req, a["name"], body))


# Columns appended to each blocks row: f(app, req, agent, block) -> Markup.
BLOCK_ACTIONS = []


def blocks_table(app, req, agent, blocks):
    headers = ["Site", "Path", "Added", "Expires", "Hits", "Clients", "Source", "Reason"]
    rows = []
    for b in blocks:
        if not isinstance(b, dict):
            continue
        row = [as_text(b.get("host")), tag("code", as_text(b.get("path"))),
               as_text(b.get("added")),
               as_text(b.get("expires"), "never") + (" (expired)" if b.get("expired") is True else ""),
               as_text(b.get("hits")), as_text(b.get("clients")),
               as_text(b.get("source"), "auto"), as_text(b.get("reason"), "")]
        if BLOCK_ACTIONS:
            row.append(join(f(app, req, agent, b) for f in BLOCK_ACTIONS))
        rows.append(row)
    if BLOCK_ACTIONS:
        headers.append("")
    return table(headers, rows, empty="No paths blocked.")


def event_label(row):
    name = row["event"]
    if name == "block" and row["observe"]:
        return "would block"
    return name


def events_table(rows, show_agent=True, agent_names=None):
    headers = ["Time"] + (["Agent"] if show_agent else []) + \
        ["Event", "Site", "Path", "Hits", "Clients", "Source", "Reason"]
    out = []
    for r in rows:
        cells = [link("/events/%d" % r["id"], html.ts(r["ts"]))]
        if show_agent:
            name = (agent_names or {}).get(r["agent_id"], "#%d" % r["agent_id"])
            cells.append(link("/agents/%d" % r["agent_id"], name))
        cells += [event_label(r), r["host"] or "", tag("code", r["path"] or ""),
                  r["hits"] if r["hits"] is not None else "",
                  r["clients"] if r["clients"] is not None else "",
                  r["source"] or "", r["reason"] or ""]
        out.append(cells)
    return table(headers, out, empty="No events.")


def agent_revoke(app, req):
    a = get_agent(app, req.params["id"])
    app.db.execute("UPDATE agents SET revoked = 1 WHERE id = ?", (a["id"],))
    audit(app.db, "agent_revoked", username=req.session["username"],
          target="%s (#%d)" % (a["name"], a["id"]), ip=req.client_ip)
    return redirect("/agents/%d" % a["id"])


def agent_delete(app, req):
    a = get_agent(app, req.params["id"])
    if not a["revoked"]:
        raise HTTPError(400, "revoke the agent before deleting it")
    app.db.execute("DELETE FROM agents WHERE id = ?", (a["id"],))
    audit(app.db, "agent_deleted", username=req.session["username"],
          target="%s (#%d)" % (a["name"], a["id"]), ip=req.client_ip)
    return redirect("/agents")


def prune_events(app):
    """Housekeeping: drop events older than retention_days."""
    # By arrival time: a backlog of old events still gets its full retention.
    app.db.execute("DELETE FROM events WHERE received < ?",
                   (now() - app.settings.retention_days * 86400,))


def register(app):
    from defender_server import maintenance
    if prune_events not in maintenance.TASKS:
        maintenance.TASKS.append(prune_events)
    r = app.router
    r.add("POST", "/api/v1/enroll", api_enroll, login=False, csrf=False)
    r.add("POST", "/api/v1/sync", api_sync, login=False, csrf=False)
    r.add("GET", "/agents", agents_list)
    r.add("POST", "/agents/tokens", token_create)
    r.add("POST", "/agents/tokens/<int:id>/revoke", token_revoke)
    r.add("GET", "/agents/<int:id>", agent_detail)
    r.add("POST", "/agents/<int:id>/revoke", agent_revoke)
    r.add("POST", "/agents/<int:id>/delete", agent_delete)
    if ("/agents", "Agents") not in html.NAV:
        html.NAV.append(("/agents", "Agents"))

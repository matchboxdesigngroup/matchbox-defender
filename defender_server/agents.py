"""Agents: enrollment tokens, the agent API (enroll, sync) and helpers for the
browser app's API.

An agent enrolls once with a short-lived enrollment token and receives its own
random key. Every sync authenticates with that key. Only SHA-256 hashes of
tokens and keys are stored, so a copy of the database cannot impersonate an
agent or enroll a new one.
"""

import datetime
import json
import re
import secrets

from defender_server.auth import token_hash
from defender_server.db import audit, now
from defender_server.web import HTTPError, json_response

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


# ---------------------------------------------------------------- helpers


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


def _base_url(app, req):
    host = req.headers.get("Host", "dashboard.example")
    if req.via_trusted_proxy and req.headers.get("X-Forwarded-Host"):
        host = req.headers["X-Forwarded-Host"].split(",")[0].strip()
    if not re.fullmatch(r"[A-Za-z0-9.:\[\]-]+", host):
        host = "dashboard.example"
    return ("https://" if app.settings.secure_cookies else "http://") + host


def get_agent(app, agent_id):
    row = app.db.one("SELECT * FROM agents WHERE id = ?", (agent_id,))
    if row is None:
        raise HTTPError(404, "no such agent")
    return row


WOULD_LABELS = {"block": "would block", "ip_block": "would block client",
                "site_cap": "would cap site", "rate_level": "would change rate"}


def event_label(row):
    name = row["event"]
    if row["observe"] and name in WOULD_LABELS:
        return WOULD_LABELS[name]
    return name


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


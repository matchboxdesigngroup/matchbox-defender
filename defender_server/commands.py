"""Remote actions: block, unblock and prune queued for an agent; their audit trail.

A command is validated here, queued, handed to the agent in its next sync,
run there as `matchbox-defender <action> ... --json --source dashboard` with
an argument list (never a shell), and its exit code and output come back in a
later sync. Block and unblock are idempotent, so a command whose result was
lost is simply sent again.
"""

import json
import re

from defender_server import agents as agents_mod
from defender_server.agents import as_text
from defender_server.db import audit, now

ACTIONS = ("block", "unblock", "prune")
TTLS = ("", "30m", "1h", "6h", "24h", "7d", "30d")
EXPIRE_AFTER = 3600   # queued but never picked up
RESEND_AFTER = 120    # sent, no result yet
MAX_OUTPUT = 8000
# server_name values: letters, digits, '.', '-', '_' (never a leading '-').
HOST_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
AUDIT_PAGE = 100


class CommandError(ValueError):
    pass


def check_host(host):
    host = (host or "").strip().lower()
    if not HOST_RE.match(host) or ".." in host:
        raise CommandError("site must be a host name such as example.com")
    return host


def check_path(path):
    # Not stripped: nginx's $uri is decoded, so a blocked path may hold spaces.
    path = path or ""
    if not path.startswith("/") or len(path) > 4096 or CONTROL.search(path):
        raise CommandError("path must start with / and contain no control characters")
    return path


def check_reason(reason):
    reason = CONTROL.sub(" ", (reason or "").strip())[:200]
    return reason


def build_args(action, form, username):
    """Validated argv tail for `matchbox-defender ACTION`, as a list."""
    reason = check_reason(form.get("reason"))
    reason = "dashboard:%s%s" % (username, (": " + reason) if reason else "")
    if action == "block":
        args = [check_host(form.get("host")), check_path(form.get("path"))]
        ttl = (form.get("ttl") or "").strip()
        if ttl not in TTLS:
            raise CommandError("choose a block length from the list")
        if ttl:
            args += ["--ttl", ttl]
        return args + ["--reason", reason]
    if action == "unblock":
        args = [check_host(form.get("host")), check_path(form.get("path")), "--reason", reason]
        return args + (["--pin"] if form.get("pin") else [])
    if action == "prune":
        return []
    raise CommandError("unknown action")


def queue(db, agent, action, args, username, ip):
    cid = db.execute("INSERT INTO commands (agent_id, action, args, state, created, created_by) "
                     "VALUES (?, ?, ?, 'queued', ?, ?)",
                     (agent["id"], action, json.dumps(args), now(), username)).lastrowid
    audit(db, "command_queued", username=username, target="%s (#%d)" % (agent["name"], agent["id"]),
          detail="#%d %s %s" % (cid, action, " ".join(args)), ip=ip)
    return cid


def expire(db, at=None):
    """Commands older than EXPIRE_AFTER with no result are never (re)sent."""
    at = at or now()
    db.execute("UPDATE commands SET state = 'expired', finished_at = ? "
               "WHERE state IN ('queued', 'sent') AND created < ?", (at, at - EXPIRE_AFTER))


# --------------------------------------------------------------- sync hook

def sync_hook(app, agent, payload, response):
    db, at = app.db, now()
    results = payload.get("command_results")
    if isinstance(results, list):
        for r in results[:500]:
            if not isinstance(r, dict) or not isinstance(r.get("id"), int):
                continue
            code = r.get("exit_code")
            code = code if isinstance(code, int) and not isinstance(code, bool) else None
            output = r.get("output")
            output = output[:MAX_OUTPUT] if isinstance(output, str) else None
            db.execute("UPDATE commands SET state = ?, exit_code = ?, output = ?, finished_at = ? "
                       # 'expired' too: a command handed out just before the
                       # deadline may still report what really happened.
                       "WHERE id = ? AND agent_id = ? AND state IN ('queued', 'sent', 'expired')",
                       ("done" if code == 0 else "failed", code, output, at, r["id"],
                        agent["id"]))
    expire(db, at)
    rows = db.all("SELECT * FROM commands WHERE agent_id = ? AND (state = 'queued' OR "
                  "(state = 'sent' AND sent_at < ?)) ORDER BY id LIMIT 50",
                  (agent["id"], at - RESEND_AFTER))
    for row in rows:
        db.execute("UPDATE commands SET state = 'sent', sent_at = ? WHERE id = ?", (at, row["id"]))
        response["commands"].append({"id": row["id"], "action": row["action"],
                                     "args": json.loads(row["args"])})


# ---------------------------------------------------------------- helpers


def _summary(row):
    if row["output"] is None:
        return "" if row["state"] != "expired" else "no result from the agent within 1h"
    try:
        data = json.loads(row["output"])
    except ValueError:
        return as_text(row["output"][:200], "")
    if isinstance(data, dict):
        if data.get("error"):
            return as_text(data["error"], "")
        if "count" in data:
            return "%s paths blocked now" % as_text(data.get("count"))
    return ""


def register(app):
    from defender_server import maintenance
    if sync_hook not in agents_mod.SYNC_HOOKS:
        agents_mod.SYNC_HOOKS.append(sync_hook)
    if _expire_task not in maintenance.TASKS:
        maintenance.TASKS.append(_expire_task)



def _expire_task(app):
    expire(app.db)

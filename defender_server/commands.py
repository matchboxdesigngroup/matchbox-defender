"""Remote actions: block, unblock and prune queued for an agent, and the audit page.

A command is validated here, queued, handed to the agent in its next sync,
run there as `matchbox-defender <action> ... --json --source dashboard` with
an argument list (never a shell), and its exit code and output come back in a
later sync. Block and unblock are idempotent, so a command whose result was
lost is simply sent again.
"""

import json
import re

from defender_server import agents as agents_mod
from defender_server import html
from defender_server.agents import as_dict, as_text, get_agent, post_button
from defender_server.db import audit, now
from defender_server.html import csrf_field, join, link, page, render, table, tag
from defender_server.web import HTTPError, Response, redirect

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


# ------------------------------------------------------------------- pages

BLOCK_FORM = """
<form method="post" action="/agents/${id}/commands/block" class="card filters">${csrf}
  <label>Site <input name="host" list="sites-${id}" required size="26"></label>
  <datalist id="sites-${id}">${sites}</datalist>
  <label>Path <input name="path" required size="36" placeholder="/wp-content/old.php"></label>
  <label>Block for <select name="ttl">${ttls}</select></label>
  <label>Reason <input name="reason" maxlength="200" size="24"></label>
  <button>Block path</button>
</form>
"""

STATE_BADGES = {"queued": "muted", "sent": "warn", "done": "ok", "failed": "bad",
                "expired": "muted"}


def detail_section(app, req, agent):
    if agent["revoked"]:
        return tag("span", "")
    status = as_dict(agents_mod.loads(agent["status_json"], {}))
    sites = sorted(as_dict(status.get("per_host")).keys())
    ttl_opts = join(tag("option", t or "default (block.duration)", value=t) for t in TTLS)
    body = tag("h2", "Actions")
    body += render(BLOCK_FORM, id=agent["id"], csrf=csrf_field(req), ttls=ttl_opts,
                   sites=join(tag("option", "", value=s) for s in sites))
    body += tag("div", post_button("/agents/%d/commands/prune" % agent["id"],
                                   "Prune expired blocks", req, "secondary"), class_="actions")
    rows = app.db.all("SELECT * FROM commands WHERE agent_id = ? ORDER BY id DESC LIMIT 15",
                      (agent["id"],))
    if rows:
        body += table(["#", "Queued", "By", "Command", "State", "Result"],
                      [[r["id"], html.ts(r["created"]), r["created_by"] or "-",
                        tag("code", " ".join([r["action"]] + json.loads(r["args"]))),
                        tag("span", r["state"], class_="badge " + STATE_BADGES.get(r["state"], "")),
                        _summary(r)] for r in rows])
    return body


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


def block_actions(app, req, agent, block):
    if agent["revoked"] or not isinstance(block.get("host"), str) \
            or not isinstance(block.get("path"), str):
        return tag("span", "")
    return render('<form method="post" action="/agents/${id}/commands/unblock" class="inline">'
                  '${csrf}<input type="hidden" name="host" value="${host}">'
                  '<input type="hidden" name="path" value="${path}">'
                  '<button class="secondary">Unblock</button> '
                  '<label class="inline"><input type="checkbox" name="pin" value="1"> pin</label>'
                  '</form>', id=agent["id"], csrf=csrf_field(req), host=block["host"],
                  path=block["path"])


def command_post(app, req):
    agent = get_agent(app, req.params["id"])
    action = req.params["action"]
    if action not in ACTIONS:
        raise HTTPError(404)
    if agent["revoked"]:
        raise HTTPError(400, "this agent is revoked")
    try:
        args = build_args(action, req.form, req.session["username"])
    except CommandError as exc:
        raise HTTPError(400, str(exc))
    queue(app.db, agent, action, args, req.session["username"], req.client_ip)
    return redirect("/agents/%d" % agent["id"])


def audit_page(app, req):
    user = (req.query.get("user") or "").strip()[:64]
    action = (req.query.get("action") or "").strip()[:64]
    try:
        n = min(max(int(req.query.get("page", "1")), 1), 1000)
    except ValueError:
        n = 1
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
                      args + [AUDIT_PAGE, (n - 1) * AUDIT_PAGE])
    actions = [r[0] for r in app.db.all("SELECT DISTINCT action FROM audit ORDER BY action")]
    form = tag("form", join([
        tag("label", join(["User", tag("input", "", name="user", value=user, size="16")])),
        tag("label", join(["Action", tag("select", join(
            [tag("option", "Any", value="")] +
            [tag("option", a, value=a, selected="selected" if a == action else None)
             for a in actions]), name="action")])),
        tag("button", "Filter"), link("/audit", "Reset")]),
        method="get", action="/audit", class_="filters")
    body = form + tag("p", "%d entries" % total, class_="muted")
    body += table(["Time", "User", "Action", "Target", "Detail", "Address"],
                  [[html.ts(r["ts"]), r["username"] or "-", r["action"], r["target"] or "",
                    r["detail"] or "", r["ip"] or ""] for r in rows], empty="No entries.")
    nav = []
    if n > 1:
        nav.append(link(html.url("/audit", user=user, action=action, page=n - 1), "← Newer"))
    if n * AUDIT_PAGE < total:
        nav.append(link(html.url("/audit", user=user, action=action, page=n + 1), "Older →"))
    body += tag("div", join(tag("span", x) for x in nav), class_="pager")
    return Response(page(req, "Audit log", body))


def register(app):
    from defender_server import maintenance
    r = app.router
    r.add("POST", "/agents/<int:id>/commands/<action>", command_post)
    r.add("GET", "/audit", audit_page)
    for registry, fn in ((agents_mod.SYNC_HOOKS, sync_hook),
                         (agents_mod.DETAIL_SECTIONS, detail_section),
                         (agents_mod.BLOCK_ACTIONS, block_actions)):
        if fn not in registry:
            registry.append(fn)
    task = _expire_task
    if task not in maintenance.TASKS:
        maintenance.TASKS.append(task)
    if ("/audit", "Audit") not in html.NAV:
        html.NAV.append(("/audit", "Audit"))


def _expire_task(app):
    expire(app.db)

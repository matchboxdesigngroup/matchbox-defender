"""Managed configuration: a fleet-wide defender.conf, per-agent overrides,
versions with history and diffs, and the agents' apply reports.

The dashboard only ever hands an agent text that defender's own parse_config
accepts, and only to agents an admin has switched to managed. The agent
validates again, backs up its file, reloads `watch`, and rolls back on any
failure; its report comes back with the next sync.
"""

import difflib
import hashlib
import json

from defender.config import ConfigError, parse_config
from defender_server import agents as agents_mod
from defender_server import analytics, html
from defender_server.agents import as_dict, as_text, get_agent, post_button
from defender_server.db import audit, now
from defender_server.html import csrf_field, join, link, page, render, table, tag
from defender_server.web import HTTPError, Response, redirect

MAX_CONFIG = 64 * 1024
MAX_COMMENT = 500


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate(text):
    """List of problems with `text` as a defender.conf; empty when valid."""
    if len(text.encode("utf-8")) > MAX_CONFIG:
        return ["the config is larger than %d KiB" % (MAX_CONFIG // 1024)]
    try:
        parse_config(text, "<dashboard>")
    except ConfigError as exc:
        return list(exc.errors)
    return []


def normalise(text):
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    return text if text.endswith("\n") or not text else text + "\n"


def save_version(db, text, author, comment, agent_id=None):
    """Store a new version (text None ends an agent override). Returns its id."""
    if text is not None:
        problems = validate(text)
        if problems:
            raise ConfigError(problems)
    cur = db.execute("INSERT INTO config_versions (agent_id, text, sha256, created, author, "
                     "comment) VALUES (?, ?, ?, ?, ?, ?)",
                     (agent_id, text, sha256(text) if text is not None else None, now(), author,
                      (comment or "")[:MAX_COMMENT]))
    return cur.lastrowid


def latest(db, agent_id=None):
    if agent_id is None:
        return db.one("SELECT * FROM config_versions WHERE agent_id IS NULL "
                      "ORDER BY id DESC LIMIT 1")
    return db.one("SELECT * FROM config_versions WHERE agent_id = ? ORDER BY id DESC LIMIT 1",
                  (agent_id,))


def effective(db, agent_id):
    """(version row, 'override'|'fleet') the agent should run, or (None, None)."""
    own = latest(db, agent_id)
    if own is not None and own["text"] is not None:
        return own, "override"
    fleet = latest(db)
    return (fleet, "fleet") if fleet is not None else (None, None)


def report(agent):
    return as_dict(agents_mod.loads(agent["config_report"], {}))


def apply_state(db, agent):
    """('unmanaged'|'no config'|'applied'|'pending'|'failed', desired row)."""
    if not agent["config_managed"]:
        return "unmanaged", None
    want, _ = effective(db, agent["id"])
    if want is None:
        return "no config", None
    rep = report(agent)
    if rep.get("version") == want["id"]:
        if rep.get("status") == "applied":
            return "applied", want
        if rep.get("status") == "failed":
            return "failed", want
    return "pending", want


STATE_BADGES = {"applied": "ok", "pending": "warn", "failed": "bad", "unmanaged": "muted",
                "no config": "muted"}


def state_badge(state):
    return tag("span", state, class_="badge " + STATE_BADGES.get(state, "muted"))


# --------------------------------------------------------------- sync hook

def sync_hook(app, agent, payload, response):
    rep = payload.get("config")
    local = payload.get("config_local")
    if isinstance(rep, dict):
        clean = {k: rep.get(k) for k in ("version", "sha256", "status", "error", "at", "note")
                 if isinstance(rep.get(k), (str, int)) and not isinstance(rep.get(k), bool)}
        if isinstance(clean.get("error"), str):
            clean["error"] = clean["error"][:2000]
        app.db.execute("UPDATE agents SET config_report = ? WHERE id = ?",
                       (json.dumps(clean, sort_keys=True), agent["id"]))
    if isinstance(local, dict) and isinstance(local.get("text"), str) \
            and len(local["text"]) <= MAX_CONFIG:
        app.db.execute("UPDATE agents SET config_local = ? WHERE id = ?",
                       (json.dumps({"text": local["text"], "sha256": sha256(local["text"]),
                                    "at": now()}), agent["id"]))
    if agent["config_managed"]:
        want, source = effective(app.db, agent["id"])
        if want is not None:
            response["config"] = {"version": want["id"], "sha256": want["sha256"],
                                  "text": want["text"], "source": source}


def attention_hook(app, at):
    items = []
    for a in app.db.all("SELECT * FROM agents WHERE revoked = 0 AND config_managed = 1"):
        state, want = apply_state(app.db, a)
        if state == "failed":
            items.append(analytics.item(
                "bad", a["name"], "/agents/%d/config" % a["id"],
                " could not apply config v%d: %s" % (want["id"],
                                                     as_text(report(a).get("error"), "?"))))
    return items


# ------------------------------------------------------------------- pages

EDITOR = """
<form method="post" action="${action}" class="card">${csrf}
  <label>defender.conf
    <textarea name="text" rows="24" spellcheck="false">${text}</textarea></label>
  <label>Comment <input name="comment" maxlength="500" value="${comment}"
    placeholder="why this change"></label>
  <button>Validate and save</button>
</form>
"""


def editor(req, action, text, comment=""):
    return render(EDITOR, action=action, csrf=csrf_field(req), text=text, comment=comment)


def history_table(db, req, agent_id=None, limit=50):
    if agent_id is None:
        rows = db.all("SELECT v.*, a.name FROM config_versions v LEFT JOIN agents a "
                      "ON a.id = v.agent_id ORDER BY v.id DESC LIMIT ?", (limit,))
    else:
        rows = db.all("SELECT v.*, NULL AS name FROM config_versions v WHERE agent_id = ? "
                      "ORDER BY v.id DESC LIMIT ?", (agent_id, limit))
    return table(["Version", "Scope", "Saved", "By", "Comment", ""],
                 [[link("/config/versions/%d" % r["id"], "v%d" % r["id"]),
                   "fleet" if r["agent_id"] is None else
                   join(["override for ", link("/agents/%d" % r["agent_id"], r["name"] or
                                               "#%d" % r["agent_id"])]),
                   html.ts(r["created"]), r["author"] or "-",
                   ("(override removed) " if r["text"] is None else "") + (r["comment"] or ""),
                   link("/config/versions/%d" % r["id"], "view / diff")] for r in rows],
                 empty="No config saved yet.")


def default_text():
    from defender.config import DEFAULTS
    lines = ["# defender.conf managed from the dashboard. Every key is optional.", ""]
    for section, keys in DEFAULTS.items():
        lines.append("[%s]" % section)
        lines += ["%s = %s" % (k, v) for k, v in keys.items()]
        lines.append("")
    return "\n".join(lines)


def fleet_page(app, req, text=None, comment="", flash=None, status=200):
    current = latest(app.db)
    if text is None:
        text = current["text"] if current else default_text()
    intro = tag("p", "The fleet config is sent to every agent with managed config turned on, "
                "unless that agent has its own override. Agents validate it again, back up "
                "their file, reload watch, and roll back if anything fails.", class_="muted")
    body = intro + tag("h2", "Fleet config" + (" (v%d)" % current["id"] if current else
                                               " (not saved yet)"))
    body += editor(req, "/config", text, comment)
    body += tag("h2", "Agents")
    rows = []
    for a in app.db.all("SELECT * FROM agents WHERE revoked = 0 ORDER BY name"):
        state, want = apply_state(app.db, a)
        _, source = effective(app.db, a["id"])
        rep = report(a)
        rows.append([link("/agents/%d/config" % a["id"], a["name"]),
                     "on" if a["config_managed"] else "off",
                     source or "-", "v%d" % want["id"] if want else "-",
                     "v%s" % rep["version"] if rep.get("version") else "-",
                     state_badge(state), as_text(rep.get("error"), "")])
    body += table(["Agent", "Managed", "Source", "Desired", "Applied", "State", "Last error"],
                  rows, empty="No agents yet.")
    body += tag("h2", "History") + history_table(app.db, req)
    return Response(page(req, "Config", body, flash=flash), status)


def fleet_save(app, req):
    text = normalise(req.form.get("text"))
    comment = (req.form.get("comment") or "").strip()
    current = latest(app.db)
    if current is not None and current["text"] == text:
        return fleet_page(app, req, text, comment, flash=("ok", "No changes to save."))
    try:
        version = save_version(app.db, text, req.session["username"], comment)
    except ConfigError as exc:
        return fleet_page(app, req, text, comment, status=400, flash=(
            "error", "Not saved. " + "; ".join(exc.errors)))
    audit(app.db, "config_saved", username=req.session["username"], target="fleet",
          detail="v%d %s" % (version, comment), ip=req.client_ip)
    return redirect("/config")


def version_page(app, req):
    v = app.db.one("SELECT * FROM config_versions WHERE id = ?", (req.params["id"],))
    if v is None:
        raise HTTPError(404, "no such version")
    prev = app.db.one("SELECT * FROM config_versions WHERE id < ? AND agent_id IS ? "
                      "ORDER BY id DESC LIMIT 1", (v["id"], v["agent_id"]))
    scope = "fleet" if v["agent_id"] is None else "override for agent #%d" % v["agent_id"]
    body = tag("p", join(["%s, saved " % scope, html.ts(v["created"]),
                          " by %s. %s" % (v["author"] or "-", v["comment"] or "")]),
               class_="muted")
    if v["text"] is not None:
        body += tag("div", post_button("/config/versions/%d/restore" % v["id"],
                                       "Restore this version", req, "secondary"),
                    class_="actions")
    if prev is not None:
        diff = "".join(difflib.unified_diff(
            (prev["text"] or "").splitlines(True), (v["text"] or "").splitlines(True),
            "v%d" % prev["id"], "v%d" % v["id"]))
        body += tag("h2", "Changes from v%d" % prev["id"]) + tag("pre", diff or "(no changes)",
                                                                 class_="diff")
    body += tag("h2", "Full text") + tag("pre", v["text"] if v["text"] is not None else
                                         "(override removed: the agent uses the fleet config)")
    return Response(page(req, "Config v%d" % v["id"], body))


def version_restore(app, req):
    v = app.db.one("SELECT * FROM config_versions WHERE id = ?", (req.params["id"],))
    if v is None or v["text"] is None:
        raise HTTPError(404, "no such version")
    try:
        new = save_version(app.db, v["text"], req.session["username"],
                           "restored v%d" % v["id"], v["agent_id"])
    except ConfigError as exc:
        raise HTTPError(400, "v%d no longer validates: %s" % (v["id"], "; ".join(exc.errors)))
    audit(app.db, "config_restored", username=req.session["username"],
          target="fleet" if v["agent_id"] is None else "agent #%d" % v["agent_id"],
          detail="v%d from v%d" % (new, v["id"]), ip=req.client_ip)
    return redirect("/agents/%d/config" % v["agent_id"] if v["agent_id"] else "/config")


def agent_config_page(app, req, text=None, comment="", flash=None, status=200):
    a = get_agent(app, req.params["id"])
    state, want = apply_state(app.db, a)
    own = latest(app.db, a["id"])
    has_override = own is not None and own["text"] is not None
    _, source = effective(app.db, a["id"])
    rep = report(a)
    local = as_dict(agents_mod.loads(a["config_local"], {}))
    info = [("Managed", "on" if a["config_managed"] else "off (the agent keeps its own file)"),
            ("Source", {"override": "this agent's override", "fleet": "fleet config"}.get(
                source, "nothing saved yet")),
            ("Desired", "v%d" % want["id"] if want else "-"),
            ("Applied", "v%s %s" % (rep["version"], as_text(rep.get("at"), ""))
             if rep.get("version") else "-"),
            ("State", state_badge(state))]
    if rep.get("error"):
        info.append(("Last error", as_text(rep.get("error"))))
    if rep.get("note"):
        info.append(("Note", as_text(rep.get("note"))))
    body = tag("dl", join(tag("dt", k) + tag("dd", v) for k, v in info), class_="kv card")
    actions = [post_button("/agents/%d/config/managed" % a["id"],
                           "Stop managing config" if a["config_managed"] else
                           "Manage this agent's config", req,
                           "secondary" if a["config_managed"] else "")]
    if has_override:
        actions.append(post_button("/agents/%d/config/override/remove" % a["id"],
                                   "Remove override (use fleet config)", req, "secondary"))
    body += tag("div", join(actions), class_="actions")
    if not a["config_managed"]:
        body += tag("p", "Turning management on replaces the agent's defender.conf with the "
                    "desired version below at its next sync. The current file is shown at the "
                    "bottom; save it as an override first to keep it.", class_="muted")
    if text is None:
        text = own["text"] if has_override else (want["text"] if want else
                                                 local.get("text") or default_text())
    body += tag("h2", "Override for this agent")
    body += editor(req, "/agents/%d/config" % a["id"], text, comment)
    if local.get("text") is not None:
        body += tag("h2", join(["File on the server ",
                                tag("span", "(reported ", class_="muted"),
                                html.ts(local.get("at")), tag("span", ")", class_="muted")]))
        body += tag("pre", local["text"])
    body += tag("h2", "History") + history_table(app.db, req, a["id"])
    return Response(page(req, "%s: config" % a["name"], body, flash=flash), status)


def agent_config_save(app, req):
    a = get_agent(app, req.params["id"])
    text = normalise(req.form.get("text"))
    comment = (req.form.get("comment") or "").strip()
    own = latest(app.db, a["id"])
    if own is not None and own["text"] == text:
        return agent_config_page(app, req, text, comment, flash=("ok", "No changes to save."))
    try:
        version = save_version(app.db, text, req.session["username"], comment, a["id"])
    except ConfigError as exc:
        return agent_config_page(app, req, text, comment, status=400, flash=(
            "error", "Not saved. " + "; ".join(exc.errors)))
    audit(app.db, "config_saved", username=req.session["username"],
          target="%s (#%d)" % (a["name"], a["id"]), detail="v%d %s" % (version, comment),
          ip=req.client_ip)
    return redirect("/agents/%d/config" % a["id"])


def agent_override_remove(app, req):
    a = get_agent(app, req.params["id"])
    own = latest(app.db, a["id"])
    if own is not None and own["text"] is not None:
        version = save_version(app.db, None, req.session["username"], "override removed", a["id"])
        audit(app.db, "config_override_removed", username=req.session["username"],
              target="%s (#%d)" % (a["name"], a["id"]), detail="v%d" % version, ip=req.client_ip)
    return redirect("/agents/%d/config" % a["id"])


def agent_toggle_managed(app, req):
    a = get_agent(app, req.params["id"])
    managed = 0 if a["config_managed"] else 1
    app.db.execute("UPDATE agents SET config_managed = ? WHERE id = ?", (managed, a["id"]))
    audit(app.db, "config_managed_on" if managed else "config_managed_off",
          username=req.session["username"], target="%s (#%d)" % (a["name"], a["id"]),
          ip=req.client_ip)
    return redirect("/agents/%d/config" % a["id"])


def detail_section(app, req, agent):
    state, want = apply_state(app.db, agent)
    return tag("p", join(["Config: ", state_badge(state),
                          " v%d " % want["id"] if want else " ",
                          link("/agents/%d/config" % agent["id"], "manage config")]))


def register(app):
    r = app.router
    r.add("GET", "/config", lambda app, req: fleet_page(app, req))
    r.add("POST", "/config", fleet_save)
    r.add("GET", "/config/versions/<int:id>", version_page)
    r.add("POST", "/config/versions/<int:id>/restore", version_restore)
    r.add("GET", "/agents/<int:id>/config", lambda app, req: agent_config_page(app, req))
    r.add("POST", "/agents/<int:id>/config", agent_config_save)
    r.add("POST", "/agents/<int:id>/config/managed", agent_toggle_managed)
    r.add("POST", "/agents/<int:id>/config/override/remove", agent_override_remove)
    for registry, fn in ((agents_mod.SYNC_HOOKS, sync_hook),
                         (agents_mod.DETAIL_SECTIONS, detail_section),
                         (analytics.ATTENTION_HOOKS, attention_hook)):
        if fn not in registry:
            registry.append(fn)
    if ("/config", "Config") not in html.NAV:
        html.NAV.append(("/config", "Config"))


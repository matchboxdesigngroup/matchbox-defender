"""Managed configuration: a fleet-wide defender.conf, per-agent overrides,
versions with history and diffs, and the agents' apply reports.

The dashboard only ever hands an agent text that defender's own parse_config
accepts, and only to agents an admin has switched to managed. The agent
validates again, backs up its file, reloads `watch`, and rolls back on any
failure; its report comes back with the next sync.
"""

import hashlib
import json

from defender.config import ConfigError, parse_config
from defender_server import agents as agents_mod
from defender_server import analytics
from defender_server.agents import as_dict, as_text
from defender_server.db import now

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


# ---------------------------------------------------------------- helpers


def default_text():
    from defender.config import DEFAULTS
    lines = ["# defender.conf managed from the dashboard. Every key is optional.", ""]
    for section, keys in DEFAULTS.items():
        lines.append("[%s]" % section)
        lines += ["%s = %s" % (k, v) for k, v in keys.items()]
        lines.append("")
    return "\n".join(lines)


def register(app):
    for registry, fn in ((agents_mod.SYNC_HOOKS, sync_hook),
                         (analytics.ATTENTION_HOOKS, attention_hook)):
        if fn not in registry:
            registry.append(fn)


"""Rate limiting as named levels: `matchbox-defender rate ...`, ported from ratectl.

One generated file in conf.d (http context), byte-compatible with the
standalone `nginx-ratelimit`, so a server it manages keeps its level, its
whitelist and, above all, its `limit_req_zone` line:

    geo $rl_exempt { default 0; <whitelist> 1; }
    map $rl_exempt $rl_key { 0 $binary_remote_addr; 1 ""; }
    limit_req_zone $rl_key zone=perip:10m rate=...;
    limit_req zone=perip burst=... [nodelay];        (omitted at level off)

The zone's name, size *and key expression* must never change: nginx refuses
a reload whose zone key differs from the running one, and `nginx -t` cannot
see that (a fresh process has no previous zone to compare with). The `$rl_key`
indirection is what lets the whitelist change without touching the key, and
the reload's exit status is checked separately for exactly this split.

Every change goes through defender's backup, `nginx -t`, rollback, `nginx -T`
verify and reload path, under the same lock and reload throttle as path and IP
blocks. Detectors call `set_level(level, source, reason)`; a manual change pins
the level until `rate auto` hands control back.
"""

import difflib
import ipaddress
import json
import os
import re
import shutil
import tempfile
import time

from defender import apply, events
from defender.common import (EXIT_NO_NGINX, EXIT_OK, EXIT_USAGE, EXIT_VALIDATION, Out,
                             ToolError, env_path, iso, nginx_cmd, parse_iso, run, utcnow)

# The zone invariant. Name and size are what nginx keys shared memory on (a
# change resets every client's state); the key expression is what it refuses
# to reload over. None of the three may ever vary.
ZONE_NAME = "perip"
ZONE_SIZE = "10m"
ZONE_KEY = "$rl_key"
# limit_req_zone needs a rate= even when nothing uses the zone (level off).
OFF_PLACEHOLDER_RATE = "10r/s"
STATE_FILE = "rate-state.json"
HUMAN_SOURCES = ("manual", "dashboard")
BREAKER_WINDOW = 3600
HISTORY_KEEP = 100
# nginx docs: about 16 thousand 64-byte or 8 thousand 128-byte states per MB.
# A $binary_remote_addr state is 128 bytes on 64-bit platforms.
STATES_PER_MB = 8000
# rate allow refuses anything looser than these without --force, as ip add does.
BROAD_V4_PREFIX = 24
BROAD_V6_PREFIX = 48


class Level:
    __slots__ = ("name", "rate", "burst", "nodelay", "intent")

    def __init__(self, name, rate, burst, nodelay, intent):
        self.name, self.rate, self.burst = name, rate, burst
        self.nodelay, self.intent = nodelay, intent

    @property
    def enforcing(self):
        return self.rate is not None

    @property
    def zone_rate(self):
        return self.rate if self.rate is not None else OFF_PLACEHOLDER_RATE

    def as_dict(self):
        return {"level": self.name, "rate": self.rate, "burst": self.burst,
                "nodelay": self.nodelay, "intent": self.intent}


# Loosest to strictest; `off` takes part, so `down` from relaxed lands on off.
LEVELS = [
    Level("off",      None,    None, False, "Zone declared, no limit_req emitted"),
    Level("relaxed",  "30r/s", 60,   True,  "Barely-there backstop"),
    Level("normal",   "10r/s", 20,   True,  "Default steady state"),
    Level("strict",   "3r/s",  10,   True,  "Elevated pressure"),
    Level("lockdown", "1r/s",  2,    False, "Queue rather than reject; last resort"),
]
LEVEL_NAMES = [lv.name for lv in LEVELS]
LEVEL_BY_NAME = {lv.name: lv for lv in LEVELS}

HEADER_RE = re.compile(r"^#\s*level:\s*(\S+)\s+generated:\s*(\S+)\s*$", re.M)
GEO_ENTRY_RE = re.compile(r"^\s{4}(\S+)\s+1;\s*$", re.M)
# limit_req logs "limiting requests, ... by zone" for a 429 and "delaying
# request, ... by zone" for a queued one (lockdown).
LIMIT_LINE_RE = re.compile(r"(?:limiting|delaying) requests?\b.*\bzone \"([^\"]+)\"")
ERROR_TS_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})")


def conf_path():
    return env_path("RATE_CONF")


def get_level(name):
    if name not in LEVEL_BY_NAME:
        raise ToolError("unknown level %r. Known levels: %s" % (name, ", ".join(LEVEL_NAMES)),
                        EXIT_USAGE)
    return LEVEL_BY_NAME[name]


# ---------------------------------------------------------------- whitelist

def normalise_cidr(text):
    try:
        return str(ipaddress.ip_network(str(text).strip(), strict=False))
    except ValueError as exc:
        raise ToolError("not a valid IP or CIDR: %s (%s)" % (text, exc), EXIT_USAGE)


def sort_whitelist(entries):
    """IPv4 before IPv6, then by network address; duplicates dropped."""
    def key(item):
        net = ipaddress.ip_network(item, strict=False)
        return (net.version, int(net.network_address), net.prefixlen)
    return sorted(set(entries), key=key)


def clean_whitelist(entries):
    clean = []
    for entry in entries or []:
        try:
            clean.append(str(ipaddress.ip_network(str(entry), strict=False)))
        except ValueError:
            continue
    return sort_whitelist(clean)


# ---------------------------------------------------------------- rendering

def generate_config(level, whitelist, generated_at=None):
    """The whole managed file. Byte-identical to nginx-ratelimit's output,
    header included, so takeover rewrites nothing but the timestamp."""
    generated_at = generated_at or utcnow()
    lines = ["# Managed by nginx-ratelimit. Do not edit by hand.",
             "# level: %-8s generated: %s" % (level.name, iso(generated_at)),
             "",
             "geo $rl_exempt {",
             "    default 0;"]
    lines += ["    %s 1;" % cidr for cidr in sort_whitelist(whitelist)]
    lines += ["}",
              "",
              "map $rl_exempt $rl_key {",
              "    0 $binary_remote_addr;",
              '    1 "";          # empty key is exempt from limiting',
              "}",
              "",
              "limit_req_zone %s zone=%s:%s rate=%s;" % (ZONE_KEY, ZONE_NAME, ZONE_SIZE,
                                                          level.zone_rate)]
    if level.enforcing:
        lines.append("limit_req zone=%s burst=%d%s;" % (ZONE_NAME, level.burst,
                                                         " nodelay" if level.nodelay else ""))
    else:
        # Kept declared so the shared memory, and every client's state,
        # survives the trip through off. nginx does not warn about it.
        lines.append("# level off: zone kept alive, no limit_req emitted.")
    lines += ["limit_req_status 429;", "limit_req_log_level warn;"]
    return "\n".join(lines) + "\n"


def mask_generated(text):
    return HEADER_RE.sub(lambda m: "# level: %s generated: -" % m.group(1), text)


def same_config(a, b):
    return mask_generated(a) == mask_generated(b)


def parse_config(text):
    """(level name or None, whitelist) from a generated file. Best effort."""
    level_name = None
    match = HEADER_RE.search(text or "")
    if match and match.group(1) in LEVEL_BY_NAME:
        level_name = match.group(1)
    geo = re.search(r"geo \$rl_exempt \{(.*?)\n\}", text or "", re.S)
    return level_name, clean_whitelist(GEO_ENTRY_RE.findall(geo.group(1)) if geo else [])


# ---------------------------------------------------------------- state

def state_path():
    return os.path.join(apply.state_dir(), STATE_FILE)


def default_state():
    return {"level": "off", "whitelist": [], "last_change": None, "source": None,
            "reason": "", "pinned": False, "history": []}


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def load_state():
    """Defender's rate state, or on first run the standalone tool's.

    Order: our rate-state.json; nginx-ratelimit's state.json (takeover);
    the `# level:` header and geo block of the file nginx reads; level off.
    A level found in the standalone tool's state or file was set by a person,
    so it comes back pinned: automation leaves it alone until `rate auto`.
    `_recovered` names where it came from when it was not our own state.
    """
    state = default_state()
    raw = _read_json(state_path())
    if raw is not None and raw.get("level") in LEVEL_BY_NAME:
        for key in state:
            if key in raw:
                state[key] = raw[key]
        state["whitelist"] = clean_whitelist(state["whitelist"]
                                             if isinstance(state["whitelist"], list) else [])
        state["pinned"] = bool(state["pinned"])
        if not isinstance(state["history"], list):
            state["history"] = []
        state["_recovered"] = None
        return state

    legacy = _read_json(os.path.join(env_path("RATE_LEGACY_STATE_DIR"), "state.json"))
    conf_level, conf_whitelist = parse_config(apply.read_text(conf_path()))
    if legacy is not None and legacy.get("level") in LEVEL_BY_NAME:
        state.update(level=legacy["level"],
                     whitelist=clean_whitelist(legacy.get("whitelist")
                                               if isinstance(legacy.get("whitelist"), list)
                                               else conf_whitelist),
                     last_change=legacy.get("last_change"), source="manual", pinned=True,
                     reason="taken over from nginx-ratelimit")
        state["_recovered"] = "nginx-ratelimit state"
    elif conf_level:
        state.update(level=conf_level, whitelist=conf_whitelist, source="manual", pinned=True,
                     reason="taken over from %s" % conf_path())
        state["_recovered"] = "config file"
    else:
        state["_recovered"] = "default"
    return state


def save_state(state):
    payload = {k: v for k, v in state.items() if not k.startswith("_")}
    payload["history"] = payload.get("history", [])[-HISTORY_KEEP:]
    payload["version"] = 1
    os.makedirs(apply.state_dir(), exist_ok=True)
    apply.write_atomic(state_path(), json.dumps(payload, indent=2, sort_keys=True) + "\n",
                       follow=False)


def auto_changes(state, now):
    """Level changes made by automation within the breaker window."""
    count = 0
    for item in state.get("history") or []:
        ts = parse_iso((item or {}).get("ts"))
        if ts is not None and item.get("source") not in HUMAN_SOURCES \
                and (now - ts).total_seconds() < BREAKER_WINDOW:
            count += 1
    return count


# ---------------------------------------------------------------- nginx

def validate_standalone(candidate_text):
    """`nginx -t` the candidate in a throwaway http context (for --dry-run)."""
    d = tempfile.mkdtemp(prefix="matchbox-defender-rate.")
    try:
        candidate = os.path.join(d, "rate.conf")
        apply.write_atomic(candidate, candidate_text, follow=False)
        main = os.path.join(d, "nginx.conf")
        apply.write_atomic(main, (
            "pid {d}/nginx.pid;\nerror_log {d}/error.log emerg;\nevents {{}}\nhttp {{\n"
            "  access_log off;\n  client_body_temp_path {d}; proxy_temp_path {d};\n"
            "  fastcgi_temp_path {d}; uwsgi_temp_path {d}; scgi_temp_path {d};\n"
            "  include {c};\n}}\n").format(d=d, c=candidate), follow=False)
        code, out, err = run([env_path("NGINX_BIN"), "-t", "-p", d, "-c", main])
        return code, (out + err).strip()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def zone_declarations(dump_text):
    """Files other than ours that declare `zone=perip:` with limit_req_zone.
    nginx refuses to start on a duplicate zone name."""
    from defender.nginxconf import split_dump
    pattern = re.compile(r"\blimit_req_zone\b[^;]*\bzone=%s:" % re.escape(ZONE_NAME))
    return [p for p, body in split_dump(dump_text or "")
            if p != conf_path() and pattern.search(re.sub(r"#[^\n]*", "", body))]


def error_log_offsets(dump_text):
    """{error log path: size} for the logs the master writes a refused reload
    to: `-e` from the nginx arguments, the main-context `error_log` of
    nginx.conf, and Ubuntu's compiled-in default. Per-site error logs are
    left out: the master never logs there, and their unrelated lines must
    not read as a refusal."""
    from defender.common import nginx_args
    from defender.nginxconf import split_dump
    argv = nginx_args()
    paths = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-e"]
    files = split_dump(dump_text or "")
    if files:
        # Column 0 of the main file: main context (http-level lines are indented).
        paths += re.findall(r"^error_log\s+([^\s;]+)", files[0][1], re.M)
    paths.append("/var/log/nginx/error.log")
    found = {}
    for p in paths:
        p = p.strip("\"'")
        if p.startswith(("syslog:", "memory:")) or p in ("stderr", "/dev/null") or p in found:
            continue
        try:
            found[p] = os.path.getsize(p)
        except OSError:
            continue
    return found


def reload_refusal(offsets, wait=1.0):
    """The first [emerg] written to any of the logs since `offsets`, or None.
    Polls briefly: the master handles the signal asynchronously."""
    deadline = time.monotonic() + wait
    while True:
        for path, start in offsets.items():
            try:
                with open(path, "rb") as fh:
                    fh.seek(start)
                    # Everything since the reload, in chunks: a busy log can
                    # gain far more than one read's worth in a second.
                    rest = b""
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        lines = (rest + chunk).split(b"\n")
                        rest = lines.pop()
                        for line in lines:
                            if b"[emerg]" in line:
                                return line.decode("utf-8", "replace").strip()
                    if b"[emerg]" in rest:
                        return rest.decode("utf-8", "replace").strip()
            except OSError:
                continue
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.1)


def _mark_reload(**fields):
    state = apply.load_state()
    state.update(fields)
    apply.save_state(state)
    return state


# ---------------------------------------------------------------- the change path

def commit_and_reload(cfg, out, files, force, inert, kept):
    """Write `files` ({path: text}) and reload nginx, or restore every one.

    Shared by rate levels and site caps. `inert` says what an unread file
    would mean, `kept` what the running nginx still has on a refusal.
    -> (seconds waited for the reload window, nginx -t output, included).
    Raises ToolError (exit 2/3) with the files restored.
    """
    shared = apply.load_state()
    waited = 0.0 if force else apply.wait_for_reload_window(shared, cfg.reload_interval, out)
    nginx_t, saved = apply.commit(files)
    # nginx -t passing means the file is valid, not that nginx reads it. With
    # no conf.d include it is inert, and a reload would report a change that
    # limits nothing.
    dump = apply.soft_dump()
    included = True
    for path in files:
        read = apply.config_was_read(dump, path)
        if read is False:
            apply.restore(saved)
            raise ToolError("%s is not read by the running nginx, so %s. Run "
                            "`matchbox-defender setup` to add `include %s/*.conf;` inside the "
                            "http block, then retry. Nothing was changed."
                            % (path, inert, os.path.dirname(path)), EXIT_NO_NGINX)
        if read is None:
            included = None
    logs = error_log_offsets(dump)
    code, rout, rerr = run(nginx_cmd("-s", "reload"))
    if code != 0:
        # The running workers keep the previous config. Put the previous files
        # back too, so disk, state and nginx agree and a later reload (by any
        # defender command) does not make an unrecorded change live.
        apply.restore(saved)
        raise ToolError("nginx -t passed but `nginx -s reload` failed, so the running nginx "
                        "still has the previous configuration (%s). %s restored to match; "
                        "nothing changed." % (kept, ", ".join(files)), EXIT_VALIDATION,
                        {"reload_output": (rout + rerr).strip()})
    # `-s reload` only delivers the signal, so it exits 0 even when the master
    # then refuses the new config (a changed zone key is exactly that, and
    # `nginx -t` cannot see it). The refusal is an [emerg] in the error log.
    refused = reload_refusal(logs)
    if refused:
        apply.restore(saved)
        raise ToolError("nginx -t passed but the running nginx refused the reload, so it still "
                        "has the previous configuration (%s). %s restored to match; "
                        "nothing changed." % (kept, ", ".join(files)), EXIT_VALIDATION,
                        {"reload_error": refused})
    return waited, nginx_t, included


def mark_reloaded():
    """Record a successful reload in the shared apply state. -> that state."""
    return _mark_reload(last_reload_epoch=time.time(), pending_reload=False,
                        reload_count=int(apply.load_state().get("reload_count") or 0) + 1)


def change(cfg, out, target, action, source="manual", reason="", dry_run=False, force=False,
           observe=False, now=None):
    """Make the rate limit `target(state)` live, with the audit log.

    target(state) -> (Level, whitelist, pin) where pin is True/False to set or
    unset the manual pin, or None to leave it. It runs on state read under the
    apply lock, so concurrent changes cannot overwrite each other.
    -> result dict. Raises ToolError (exit 1/2/3/4).
    """
    apply.require_nginx()
    now = now or utcnow()
    try:
        if dry_run or observe:
            return _change(cfg, out, target, action, source, reason, dry_run, force, observe, now)
        apply.require_root()
        if not apply.nginx_running():
            raise ToolError("nginx does not appear to be running; refusing to change the "
                            "rate limit when the reload cannot be delivered", EXIT_NO_NGINX)
        with apply.Lock():
            return _change(cfg, out, target, action, source, reason, dry_run, force, observe, now)
    except ToolError as exc:
        if exc.exit_code in (EXIT_VALIDATION, EXIT_NO_NGINX) and not (dry_run or observe):
            events.emit("apply_failed", source=source, reason="rate %s: %s" % (action, exc.message))
        raise


def _change(cfg, out, target, action, source, reason, dry_run, force, observe, now):
    state = load_state()
    previous = LEVEL_BY_NAME[state["level"]]
    level, whitelist, pin = target(state)
    whitelist = sort_whitelist(whitelist)
    path = conf_path()
    current = apply.read_text(path) or ""
    candidate = generate_config(level, whitelist, now)
    diff = "".join(difflib.unified_diff(current.splitlines(True), candidate.splitlines(True),
                                        fromfile=path + " (current)",
                                        tofile=path + " (candidate)"))
    added = sorted(set(whitelist) - set(state["whitelist"]))
    removed = sorted(set(state["whitelist"]) - set(whitelist))
    pinned = state["pinned"] if pin is None else pin
    result = dict(level.as_dict(), action=action, previous=previous.name, whitelist=whitelist,
                  changed=False, reloaded=False, dry_run=dry_run, observe=observe, diff=diff,
                  pinned=pinned, source=source)
    level_moves = level.name != previous.name

    def log(observed=False):
        if level_moves:
            events.emit("rate_level", level=level.name, previous_level=previous.name,
                        source=source, reason=reason, observe=observed)
        for cidr in added:
            events.emit("rate_allow", ip=cidr, level=level.name, source=source, reason=reason,
                        observe=observed)
        for cidr in removed:
            events.emit("rate_deny", ip=cidr, level=level.name, source=source, reason=reason,
                        observe=observed)

    if observe:
        log(observed=True)
        result["reason"] = "observe mode: nothing was written"
        return result

    def record(state):
        if level_moves:
            state["history"] = (state.get("history") or []) + [
                {"ts": iso(now), "from": previous.name, "to": level.name, "source": source}]
            state["last_change"] = iso(now)
        if level_moves or pin is not None:
            state["source"], state["reason"] = source, reason
        state.update(level=level.name, whitelist=whitelist, pinned=pinned)

    pending = bool(apply.load_state().get("pending_reload"))
    if current and same_config(current, candidate) and not (pending and not dry_run):
        result["reason"] = "already active"
        if not dry_run and (state["_recovered"] or pinned != state["pinned"]
                            or whitelist != state["whitelist"] or level_moves):
            apply.require_root()
            record(state)
            save_state(state)
        return result

    if dry_run:
        code, output = validate_standalone(candidate)
        result.update(validated=code == 0, nginx_t=output,
                      zone_conflicts=zone_declarations(apply.soft_dump()))
        if code != 0:
            raise ToolError("candidate config fails nginx -t (dry run, nothing written)",
                            EXIT_VALIDATION, {"nginx_t": output})
        return result

    waited, result["nginx_t"], included = commit_and_reload(
        cfg, out, {path: candidate}, force,
        "this level would limit nothing", "level %s" % previous.name)
    record(state)
    save_state(state)
    shared = mark_reloaded()
    log()
    result.update(changed=True, reloaded=True, waited_seconds=round(waited, 2),
                  config_included=included, reload_count=shared["reload_count"])
    return result


# ---------------------------------------------------------------- Python API

class _Refused(Exception):
    """An automatic change the pin or the circuit breaker stops."""

    def __init__(self, status, state, event, why):
        super().__init__(why)
        self.status, self.level, self.event, self.why = status, state["level"], event, why


def apply_level(level, source="auto", reason="", cfg=None, out=None, observe=False,
                dry_run=False, force=False, now=None):
    """Move to `level` for a detector or the dashboard. -> result dict with
    "status": set | unchanged | pinned | circuit_breaker | observe | dry_run,
    plus "previous" and "level". Raises ToolError for an unknown level or
    when nginx rejects the change (rolled back, apply_failed logged).

    A human source (manual, dashboard) pins the level. An automatic source is
    refused while the level is pinned, and after rate.max_auto_changes_per_hour
    automatic changes within the hour (the circuit breaker).
    """
    from defender.config import load_config
    cfg, out, now = cfg or load_config(), out or Out(quiet=True), now or utcnow()
    lv = get_level(level)
    human = source in HUMAN_SOURCES

    def target(s):
        # Checked on state read under the apply lock, so an operator's pin
        # that lands just before cannot be overwritten.
        if not human and lv.name != s["level"]:
            if s["pinned"]:
                raise _Refused("pinned", s, "suppressed", "rate level %s is pinned by a %s "
                               "change; `matchbox-defender rate auto` hands it back"
                               % (s["level"], s.get("source") or "manual"))
            n = auto_changes(s, now)
            if n >= cfg.rate_max_auto_changes_per_hour:
                raise _Refused("circuit_breaker", s, "circuit_breaker",
                               "%d automatic rate level changes in the last hour "
                               "(rate.max_auto_changes_per_hour=%d)"
                               % (n, cfg.rate_max_auto_changes_per_hour))
        return lv, s["whitelist"], True if human else None
    try:
        result = change(cfg, out, target, "set", source, reason, dry_run=dry_run, force=force,
                        observe=observe, now=now)
    except _Refused as refused:
        events.emit(refused.event, level=lv.name, previous_level=refused.level, source=source,
                    observe=observe, reason=refused.why)
        return {"status": refused.status, "previous": refused.level, "level": refused.level}
    status = ("observe" if observe else "dry_run" if dry_run
              else "set" if result["reloaded"] else "unchanged")
    return dict(result, status=status, previous=result["previous"], level=lv.name)


def set_level(level, source="manual", reason="", **kwargs):
    """Set the rate limit level. -> the previous level's name.

    See apply_level for the rules and for the full result."""
    return apply_level(level, source=source, reason=reason, **kwargs)["previous"]


def current_level():
    return load_state()["level"]


def release(source="manual", reason="", dry_run=False, observe=False):
    """Unpin: hand the level back to automation. No nginx change."""
    state = load_state()
    result = {"action": "auto", "level": state["level"], "was_pinned": state["pinned"],
              "pinned": False, "changed": bool(state["pinned"]), "dry_run": dry_run,
              "observe": observe}
    if not state["pinned"] and state["_recovered"] in (None, "default"):
        result["reason"] = "already automatic"
        return result
    if observe:
        events.emit("rate_auto", level=state["level"], source=source, reason=reason, observe=True)
        return result
    if dry_run:
        return result
    apply.require_root()
    with apply.Lock():
        state = load_state()
        state.update(pinned=False, source=source, reason=reason)
        save_state(state)
    events.emit("rate_auto", level=state["level"], source=source, reason=reason)
    return result


# ---------------------------------------------------------------- status

def status(now=None):
    """Summary for `rate status`, the top-level `status` and the agent."""
    state = load_state()
    level = LEVEL_BY_NAME[state["level"]]
    text = apply.read_text(conf_path())
    conf_level, _ = parse_config(text)
    drift = None
    if text is None and state["level"] != "off":
        drift = "%s is missing but the level is %s" % (conf_path(), state["level"])
    elif text is not None and conf_level != state["level"]:
        drift = "state says %s but %s says %s" % (state["level"], conf_path(), conf_level)
    shared = apply.load_state()
    return dict(level.as_dict(), whitelist=state["whitelist"], pinned=state["pinned"],
                source=state.get("source"), reason=state.get("reason") or "",
                last_change=state.get("last_change"),
                auto_changes_last_hour=auto_changes(state, now or utcnow()),
                config_path=conf_path(), config_present=text is not None, drift=drift,
                state_recovered=state["_recovered"],
                reload_count=int(shared.get("reload_count") or 0),
                pending_reload=bool(shared.get("pending_reload")))


def describe(s):
    lv = LEVEL_BY_NAME[s["level"]]
    if not lv.enforcing:
        return "off"
    return "%s (%s burst %d%s)" % (lv.name, lv.rate, lv.burst, " nodelay" if lv.nodelay else "")


# ---------------------------------------------------------------- check

def error_log_counts(paths, now_local, lines=50000):
    """(rejected, delayed) limit_req lines on our zone within the last hour."""
    from defender.check import tail_lines
    import datetime
    cutoff = now_local - datetime.timedelta(hours=1)
    rejected = delayed = 0
    read_any = False
    for path in paths:
        try:
            tail = tail_lines(path, lines)
        except OSError:
            continue
        read_any = True
        for line in tail:
            m = LIMIT_LINE_RE.search(line)
            if not m or m.group(1) != ZONE_NAME:
                continue
            stamp = ERROR_TS_RE.match(line)
            if stamp:
                try:
                    when = datetime.datetime.strptime(stamp.group(1), "%Y/%m/%d %H:%M:%S")
                except ValueError:
                    continue
                if when < cutoff:
                    continue
            if "delaying request" in line:
                delayed += 1
            else:
                rejected += 1
    return (rejected, delayed) if read_any else None


def zone_capacity():
    return int(int(ZONE_SIZE.rstrip("m")) * STATES_PER_MB)


def recent_access(cfg, now, lines=5000, logs=20):
    """(429s in the last hour, requests in the last hour, unique clients seen)
    from the tail of each access log, or None when none could be read."""
    import datetime
    from defender.accesslog import AccessLogParser
    from defender.check import tail_lines
    try:
        parser = AccessLogParser(cfg.format)
    except ValueError:
        return None
    cutoff = now - datetime.timedelta(hours=1)
    limited = total = 0
    clients, read_any = set(), False
    for log in cfg.access_logs()[:logs]:
        try:
            tail = tail_lines(log, lines)
        except OSError:
            continue
        read_any = True
        for line in tail:
            rec = parser.parse(line)
            if rec is None:
                continue
            if rec.client:
                clients.add(rec.client)
            try:
                recent = rec.time >= cutoff
            except TypeError:
                recent = True
            if recent:
                total += 1
                limited += rec.status == 429
    return (limited, total, clients) if read_any else None


def check_findings(cfg, dump, add, details):
    """Rate limiting findings for the top-level `check`. Problems that only
    matter once `rate` is used are warnings until the rate file exists."""
    import datetime
    import glob
    s = status()
    path = conf_path()
    serious = "fail" if s["config_present"] else "warn"
    code, vout, verr = run(nginx_cmd("-V"))
    if "--without-http_limit_req_module" in (vout + verr):
        add(serious, "rate_module", "this nginx was built --without-http_limit_req_module; "
            "rate levels cannot work")
    conflicts = zone_declarations(dump)
    if conflicts:
        add(serious, "rate_zone", "zone %r is also declared in %s; nginx refuses a duplicate "
            "zone name, so `rate set` %s until it is removed"
            % (ZONE_NAME, ", ".join(conflicts), "fails" if s["config_present"] else "will fail"))
    if not s["config_present"]:
        add("ok", "rate", "rate limiting is not in use (`matchbox-defender rate set normal` "
            "enables it)")
        return
    if dump:
        if apply.config_was_read(dump, path):
            add("ok", "rate_included", "%s is read by nginx; level %s%s"
                % (path, describe(s), ", pinned" if s["pinned"] else ""))
        else:
            add("fail", "rate_included", "%s exists but nginx does not read it, so nothing is "
                "rate limited; run `matchbox-defender setup`" % path)
    if s["drift"]:
        add("warn", "rate_sync", s["drift"] + "; re-run `matchbox-defender rate set %s`"
            % s["level"])
    # 429s come from the access logs: limit_req logs rejections at warn and
    # delays at notice, which the default `error_log ... error` level drops.
    access = recent_access(cfg, utcnow())
    if access is not None:
        limited, total, clients = access
        details.update(rate_429_last_hour=limited, rate_requests_last_hour=total)
        msg = "last hour: %d of %d logged requests got 429" % (limited, total)
        logs = sorted({p for g in cfg.error for p in glob.glob(g)})[:50]
        counts = error_log_counts(logs, datetime.datetime.now())
        if counts is not None and counts[1]:
            details["rate_delayed_last_hour"] = counts[1]
            msg += ", %d delayed (error log)" % counts[1]
        add("ok", "rate_429s", msg)
        if clients:
            ratio = len(clients) / float(zone_capacity())
            details["rate_unique_clients_sampled"] = len(clients)
            msg = ("zone %s:%s holds about %d client states; %d unique clients in recent "
                   "access logs (%.1f%%)" % (ZONE_NAME, ZONE_SIZE, zone_capacity(),
                                             len(clients), ratio * 100))
            add("fail" if ratio >= 0.8 else "warn" if ratio >= 0.5 else "ok",
                "rate_zone_size", msg)


# ---------------------------------------------------------------- commands

def _load_cfg(args):
    from defender.config import load_config
    return load_config(args)


def _source(args):
    return getattr(args, "source", None) or "manual"


def _say(out, result):
    if result.get("observe"):
        out.say("Observe: would move to %s; nothing was written." % describe(result))
    elif result.get("dry_run"):
        out.say(result.get("diff") or "(no change)")
        out.say("nginx -t (candidate, standalone): ok")
        if result.get("zone_conflicts"):
            out.say("WARNING: zone %r is also declared in: %s"
                    % (ZONE_NAME, ", ".join(result["zone_conflicts"])))
        out.say("Dry run: nothing was written and nginx was not reloaded.")
    elif not result.get("reloaded"):
        out.say("Already at level %s; nothing to do." % result["level"])
    elif result.get("rate"):
        out.say("Level %s: rate=%s burst=%d%s. Reloaded."
                % (result["level"], result["rate"], result["burst"],
                   " nodelay" if result["nodelay"] else ""))
    else:
        out.say("Level off: zone kept declared, no limit_req. Reloaded.")
    out.emit(result)
    return EXIT_OK


def _manual_change(args, out, pick, action):
    """A level change from a person: pins the level."""
    cfg = _load_cfg(args)
    result = change(cfg, out, lambda s: (pick(s), s["whitelist"], True), action, _source(args),
                    args.reason, dry_run=args.dry_run, force=args.force,
                    observe=args.observe)
    return _say(out, result)


def cmd_set(args, out):
    level = get_level(args.level)
    return _manual_change(args, out, lambda s: level, "set")


def _step(args, out, delta, action):
    state = load_state()
    index = LEVEL_NAMES.index(state["level"]) + delta
    if not 0 <= index < len(LEVELS):
        out.say("Already at %s (the %s level); nothing to do."
                % (state["level"], "loosest" if delta < 0 else "strictest"))
        out.emit({"action": action, "level": state["level"], "changed": False,
                  "reason": "at end of ordering"})
        return EXIT_OK

    def pick(s):
        i = LEVEL_NAMES.index(s["level"]) + delta
        return LEVELS[min(max(i, 0), len(LEVELS) - 1)]
    return _manual_change(args, out, pick, action)


def cmd_up(args, out):
    return _step(args, out, +1, "up")


def cmd_down(args, out):
    return _step(args, out, -1, "down")


def cmd_off(args, out):
    return _manual_change(args, out, lambda s: LEVEL_BY_NAME["off"], "off")


def broad_findings(cidr):
    """Why exempting `cidr` is dangerous; empty when it is fine."""
    net = ipaddress.ip_network(cidr)
    limit = BROAD_V4_PREFIX if net.version == 4 else BROAD_V6_PREFIX
    if net.prefixlen < limit:
        return ["%s covers %s addresses (anything looser than /%d needs --force)"
                % (cidr, format(net.num_addresses, ","), limit)]
    return []


def cmd_allow(args, out):
    cidr = normalise_cidr(args.cidr)
    typed = args.cidr.strip()
    if "/" in typed and cidr != typed:
        out.warn("NOTE: %s has host bits set; exempting the network %s" % (typed, cidr))
    reasons = broad_findings(cidr)
    if reasons and not args.force:
        raise ToolError("refusing to exempt %s from rate limiting: %s. Re-run with --force if "
                        "you are certain." % (cidr, "; ".join(reasons)), EXIT_USAGE,
                        {"cidr": cidr, "reasons": reasons})
    result = change(_load_cfg(args), out,
                    lambda s: (LEVEL_BY_NAME[s["level"]], s["whitelist"] + [cidr], None),
                    "allow", _source(args), args.reason, dry_run=args.dry_run, force=args.force,
                    observe=args.observe)
    result["cidr"] = cidr
    return _say(out, result)


def cmd_deny(args, out):
    cidr = normalise_cidr(args.cidr)
    state = load_state()
    if cidr not in state["whitelist"]:
        out.say("%s is not in the whitelist; nothing to do." % cidr)
        out.emit({"action": "deny", "cidr": cidr, "changed": False,
                  "whitelist": state["whitelist"], "reason": "not present"})
        return EXIT_OK
    result = change(_load_cfg(args), out,
                    lambda s: (LEVEL_BY_NAME[s["level"]],
                               [c for c in s["whitelist"] if c != cidr], None),
                    "deny", _source(args), args.reason, dry_run=args.dry_run, force=args.force,
                    observe=args.observe)
    result["cidr"] = cidr
    return _say(out, result)


def cmd_auto(args, out):
    result = release(_source(args), args.reason, dry_run=args.dry_run, observe=args.observe)
    if result.get("reason") == "already automatic":
        out.say("Level %s is already under automatic control." % result["level"])
    elif args.observe or args.dry_run:
        out.say("%s: would hand level %s back to automatic control; nothing was written."
                % ("Observe" if args.observe else "Dry run", result["level"]))
    else:
        out.say("Level %s is no longer pinned; automatic changes may move it." % result["level"])
    out.emit(result)
    return EXIT_OK


def cmd_levels(args, out):
    out.say("%-10s %-7s %-6s %-8s %s" % ("LEVEL", "RATE", "BURST", "NODELAY", "INTENT"))
    for lv in LEVELS:
        out.say("%-10s %-7s %-6s %-8s %s" % (
            lv.name, lv.rate or "-", lv.burst if lv.burst is not None else "-",
            ("yes" if lv.nodelay else "no") if lv.enforcing else "-", lv.intent))
    out.emit({"levels": [lv.as_dict() for lv in LEVELS], "order": LEVEL_NAMES})
    return EXIT_OK


def cmd_status(args, out):
    from defender import sitecap
    s = status()
    s["site_caps"] = sitecap.status()
    out.emit(s)
    out.say("level:        %s" % s["level"])
    if s["rate"]:
        out.say("rate/burst:   %s / %d%s" % (s["rate"], s["burst"], " nodelay" if s["nodelay"] else ""))
    else:
        out.say("rate/burst:   - (zone declared, not enforcing)")
    out.say("control:      %s" % ("pinned by %s (`rate auto` releases it)" % (s["source"] or "manual")
                                  if s["pinned"] else "automatic"))
    out.say("last change:  %s" % (s["last_change"] or "unknown"))
    out.say("reloads:      %d" % s["reload_count"])
    out.say("whitelist:    %s" % (", ".join(s["whitelist"]) or "(empty)"))
    if s["state_recovered"] and s["state_recovered"] != "default":
        out.say("note:         no defender rate state yet; read from the %s"
                % s["state_recovered"])
    if s["pending_reload"]:
        out.say("pending:      yes, run `matchbox-defender apply`")
    if s["drift"]:
        out.say("WARNING:      %s" % s["drift"])
    caps = s["site_caps"]
    out.say("site caps:    %s" % (", ".join("%s %s burst %d" % (c["host"], c["rate"], c["burst"])
                                            for c in caps["caps"]) or "(none)"))
    if caps["drift"]:
        out.say("WARNING:      %s" % caps["drift"])
    return EXIT_OK


def add_arguments(p, add_flags):
    sub = p.add_subparsers(dest="rate_command", metavar="ACTION", parser_class=type(p))
    sub.required = True
    parsers = {}

    def new(name, help_text, mutates=False):
        q = sub.add_parser(name, help=help_text, description=help_text)
        add_flags(q, suppress=True)
        if mutates:
            q.add_argument("--reason", default="", help="free text recorded in the event log")
            q.add_argument("--observe", action="store_true",
                           help="log what would change as an event; change nothing")
            # Set by the dashboard agent so its changes are told apart in the event log.
            q.add_argument("--source", choices=HUMAN_SOURCES, default="manual",
                           help="who asked (default: manual)")
        parsers[name] = q
        return q

    new("status", "current level, control, whitelist, drift")
    new("levels", "the level table")
    new("set", "jump to a level (pins it until `rate auto`)", True).add_argument(
        "level", choices=LEVEL_NAMES, metavar="LEVEL")
    new("up", "one level stricter (pins it)", True)
    new("down", "one level looser (pins it)", True)
    new("off", "same as `set off`", True)
    new("allow", "exempt an address or network from rate limiting", True).add_argument("cidr")
    new("deny", "remove an address or network from the exemptions", True).add_argument("cidr")
    new("auto", "unpin: let automatic changes move the level again", True)
    q = new("cap", "cap a site's total dynamic requests (static files and logged-in "
            "WordPress users are exempt)", True)
    q.add_argument("host", help="the site's server_name")
    q.add_argument("--rate", default=None,
                   help="requests per second: 5, 10, 20, 40 or 80 (default 20); burst is twice it")
    new("uncap", "remove a site's cap", True).add_argument("host")
    return parsers


def cmd_cap(args, out):
    from defender import sitecap
    return sitecap.cmd_cap(args, out)


def cmd_uncap(args, out):
    from defender import sitecap
    return sitecap.cmd_uncap(args, out)


COMMANDS = {"status": cmd_status, "levels": cmd_levels, "set": cmd_set, "up": cmd_up,
            "down": cmd_down, "off": cmd_off, "allow": cmd_allow, "deny": cmd_deny,
            "auto": cmd_auto, "cap": cmd_cap, "uncap": cmd_uncap}


def cmd_rate(args, out):
    return COMMANDS[args.rate_command](args, out)

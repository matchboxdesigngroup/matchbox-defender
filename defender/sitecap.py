"""Per-site caps on dynamic requests: `matchbox-defender rate cap|uncap`.

Per-client limits cannot stop many clients each sending a few requests, the
shape that ties up PHP workers. A site cap limits the site's *total* dynamic
requests so nginx sheds the excess with a fast 429 instead of queueing it.

One generated file in conf.d (http context):

    map $uri $mbd_cap_static { default 0; "~*\\.(css|js|...)$" 1; }
    map $http_cookie $mbd_cap_user { default 0; "~wordpress_logged_in_" 1; }
    map "$mbd_cap_static$mbd_cap_user:$server_name" $mbd_cap_20 {
        default "";
        "00:shop.example" $server_name;     # one line per site capped at 20r/s
    }
    ...one map per tier...
    limit_req_zone $mbd_cap_20 zone=sitecap20:1m rate=20r/s;
    limit_req zone=sitecap20 burst=40 nodelay;
    ...

A request is only counted when its tier's key is non-empty: a dynamic request
(not a static file), from a visitor who is not a logged-in WordPress user, on
a capped site. Everything else gets an empty key, which nginx never limits.

The zone lines are the invariant, as for rate levels: nginx refuses a reload
whose zone key changed, and `nginx -t` cannot see it. Every tier's zone and
limit_req line is always written, byte-identical whatever is capped, so
capping or uncapping a site only edits a map. nginx fixes a zone's rate, so
the rate is one of TIERS and the burst is twice it.

Statuses come from the rate limit file's `limit_req_status 429`, which only
one file may set; capping a site writes that file at level off first if it
is missing.
"""

import difflib
import json
import os
import re

from defender import apply, events, nginxconf, ratelimit
from defender.common import (EXIT_NO_NGINX, EXIT_OK, EXIT_USAGE, EXIT_VALIDATION, Out,
                             ToolError, env_path, iso, utcnow)

TIERS = (5, 10, 20, 40, 80)   # requests per second
DEFAULT_RATE = 20
ZONE_SIZE = "1m"              # keys are server names: a few dozen bytes each
STATE_FILE = "sitecap-state.json"
HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_-]{1,63})*\.?$")
EXT_RE = re.compile(r"^[a-z0-9]{1,16}$")
# WordPress's auth cookie: wordpress_logged_in_<md5 of the site URL> with a
# value of user|expiry|token|hmac. Matching the whole shape keeps a stray
# "wordpress_logged_in_" in some other cookie from exempting a request. It
# is not verified, so a client that forges one skips the cap (see README).
LOGGED_IN_RE = r"~(^|;\s*)wordpress_logged_in_[0-9a-f]{32}=[^;|]+(\||%7C)[0-9]+(\||%7C)"
CAP_ENTRY_RE = re.compile(r'^\s{4}"00:(\S+)"\s+\$server_name;\s*$', re.M)


def conf_path():
    return env_path("SITECAP_CONF")


def burst_for(rate):
    return rate * 2


def tier_for(rate):
    """The tier a requested rate maps to. Exact tiers only: a cap that is
    silently looser or stricter than asked would surprise the operator."""
    if rate is None:
        return DEFAULT_RATE
    text = str(rate).strip().lower()
    if text.endswith("r/s"):
        text = text[:-3]
    try:
        value = int(text)
    except ValueError:
        value = None
    if value not in TIERS:
        raise ToolError("--rate must be one of %s (requests per second); nginx fixes a "
                        "zone's rate, so caps come in tiers"
                        % ", ".join("%dr/s" % t for t in TIERS), EXIT_USAGE)
    return value


def normalise_host(host):
    text = (host or "").strip().lower().rstrip(".")
    if not HOST_RE.match(text):
        raise ToolError("not a site name: %r (give the server_name, like shop.example)"
                        % host, EXIT_USAGE)
    return text


# ---------------------------------------------------------------- rendering

def zone_lines():
    """The invariant part: identical with zero, one or many capped sites."""
    lines = []
    for t in TIERS:
        lines.append("limit_req_zone $mbd_cap_%d zone=sitecap%d:%s rate=%dr/s;"
                     % (t, t, ZONE_SIZE, t))
    for t in TIERS:
        lines.append("limit_req zone=sitecap%d burst=%d nodelay;" % (t, burst_for(t)))
    return lines


def generate_config(caps, static_exts, generated_at=None):
    """The whole managed file. caps: {host: rate}."""
    exts = sorted(e for e in static_exts if EXT_RE.match(e))
    lines = ["# Managed by matchbox-defender (rate cap). Do not edit by hand.",
             "# generated: %s" % iso(generated_at or utcnow()),
             "",
             "map $uri $mbd_cap_static {",
             "    default 0;"]
    if exts:
        lines.append('    "~*\\.(%s)$" 1;' % "|".join(exts))
    lines += ["}",
              "",
              "map $http_cookie $mbd_cap_user {",
              "    default 0;",
              '    "%s" 1;' % LOGGED_IN_RE,
              "}",
              ""]
    for t in TIERS:
        lines += ['map "$mbd_cap_static$mbd_cap_user:$server_name" $mbd_cap_%d {' % t,
                  '    default "";']
        lines += ['    "00:%s" $server_name;' % h for h in sorted(caps) if caps[h] == t]
        lines += ["}", ""]
    lines += zone_lines()
    return "\n".join(lines) + "\n"


def same_config(a, b):
    mask = re.compile(r"^# generated: .*$", re.M)
    return mask.sub("", a) == mask.sub("", b)


def parse_config(text):
    """{host: rate} from a generated file. Best effort."""
    caps = {}
    for t in TIERS:
        m = re.search(r"\$mbd_cap_%d \{(.*?)\n\}" % t, text or "", re.S)
        if m:
            for host in CAP_ENTRY_RE.findall(m.group(1)):
                caps[host] = t
    return caps


def nginx_sites(dump_text):
    """What the running nginx serves, from `nginx -T`.

    -> (primary, aliases, own_limit): the first server_name of each server
    block (what $server_name holds, so what a cap keys on); other names ->
    their block's first name; and first names whose server block or a
    location in it has its own limit_req, where nginx does not inherit the
    http-level cap. (None, {}, set()) when there is no dump to tell from.
    """
    if not dump_text:
        return None, {}, set()
    try:
        tree = nginxconf.load_tree(dump_text)
    except Exception:  # noqa: BLE001 - a dump we cannot parse is no dump
        return None, {}, set()
    primary, aliases, own_limit = set(), {}, set()

    def has_limit(block):
        for d in block or []:
            if d.name == "limit_req" or has_limit(d.block):
                return True
        return False
    servers = nginxconf.http_servers(tree)
    if not servers:
        return None, {}, set()
    for _, server in servers:
        names = [a.lower().rstrip(".") for d in nginxconf.find(server.block, "server_name")
                 for a in d.args]
        if not names or names[0] in ("", "_") or names[0].startswith("~"):
            continue
        primary.add(names[0])
        for alias in names[1:]:
            if not alias.startswith("~"):
                aliases.setdefault(alias, names[0])
        if has_limit(server.block):
            own_limit.add(names[0])
    return primary, aliases, own_limit


def resolve_host(host, dump_text, force=False):
    """-> (the name to cap, warnings). An alias becomes its block's first
    server_name; a name nginx does not serve is refused unless --force,
    because the cap would match nothing."""
    primary, aliases, own_limit = nginx_sites(dump_text)
    warnings = []
    if primary is None:
        return host, warnings
    if host not in primary and host in aliases:
        warnings.append("%s is an alias; capping its server block's first server_name, %s"
                        % (host, aliases[host]))
        host = aliases[host]
    elif host not in primary and not force:
        raise ToolError("%s is not the first server_name of any server block nginx is "
                        "running, so a cap on it would limit nothing (nginx's $server_name "
                        "is always the first name). Use --force to cap it anyway." % host,
                        EXIT_USAGE)
    if host in own_limit:
        warnings.append("%s has its own limit_req in its server block or a location, and "
                        "nginx does not apply the http-level cap where one is set" % host)
    return host, warnings


# ---------------------------------------------------------------- state

def state_path():
    return os.path.join(apply.state_dir(), STATE_FILE)


def load_state():
    state = {"caps": {}, "history": []}
    try:
        with open(state_path(), encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        raw = None
    if isinstance(raw, dict):
        caps = raw.get("caps")
        if isinstance(caps, dict):
            state["caps"] = {h: r for h, r in caps.items()
                             if isinstance(h, str) and HOST_RE.match(h) and r in TIERS}
        if isinstance(raw.get("history"), list):
            state["history"] = raw["history"]
    else:
        state["caps"] = parse_config(apply.read_text(conf_path()))
    return state


def save_state(state):
    payload = {"caps": state["caps"], "history": state["history"][-ratelimit.HISTORY_KEEP:],
               "version": 1}
    os.makedirs(apply.state_dir(), exist_ok=True)
    apply.write_atomic(state_path(), json.dumps(payload, indent=2, sort_keys=True) + "\n",
                       follow=False)


def auto_changes(state, now):
    return ratelimit.auto_changes(state, now)


# ---------------------------------------------------------------- changing

class _Refused(Exception):
    pass


def change(host, rate, source="manual", reason="", cfg=None, out=None, dry_run=False,
           observe=False, force=False, now=None):
    """Cap `host` at `rate` r/s, or uncap it when rate is None.

    -> result dict with "status": set | unchanged | observe | dry_run |
    circuit_breaker. An automatic source counts toward the same hourly
    breaker as rate levels (rate.max_auto_changes_per_hour, per kind).
    Raises ToolError when nginx rejects the change (rolled back,
    apply_failed logged).
    """
    from defender.config import load_config
    cfg, out, now = cfg or load_config(), out or Out(quiet=True), now or utcnow()
    host = normalise_host(host)
    rate = None if rate is None else tier_for(rate)
    action = "cap" if rate is not None else "uncap"
    apply.require_nginx()
    try:
        if dry_run or observe:
            return _change(cfg, out, host, rate, action, source, reason, dry_run, observe,
                           force, now)
        apply.require_root()
        if not apply.nginx_running():
            raise ToolError("nginx does not appear to be running; refusing to change a site "
                            "cap when the reload cannot be delivered", EXIT_NO_NGINX)
        with apply.Lock():
            return _change(cfg, out, host, rate, action, source, reason, dry_run, observe,
                           force, now)
    except _Refused as refused:
        events.emit("circuit_breaker", host=host, source=source, observe=observe,
                    reason=str(refused))
        return {"status": "circuit_breaker", "host": host, "action": action}
    except ToolError as exc:
        if exc.exit_code in (EXIT_VALIDATION, EXIT_NO_NGINX) and not (dry_run or observe):
            events.emit("apply_failed", host=host, source=source,
                        reason="rate %s: %s" % (action, exc.message))
        raise


def _change(cfg, out, host, rate, action, source, reason, dry_run, observe, force, now):
    warnings = []
    if rate is not None:
        host, warnings = resolve_host(host, apply.soft_dump(), force)
    state = load_state()
    previous = state["caps"].get(host)
    caps = dict(state["caps"])
    if rate is None:
        caps.pop(host, None)
    else:
        caps[host] = rate
    path = conf_path()
    current = apply.read_text(path) or ""
    candidate = generate_config(caps, cfg.clients_static, now)
    diff = "".join(difflib.unified_diff(current.splitlines(True), candidate.splitlines(True),
                                        fromfile=path + " (current)",
                                        tofile=path + " (candidate)"))
    result = {"action": action, "host": host, "rate": rate, "previous": previous,
              "burst": burst_for(rate) if rate else None, "caps": caps, "changed": False,
              "reloaded": False, "dry_run": dry_run, "observe": observe, "diff": diff,
              "source": source, "warnings": warnings}
    moves = previous != rate

    def log(observed=False):
        if moves:
            extra = {"rate": "%dr/s" % rate, "burst": burst_for(rate)} if rate else {}
            events.emit("site_cap" if rate else "site_uncap", host=host, source=source,
                        reason=reason, observe=observed, **extra)

    if moves and source not in ratelimit.HUMAN_SOURCES:
        n = auto_changes(state, now)
        if n >= cfg.rate_max_auto_changes_per_hour:
            raise _Refused("%d automatic site cap changes in the last hour "
                           "(rate.max_auto_changes_per_hour=%d)"
                           % (n, cfg.rate_max_auto_changes_per_hour))

    if observe:
        log(observed=True)
        result.update(status="observe", reason="observe mode: nothing was written")
        return result

    pending = bool(apply.load_state().get("pending_reload"))
    if current and same_config(current, candidate) and not (pending and not dry_run):
        result.update(status="dry_run" if dry_run else "unchanged", reason="already active")
        if not dry_run and caps != state["caps"]:
            apply.require_root()
            state["caps"] = caps
            save_state(state)
        return result

    files = {path: candidate}
    rate_path = ratelimit.conf_path()
    if apply.read_text(rate_path) is None:
        # limit_req_status 429 lives there; without it a cap would answer 503.
        # Always level off: turning on per-client limiting is `rate set`'s
        # job, with its own event and history.
        rs = ratelimit.load_state()
        files[rate_path] = ratelimit.generate_config(ratelimit.LEVEL_BY_NAME["off"],
                                                     rs["whitelist"], now)

    if dry_run:
        code, output = ratelimit.validate_standalone("\n".join(files.values()))
        result.update(status="dry_run", validated=code == 0, nginx_t=output)
        if code != 0:
            raise ToolError("candidate config fails nginx -t (dry run, nothing written)",
                            EXIT_VALIDATION, {"nginx_t": output})
        return result

    waited, result["nginx_t"], included = ratelimit.commit_and_reload(
        cfg, out, files, force, "a site cap would limit nothing",
        "the previous site caps")
    if moves:
        state["history"] = state["history"] + [
            {"ts": iso(now), "host": host, "from": previous, "to": rate, "source": source}]
    state["caps"] = caps
    save_state(state)
    shared = ratelimit.mark_reloaded()
    log()
    result.update(status="set", changed=True, reloaded=True, waited_seconds=round(waited, 2),
                  config_included=included, reload_count=shared["reload_count"])
    return result


def status():
    state = load_state()
    text = apply.read_text(conf_path())
    drift = None
    if text is not None and parse_config(text) != state["caps"]:
        drift = "state and %s disagree on which sites are capped" % conf_path()
    elif text is None and state["caps"]:
        drift = "%s is missing but %d site(s) are capped" % (conf_path(), len(state["caps"]))
    return {"caps": [{"host": h, "rate": "%dr/s" % r, "burst": burst_for(r)}
                     for h, r in sorted(state["caps"].items())],
            "config_path": conf_path(), "drift": drift}


# ---------------------------------------------------------------- CLI

def _say(out, result):
    out.emit(result)
    for warning in result.get("warnings") or []:
        out.warn(warning)
    if result.get("observe"):
        out.say("observe mode: would %s %s; nothing was written"
                % (result["action"], result["host"]))
    elif result.get("status") == "dry_run":
        out.say(result.get("diff") or "no change")
    elif result.get("changed"):
        if result["rate"]:
            out.say("capped %s at %dr/s (burst %d) for dynamic requests"
                    % (result["host"], result["rate"], result["burst"]))
        else:
            out.say("removed the cap on %s" % result["host"])
    else:
        out.say("%s: already %s" % (result["host"],
                                     "capped at %dr/s" % result["rate"] if result["rate"]
                                     else "uncapped"))
    return EXIT_OK


def cmd_cap(args, out):
    return _say(out, change(args.host, args.rate or DEFAULT_RATE,
                            source=ratelimit._source(args), reason=args.reason,
                            cfg=ratelimit._load_cfg(args), out=out, dry_run=args.dry_run,
                            observe=args.observe, force=args.force))


def cmd_uncap(args, out):
    return _say(out, change(args.host, None, source=ratelimit._source(args),
                            reason=args.reason, cfg=ratelimit._load_cfg(args), out=out,
                            dry_run=args.dry_run, observe=args.observe, force=args.force))

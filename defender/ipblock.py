"""Per-client IP blocks: `matchbox-defender ip ...`, ported from nginx-blocklist.

Blocked addresses get `444` (nginx closes the connection without a reply) on
every site of the server. Three generated files, kept byte-compatible with the
standalone nginx-blocklist so a server it wired keeps blocking unchanged:

    IP_CONF     (http context, conf.d)   geo $bad_client { default 0; include IP_ENTRIES; }
    IP_ENTRIES  (inside the geo only)    1.2.3.4/32  1;  # added=... expires=... source=...
    IP_SNIPPET  (server context)         if ($bad_client) { return 444; }

Every change goes through the same backup, `nginx -t`, rollback, `nginx -T`
verify and reload discipline as path blocks (defender.apply), under the same
lock and the same minimum reload interval.

Detectors call `block(ip, ttl, reason, source)`.
"""

import datetime
import difflib
import ipaddress
import json
import os
import re
import socket
import time

from defender import apply, events
from defender.common import (EXIT_NO_NGINX, EXIT_OK, EXIT_USAGE, EXIT_VALIDATION, Out,
                             ToolError, env_path, human_duration, iso, nginx_cmd,
                             parse_duration, parse_iso, run, utcnow)

GEO_VAR = "bad_client"
BLOCK_STATUS = 444
# Anything looser than these needs --force: one typo should not take a
# continent off every site.
BROAD_V4_PREFIX = 24
BROAD_V6_PREFIX = 48
HEADER = "# Managed by matchbox-defender. Do not edit by hand."
ENFORCE_RE = re.compile(r"if\s*\(\s*\$%s\s*\)" % GEO_VAR)
GEO_DECL_RE = re.compile(r"\bgeo\s+(?:\S+\s+)?\$%s\s*\{" % GEO_VAR)
# A bare `1.2.3.4 1;` (no prefix) is valid geo syntax and often hand-added.
ENTRY_RE = re.compile(r"^\s*([0-9A-Fa-f.:]+(?:/\d+)?)\s+1;(?:\s*#\s*(.*))?$", re.M)
META_RE = re.compile(r"(added|expires|source|reason)=(.*?)(?=\s+(?:added|expires|source|reason)=|$)")
STATE_FILE = "ip-state.json"
# Detector calls (source other than manual/dashboard) that add more than this
# many networks inside a minute trip the circuit breaker.
BREAKER_WINDOW = 60
HUMAN_SOURCES = ("manual", "dashboard")
# Blocks relayed from another server: never escalated (they never re-share).
NO_ESCALATION_SOURCES = ("fleet",)
# Blocks that came from another server: never shared again, so no loop.
FLEET_SOURCES = ("fleet",)


def paths():
    return env_path("IP_CONF"), env_path("IP_ENTRIES"), env_path("IP_SNIPPET")


# ---------------------------------------------------------------- networks

def normalise_cidr(text):
    """A canonical CIDR string. A bare address becomes an explicit /32 or /128."""
    try:
        return str(ipaddress.ip_network(str(text).strip(), strict=False))
    except ValueError as exc:
        raise ToolError("not a valid IP or CIDR: %s (%s)" % (text, exc), EXIT_USAGE)


def net_of(cidr):
    return ipaddress.ip_network(cidr, strict=False)


def sort_networks(cidrs):
    """IPv4 before IPv6, then by network address."""
    def key(item):
        net = net_of(item)
        return (net.version, int(net.network_address), net.prefixlen)
    return sorted(set(cidrs), key=key)


def widen(cidr, v6_prefix):
    """An IPv6 host normally owns its whole /64: block that, not the /128."""
    net = net_of(cidr)
    if net.version == 6 and net.prefixlen > v6_prefix:
        return str(net.supernet(new_prefix=v6_prefix))
    return str(net)


def covering_entry(entries, cidr, now=None):
    """The live entry that already contains `cidr`, or None."""
    net, now = net_of(cidr), now or utcnow()
    for other in sort_networks(entries):
        candidate = net_of(other)
        exp = parse_iso((entries[other] or {}).get("expires"))
        if exp is not None and exp <= now:
            continue
        if candidate.version == net.version and net.subnet_of(candidate):
            return other
    return None


# ---------------------------------------------------------------- rendering

def clean_comment(text):
    """Operator or alert text made safe for a trailing `#` comment."""
    if not text:
        return ""
    flat = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text))
    return re.sub(r"\s+", " ", flat).strip()[:120]


def render_wrapper(entries_path):
    return "\n".join([
        HEADER,
        "#",
        "# geo keys on $remote_addr. Behind a proxy or CDN that is the proxy's",
        "# address unless real_ip is configured; see `matchbox-defender check`.",
        "",
        "geo $%s {" % GEO_VAR,
        "    default 0;",
        "    include %s;" % entries_path,
        "}",
    ]) + "\n"


def render_snippet():
    return "\n".join([
        HEADER,
        "#",
        "# Included inside each `server { ... }` block. `return` is one of the",
        "# two uses of `if` that are safe in server context.",
        "",
        "if ($%s) {" % GEO_VAR,
        "    return %d;" % BLOCK_STATUS,
        "}",
    ]) + "\n"


def render_entries(entries, generated_at):
    """Always has a header, even when empty: geo's include of a missing file
    is [emerg], so `flush` empties the file rather than removing it."""
    lines = [HEADER,
             "# Included inside `geo $%s` from %s." % (GEO_VAR, env_path("IP_CONF")),
             "# entries: %d  generated: %s" % (len(entries), generated_at), ""]
    for cidr in sort_networks(entries):
        meta = entries.get(cidr) or {}
        notes = ["%s=%s" % (k, clean_comment(meta[k]) if k in ("source", "reason") else meta[k])
                 for k in ("added", "expires", "source", "reason") if meta.get(k)]
        lines.append("%-18s 1;%s" % (cidr, ("  # " + " ".join(notes)) if notes else ""))
    return "\n".join(lines) + "\n"


def parse_entries(text):
    """{cidr: meta} from a generated entries file, ours or nginx-blocklist's.

    The trailing comment carries added/expires/source/reason, so blocks and
    their expiry survive a lost state file or a takeover from the standalone tool.
    """
    found = {}
    for m in ENTRY_RE.finditer(text or ""):
        try:
            cidr = str(ipaddress.ip_network(m.group(1), strict=False))
        except ValueError:
            continue
        meta = {"added": None, "expires": None, "source": "", "reason": ""}
        for key, value in META_RE.findall(m.group(2) or ""):
            meta[key] = value.strip() or meta[key]
        if parse_iso(meta["added"]) is None:
            meta["added"] = None
        if parse_iso(meta["expires"]) is None:
            meta["expires"] = None
        found[cidr] = meta
    return found


# ---------------------------------------------------------------- state

def state_path():
    return os.path.join(apply.state_dir(), STATE_FILE)


def load_state():
    """{"entries": {...}, "_recovered": bool}. A missing or corrupt file falls
    back to the entries file nginx is actually reading: the blocks themselves
    are never lost, only metadata the file cannot carry."""
    try:
        with open(state_path(), encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        raw = None
    if isinstance(raw, dict) and isinstance(raw.get("entries"), dict):
        clean = {}
        for key, meta in raw["entries"].items():
            try:
                cidr = normalise_cidr(key)
            except ToolError:
                continue
            meta = meta if isinstance(meta, dict) else {}
            clean[cidr] = {"added": meta.get("added"), "expires": meta.get("expires"),
                           "reason": meta.get("reason") or "", "source": meta.get("source") or ""}
            if meta.get("repeat"):
                clean[cidr]["repeat"] = int(meta["repeat"])
        return {"entries": clean, "_recovered": False}
    recovered = parse_entries(apply.read_text(env_path("IP_ENTRIES")))
    for meta in recovered.values():
        meta["source"] = meta["source"] or "recovered"
    return {"entries": recovered, "_recovered": True}


def save_state(state):
    payload = {"version": 1, "entries": state["entries"]}
    os.makedirs(apply.state_dir(), exist_ok=True)
    apply.write_atomic(state_path(), json.dumps(payload, indent=2, sort_keys=True) + "\n",
                       follow=False)


def expired_entries(entries, now):
    return sort_networks(c for c, m in entries.items()
                         if parse_iso((m or {}).get("expires")) is not None
                         and parse_iso(m["expires"]) <= now)


# ---------------------------------------------------------------- safety

def local_addresses():
    """Addresses configured on this host's interfaces."""
    found = set()
    code, output, _ = run(["ip", "-o", "addr", "show"], timeout=10)
    if code == 0:
        found.update(re.findall(r"\binet6?\s+(\S+?)(?:/\d+)?\s", output))
    if not found:
        try:
            found.update(i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None))
        except (OSError, socket.gaierror):
            pass
    clean = set()
    for addr in found:
        try:
            clean.add(str(ipaddress.ip_network(addr.split("%")[0], strict=False)))
        except ValueError:
            continue
    return clean


def _unmapped(addr):
    """1.2.3.4 for ::ffff:1.2.3.4, so it is compared against IPv4 blocks."""
    ip = ipaddress.ip_address(addr.split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ipaddress.ip_network(ip))


def ssh_peer():
    """The address of the operator's SSH session. sudo's env_reset drops
    SSH_CLIENT, so fall back to `who -m` (the login record of this tty)."""
    for name in ("SSH_CLIENT", "SSH_CONNECTION"):
        value = os.environ.get(name, "").split()
        if value:
            try:
                return _unmapped(value[0])
            except ValueError:
                continue
    code, out, _ = run(["who", "-m"], timeout=5)
    m = re.search(r"\(([0-9A-Fa-f.:%]+)\)\s*$", out.strip()) if code == 0 else None
    if m:
        try:
            return _unmapped(m.group(1))
        except ValueError:
            pass
    return None


def protected_networks(cfg, dump_text=""):
    """[(network, why)] that are refused without --force."""
    protected = [(str(n), "in ip.never_block") for n in cfg.ip_never_block]
    protected += [(a, "an address of this host") for a in sorted(local_addresses())]
    peer = ssh_peer()
    if peer:
        protected.append((peer, "the peer of your current SSH session"))
    # Blocking a trusted proxy blocks every client behind it at once.
    for m in re.finditer(r"^\s*set_real_ip_from\s+([^;]+);", dump_text or "", re.M):
        try:
            protected.append((normalise_cidr(m.group(1).strip().strip("\"'")),
                              "a trusted proxy (set_real_ip_from): blocking it blocks "
                              "every client behind it"))
        except ToolError:
            continue
    return protected


def safety_findings(cidr, cfg, dump_text="", protected=None):
    """Reasons `cidr` is dangerous to block. Empty means it is fine."""
    net, reasons = net_of(cidr), []
    for other, why in protected if protected is not None else protected_networks(cfg, dump_text):
        candidate = net_of(other)
        if candidate.version == net.version and net.overlaps(candidate):
            reasons.append("%s overlaps %s, which is %s" % (cidr, other, why))
    limit = BROAD_V4_PREFIX if net.version == 4 else BROAD_V6_PREFIX
    if net.prefixlen < limit:
        reasons.append("%s covers %s addresses (anything looser than /%d needs --force)"
                       % (cidr, format(net.num_addresses, ","), limit))
    return reasons


def foreign_declarations(dump_text):
    """Files other than ours that declare `geo $bad_client` (nginx refuses a
    duplicate variable, so defender must not add its own beside them)."""
    from defender.nginxconf import split_dump
    own = env_path("IP_CONF")
    return [p for p, body in split_dump(dump_text or "")
            if p != own and GEO_DECL_RE.search(re.sub(r"#[^\n]*", "", body))]


# ---------------------------------------------------------------- apply

def require_setup():
    """The geo wrapper must exist: creating it here could clash with a
    `geo $bad_client` declared elsewhere, and without the snippet it blocks
    nothing. `setup` is where both are wired."""
    if not os.path.isfile(env_path("IP_CONF")):
        raise ToolError("%s does not exist; run `matchbox-defender setup --enforce` first"
                        % env_path("IP_CONF"), EXIT_USAGE)


def planned_files(entries, now):
    conf, entries_path, snippet = paths()
    files = {entries_path: render_entries(entries, iso(now)),
             conf: render_wrapper(entries_path), snippet: render_snippet()}
    current = {p: apply.read_text(p) for p in files}
    from defender.nginxgen import same_config
    changed = {p: t for p, t in files.items() if current[p] is None or not same_config(current[p], t)}
    diff = "".join("".join(difflib.unified_diff(
        (current[p] or "").splitlines(True), files[p].splitlines(True),
        fromfile=p + " (current)", tofile=p + " (candidate)")) for p in sorted(changed))
    return files, changed, diff


def _mark_reload(**fields):
    """Update the reload bookkeeping shared with path blocks (one throttle,
    one pending flag). Call with the apply lock held."""
    state = apply.load_state()
    state.update(fields)
    apply.save_state(state)
    return state


def apply_entries(cfg, out, entries, action, dry_run=False, force=False, defer=False,
                  now=None, extra=None):
    """Make `entries` the live IP blocklist. -> result dict. Raises ToolError.
    Unless dry_run, the caller holds apply.Lock() (see change())."""
    apply.require_nginx()
    require_setup()
    now = now or utcnow()
    state = load_state()
    files, changed, diff = planned_files(entries, now)
    shared = apply.load_state()
    result = {"action": action, "blocked": sort_networks(entries), "count": len(entries),
              "changed": bool(changed), "reloaded": False, "deferred": defer,
              "dry_run": dry_run, "diff": diff}
    result.update(extra or {})

    if not changed and not shared.get("pending_reload"):
        if not dry_run and (entries != state["entries"] or state["_recovered"]):
            apply.require_root()
            save_state({"entries": entries})
        result["reason"] = "already in effect"
        return result

    conf, entries_path, snippet = paths()
    if dry_run:
        code, output = apply.validate_standalone(files[conf], files[entries_path], files[snippet])
        result.update(validated=code == 0, nginx_t=output)
        if code != 0:
            raise ToolError("candidate config fails nginx -t (dry run, nothing written)",
                            EXIT_VALIDATION, {"nginx_t": output})
        return result

    apply.require_root()
    if not defer and not apply.nginx_running():
        raise ToolError("nginx does not appear to be running; refusing to change config that "
                        "cannot be reloaded (use --defer to stage it)", EXIT_NO_NGINX)
    shared = apply.load_state()
    waited = 0.0 if (defer or force) else apply.wait_for_reload_window(
        shared, cfg.reload_interval, out)
    saved = {}
    if changed:
        result["nginx_t"], saved = apply.commit(changed)
    save_state({"entries": entries})
    if defer:
        _mark_reload(pending_reload=True)
        result["pending_reload"] = True
        return result
    dump = apply.soft_dump()
    for path in (conf, entries_path):
        if apply.config_was_read(dump, path) is False:
            apply.restore(saved)
            save_state(state)
            raise ToolError("%s is not read by the running nginx, so nothing would be "
                            "blocked; run `matchbox-defender setup`. Nothing was changed."
                            % path, EXIT_NO_NGINX)
    enforcing = bool(ENFORCE_RE.search(dump)) if dump else None
    if enforcing is False and not force:
        apply.restore(saved)
        save_state(state)
        raise ToolError("no server block acts on $%s, so blocked addresses would still be "
                        "served; run `matchbox-defender setup --enforce`. Nothing was "
                        "changed." % GEO_VAR, EXIT_NO_NGINX)
    code, rout, rerr = run(nginx_cmd("-s", "reload"))
    if code != 0:
        _mark_reload(pending_reload=True)
        raise ToolError("nginx -t passed but `nginx -s reload` failed; the new list is on "
                        "disk, running workers still have the old one", EXIT_VALIDATION,
                        {"reload_output": (rout + rerr).strip()})
    shared = _mark_reload(last_reload_epoch=time.time(), pending_reload=False,
                          reload_count=int(apply.load_state().get("reload_count") or 0) + 1)
    result.update(reloaded=True, waited_seconds=round(waited, 2), enforcement_present=enforcing)
    return result


def change(cfg, out, mutate, action, source, reason="", dry_run=False, force=False,
           defer=False, now=None, durations=None, shared=()):
    """Apply `mutate` to the IP list and make it live, with the audit log.

    mutate(entries) -> (new entries, extra result fields). It runs on state
    read under the apply lock, so two changes at once (a detector and an
    operator) cannot overwrite each other's blocks. ip_block events for the
    networks in `shared` carry shared=true, for the dashboard to relay.
    """
    now = now or utcnow()

    def run_it():
        before = load_state()["entries"]
        entries, extra = mutate(dict(before))
        return before, entries, apply_entries(cfg, out, entries, action, dry_run, force,
                                              defer, now, extra)
    try:
        if dry_run:
            before, entries, result = run_it()
        else:
            apply.require_root()
            require_setup()
            with apply.Lock():
                before, entries, result = run_it()
    except ToolError as exc:
        if exc.exit_code in (EXIT_VALIDATION, EXIT_NO_NGINX) and not dry_run:
            events.emit("apply_failed", source=source, reason="ip %s: %s" % (action, exc.message))
        raise
    if not dry_run:
        expired = set(result.get("expired") or [])
        for cidr in sort_networks(set(entries) - set(before)) + list(result.get("updated") or []):
            meta = entries[cidr]
            extra = {"shared": True} if cidr in shared else {}
            # A shared block is reported under the caller's source, so it is
            # never mistaken for a fleet block that must not be relayed.
            events.emit("ip_block", ip=cidr, duration=(durations or {}).get(cidr),
                        source=source if extra else (meta.get("source") or source),
                        reason=meta.get("reason") or reason,
                        repeat=meta.get("repeat") or 0, **extra)
        for cidr in sort_networks(set(before) - set(entries)):
            events.emit("ip_expire" if cidr in expired else "ip_unblock", ip=cidr,
                        source="auto" if cidr in expired else source, reason=reason)
    return result


def drop_expired(entries, now):
    """-> (entries without expired ones, expired cidrs)."""
    expired = expired_entries(entries, now)
    return {c: m for c, m in entries.items() if c not in expired}, expired


def check_ttl(duration):
    if duration is not None and duration <= 0:
        raise ToolError("ttl must be greater than zero (omit --ttl for a permanent block)",
                        EXIT_USAGE)
    return duration


def _dump_for_guards():
    code, out, _ = run(nginx_cmd("-T"))
    return out if code == 0 else ""


# ---------------------------------------------------------------- Python API

def block(ip, ttl=None, reason="", source="auto", cfg=None, out=None, observe=False,
          defer=False, now=None, dump=None):
    """Block one client address for a detector. Never raises on refusal.

    IPv6 addresses are widened to ip.v6_prefix. An address already inside a
    live block is left alone. Guards, the circuit breaker and observe mode all
    apply. `dump` is `nginx -T` output for the guards, so a caller blocking
    several clients at once runs it once. -> {"status": blocked|covered|refused|
    observe|circuit_breaker|failed, "network": cidr, ...}
    """
    from defender.config import load_config
    cfg, out, now = cfg or load_config(), out or Out(quiet=True), now or utcnow()
    try:
        cidr = widen(normalise_cidr(ip), cfg.ip_v6_prefix)
    except ToolError as exc:
        return {"status": "refused", "network": None, "reasons": [exc.message]}
    try:
        duration = check_ttl(int(ttl) if ttl is not None else None)
    except (ToolError, ValueError) as exc:
        return {"status": "refused", "network": cidr, "reasons": [str(exc)]}
    entries, _ = drop_expired(load_state()["entries"], now)
    covered = covering_entry(entries, cidr, now)
    if covered is not None and covered != cidr:
        return {"status": "covered", "network": cidr, "covered_by": covered}
    repeat = 0
    if source not in HUMAN_SOURCES + NO_ESCALATION_SOURCES:
        from defender import escalation
        duration, repeat = escalation.plan("ips", cidr, duration, cfg, now)
    reasons = safety_findings(cidr, cfg, dump if dump is not None else _dump_for_guards())
    if reasons:
        events.emit("suppressed", ip=cidr, source=source, reason="; ".join(reasons),
                    observe=observe)
        return {"status": "refused", "network": cidr, "reasons": reasons}
    if source not in HUMAN_SOURCES:
        # Fleet blocks have their own budget, so a burst shared by other
        # servers never holds back this server's own detectors (or the reverse).
        fleet = source in FLEET_SOURCES
        recent = [c for c, m in entries.items() if m.get("source") not in HUMAN_SOURCES
                  and (m.get("source") in FLEET_SOURCES) == fleet
                  and parse_iso(m.get("added")) is not None
                  and (now - parse_iso(m["added"])).total_seconds() < BREAKER_WINDOW]
        if len(recent) >= cfg.ip_max_new_per_minute:
            events.emit("circuit_breaker", ip=cidr, source=source, observe=observe,
                        reason="%d IP blocks in the last minute (ip.max_new_per_minute=%d)"
                        % (len(recent), cfg.ip_max_new_per_minute))
            return {"status": "circuit_breaker", "network": cidr}
    shared = bool(cfg.fleet_share) and source not in HUMAN_SOURCES + FLEET_SOURCES
    if observe:
        events.emit("ip_block", ip=cidr, duration=duration, source=source, reason=reason,
                    observe=True, repeat=repeat, **({"shared": True} if shared else {}))
        return {"status": "observe", "network": cidr, "repeat": repeat}
    expires = iso(now + datetime.timedelta(seconds=duration)) if duration else None

    def mutate(current):
        current, expired = drop_expired(current, now)
        existing = current.get(cidr) or {}
        if existing.get("expires") is None and existing:
            expires_at = None  # never shorten a permanent block
        elif existing.get("expires") and expires and existing["expires"] > expires:
            expires_at = existing["expires"]  # nor a longer one
        else:
            expires_at = expires
        # This server's own detection takes over an entry another server shared.
        mine = existing.get("source") in FLEET_SOURCES and source not in FLEET_SOURCES
        current[cidr] = {"added": existing.get("added") or iso(now), "expires": expires_at,
                         "reason": (not mine and existing.get("reason")) or clean_comment(reason),
                         "source": (not mine and existing.get("source")) or clean_comment(source)}
        if repeat or existing.get("repeat"):
            current[cidr]["repeat"] = max(repeat, int(existing.get("repeat") or 0))
        return current, {"updated": [cidr] if existing else [], "expired": expired}
    try:
        result = change(cfg, out, mutate, "block", source, reason, defer=defer, now=now,
                        durations={cidr: duration}, shared={cidr} if shared else ())
    except ToolError as exc:
        return {"status": "failed", "network": cidr, "error": exc.message,
                "exit_code": exc.exit_code}
    if source not in HUMAN_SOURCES + NO_ESCALATION_SOURCES:
        from defender import escalation
        try:
            escalation.record("ips", [(cidr, duration, repeat)], cfg, now)
        except (OSError, ToolError):
            pass  # the block stands; only its history is lost
    return {"status": "blocked", "network": cidr, "reloaded": result["reloaded"],
            "expires": expires, "duration": duration, "repeat": repeat}


# ---------------------------------------------------------------- commands

def _load_cfg(args):
    from defender.config import load_config
    return load_config(args)


def _source(args):
    return clean_comment(getattr(args, "source", None) or "manual") or "manual"


def _say_result(out, result, noun_count):
    if result.get("dry_run"):
        out.say(result.get("diff") or "(no change)")
        out.say("nginx -t (candidate, standalone): ok. Dry run: nothing was written.")
    elif result.get("deferred") and result.get("pending_reload"):
        out.say("%s updated; nginx was NOT reloaded (--defer). Run `matchbox-defender apply` "
                "to make it live." % env_path("IP_ENTRIES"))
    elif result.get("reloaded"):
        out.say("%s blocked with %d. Reloaded." % (noun_count(result["count"]), BLOCK_STATUS))
    else:
        out.say("No change: %s blocked." % noun_count(result["count"]))
    out.emit(result)


def _addresses(n):
    return "%d address%s" % (n, "" if n == 1 else "es")


def cmd_add(args, out):
    cfg, now = _load_cfg(args), utcnow()
    duration = None
    if args.ttl:
        try:
            duration = parse_duration(args.ttl)
        except ValueError as exc:
            raise ToolError(str(exc), EXIT_USAGE)
        check_ttl(duration)
    expires = iso(now + datetime.timedelta(seconds=duration)) if duration else None
    cidrs = []
    protected = None if args.force else protected_networks(cfg, _dump_for_guards())
    for raw in args.address:
        cidr = normalise_cidr(raw)
        reasons = safety_findings(cidr, cfg, protected=protected or [])
        if reasons and not args.force:
            raise ToolError("refusing to block %s: %s. Re-run with --force if you are certain."
                            % (cidr, "; ".join(reasons)), EXIT_USAGE,
                            {"address": cidr, "reasons": reasons})
        cidrs.append(cidr)
    warnings = []
    if args.force:
        warnings = [r for c in cidrs for r in safety_findings(c, cfg, _dump_for_guards())]
        for w in warnings:
            out.warn("WARNING: %s (forced)" % w)

    def mutate(entries):
        added, updated = [], []
        for cidr in cidrs:
            (updated if cidr in entries else added).append(cidr)
            entries[cidr] = {"added": (entries.get(cidr) or {}).get("added") or iso(now),
                             "expires": expires, "reason": clean_comment(args.reason),
                             "source": _source(args)}
        for cidr in added:
            out.say("+ %s  %s" % (cidr, "ttl=%s" % human_duration(duration)
                                  if duration else "(permanent)"))
        for cidr in updated:
            out.say("~ %s (already blocked; metadata refreshed)" % cidr)
        return entries, {"added": added, "updated": updated, "warnings": warnings,
                         "expires": expires}
    shared = set(cidrs) if args.share and _source(args) not in FLEET_SOURCES else ()
    result = change(cfg, out, mutate, "add", _source(args), args.reason, dry_run=args.dry_run,
                    force=args.force, defer=args.defer, now=now,
                    durations={c: duration for c in cidrs}, shared=shared)
    _say_result(out, result, _addresses)
    return EXIT_OK


def cmd_remove(args, out):
    cfg = _load_cfg(args)
    cidrs = [normalise_cidr(raw) for raw in args.address]
    present = load_state()["entries"]
    if not any(c in present for c in cidrs):
        for cidr in cidrs:
            out.say("%s is not blocked; nothing to do." % cidr)
        out.emit({"action": "remove", "removed": [], "missing": cidrs, "changed": False,
                  "reason": "not present", "blocked": sort_networks(present),
                  "count": len(present)})
        return EXIT_OK

    def mutate(entries):
        removed, missing = [], []
        for cidr in cidrs:
            if entries.pop(cidr, None) is not None:
                removed.append(cidr)
                out.say("- %s" % cidr)
            else:
                missing.append(cidr)
                out.say("%s is not blocked; nothing to do." % cidr)
        return entries, {"removed": removed, "missing": missing}
    result = change(cfg, out, mutate, "remove", _source(args), args.reason,
                    dry_run=args.dry_run, force=args.force, defer=args.defer)
    if not args.dry_run and result.get("removed"):
        from defender import escalation
        escalation.clear_quietly("ips", result["removed"], out)
    _say_result(out, result, _addresses)
    return EXIT_OK


def cmd_flush(args, out):
    entries = load_state()["entries"]
    if not entries:
        out.say("The IP blocklist is already empty.")
        out.emit({"action": "flush", "changed": False, "count": 0, "reason": "already empty"})
        return EXIT_OK
    if not (args.yes or args.dry_run):
        raise ToolError("flush removes all %s. Re-run with --yes." % _addresses(len(entries)),
                        EXIT_USAGE)
    result = change(_load_cfg(args), out, lambda e: ({}, {"removed": sort_networks(e)}), "flush",
                    _source(args), dry_run=args.dry_run, force=args.force, defer=args.defer)
    if not args.dry_run:
        from defender import escalation
        escalation.clear_quietly("ips", None, out)
    _say_result(out, result, _addresses)
    return EXIT_OK


def prune(cfg, out, dry_run=False, force=False, defer=False, source="manual", now=None):
    """Drop expired IP entries and make that live. -> result, or None when
    nothing has expired (or setup has not created the IP files)."""
    now = now or utcnow()
    if not os.path.isfile(env_path("IP_CONF")) or \
            not expired_entries(load_state()["entries"], now):
        return None

    def mutate(entries):
        entries, expired = drop_expired(entries, now)
        for cidr in expired:
            out.say("- %s (expired)" % cidr)
        return entries, {"expired": expired}
    return change(cfg, out, mutate, "prune", source, dry_run=dry_run, force=force,
                  defer=defer, now=now)


def cmd_prune(args, out):
    entries = load_state()["entries"]
    result = prune(_load_cfg(args), out, dry_run=args.dry_run, force=args.force,
                   defer=args.defer, source=_source(args))
    if result is None:
        out.say("Nothing has expired.")
        out.emit({"action": "prune", "changed": False, "expired": [], "count": len(entries)})
        return EXIT_OK
    _say_result(out, result, _addresses)
    return EXIT_OK


def list_rows(entries, now):
    rows = []
    for cidr in sort_networks(entries):
        meta = entries[cidr]
        exp = parse_iso(meta.get("expires"))
        rows.append({"network": cidr, "added": meta.get("added"), "expires": meta.get("expires"),
                     "remaining": int((exp - now).total_seconds()) if exp else None,
                     "expired": bool(exp and exp <= now), "source": meta.get("source") or "",
                     "reason": meta.get("reason") or "", "repeat": int(meta.get("repeat") or 0)})
    return rows


def cmd_list(args, out):
    rows = list_rows(load_state()["entries"], utcnow())
    if args.expired:
        rows = [r for r in rows if r["expired"]]
    out.emit({"entries": rows, "count": len(rows)})
    if not rows:
        out.say("No addresses blocked.")
        return EXIT_OK
    fmt = "%-20s %-21s %-10s %-10s %6s %s"
    out.say(fmt % ("NETWORK", "ADDED", "EXPIRES", "SOURCE", "REPEAT", "REASON"))
    for r in rows:
        expires = ("never" if r["expires"] is None else "EXPIRED" if r["expired"]
                   else "in " + human_duration_floor(r["remaining"]))
        out.say(fmt % (r["network"], r["added"] or "unknown", expires,
                       (r["source"] or "-")[:10], r["repeat"] or "-", r["reason"] or "-"))
    return EXIT_OK


def human_duration_floor(seconds):
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % max(0, seconds)


def cmd_test(args, out):
    """Answered from state, so it works for any address without sending a request."""
    try:
        target = ipaddress.ip_address(args.address.strip())
    except ValueError:
        raise ToolError("not a valid IP address: %s" % args.address, EXIT_USAGE)
    now, entries = utcnow(), load_state()["entries"]
    matches = [r for r in list_rows(entries, now)
               if net_of(r["network"]).version == target.version and target in net_of(r["network"])]
    live = [m for m in matches if not m["expired"]]
    if live:
        out.say("%s is BLOCKED (served %d)." % (target, BLOCK_STATUS))
        for m in live:
            out.say("  via %s  expires=%s  source=%s  reason=%s" % (
                m["network"], m["expires"] or "never", m["source"] or "-", m["reason"] or "-"))
    elif matches:
        out.say("%s matches an EXPIRED entry; run `matchbox-defender ip prune`." % target)
    else:
        out.say("%s is not blocked." % target)
    out.emit({"address": str(target), "blocked": bool(live), "matches": matches})
    return EXIT_OK


def status(now=None):
    """Summary used by `ip status`, the top-level `status` and the agent."""
    now = now or utcnow()
    state = load_state()
    entries = state["entries"]
    conf, entries_path, _snippet = paths()
    current = apply.read_text(entries_path)
    drift = None
    if not os.path.isfile(conf):
        drift = "%s is missing; run `matchbox-defender setup --enforce`" % conf
    elif current is None:
        drift = "%s is missing; nginx will refuse to start. Run `matchbox-defender apply`" % entries_path
    elif set(parse_entries(current)) != set(entries):
        drift = ("%s has %d entries but state has %d; run `matchbox-defender apply`"
                 % (entries_path, len(parse_entries(current)), len(entries)))
    return {"count": len(entries), "expired": expired_entries(entries, now), "drift": drift,
            "repeats": sum(1 for m in entries.values() if (m or {}).get("repeat")),
            "state_recovered": state["_recovered"], "entries_path": entries_path,
            "conf_path": conf}


def cmd_status(args, out):
    s = status()
    shared = apply.load_state()
    s["pending_reload"] = bool(shared.get("pending_reload"))
    out.emit(s)
    out.say("blocked:      %s%s" % (_addresses(s["count"]), " (%d repeat offender%s)" % (
        s["repeats"], "" if s["repeats"] == 1 else "s") if s.get("repeats") else ""))
    out.say("expired:      %d%s" % (len(s["expired"]), " (run `matchbox-defender ip prune`)"
                                    if s["expired"] else ""))
    out.say("pending:      %s" % ("yes, run `matchbox-defender apply`" if s["pending_reload"] else "no"))
    out.say("entries file: %s" % s["entries_path"])
    if s["state_recovered"]:
        out.say("note:         no defender IP state yet; read from %s" % s["entries_path"])
    if s["drift"]:
        out.say("WARNING:      %s" % s["drift"])
    return EXIT_OK


def reload_pending(cfg, out, source="auto"):
    """Make changes staged with defer=True live: one reload for a batch of
    detector blocks. Expired entries are dropped on the way."""
    now = utcnow()

    def mutate(current):
        current, gone = drop_expired(current, now)
        return current, {"expired": gone}
    return change(cfg, out, mutate, "apply", source, now=now)


def sync_files(cfg, out, dry_run=False, force=False):
    """For top-level `apply`: drop expired entries and rewrite drifted IP files
    (staged, not reloaded) so the reload that follows makes them live. No-op
    until setup created them."""
    if not os.path.isfile(env_path("IP_CONF")):
        return None
    now = utcnow()
    entries = load_state()["entries"]
    kept, expired = drop_expired(entries, now)
    if not expired and not planned_files(kept, now)[1]:
        return None

    def mutate(current):
        current, gone = drop_expired(current, now)
        return current, {"expired": gone}
    return change(cfg, out, mutate, "apply", "manual", dry_run=dry_run, force=force,
                  defer=True, now=now)


def add_arguments(p, add_flags):
    sub = p.add_subparsers(dest="ip_command", metavar="ACTION", parser_class=type(p))
    sub.required = True
    parsers = {}

    def new(name, help_text, aliases=()):
        q = sub.add_parser(name, help=help_text, description=help_text, aliases=list(aliases))
        add_flags(q, suppress=True)
        parsers[name] = q
        for alias in aliases:
            parsers[alias] = q
        return q

    a = new("add", "block addresses or networks with 444 on every site", ("block",))
    a.add_argument("address", nargs="+", metavar="IP|CIDR")
    a.add_argument("--ttl", metavar="DURATION", help="e.g. 1h, 7d (default: permanent)")
    a.add_argument("--reason", default="", help="free text kept with the entry")
    a.add_argument("--share", action="store_true",
                   help="offer this block to the other servers through the dashboard "
                        "(they apply it if their [fleet] mode allows)")
    r = new("remove", "unblock addresses or networks", ("rm", "del", "unblock"))
    r.add_argument("address", nargs="+", metavar="IP|CIDR")
    r.add_argument("--reason", default="", help="free text recorded in the event log")
    for q in (a, r):
        q.add_argument("--source", default="manual",
                       help="who asked, kept with the entry (default: manual)")
    new("list", "the IP blocklist, with expiry and provenance", ("ls",)).add_argument(
        "--expired", action="store_true", help="only entries past their expiry")
    new("test", "is this address blocked, and by which entry").add_argument("address")
    new("status", "counts, expiry, drift")
    pr = new("prune", "drop entries past their expiry")
    fl = new("flush", "remove every entry")
    fl.add_argument("--yes", action="store_true", help="confirm")
    for q in (a, r, pr, fl):
        q.add_argument("--defer", action="store_true",
                       help="write and validate, but leave the reload to `matchbox-defender apply`")
    return parsers


COMMANDS = {"add": cmd_add, "block": cmd_add, "remove": cmd_remove, "rm": cmd_remove,
            "del": cmd_remove, "unblock": cmd_remove, "list": cmd_list, "ls": cmd_list,
            "test": cmd_test, "status": cmd_status, "prune": cmd_prune, "flush": cmd_flush}


def cmd_ip(args, out):
    return COMMANDS[args.ip_command](args, out)

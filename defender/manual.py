"""Manual commands: block, unblock, list, test, prune, flush, status.

All mutations go through apply.apply_blocks, the one path that writes nginx
config, so they get the same validation, rollback and reload discipline as
the watch daemon.
"""

import datetime
import os
import re

from defender import apply, ipblock, nginxgen, ratelimit
from defender.accesslog import normalise_host, normalise_path
from defender.common import (EXIT_OK, EXIT_USAGE, ToolError, env_path, human_duration,
                             iso, parse_duration, parse_iso, utcnow)
from defender.config import load_config


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def _host(text):
    if text == "*":
        raise ToolError("blocks are per site: `*` is not supported, name each host "
                        "(a map entry without the host would also block real pages on "
                        "every other site)", EXIT_USAGE)
    host = normalise_host(text)
    if not host:
        raise ToolError("invalid host %r" % text, EXIT_USAGE)
    return host


def _path(text):
    path = normalise_path(text if text.startswith("/") else "/" + text)
    if path is None:
        raise ToolError("invalid path %r" % text, EXIT_USAGE)
    return path


def _ttl(args, cfg):
    if getattr(args, "ttl", None):
        try:
            return parse_duration(args.ttl)
        except ValueError as exc:
            raise ToolError(str(exc), EXIT_USAGE)
    return cfg.duration


def _report(out, result, verb):
    out.say("%s. %s blocked%s." % (verb, _plural(result["count"], "path"),
                                   ", reloaded" if result.get("reloaded") else ""))
    if result.get("dry_run"):
        out.say(result.get("diff") or "(no change)")
        out.say("Dry run: nothing was written.")
    out.emit(result)


def _source(args):
    """'manual' from a shell; the dashboard agent passes --source dashboard."""
    return getattr(args, "source", None) or "manual"


def pins_active(state, now):
    """{key: expiry iso} of hand-unblocked paths the detector must leave alone."""
    return {k: v for k, v in (state.get("pins") or {}).items()
            if parse_iso(v) is not None and parse_iso(v) > now}


def cmd_block(args, out):
    cfg, now = load_config(args), utcnow()
    host = _host(args.host)
    ttl = _ttl(args, cfg)
    recs, forced = [], []
    for raw in args.path:
        path = _path(raw)
        if cfg.is_never_block(host, path):
            if not args.force:
                raise ToolError("%s%s matches guards.never_block; use --force to block it anyway"
                                % (host, path), EXIT_USAGE)
            forced.append(host + path)
        reason = args.reason or ""
        if host + path in forced:
            reason = "forced past never_block" + ("; " + reason if reason else "")
        recs.append(apply.make_block(host, path, ttl, now, source=_source(args), reason=reason))
    result = apply.apply_blocks(cfg, out, add=recs, dry_run=args.dry_run, force=args.force,
                                action="block", now=now, source=_source(args))
    result["forced_never_block"] = forced
    if forced:
        out.warn("warning: blocked despite never_block (--force): %s" % ", ".join(forced))
    if not args.dry_run:
        state = apply.load_state()
        pins = state.get("pins") or {}
        if any(pins.pop(r["host"] + r["path"], None) for r in recs):
            state["pins"] = pins
            apply.save_state(state)
    _report(out, result, "Blocked %s" % _plural(len(recs), "path"))
    return EXIT_OK


def cmd_unblock(args, out):
    cfg, now = load_config(args), utcnow()
    host = _host(args.host)
    keys = [nginxgen.map_key(host, _path(p)) for p in args.path]
    state = apply.load_state()
    missing = [k for k in keys if k not in state["blocks"]]
    if missing and not args.pin:
        out.warn("not blocked: %s" % ", ".join(missing))
    result = apply.apply_blocks(cfg, out, remove=keys, dry_run=args.dry_run, force=args.force,
                                action="unblock", now=now, source=_source(args),
                                reason=getattr(args, "reason", "") or "")
    if not args.dry_run:
        from defender import escalation
        escalation.clear_quietly("paths", keys, out)  # a false positive is not punished twice
    if args.pin and not args.dry_run:
        state = apply.load_state()
        until = iso(now + datetime.timedelta(seconds=cfg.duration))
        pins = pins_active(state, now)
        pins.update({k: until for k in keys})
        state["pins"] = pins
        apply.save_state(state)
        result["pinned_until"] = until
        out.say("Pinned %s as never-block until %s." % (_plural(len(keys), "path"), until))
    _report(out, result, "Unblocked %s" % _plural(len(result["removed"]), "path"))
    return EXIT_OK


def cmd_list(args, out):
    state, now = apply.load_state(), utcnow()
    rows = []
    for key, meta in sorted(state["blocks"].items()):
        if args.host and meta.get("host") != normalise_host(args.host):
            continue
        exp = parse_iso(meta.get("expires"))
        rows.append(dict(meta, key=key, expired=exp is not None and exp <= now,
                         source=meta.get("source") or "auto", repeat=int(meta.get("repeat") or 0)))
    out.emit({"blocks": rows, "count": len(rows)})
    if not rows:
        out.say("No paths blocked.")
        return EXIT_OK
    fmt = "%-28s %-36s %-20s %-20s %5s %7s %6s %-7s %s"
    out.say(fmt % ("HOST", "PATH", "ADDED", "EXPIRES", "HITS", "CLIENTS", "REPEAT", "SOURCE",
                   "REASON"))
    for r in rows:
        out.say(fmt % (r["host"], r["path"], r.get("added") or "-",
                       (r.get("expires") or "never") + (" (expired)" if r["expired"] else ""),
                       r.get("hits") if r.get("hits") is not None else "-",
                       r.get("clients") if r.get("clients") is not None else "-",
                       r["repeat"] or "-", r["source"], r.get("reason") or ""))
    return EXIT_OK


def _split_target(args):
    """`https://host/p?q`, `host/p`, or `host p` -> (host, path)."""
    if args.path:
        return _host(args.target), _path(args.path)
    m = re.match(r"^(?:[a-z][a-z0-9+.-]*://)?([^/?#]+)(.*)$", args.target, re.I)
    if not m:
        raise ToolError("expected a URL, host/path, or host and path", EXIT_USAGE)
    return _host(m.group(1)), _path(m.group(2) or "/")


def cmd_test(args, out):
    cfg, state, now = load_config(args), apply.load_state(), utcnow()
    host, path = _split_target(args)
    key = nginxgen.map_key(host, path)
    entry = state["blocks"].get(key)
    if entry is not None:
        exp = parse_iso(entry.get("expires"))
        if exp is not None and exp <= now:
            entry = None  # expired: no longer enforced after the next apply
    guards = []
    matched = [str(nb) for nb in cfg.never_block if nb.matches(host, path)]
    if matched:
        guards.append("never_block (%s)" % ", ".join(matched))
    if key in pins_active(state, now):
        guards.append("pinned until %s" % state["pins"][key])
    try:
        nginxgen.check_key(host, path)
    except nginxgen.KeyError_ as exc:
        guards.append("cannot be blocked: %s" % exc)
    result = {"host": host, "path": path, "key": key, "blocked": entry is not None,
              "entry": entry, "guards": guards,
              "detector_would_block": not guards}
    out.emit(result)
    out.say("%s%s: %s" % (host, path, "BLOCKED (%s, expires %s)" % (
        entry.get("source") or "auto", entry.get("expires") or "never") if entry else "not blocked"))
    out.say("detector: " + ("would block on a flood" if not guards
                            else "would not block: " + "; ".join(guards)))
    return EXIT_OK


def cmd_prune(args, out):
    cfg = load_config(args)
    result = apply.apply_blocks(cfg, out, dry_run=args.dry_run, force=args.force, action="prune",
                                source=_source(args))
    ip_result = ipblock.prune(cfg, out, dry_run=args.dry_run, force=args.force,
                              source=_source(args))
    if ip_result is not None:
        result["ip"] = ip_result
    _report(out, result, "Pruned %s" % _plural(len(result["expired"]), "expired path"))
    return EXIT_OK


def cmd_flush(args, out):
    if not args.yes and not args.dry_run:
        raise ToolError("flush removes every block; re-run with --yes", EXIT_USAGE)
    cfg = load_config(args)
    result = apply.apply_blocks(cfg, out, flush=True, dry_run=args.dry_run, force=args.force,
                                action="flush")
    if not args.dry_run:
        from defender import escalation
        escalation.clear_quietly("paths", None, out)
    _report(out, result, "Flushed")
    return EXIT_OK


def heartbeat_path():
    return os.path.join(env_path("STATE_DIR"), "watch.heartbeat")


def cmd_status(args, out):
    state, now = apply.load_state(), utcnow()
    per_host, next_exp, repeats = {}, None, 0
    for meta in state["blocks"].values():
        repeats += 1 if meta.get("repeat") else 0
        per_host[meta["host"]] = per_host.get(meta["host"], 0) + 1
        exp = parse_iso(meta.get("expires"))
        if exp is not None and exp > now and (next_exp is None or exp < next_exp):
            next_exp = exp
    on_disk = set(nginxgen.parse_entries_keys(apply.read_text(env_path("ENTRIES"))))
    in_state = set(state["blocks"])
    dump = apply.soft_dump()
    try:
        hb = os.path.getmtime(heartbeat_path())
        heartbeat = {"at": iso(datetime.datetime.fromtimestamp(hb, datetime.timezone.utc)),
                     "age_seconds": int(now.timestamp() - hb)}
    except OSError:
        heartbeat = None
    last = state.get("last_reload_epoch")
    result = {
        "count": len(in_state), "per_host": per_host, "repeats": repeats,
        "next_expiry": iso(next_exp) if next_exp else None,
        "last_reload": iso(datetime.datetime.fromtimestamp(last, datetime.timezone.utc)) if last else None,
        "reload_count": state.get("reload_count", 0),
        "pending_reload": bool(state.get("pending_reload")),
        "drift": {"only_in_state": sorted(in_state - on_disk),
                  "only_in_file": sorted(on_disk - in_state)},
        "nginx_reads": {"map": apply.config_was_read(dump, env_path("MAP_CONF")),
                        "paths": apply.config_was_read(dump, env_path("ENTRIES"))},
        "enforcement_present": apply.enforcement_present(dump),
        "pins": pins_active(state, now),
        "watch_heartbeat": heartbeat,
        "ip": ipblock.status(now),
        "rate": ratelimit.status(now),
    }
    out.emit(result)
    out.say("%s blocked across %s%s." % (
        _plural(len(in_state), "path"), _plural(len(per_host), "site"),
        " (%d repeat offender%s)" % (repeats, "" if repeats == 1 else "s") if repeats else ""))
    for host, n in sorted(per_host.items()):
        out.say("  %-40s %d" % (host, n))
    out.say("next expiry:   %s" % (result["next_expiry"] or "-"))
    out.say("last reload:   %s (%d total)" % (result["last_reload"] or "never", result["reload_count"]))
    out.say("pending:       %s" % ("yes, run `matchbox-defender apply`" if result["pending_reload"] else "no"))
    drift = result["drift"]
    out.say("drift:         %s" % ("none" if not (drift["only_in_state"] or drift["only_in_file"])
                                   else "%d only in state, %d only in file" % (
                                       len(drift["only_in_state"]), len(drift["only_in_file"]))))
    reads = result["nginx_reads"]
    out.say("nginx reads:   map=%s paths=%s enforcement=%s" % (
        reads["map"], reads["paths"], result["enforcement_present"]))
    ip = result["ip"]
    out.say("ip blocks:     %s%s" % (_plural(ip["count"], "network"),
                                     "; " + ip["drift"] if ip["drift"] else ""))
    rate = result["rate"]
    out.say("rate limit:    %s%s%s" % (ratelimit.describe(rate),
                                       ", pinned" if rate["pinned"] else "",
                                       "; " + rate["drift"] if rate["drift"] else ""))
    out.say("watch:         %s" % ("last heartbeat %s (%s ago)" % (
        heartbeat["at"], human_duration(heartbeat["age_seconds"])) if heartbeat else "not running"))
    return EXIT_OK

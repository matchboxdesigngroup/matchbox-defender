"""`analyze`: replay logs offline through the same Detector `watch` uses.

Nothing touches nginx unless --apply is given, so it runs without root.
"""

import collections
import configparser
import datetime
import glob
import heapq
import io
import os

from defender import apply, nginxgen
from defender.accesslog import AccessLogParser, open_log
from defender.common import EXIT_OK, EXIT_USAGE, ToolError, iso, utcnow
from defender.config import DEFAULTS, build_site_map, config_path, parse_config
from defender.clients import ClientBlock, ClientDetector
from defender.pressure import SiteDetector, SitePressure
from defender.signatures import SignatureDetector
from defender.detector import BlockDecision, Detector, StateChanged, Suppressed
from defender.errorlog import ErrorLogParser, entries
from defender.sites import from_filenames

# Command-line shortcuts for the keys operators tune most.
SHORTCUTS = {"threshold": "detect", "window": "detect", "min_clients": "detect",
             "statuses": "detect", "count_499": "detect", "duration": "block",
             "recent_success_window": "guards", "state_change_after": "guards",
             "max_new_per_minute": "block", "max_paths": "block", "format": "logs",
             "dynamic_threshold": "clients", "error_threshold": "clients"}


def add_arguments(p):
    p.add_argument("files", nargs="*", help="access logs, plain or .gz (default: logs.access)")
    p.add_argument("--error", action="append", default=[], metavar="FILE",
                   help="error log(s) to correlate (default: logs.error, if readable)")
    p.add_argument("--since", help="ISO time; naive times are local")
    p.add_argument("--until", help="ISO time; naive times are local")
    p.add_argument("--host", help="only this site")
    p.add_argument("--site", action="append", default=[], metavar="FILE=HOST",
                   help="attribute a log file to a site by hand")
    p.add_argument("--set", action="append", default=[], metavar="SECTION.KEY=VALUE",
                   help="override any config key, e.g. detect.threshold=8")
    for key in SHORTCUTS:
        p.add_argument("--" + key.replace("_", "-"), dest="opt_" + key, metavar="VALUE")
    p.add_argument("--top", type=int, default=10, help="rows in the top-4xx table")
    p.add_argument("--apply", action="store_true",
                   help="actually block the decided paths (root; normal guards apply)")


def effective_config(args):
    """The config file with command-line overrides applied, validated."""
    try:
        with open(config_path(args), encoding="utf-8") as fh:
            text = fh.read()
    except FileNotFoundError:
        if getattr(args, "config", None):
            raise ToolError("config file %s does not exist" % config_path(args), EXIT_USAGE)
        text = ""
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";",))
    parser.optionxform = str
    parser.read_string(text)
    overrides = [(SHORTCUTS[k], k, getattr(args, "opt_" + k)) for k in SHORTCUTS
                 if getattr(args, "opt_" + k) is not None]
    for item in args.set:
        key, sep, value = item.partition("=")
        section, dot, name = key.partition(".")
        if not sep or not dot or section not in DEFAULTS:
            raise ToolError("--set wants SECTION.KEY=VALUE, got %r" % item, EXIT_USAGE)
        overrides.append((section, name, value))
    for section, key, value in overrides:
        if not parser.has_section(section):
            parser.add_section(section)
        parser.set(section, key, value)
    buf = io.StringIO()
    parser.write(buf)
    return parse_config(buf.getvalue(), config_path(args))


def parse_when(text):
    if not text:
        return None
    try:
        dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ToolError("cannot parse time %r (use ISO 8601)" % text, EXIT_USAGE)
    return (dt if dt.tzinfo else dt.astimezone()).timestamp()


def site_map_for(cfg, files, args, out):
    manual = {}
    for item in args.site:
        f, sep, host = item.partition("=")
        if not sep:
            raise ToolError("--site wants FILE=HOST, got %r" % item, EXIT_USAGE)
        manual[os.path.realpath(f)] = host.lower()
    smap = None
    if cfg.host_from == "nginx":
        try:
            smap = build_site_map(cfg)
        except ToolError as exc:
            out.warn("note: %s; attributing sites from log filenames instead" % exc.message)
            smap = from_filenames(files, cfg.host_regex)
    elif cfg.host_from == "filename":
        smap = from_filenames(files, cfg.host_regex)

    def site(path):
        if os.path.realpath(path) in manual:
            return manual[os.path.realpath(path)]
        return smap.site_for(path) if smap is not None else None
    return site


def _stream(path, parser, host):
    with open_log(path) as fh:
        for line in fh:
            rec = parser.parse(line, host)
            if rec is not None:
                yield rec.time.timestamp(), id(parser), rec


def replay(cfg, files, site_of, since=None, until=None, host_filter=None):
    """Interleave files by time and feed the Detector. -> (events, stats)."""
    parsers, streams, unattributed = [], [], []
    for path in files:
        host = site_of(path)
        if host is None and not cfg.host_from.startswith("$"):
            unattributed.append(path)
        parser = AccessLogParser(cfg.format, cfg.ignore_query)
        parsers.append(parser)
        streams.append(_stream(path, parser, host))
    det = Detector(cfg)
    exempt = ClientDetector(cfg)
    cdet = exempt if cfg.clients_mode != "off" else None
    sdet = SiteDetector(cfg, is_exempt=exempt.is_exempt)
    sigdet = SignatureDetector(cfg, is_exempt=exempt.is_exempt)
    events, top = [], collections.Counter()
    first_tz = None
    for ts, _pid, rec in heapq.merge(*streams, key=lambda x: (x[0], x[1])):
        if (since and ts < since) or (until and ts >= until):
            continue
        if host_filter and rec.host != host_filter:
            continue
        first_tz = first_tz or rec.time.tzinfo
        if rec.host and rec.path and rec.status in cfg.statuses:
            top[(rec.host, rec.path)] += 1
        events.extend(det.feed(rec))
        if cdet is not None:
            events.extend(cdet.feed(rec))
        events.extend(sdet.feed(rec))
        events.extend(sigdet.feed(rec))
    stats = {"records": det.records, "skipped": sum(p.skipped for p in parsers),
             "unattributed_files": unattributed, "evictions": det.evictions,
             "top_4xx": top, "tz": first_tz}
    return events, stats


def upstream_failures(paths, since=None, until=None, host_filter=None):
    per_path, per_minute = collections.Counter(), collections.Counter()
    parser = ErrorLogParser()
    for path in paths:
        try:
            fh = open_log(path)
        except OSError:
            continue
        with fh:
            for entry in entries(fh):
                rec = parser.parse(entry)
                if rec is None or not rec.kind.startswith(("upstream", "no_live")):
                    continue
                ts = rec.time.timestamp()
                if (since and ts < since) or (until and ts >= until):
                    continue
                host = rec.host or rec.server
                if host_filter and host != host_filter:
                    continue
                per_path[(host, rec.path, rec.kind)] += 1
                per_minute[rec.time.strftime("%Y-%m-%d %H:%M")] += 1
    return per_path, per_minute


def cmd_analyze(args, out):
    cfg = effective_config(args)
    files = args.files or sorted({p for g in cfg.access for p in glob.glob(g)})
    if not files:
        raise ToolError("no access logs given and logs.access matches nothing", EXIT_USAGE)
    for f in files:
        if not os.access(f, os.R_OK):
            raise ToolError("cannot read %s" % f, EXIT_USAGE)
    site_of = site_map_for(cfg, files, args, out)
    since, until = parse_when(args.since), parse_when(args.until)
    host_filter = args.host.lower() if args.host else None
    events, stats = replay(cfg, files, site_of, since, until, host_filter)
    err_files = args.error or sorted({p for g in cfg.error for p in glob.glob(g)
                                      if os.access(p, os.R_OK)})
    per_path, per_minute = upstream_failures(err_files, since, until, host_filter)

    tz = stats["tz"] or datetime.timezone.utc

    def when(ts):
        return datetime.datetime.fromtimestamp(ts, tz).isoformat()

    decisions = [e for e in events if isinstance(e, BlockDecision)]
    suppressed = [e for e in events if isinstance(e, Suppressed)]
    changed = [e for e in events if isinstance(e, StateChanged)]
    client_blocks = [e for e in events if isinstance(e, ClientBlock)]
    pressure = [e for e in events if isinstance(e, SitePressure)]
    if out.json_mode:
        for d in decisions:
            out.emit_line({"type": "block", "at": when(d.triggered_at), "first_seen": when(d.first_seen),
                           "host": d.host, "path": d.path, "hits": d.hits, "clients": d.clients,
                           "user_agents": d.sample_user_agents})
        for s in suppressed:
            out.emit_line({"type": "suppressed", "at": when(s.at), "host": s.host, "path": s.path,
                           "reason": s.reason, "hits": s.hits, "clients": s.clients})
        for c in changed:
            out.emit_line({"type": "state_changed", "at": when(c.at), "host": c.host, "path": c.path,
                           "last_success": when(c.last_success), "run_length": c.run_length})
        for c in client_blocks:
            out.emit_line({"type": "client_block", "at": when(c.triggered_at),
                           "first_seen": when(c.first_seen), "client": c.client, "rule": c.rule,
                           "count": c.count, "window": c.window, "hosts": c.hosts,
                           "paths": c.sample_paths, "user_agents": c.sample_user_agents})
        for e in pressure:
            out.emit_line({"type": "site_pressure", "at": when(e.at), "host": e.host,
                           "reason": e.reason, "count": e.count, "window": e.window})
        for (h, p), n in stats["top_4xx"].most_common(args.top):
            out.emit_line({"type": "top_4xx", "host": h, "path": p, "count": n})
        for (h, p, kind), n in per_path.most_common(args.top):
            out.emit_line({"type": "upstream", "host": h, "path": p, "kind": kind, "count": n})
        for minute, n in sorted(per_minute.items()):
            out.emit_line({"type": "upstream_minute", "minute": minute, "count": n})
        out.emit_line({"type": "summary", "records": stats["records"], "skipped": stats["skipped"],
                       "blocks": len(decisions), "suppressed": len(suppressed),
                       "client_blocks": len(client_blocks), "site_pressure": len(pressure),
                       "unattributed_files": stats["unattributed_files"]})
    else:
        out.say("Replayed %d records from %d file%s (%d unparsed lines)." % (
            stats["records"], len(files), "" if len(files) == 1 else "s", stats["skipped"]))
        for f in stats["unattributed_files"]:
            out.warn("warning: %s maps to no site; its lines were not counted (use --site)" % f)
        out.say("\nWould block %d path%s:" % (len(decisions), "" if len(decisions) == 1 else "s"))
        for d in decisions:
            out.say("  %s  %s%s  hits=%d clients=%d  ua=%s" % (
                when(d.triggered_at), d.host, d.path, d.hits, d.clients,
                " | ".join(d.sample_user_agents) or "-"))
        if cfg.clients_mode != "off" or cfg.signatures_mode != "off":
            out.say("\nWould block %d client%s (clients.mode=%s, signatures.mode=%s, guards "
                    "not checked):" % (len(client_blocks), "" if len(client_blocks) == 1 else "s",
                                       cfg.clients_mode, cfg.signatures_mode))
            for c in client_blocks:
                out.say("  %s  %s  %s  %s  hosts=%s  e.g. %s  ua=%s" % (
                    when(c.triggered_at), c.client, c.rule, c.reason(),
                    ",".join(c.hosts) or "-", " ".join(c.sample_paths) or "-",
                    " | ".join(c.sample_user_agents) or "-"))
        if pressure:
            out.say("\nSite pressure (many distinct 404 paths or probes on one site):")
            for e in pressure:
                out.say("  %s  %s  %s: %d in %ds" % (when(e.at), e.host, e.reason, e.count,
                                                     e.window))
        if suppressed:
            out.say("\nNear misses (suppressed):")
            for s in suppressed:
                out.say("  %s  %s%s  %s (hits=%d clients=%d)" % (
                    when(s.at), s.host, s.path, s.reason, s.hits, s.clients))
        if changed:
            out.say("\nState changes (real pages now 404ing):")
        for c in changed:
            out.say("  %s  %s%s  state changed: %d 404/410s since last success at %s" % (
                when(c.at), c.host, c.path, c.run_length, when(c.last_success)))
        out.say("\nTop 4xx paths:")
        by_host = collections.defaultdict(list)
        for (h, p), n in stats["top_4xx"].most_common():
            by_host[h].append((p, n))
        for h in sorted(by_host):
            out.say("  %s" % h)
            for p, n in by_host[h][:args.top]:
                out.say("    %6d  %s" % (n, p))
        if per_path:
            out.say("\nUpstream failures by path (PHP workers tied up):")
            for (h, p, kind), n in per_path.most_common(args.top):
                out.say("  %6d  %s%s  %s" % (n, h or "?", p or "(no request)", kind))
            out.say("\nUpstream failures per minute:")
            for minute, n in sorted(per_minute.items()):
                out.say("  %s  %d" % (minute, n))

    if args.apply and decisions:
        now = utcnow()
        recs = [apply.make_block(d.host, d.path, cfg.duration, now, hits=d.hits, clients=d.clients,
                                 source="auto", reason="analyze") for d in decisions
                if d.host and not _unsafe(d)]
        result = apply.apply_blocks(cfg, out, add=recs, dry_run=args.dry_run, force=args.force,
                                    action="analyze", source="auto")
        out.say("\nApplied: %d added, %d already blocked." % (len(result["added"]), len(result["extended"])))
    return EXIT_OK


def _unsafe(decision):
    try:
        nginxgen.check_key(decision.host, decision.path)
        return False
    except nginxgen.KeyError_:
        return True

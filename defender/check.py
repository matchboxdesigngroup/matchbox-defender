"""`check`: find the silent failures, config that reloads but protects nothing.

Each finding is OK / WARN / FAIL with the specific file or line. Any FAIL
exits 2, as nginx-blocklist's check does.
"""

import glob
import os
import re
import time

from defender import apply, ipblock, nginxgen, ratelimit
from defender.accesslog import AccessLogParser
from defender.common import EXIT_OK, EXIT_VALIDATION, ToolError, env_path, nginx_cmd, run
from defender.config import ConfigError, build_site_map, load_config
from defender.errorlog import ErrorLogParser
from defender.nginxconf import glob_match, split_dump

SAMPLE_LINES = 2000
MIN_PARSE_RATE = 0.9
HEARTBEAT_STALE = 120


def tail_lines(path, limit):
    """Up to `limit` trailing lines, without reading the whole file. Raises OSError."""
    size = os.path.getsize(path)
    data, pos = b"", size
    with open(path, "rb") as fh:
        while pos > 0 and data.count(b"\n") <= limit:
            step = min(65536, pos)
            pos -= step
            fh.seek(pos)
            data = fh.read(step) + data
    return data.decode("utf-8", "surrogateescape").splitlines()[-limit:]


def enforcement_coverage(dump_text, snippet, enforce_re=None):
    """-> (covered, uncovered) lists of `file:line` for every http server block."""
    from defender.setup import conf_prefix, http_server_blocks, include_patterns, stream_config_files
    files = split_dump(dump_text)
    prefix = conf_prefix(dump_text)
    streams = stream_config_files(dump_text, prefix)
    enforce_re = enforce_re or apply.ENFORCE_RE
    enforcing_files = {p for p, t in files if enforce_re.search(t)}
    covered, uncovered = [], []
    for path, text in files:
        if path in streams or path in (snippet,):
            continue
        for open_at, close_at in http_server_blocks(text):
            body = text[open_at + 1:close_at]
            where = "%s:%d" % (path, text.count("\n", 0, open_at) + 1)
            ok = bool(enforce_re.search(body)) or any(
                glob_match(f, pat) for pat in include_patterns(body, prefix) for f in enforcing_files)
            (covered if ok else uncovered).append(where)
    return covered, uncovered


def run_checks(args):
    findings, details = [], {}

    def add(status, name, message):
        findings.append((status, name, message))

    # Config first: everything else reads it.
    try:
        cfg = load_config(args)
        add("ok", "config", "config is valid")
    except ConfigError as exc:
        add("fail", "config", exc.message)
        return findings, details
    map_conf, entries, snippet = env_path("MAP_CONF"), env_path("ENTRIES"), env_path("SNIPPET")

    code, _o, _e = run(nginx_cmd("-v"))
    if code == 127:
        add("fail", "installed", "nginx not found (%s)" % env_path("NGINX_BIN"))
        return findings, details
    add("ok", "installed", "nginx binary found")
    running = apply.nginx_running()
    add("ok" if running else "fail", "running",
        "nginx master process is running" if running else "no nginx master process; blocks cannot reload")

    for path, label in ((map_conf, "map wrapper"), (entries, "paths file"), (snippet, "snippet")):
        if not os.path.isfile(path):
            add("fail", "files", "%s (%s) is missing%s; run `matchbox-defender setup`" % (
                path, label, " - nginx will refuse to start or reload" if path == entries else ""))
    code, dump, err = run(nginx_cmd("-T"))
    if code != 0:
        add("fail", "nginx_T", "nginx -T failed: %s" % (err.strip().splitlines() or ["?"])[-1])
        dump = ""
    else:
        for path, label in ((map_conf, "map wrapper"), (entries, "paths file"), (snippet, "snippet")):
            if apply.config_was_read(dump, path):
                add("ok", "included", "%s (%s) is read by nginx" % (path, label))
            elif os.path.isfile(path):
                add("fail", "included", "%s (%s) exists but nginx does not read it; run "
                    "`matchbox-defender setup%s`" % (path, label, " --enforce" if path == snippet else ""))
        covered, uncovered = enforcement_coverage(dump, snippet)
        details.update(server_blocks_covered=covered, server_blocks_uncovered=uncovered)
        if uncovered:
            add("fail", "enforcement", "%d of %d server blocks do not include %s and serve blocked "
                "paths normally: %s. Re-run `matchbox-defender setup --enforce`."
                % (len(uncovered), len(covered) + len(uncovered), snippet, ", ".join(uncovered)))
        elif covered:
            add("ok", "enforcement", "all %d server blocks enforce blocks" % len(covered))
        else:
            add("fail", "enforcement", "no http server blocks found in the running config")

    _check_ip(cfg, dump, add, details)
    ratelimit.check_findings(cfg, dump, add, details)

    # Logs: a format mismatch or unreadable log means the detector sees nothing.
    state = apply.load_state()
    blocked_keys = set(state["blocks"])
    try:
        site_map = build_site_map(cfg)
    except ToolError as exc:
        site_map = None
        add("warn", "attribution", "site attribution unavailable: %s" % exc.message)
    for kind, globs in (("access", cfg.access), ("error", cfg.error)):
        for pattern in globs:
            paths = [p for p in glob.glob(pattern) if not p.endswith((".gz", ".1"))]
            if not paths:
                add("fail", "logs", "logs.%s glob %s matches no file" % (kind, pattern))
            for path in sorted(paths):
                try:
                    lines = tail_lines(path, SAMPLE_LINES)
                except OSError as exc:
                    add("fail", "logs", "%s is not readable: %s" % (path, exc.strerror or exc))
                    continue
                if kind == "error":
                    add("ok", "logs", "%s readable" % path)
                    continue
                _check_access_log(cfg, path, lines, site_map, blocked_keys, add)

    need = nginxgen.bucket_size_for(state["blocks"])
    external = apply.external_hash_settings(dump, {map_conf, env_path("HASH_CONF")})
    have = external.get("map_hash_bucket_size")
    if have is not None and have < need:
        add("fail", "hash", "map_hash_bucket_size %d (set outside defender) is below the %d the "
            "current keys need" % (have, need))
    else:
        add("ok", "hash", "map_hash_bucket_size %s fits the longest key (needs %d)"
            % (have if have is not None else "managed by defender", need))

    on_disk = set(nginxgen.parse_entries_keys(apply.read_text(entries)))
    if os.path.isfile(entries) and on_disk != blocked_keys:
        add("warn", "sync", "state and %s differ (%d only in state, %d only in file); run "
            "`matchbox-defender apply`" % (entries, len(blocked_keys - on_disk), len(on_disk - blocked_keys)))
    elif state.get("pending_reload"):
        add("warn", "sync", "changes are on disk but not live; run `matchbox-defender apply`")
    else:
        add("ok", "sync", "state and generated file agree (%d blocks)" % len(blocked_keys))

    code, out, _ = run(["systemctl", "is-active", "matchbox-defender"], timeout=10)
    active = code == 0 and out.strip() == "active"
    try:
        age = time.time() - os.path.getmtime(os.path.join(env_path("STATE_DIR"), "watch.heartbeat"))
    except OSError:
        age = None
    if age is not None and age <= HEARTBEAT_STALE:
        add("ok", "watch", "watch heartbeat %ds old%s" % (age, ", unit active" if active else ""))
    elif active:
        add("fail", "watch", "matchbox-defender unit is active but its heartbeat is %s"
            % ("missing" if age is None else "%ds old" % age))
    else:
        add("warn", "watch", "the watch daemon is not running; nothing is blocked automatically")
    return findings, details


XFF_RE = re.compile(r'"(?:\d{1,3}\.){3}\d{1,3}(?:, ?\S+)*"')


def _check_ip(cfg, dump, add, details):
    """The IP blocklist: files, coverage, sync, risky entries, proxy setup."""
    conf, entries_path, snippet = ipblock.paths()
    foreign = ipblock.foreign_declarations(dump)
    if foreign:
        add("warn", "ip", "$%s is declared outside defender (%s); IP blocks are managed there, "
            "not by `matchbox-defender ip`" % (ipblock.GEO_VAR, ", ".join(foreign)))
        return
    missing = [p for p in (conf, entries_path, snippet) if not os.path.isfile(p)]
    if missing:
        add("fail", "ip_files", "%s missing%s; run `matchbox-defender setup --enforce`" % (
            ", ".join(missing), " (nginx will refuse to start or reload)"
            if entries_path in missing and conf not in missing else ""))
    if dump:
        for path, label in ((conf, "IP geo wrapper"), (entries_path, "IP list")):
            if apply.config_was_read(dump, path):
                add("ok", "ip_included", "%s (%s) is read by nginx" % (path, label))
            elif os.path.isfile(path):
                add("fail", "ip_included", "%s (%s) exists but nginx does not read it; run "
                    "`matchbox-defender setup`" % (path, label))
        covered, uncovered = enforcement_coverage(dump, snippet, ipblock.ENFORCE_RE)
        details.update(ip_server_blocks_covered=covered, ip_server_blocks_uncovered=uncovered)
        if uncovered:
            add("fail", "ip_enforcement", "%d of %d server blocks do not act on $%s and serve "
                "blocked addresses normally: %s. Re-run `matchbox-defender setup --enforce`."
                % (len(uncovered), len(covered) + len(uncovered), ipblock.GEO_VAR,
                   ", ".join(uncovered)))
        elif covered:
            add("ok", "ip_enforcement", "all %d server blocks answer blocked addresses with %d"
                % (len(covered), ipblock.BLOCK_STATUS))
    s = ipblock.status()
    if s["drift"] and not missing:
        add("warn", "ip_sync", s["drift"])
    elif not missing:
        add("ok", "ip_sync", "IP state and %s agree (%d networks)" % (entries_path, s["count"]))
    entries = ipblock.load_state()["entries"]
    if entries:
        protected = ipblock.protected_networks(cfg, dump)
        risky = [r for c in ipblock.sort_networks(entries)
                 for r in ipblock.safety_findings(c, cfg, protected=protected)]
        if risky:
            add("fail", "ip_dangerous", "blocked entries look dangerous: %s" % "; ".join(risky[:5]))
    # geo keys on $remote_addr: behind a CDN or load balancer that is the proxy.
    if "set_real_ip_from" in dump and "real_ip_header" in dump:
        add("ok", "real_ip", "set_real_ip_from and real_ip_header are configured")
        return
    xff = None
    for path in cfg.access_logs()[:20]:
        try:
            if any(XFF_RE.search(line) for line in tail_lines(path, 500)):
                xff = path
                break
        except OSError:
            continue
    if xff:
        add("fail", "real_ip", "X-Forwarded-For addresses appear in %s but set_real_ip_from/"
            "real_ip_header are not configured: $remote_addr is the proxy, so IP blocks miss "
            "the client or block everyone behind the proxy" % xff)
    else:
        add("ok", "real_ip", "no proxy detected (no X-Forwarded-For addresses in recent access "
            "logs); IP blocks key on the connecting address")


def _check_access_log(cfg, path, lines, site_map, blocked_keys, add):
    parser = AccessLogParser(cfg.format, cfg.ignore_query)
    site = site_map.site_for(path) if site_map is not None else None
    records, bad = [], None
    for line in lines:
        rec = parser.parse(line, site)
        if rec is None and bad is None and line.strip():
            bad = line
        elif rec is not None:
            records.append(rec)
    total = parser.parsed + parser.skipped
    if total == 0:
        add("warn", "format", "%s is empty; cannot check the log format" % path)
        return
    rate = parser.parsed / total
    if rate < MIN_PARSE_RATE:
        add("fail", "format", "only %d%% of the last %d lines of %s parse with logs.format; the "
            "detector cannot see this site. Sample: %s" % (rate * 100, total, path, (bad or "")[:300]))
    else:
        add("ok", "format", "%d%% of the last %d lines of %s parse" % (rate * 100, total, path))
    with_host = sum(1 for r in records if r.host)
    if records and with_host == 0:
        add("fail", "attribution", "%s: no site attributed (no $host in the format and no "
            "server block / filename maps to this log); its lines are skipped" % path)
    real = sorted({r.host + r.path for r in records
                   if r.host and r.path and 200 <= r.status < 400 and r.host + r.path in blocked_keys})
    if real:
        add("warn", "real_pages", "blocked paths returned 2xx/3xx recently (a block on a real "
            "page?): %s" % ", ".join(real[:10]))


def cmd_check(args, out):
    findings, details = run_checks(args)
    labels = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}
    for status, name, message in findings:
        out.say("[%s] %-12s %s" % (labels[status], name, message))
    worst = EXIT_VALIDATION if any(f[0] == "fail" for f in findings) else EXIT_OK
    out.emit({"findings": [{"status": s, "check": n, "message": m} for s, n, m in findings],
              "details": details, "ok": worst == EXIT_OK})
    return worst

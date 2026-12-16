"""`watch`: follow nginx access logs and block flooded paths in real time.

In the Blueprint Coffee incident every PHP worker was busy four seconds into
the flood, so this polls the logs a few times a second rather than running
from cron. It never crashes on a bad line or a failed apply.
"""

import datetime
import glob
import heapq
import json
import os
import signal
import sys
import time

from defender import apply, escalation, events, nginxgen
from defender.accesslog import AccessLogParser, open_log
from defender.common import EXIT_OK, Out, ToolError, display, env_path, iso, parse_duration, utcnow
from defender.config import build_site_map, load_config
from defender.clients import ClientBlock, ClientDetector
from defender.detector import BlockDecision, Detector, StateChanged, Suppressed
from defender import fpmlog
from defender.errorlog import HEAD_RE, ErrorLogParser
from defender.loadctl import LoadController
from defender.pressure import SiteDetector, SitePressure
from defender.signatures import SignatureDetector
from defender.manual import heartbeat_path

POLL_INTERVAL = 0.2
HEARTBEAT_EVERY = 30
SYNC_EVERY = 30
LOOKUP_BUDGET = 3.0
MAX_BACKOFF = 300


def log(level, msg, **kw):
    """One journald-friendly line on stderr."""
    extra = "".join(" %s=%s" % (k, v) for k, v in kw.items() if v is not None)
    print(display("%s %s%s" % (level, msg, extra)), file=sys.stderr, flush=True)


# ------------------------------------------------------------------ following

class Followed:
    """One log file followed like `tail -F`."""

    def __init__(self, path, from_start=False):
        self.path = path
        self.fh = None
        self.inode = None
        self.buf = ""
        self.open(from_start)

    def open(self, from_start):
        try:
            fh = open(self.path, "r", encoding="utf-8", errors="surrogateescape")
            st = os.fstat(fh.fileno())
        except OSError:
            self.fh, self.inode = None, None
            return
        if not from_start:
            fh.seek(st.st_size)
        self.fh, self.inode, self.buf = fh, st.st_ino, ""

    def _drain(self):
        if self.fh is None:
            return []
        data = self.fh.read()
        if not data:
            return []
        data = self.buf + data
        lines = data.split("\n")
        self.buf = lines.pop()  # partial last line waits for its newline
        return lines

    def poll(self):
        """New complete lines, handling rotation (new inode) and truncation."""
        lines = self._drain()
        try:
            st = os.stat(self.path)
        except OSError:
            return lines  # gone for now; keep the old handle until it reappears
        if self.fh is None or st.st_ino != self.inode:
            lines += self._drain()      # finish the rotated file
            if self.fh is not None:
                self.fh.close()
            self.open(from_start=True)  # the new file starts empty
            lines += self._drain()
        elif st.st_size < self.fh.tell():
            self.fh.seek(0)             # truncated in place (copytruncate)
            self.buf = ""
            lines += self._drain()
        return lines

    def close(self):
        if self.fh is not None:
            self.fh.close()


def previous_rotation(path):
    """The file logrotate made from `path` last time: `.1`, else `.1.gz`."""
    for candidate in (path + ".1", path + ".1.gz"):
        if os.path.isfile(candidate):
            return candidate
    return None


def _line_time(parser, line):
    rec = parser.parse(line)
    return rec.time.timestamp() if rec else None


def seek_plain(path, parser, cutoff):
    """Byte offset of the first line at or after `cutoff` (binary search), so the
    backfill never reads more than it needs of a big plain file."""
    size = os.path.getsize(path)
    lo, hi = 0, size
    with open(path, "rb") as fh:
        while hi - lo > 65536:
            mid = (lo + hi) // 2
            fh.seek(mid)
            fh.readline()
            ts = None
            for _ in range(50):
                raw = fh.readline()
                if not raw:
                    break
                ts = _line_time(parser, raw.decode("utf-8", "surrogateescape"))
                if ts is not None:
                    break
            if ts is None or ts >= cutoff:
                hi = mid
            else:
                lo = mid
    return lo


def backfill_records(path, parser, host, cutoff, end=None):
    """Records at or after `cutoff` from one file (plain or .gz). For a plain
    file, stop at absolute byte offset `end` (where live following starts)."""
    if path.endswith(".gz"):
        with open_log(path) as fh:
            for line in fh:
                rec = parser.parse(line, host)
                if rec is not None and rec.time.timestamp() >= cutoff:
                    yield rec.time.timestamp(), id(rec), rec
        return
    with open(path, "rb") as fh:
        pos = seek_plain(path, parser, cutoff)
        fh.seek(pos)
        for raw in fh:
            pos += len(raw)
            if end is not None and pos > end:
                break
            rec = parser.parse(raw.decode("utf-8", "surrogateescape"), host)
            if rec is not None and rec.time.timestamp() >= cutoff:
                yield rec.time.timestamp(), id(rec), rec


# ------------------------------------------------------------------ the daemon

class Watcher:
    def __init__(self, args, out):
        self.args = args
        self.out = out
        self.observe = bool(args.observe)
        self.cfg = load_config(args)
        self.parser = AccessLogParser(self.cfg.format, self.cfg.ignore_query)
        self.det = Detector(self.cfg)
        self.cdet = ClientDetector(self.cfg)
        self.sdet = SiteDetector(self.cfg, is_exempt=self.cdet.is_exempt)
        self.sigdet = SignatureDetector(self.cfg, is_exempt=self.cdet.is_exempt)
        self.lctl = LoadController(self.cfg)
        self.eparser = ErrorLogParser()
        self.err_files = {}
        self.fpm_files = {}
        self.load_capped = set()    # sites the controller capped (it uncaps only those)
        self.load_base = None       # rate level before the controller raised it
        self.load_level = None      # the level it raised to
        self.last_tick = 0.0
        self.files = {}
        self.site_map = None
        self.pending = []           # BlockDecisions waiting for the next apply
        self.client_pending = []    # ClientBlocks waiting for the next batch
        self.last_client_apply = 0.0
        self.last_apply = 0.0
        self.backoff = 0.0
        self.retry_at = 0.0
        self.stop = False
        self.hup = False
        self.breaker_open = False
        self.evictions_at_start = 0
        self.backfill = parse_duration(args.backfill) if args.backfill is not None \
            else self.cfg.recent_success_window

    # -------------------------------------------------------------- setup

    def refresh_sites(self):
        try:
            self.site_map = build_site_map(self.cfg)
        except ToolError as exc:
            log("error", "site attribution failed; lines without a site are skipped",
                reason=exc.message)
            self.site_map = None
        if self.site_map is not None:
            for problem in self.site_map.problems():
                log("warn", problem)

    def site_for(self, path):
        return self.site_map.site_for(path) if self.site_map is not None else None

    def live_paths(self):
        return self.cfg.access_logs()

    def sync_state(self):
        try:
            self.det.sync_from_state(apply.load_state())
        except ToolError as exc:
            log("error", "cannot read state", reason=exc.message)
        if self.cfg.clients_mode != "off" or self.cfg.signatures_mode != "off":
            self.sync_client_state()

    def sync_client_state(self):
        """IP blocks already in place (their clients are not counted) and the
        rate whitelist (never counted)."""
        from defender import ipblock, ratelimit
        from defender.common import parse_iso
        try:
            entries = ipblock.load_state()["entries"]
            blocked = {}
            for cidr, meta in entries.items():
                exp = parse_iso((meta or {}).get("expires"))
                blocked[cidr] = exp.timestamp() if exp else None
            self.cdet.set_blocked(blocked)
            rate = ratelimit.load_state()
            self.cdet.set_exempt(rate.get("whitelist") or [])
            # At strict and lockdown the per-client limit sheds ordinary
            # visitors' excess too; only the gentler levels mark an abuser.
            self.cdet.ignore_zones = frozenset(
                [ratelimit.ZONE_NAME] if rate.get("level") in ("strict", "lockdown") else [])
        except (ToolError, OSError, ValueError) as exc:
            log("error", "cannot read IP or rate state", reason=getattr(exc, "message", exc))

    def feed(self, rec):
        self.handle(self.det.feed(rec))
        if self.cfg.clients_mode != "off":
            self.handle(self.cdet.feed(rec))
        self.handle(self.sdet.feed(rec))
        self.handle(self.sigdet.feed(rec))
        if self.cfg.load_mode != "off":
            self.lctl.feed(rec)

    def wants_error_logs(self):
        return self.cfg.load_mode != "off" or self.cfg.clients_mode != "off"

    def feed_error_line(self, line):
        if not HEAD_RE.match(line):
            return
        erec = self.eparser.parse(line)
        if erec is None:
            return
        if self.cfg.load_mode != "off":
            self.lctl.feed_error(erec)
        if self.cfg.clients_mode != "off":
            self.handle(self.cdet.feed_error(erec))

    def run_backfill(self, now):
        if self.backfill <= 0:
            return 0
        cutoff = now - self.backfill
        streams = []
        for path in self.live_paths():
            host = self.site_for(path)
            prev = previous_rotation(path)
            if prev:
                streams.append(backfill_records(prev, self.parser, host, cutoff))
            # Only up to where live following will start, so no line is fed twice.
            end = self.files[path].fh.tell() if path in self.files and self.files[path].fh else None
            streams.append(backfill_records(path, self.parser, host, cutoff, end))
        self.det.decide_after = now - self.cfg.window
        self.cdet.decide_after = now - self.cfg.clients_window
        self.sdet.decide_after = now - self.cfg.load_window
        self.sigdet.decide_after = now
        n = 0
        for _ts, _id, rec in heapq.merge(*streams, key=lambda x: (x[0], x[1])):
            self.feed(rec)
            n += 1
        self.det.decide_after = None
        self.cdet.decide_after = None
        self.sdet.decide_after = None
        self.sigdet.decide_after = None
        return n

    def follow_error_logs(self):
        """Error logs are followed from their end: only new upstream timeouts
        (the load controller) and deny / limit_req lines (the client
        detector) matter."""
        if not self.wants_error_logs():
            return
        current = set(self.cfg.error_logs())
        for path in sorted(current - set(self.err_files)):
            self.err_files[path] = Followed(path, from_start=False)
        for path in sorted(set(self.err_files) - current):
            if not os.path.exists(path):
                self.err_files.pop(path).close()
        self.lctl.count_504 = not self.err_files
        want = set(self.cfg.fpm_logs()) if self.cfg.load_mode != "off" else set()
        for path in sorted(want - set(self.fpm_files)):
            self.fpm_files[path] = Followed(path, from_start=False)
        for path in sorted(set(self.fpm_files) - want):
            if self.cfg.load_mode == "off" or not os.path.exists(path):
                self.fpm_files.pop(path).close()

    # -------------------------------------------------------------- load control

    def load_state_path(self):
        return os.path.join(apply.state_dir(), "load-state.json")

    def restore_load(self):
        """What the controller had changed before a restart, so it can still
        step it back: its caps, the level it set and the one it raised from."""
        try:
            with open(self.load_state_path(), encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        self.load_capped = {h for h in raw.get("capped") or [] if isinstance(h, str)}
        self.load_base = raw.get("base") if isinstance(raw.get("base"), str) else None
        self.load_level = raw.get("level") if isinstance(raw.get("level"), str) else None
        for host, stage in (raw.get("stages") or {}).items():
            if isinstance(host, str) and stage in (1, 2):
                self.lctl.set_stage(host, stage)

    def save_load(self):
        if self.observe or self.cfg.load_mode != "enforce":
            return
        payload = {"capped": sorted(self.load_capped), "base": self.load_base,
                   "level": self.load_level, "stages": self.lctl.stages()}
        try:
            os.makedirs(apply.state_dir(), exist_ok=True)
            apply.write_atomic(self.load_state_path(),
                               json.dumps(payload, indent=2, sort_keys=True) + "\n", follow=False)
        except (OSError, ToolError) as exc:
            log("warn", "cannot save load controller state", reason=getattr(exc, "message", exc))

    def refresh_load_names(self):
        from defender import sitecap
        primary, aliases, _ = sitecap.nginx_sites(apply.soft_dump())
        self.lctl.names = (primary, aliases) if primary is not None else None
        self.lctl.count_504 = not self.err_files

    def load_tick(self, now):
        if self.cfg.load_mode == "off":
            return
        steps = self.lctl.tick(now)
        for step in steps:
            try:
                self.take_step(step)
            except ToolError as exc:
                log("error", "load step failed", host=step.host, action=step.action,
                    reason=exc.message)
                self.lctl.set_stage(step.host, step.stage - 1 if step.action in ("cap", "level_up")
                                    else step.stage + 1)
        if steps:
            self.save_load()

    def stand_down(self):
        """load.mode went to off: undo everything the controller applied."""
        from defender import ratelimit, sitecap
        kw = dict(source="load", reason="load.mode set to off", cfg=self.cfg, out=self.out,
                  observe=self.observe)
        for host in sorted(self.load_capped):
            try:
                sitecap.change(host, None, **kw)
            except ToolError as exc:
                log("error", "cannot remove load cap", host=host, reason=exc.message)
        if self.load_base and self.load_level and ratelimit.current_level() == self.load_level:
            try:
                ratelimit.apply_level(self.load_base, **kw)
            except ToolError as exc:
                log("error", "cannot restore rate level", reason=exc.message)
        self.load_capped, self.load_base, self.load_level = set(), None, None
        self.lctl.reset()
        self.clear_load_state()

    def clear_load_state(self):
        try:
            os.unlink(self.load_state_path())
        except OSError:
            pass

    def take_step(self, step):
        """Carry out one LoadStep through sitecap / ratelimit. Each writes its
        own event (source=load), honours observe mode and the breaker."""
        from defender import ratelimit, sitecap
        observe = self.observe or self.cfg.load_mode == "observe"
        reason = step.reason(self.cfg)
        log("warn" if step.action in ("cap", "level_up") else "info",
            "load: would %s" % step.action if observe else "load: %s" % step.action,
            host=step.host, signals=step.signals)
        undo = step.stage - 1 if step.action in ("cap", "level_up") else step.stage + 1
        kw = dict(source="load", reason=reason, cfg=self.cfg, out=self.out, observe=observe)
        if step.action == "cap":
            res = sitecap.change(step.host, sitecap.DEFAULT_RATE, **kw)
            if res["status"] == "set":
                self.load_capped.add(res.get("host") or step.host)
            elif res["status"] == "circuit_breaker":
                self.lctl.set_stage(step.host, undo)
            # "unchanged": already capped by hand; the controller leaves it be.
        elif step.action == "uncap":
            if step.host in self.load_capped:
                res = sitecap.change(step.host, None, **kw)
                if res["status"] == "circuit_breaker":
                    self.lctl.set_stage(step.host, undo)
                    return
                self.load_capped.discard(step.host)
        elif step.action == "level_up":
            current = ratelimit.current_level()
            base = self.load_base if self.load_base is not None else current
            names = ratelimit.LEVEL_NAMES
            target = names[min(names.index(base) + 1, names.index(self.cfg.load_max_auto_level))]
            if names.index(target) <= names.index(current):
                log("info", "load: rate level already at %s; not raising" % current,
                    host=step.host)
                return
            res = ratelimit.apply_level(target, **kw)
            if res["status"] == "set":
                self.load_base, self.load_level = base, target
                self.sync_client_state()     # the zone the client rules ignore moved
            elif res["status"] not in ("observe", "unchanged"):   # pinned, or the breaker
                self.lctl.set_stage(step.host, undo)
        elif step.action == "level_down":
            if self.lctl.raised() or self.load_base is None:
                return      # another site still needs it, or the controller never raised it
            if ratelimit.current_level() != self.load_level:
                # Someone, or something, moved it since: theirs stands.
                self.load_base = self.load_level = None
                return
            res = ratelimit.apply_level(self.load_base, **kw)
            if res["status"] == "circuit_breaker":
                self.lctl.set_stage(step.host, undo)
                return
            self.load_base = self.load_level = None   # done, or pinned: a person's level stands
            if res["status"] == "set":
                self.sync_client_state()

    def follow_new_files(self, startup=False):
        current = set(self.live_paths())
        added = False
        for path in sorted(current - set(self.files)):
            self.files[path] = Followed(path, from_start=not startup)
            log("info", "following", file=path, site=self.site_for(path))
            added = True
        for path in sorted(set(self.files) - current):
            if not os.path.exists(path):
                self.files.pop(path).close()
                log("info", "file gone, no longer following", file=path)
        return added

    # -------------------------------------------------------------- events

    def handle(self, evts):
        for e in evts:
            if isinstance(e, ClientBlock):
                self.client_pending.append(e)
                continue
            if isinstance(e, SitePressure):
                log("warn", "site under pressure", host=e.host, reason=e.reason, count=e.count)
                events.emit("site_pressure", host=e.host, hits=e.count, window=e.window,
                            reason=e.reason, observe=self.observe)
                # Probe sweeps feed the load controller only once signatures
                # are enforced: observing them must not cap a site.
                if self.cfg.load_mode != "off" and not (
                        e.reason.startswith("signature:") and self.cfg.signatures_mode != "enforce"):
                    self.lctl.feed_pressure(e)
                continue
            if isinstance(e, BlockDecision):
                self.pending.append(e)
                log("info", "would block" if self.observe else "decided to block",
                    host=e.host, path=e.path, hits=e.hits, clients=e.clients)
            elif isinstance(e, Suppressed):
                if e.reason == "circuit_breaker":
                    if not self.breaker_open:
                        self.breaker_open = True
                        log("error", "CIRCUIT BREAKER: more than %d new blocks in a minute; "
                            "not blocking until it clears" % self.cfg.max_new_per_minute)
                        events.emit("circuit_breaker", host=e.host, path=e.path, hits=e.hits,
                                    clients=e.clients, window=self.cfg.window,
                                    reason="max_new_per_minute=%d" % self.cfg.max_new_per_minute,
                                    observe=self.observe)
                    continue
                events.emit("suppressed", host=e.host, path=e.path, hits=e.hits,
                            clients=e.clients, window=self.cfg.window, reason=e.reason,
                            observe=self.observe)
            elif isinstance(e, StateChanged):
                log("info", "state changed: real page now 404ing", host=e.host, path=e.path,
                    run=e.run_length)
            if isinstance(e, BlockDecision) and self.breaker_open:
                self.breaker_open = False
                log("info", "circuit breaker cleared")

    def flush_clients(self, now):
        """Hand queued ClientBlocks to the IP blocklist in one batch: one
        `nginx -T` for the guards, each block staged, then a single reload. The
        blocklist applies its own guards, circuit breaker and observe mode and
        writes the ip_block events."""
        if not self.client_pending:
            return
        if not self.observe and now - self.last_client_apply < self.cfg.reload_interval \
                and any((d.mode or self.cfg.clients_mode) == "enforce" for d in self.client_pending):
            return
        from defender import ipblock
        batch, self.client_pending = self.client_pending, []
        self.last_client_apply = now
        dump = ipblock._dump_for_guards()
        staged = False
        for d in batch:
            observe = self.observe or (d.mode or self.cfg.clients_mode) == "observe"
            signature = d.rule.startswith("signature:")
            reason = "%s %s: %s on %s" % ("signature" if signature else "clients", d.rule,
                                          d.reason(), ",".join(d.hosts) or "?")
            result = ipblock.block(d.client, ttl=d.duration or self.cfg.clients_duration,
                                   reason=reason, source=d.source, cfg=self.cfg,
                                   out=Out(quiet=True), observe=observe, defer=not observe,
                                   dump=dump)
            status = result.get("status")
            if status in ("failed", "circuit_breaker"):
                # Look at the client again after a window, not the whole duration.
                (self.sigdet if signature else self.cdet).mark_blocked(
                    d.client, d.triggered_at + d.window)
            staged = staged or status == "blocked"
            log("info" if status in ("blocked", "observe", "covered") else "warn",
                "would block client" if observe else "client %s" % status,
                client=d.client, rule=d.rule, count=d.count, hosts=",".join(d.hosts) or None,
                reason="; ".join(result.get("reasons") or []) or result.get("error"))
        if staged:
            try:
                ipblock.reload_pending(self.cfg, Out(quiet=True))
            except ToolError as exc:
                log("error", "IP blocks staged but nginx reload failed; `matchbox-defender "
                    "apply` will retry", reason=exc.message)
            self.sync_client_state()

    def lookup_successes(self, decisions):
        """Before blocking a path the detector has no success memory for (after
        LRU evictions), scan its current and previous log for a 2xx/3xx within
        recent_success_window. Batched: one pass per file, capped in time."""
        if self.det.evictions <= self.evictions_at_start:
            return decisions
        wanted = {}
        for d in decisions:
            if not self.det.has_success_memory((d.host, d.path)):
                wanted.setdefault(d.host, set()).add(d.path)
        if not wanted:
            return decisions
        found, deadline = {}, time.monotonic() + LOOKUP_BUDGET
        cutoff = time.time() - self.cfg.recent_success_window
        complete = True
        for path in self.live_paths():
            host = self.site_for(path)
            if host not in wanted or not complete:
                continue
            for f in filter(None, (previous_rotation(path), path)):
                if not complete:
                    break
                for _ts, _id, rec in backfill_records(f, self.parser, host, cutoff):
                    if time.monotonic() > deadline:
                        complete = False
                        break
                    if rec.path in wanted.get(rec.host, ()) and 200 <= rec.status < 400:
                        found[(rec.host, rec.path)] = rec.time.timestamp()
        if not complete:
            log("warn", "success lookup hit its %gs cap; blocking without a complete check"
                % LOOKUP_BUDGET)
        keep = []
        for d in decisions:
            ts = found.get((d.host, d.path))
            if ts is None:
                keep.append(d)
            else:
                self.det.note_success((d.host, d.path), ts)
                log("info", "not blocking: served 2xx/3xx recently", host=d.host, path=d.path)
        return keep

    def flush_pending(self, now):
        if not self.pending or now < self.retry_at:
            return
        if not self.observe and now - self.last_apply < self.cfg.reload_interval:
            return
        decisions, self.pending = self.pending, []
        stamp = utcnow()
        history = escalation.load()
        if self.observe:
            for d in decisions:
                duration, repeat = escalation.plan("paths", nginxgen.map_key(d.host, d.path),
                                                   self.cfg.duration, self.cfg, stamp, history)
                events.emit("block", host=d.host, path=d.path, hits=d.hits, clients=d.clients,
                            window=self.cfg.window, duration=duration,
                            source="auto", observe=True, repeat=repeat)
            return
        decisions = self.lookup_successes(decisions)
        recs = []
        for d in decisions:
            duration, repeat = escalation.plan("paths", nginxgen.map_key(d.host, d.path),
                                               self.cfg.duration, self.cfg, stamp, history)
            try:
                recs.append(apply.make_block(d.host, d.path, duration, stamp, hits=d.hits,
                                             clients=d.clients, source="auto", repeat=repeat))
            except ToolError as exc:
                log("warn", "cannot block", host=d.host, path=d.path, reason=exc.message)
        if not recs:
            return
        self.apply(recs, now)

    def apply(self, recs, now):
        try:
            result = apply.apply_blocks(self.cfg, self.out, add=recs, action="watch",
                                        source="auto")
        except ToolError as exc:
            self.backoff = min(MAX_BACKOFF, max(self.cfg.reload_interval, self.backoff * 2 or 5))
            self.retry_at = now + self.backoff
            self.pending = [BlockDecision(r["host"], r["path"], 0, 0, r.get("hits") or 0,
                                          r.get("clients") or 0) for r in recs] + self.pending
            log("error", "apply failed; retrying later", exit=exc.exit_code,
                reason=exc.message, backoff="%ds" % self.backoff)
            return
        self.backoff, self.last_apply = 0.0, time.time()
        by_key = {nginxgen.map_key(r["host"], r["path"]): r for r in recs}
        try:
            escalation.record("paths", [(k, by_key[k]["duration"], by_key[k].get("repeat"))
                                        for k in result["added"] if k in by_key], self.cfg)
        except (OSError, ToolError) as exc:
            log("warn", "cannot save block history", reason=getattr(exc, "message", exc))
        log("info", "applied", added=len(result["added"]), extended=len(result["extended"]),
            expired=len(result["expired"]), total=result["count"],
            reloaded=result.get("reloaded"))
        self.sync_state()

    def expire(self, now):
        if self.observe:
            return
        try:
            state = apply.load_state()
        except ToolError as exc:
            log("error", "cannot read state", reason=exc.message)
            return
        if apply.expired_keys(state["blocks"], utcnow()) and now - self.last_apply >= self.cfg.reload_interval:
            self.apply([], now)
        # IP blocks with a TTL: nginx-blocklist needed a prune timer for this.
        try:
            from defender import ipblock
            result = ipblock.prune(self.cfg, Out(quiet=True), source="auto")
            if result is not None:
                log("info", "expired IP blocks removed", count=len(result.get("expired") or []))
        except ToolError as exc:
            log("error", "IP prune failed", reason=exc.message)

    def reload_config(self):
        try:
            cfg = load_config(self.args)
        except ToolError as exc:
            log("error", "config reload failed; keeping the previous config", reason=exc.message)
            return
        old_mode = self.cfg.load_mode
        self.cfg = cfg
        self.parser = AccessLogParser(cfg.format, cfg.ignore_query)
        self.det.cfg = cfg
        self.det.statuses = frozenset(cfg.statuses)
        self.cdet.reconfigure(cfg)
        self.sdet.reconfigure(cfg)
        self.sigdet.reconfigure(cfg)
        self.lctl.reconfigure(cfg)
        if cfg.load_mode != old_mode:
            if cfg.load_mode == "off":
                self.stand_down()
            elif old_mode == "observe":
                # Stages reached in observe mode were never applied: start over.
                self.lctl.reset()
        if not self.wants_error_logs():
            for f in list(self.err_files.values()) + list(self.fpm_files.values()):
                f.close()
            self.err_files, self.fpm_files = {}, {}
        self.refresh_sites()
        self.follow_error_logs()
        self.refresh_load_names()
        events.emit("config_reloaded", source="manual", observe=self.observe)
        log("info", "config reloaded")

    # -------------------------------------------------------------- loop

    def heartbeat(self):
        path = heartbeat_path()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(iso(utcnow()) + "\n")
        except OSError as exc:
            log("warn", "cannot write heartbeat", reason=exc.strerror)

    def run(self):
        signal.signal(signal.SIGTERM, self._on_stop)
        signal.signal(signal.SIGINT, self._on_stop)
        signal.signal(signal.SIGHUP, self._on_hup)
        self.refresh_sites()
        self.sync_state()
        self.follow_new_files(startup=True)
        self.follow_error_logs()
        if self.cfg.load_mode != "off":
            self.refresh_load_names()
            if self.cfg.load_mode == "enforce" and not self.observe:
                self.restore_load()
        start = time.time()
        n = self.run_backfill(start)
        self.evictions_at_start = self.det.evictions
        log("info", "watching", files=len(self.files), backfilled=n,
            observe=self.observe or None)
        self.heartbeat()
        last_hb = last_sync = last_glob = time.time()
        while not self.stop:
            now = time.time()
            for path, f in list(self.files.items()):
                host = self.site_for(path)
                for line in f.poll():
                    rec = self.parser.parse(line, host)
                    if rec is not None:
                        self.feed(rec)
            for f in list(self.err_files.values()):
                for line in f.poll():
                    self.feed_error_line(line)
            for f in list(self.fpm_files.values()):
                for line in f.poll():
                    self.lctl.feed_fpm(fpmlog.parse(line))
            self.flush_pending(now)
            self.flush_clients(now)
            if now - self.last_tick >= 1:
                self.last_tick = now
                self.load_tick(now)
            if now - last_glob >= 2:
                last_glob = now
                if self.follow_new_files():
                    self.refresh_sites()
                    if self.cfg.load_mode != "off":
                        self.refresh_load_names()
                self.follow_error_logs()
            if now - last_sync >= SYNC_EVERY:
                last_sync = now
                self.sync_state()
                self.expire(now)
            if now - last_hb >= HEARTBEAT_EVERY:
                last_hb = now
                self.heartbeat()
            if self.hup:
                self.hup = False
                self.reload_config()
            time.sleep(POLL_INTERVAL)
        for f in list(self.files.values()) + list(self.err_files.values()) + \
                list(self.fpm_files.values()):
            f.close()
        log("info", "stopped")
        return EXIT_OK

    def _on_stop(self, *_):
        self.stop = True

    def _on_hup(self, *_):
        self.hup = True


def add_arguments(p):
    p.add_argument("--observe", action="store_true",
                   help="log every decision as 'would block' and change nothing")
    p.add_argument("--backfill", metavar="DURATION",
                   help="history to read at startup (default: guards.recent_success_window; "
                        "0 disables)")


def cmd_watch(args, out):
    if not args.observe:
        apply.require_root()
    return Watcher(args, out).run()

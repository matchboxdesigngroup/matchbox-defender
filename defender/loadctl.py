"""The load controller: react to a site that keeps failing, not to who sends.

A distributed flood of real pages, or one that stays under every per-path and
per-client threshold, still saturates PHP. What it cannot hide is the result:
clients giving up (499), errors (5xx), upstream timeouts in the error log, and
site_pressure signals from the site detector, and PHP-FPM reaching
pm.max_children (or "seems busy") in its own log.

Per site, LoadController measures those signals as a per-minute rate over the
last RATE_WINDOW (15s), so a short spike does not linger in the measure for a
whole minute after it ends. While a site_pressure signal is live (one
`load.window` and RATE_WINDOW after it) the rate is at least the trigger. When the rate stays at or over `load.trigger` for `load.sustain` it escalates one step;
each further step needs another `sustain` over the trigger:

    stage 0  normal
    stage 1  the site is capped (rate cap, #41)
    stage 2  the server's rate level is raised one step (never past
             load.max_auto_level, never over a manual level)

When the count stays under half the trigger for `load.calm` it steps back
down one stage, again `calm` per step: the rate level first, the cap last.

Pure and I/O-free like the detectors: it returns LoadStep actions, and watch
carries them out through sitecap and ratelimit, which write the events,
honour observe mode and apply the circuit breaker.
"""

from collections import OrderedDict, deque
from dataclasses import dataclass

DEFAULT_MAX_SITES = 10_000
UPSTREAM_KINDS = ("upstream_timeout",)
RATE_WINDOW = 15
# FPM logs "reached pm.max_children" once per episode (again only after the
# pool has had an idle child), so one warning stands for a while: long enough
# to cap the site and raise the level if nothing else clears it.


@dataclass
class LoadStep:
    host: str
    action: str        # cap | level_up | level_down | uncap
    stage: int         # the stage after this step
    signals: int       # signals in the last minute when it was taken
    at: float
    kind: str = "load_step"

    def reason(self, cfg):
        if self.action in ("cap", "level_up"):
            return ("%d bad responses/min for %ds (load.trigger=%d)"
                    % (self.signals, cfg.load_sustain, cfg.load_trigger))
        return ("calm: under %d bad responses/min for %ds"
                % (cfg.load_trigger // 2 or 1, cfg.load_calm))


class _Site:
    __slots__ = ("hits", "stage", "over_since", "calm_since", "pressure_until", "busy_at")

    def __init__(self):
        self.hits = deque()        # (second, count), oldest first
        self.pressure_until = 0.0
        self.busy_at = None
        self.stage = 0
        self.over_since = None
        self.calm_since = None


def bad_response(status):
    return status == 499 or 500 <= status <= 599


class LoadController:
    WINDOW = RATE_WINDOW

    def __init__(self, cfg, max_sites=DEFAULT_MAX_SITES):
        self.cfg = cfg
        self.max_sites = max_sites
        self.sites = OrderedDict()   # host -> _Site, LRU; escalated sites are never evicted
        # (first server_names, {alias: first server_name}) from nginx, or None
        # to take hosts as given. Signals for any other host are dropped: a
        # forged Host header or a catch-all block is not a site to cap.
        self.names = None
        # An upstream timeout is logged twice, as a 504 and as an error log
        # line. watch turns 504s off while it follows error logs.
        self.count_504 = True
        self.traffic = OrderedDict()   # site -> deque of (second, requests), LRU

    def reconfigure(self, cfg):
        self.cfg = cfg

    # ---------------------------------------------------------------- signals

    def _site(self, host):
        s = self.sites.get(host)
        if s is None:
            s = self.sites[host] = _Site()
            if len(self.sites) > self.max_sites:
                for old, site in self.sites.items():
                    if site.stage == 0 and old != host:
                        del self.sites[old]
                        break
        else:
            self.sites.move_to_end(host)
        return s

    def site(self, host):
        """The site a host counts toward, or None."""
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return None
        if self.names is None:
            return host
        primary, aliases = self.names
        return host if host in primary else aliases.get(host)

    def _add(self, host, ts, n=1):
        host = self.site(host)
        if not host or ts is None:
            return
        s = self._site(host)
        sec = int(ts)
        if s.hits and s.hits[-1][0] == sec:
            s.hits[-1] = (sec, s.hits[-1][1] + n)
        else:
            s.hits.append((sec, n))
        self._trim(s, ts)

    def _trim(self, s, now):
        horizon = now - self.WINDOW
        while s.hits and s.hits[0][0] <= horizon:
            s.hits.popleft()

    def feed(self, rec):
        """An access Record: 499 and 5xx count. Every request also counts
        toward the site's traffic, which picks the site a shared FPM pool's
        saturation belongs to."""
        if not rec.host or rec.time is None:
            return
        ts = rec.time.timestamp()
        host = self.site(rec.host)
        if host:
            q = self.traffic.get(host)
            if q is None:
                q = self.traffic[host] = deque()
                if len(self.traffic) > self.max_sites:
                    self.traffic.popitem(last=False)
            sec = int(ts)
            if q and q[-1][0] == sec:
                q[-1] = (sec, q[-1][1] + 1)
            else:
                q.append((sec, 1))
            while q and q[0][0] <= ts - RATE_WINDOW:
                q.popleft()
        if rec.status is not None and bad_response(rec.status) \
                and (self.count_504 or rec.status != 504):
            self._add(rec.host, ts)

    def busiest(self, hosts, now):
        """Of `hosts`, the one(s) with the most requests in the last
        RATE_WINDOW, or [] when none had any."""
        counts = {}
        for h in hosts:
            q = self.traffic.get(h)
            counts[h] = sum(n for s, n in q if s > now - RATE_WINDOW - 1) if q else 0
        top = max(counts.values(), default=0)
        return sorted(h for h, n in counts.items() if n == top) if top else []

    def feed_error(self, erec):
        """An ErrorRecord: upstream timeouts count, by the server that logged it."""
        if erec is not None and erec.kind in UPSTREAM_KINDS and erec.time is not None:
            self._add(erec.server or erec.host, erec.time.timestamp())

    def feed_pressure(self, sp):
        """While a SitePressure signal is live (one load.window), the site's
        rate is at least the trigger: many distinct 404 paths from many
        clients is pressure on its own. The site detector re-signals every
        window while it lasts, so pressure alone can sustain."""
        host = self.site(sp.host)
        if host:
            s = self._site(host)
            # + RATE_WINDOW so back-to-back signals leave no gap between them
            s.pressure_until = max(s.pressure_until, sp.at + self.cfg.load_window + RATE_WINDOW)

    def fpm_hold(self):
        return 2 * self.cfg.load_sustain + RATE_WINDOW

    def feed_fpm(self, event):
        """A PHP-FPM warning. A pool named after its site counts for that
        site; a shared pool (www, or a name matching no site) for the busiest
        site it serves right now, not every site. Reaching pm.max_children
        holds the site at the trigger for fpm_hold(); "seems busy" adds at
        most half a trigger's worth per RATE_WINDOW, enough to keep a site
        from counting as calm but never to escalate alone. Needs the site
        names from nginx: without them the event is dropped."""
        from defender.fpmlog import sites_for_pool
        if event is None or self.names is None or not self.names[0]:
            return
        known = self.names[0]
        ts = event.time.timestamp()
        hosts = sites_for_pool(event.pool, known)
        if len(hosts) > 1:
            hosts = self.busiest(hosts, ts)
        for host in hosts:
            s = self._site(host)
            if event.kind == "max_children":
                s.pressure_until = max(s.pressure_until, ts + self.fpm_hold())
            elif s.busy_at is None or ts - s.busy_at >= RATE_WINDOW:
                s.busy_at = ts
                self._add(host, ts, max(1, self.cfg.load_trigger * RATE_WINDOW // 120))

    def signals(self, host, now):
        """Bad responses per minute, measured over the last RATE_WINDOW."""
        s = self.sites.get(host)
        if s is None:
            return 0
        self._trim(s, now)
        rate = sum(n for _, n in s.hits) * 60 // RATE_WINDOW
        if now < s.pressure_until:
            rate = max(rate, self.cfg.load_trigger)
        return rate

    # ---------------------------------------------------------------- deciding

    def tick(self, now):
        """-> list of LoadSteps to take now."""
        steps = []
        trigger, calm_under = self.cfg.load_trigger, self.cfg.load_trigger / 2
        for host, s in list(self.sites.items()):
            n = self.signals(host, now)
            if n >= trigger:
                s.calm_since = None
                if s.over_since is None:
                    s.over_since = now
                elif now - s.over_since >= self.cfg.load_sustain and s.stage < 2:
                    s.stage += 1
                    s.over_since = now        # the next step needs another sustain
                    steps.append(LoadStep(host, "cap" if s.stage == 1 else "level_up",
                                          s.stage, n, now))
            elif n < calm_under:
                s.over_since = None
                if s.stage == 0:
                    if not s.hits and now >= s.pressure_until:
                        del self.sites[host]  # nothing to remember
                    continue
                if s.calm_since is None:
                    s.calm_since = now
                elif now - s.calm_since >= self.cfg.load_calm:
                    s.stage -= 1
                    s.calm_since = now
                    steps.append(LoadStep(host, "level_down" if s.stage == 1 else "uncap",
                                          s.stage, n, now))
            else:
                s.over_since = s.calm_since = None
        return steps

    def stage(self, host):
        s = self.sites.get(host)
        return s.stage if s else 0

    def raised(self):
        """Sites holding the rate level up (stage 2)."""
        return sorted(h for h, s in self.sites.items() if s.stage >= 2)

    def set_stage(self, host, stage):
        """Undo a step watch could not take, or restore a stage after a
        restart, so the next tick carries on from there."""
        if stage == 0 and host not in self.sites:
            return
        self._site(host).stage = stage

    def stages(self):
        return {h: s.stage for h, s in self.sites.items() if s.stage}

    def reset(self):
        self.sites.clear()

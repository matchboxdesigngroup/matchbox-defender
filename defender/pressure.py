"""Site-level pressure signals.

A flood spread over hundreds of clients, each using new random paths, trips
neither the per-path detector (no path is hit twice) nor the per-client one
(no client sends many). It still shows as many distinct 404 paths on one site.

SiteDetector counts distinct (path) 404/410s per site within `load.window` and
emits a SitePressure signal (static files and exempt clients do not count) with reason `unique_404` past `load.unique_404`.
watch writes it to the event log as `site_pressure`; the load controller
(#42) acts on it. Pure and I/O-free, like the other detectors.
"""

from collections import OrderedDict
from dataclasses import dataclass

from defender.clients import is_static

DEFAULT_MAX_SITES = 10_000


@dataclass
class SitePressure:
    host: str
    reason: str          # unique_404
    count: int
    window: int
    at: float
    kind: str = "site_pressure"


class SiteDetector:
    def __init__(self, cfg, max_sites=DEFAULT_MAX_SITES, is_exempt=None):
        self.cfg = cfg
        self.is_exempt = is_exempt or (lambda client: False)
        self.max_sites = max_sites
        self.sites = OrderedDict()     # host -> OrderedDict(path -> last ts), LRU
        self.raised = {}               # host -> ts of the last signal
        self.decide_after = None

    def reconfigure(self, cfg):
        self.cfg = cfg

    def feed(self, rec):
        if rec.host is None or rec.path is None or rec.time is None:
            return []
        if rec.status not in self.cfg.statuses or self.cfg.is_never_block(rec.host, rec.path):
            return []
        if is_static(rec.path, self.cfg.clients_static) or self.is_exempt(rec.client):
            return []
        ts = rec.time.timestamp()
        seen = self.sites.get(rec.host)
        if seen is None:
            seen = self.sites[rec.host] = OrderedDict()
            if len(self.sites) > self.max_sites:
                gone, _ = self.sites.popitem(last=False)
                self.raised.pop(gone, None)   # raised never outgrows sites
        else:
            self.sites.move_to_end(rec.host)
        seen[rec.path] = ts
        seen.move_to_end(rec.path)
        horizon = ts - self.cfg.load_window
        while seen and next(iter(seen.values())) <= horizon:
            seen.popitem(last=False)
        threshold = self.cfg.load_unique_404
        while len(seen) > threshold:   # bounded: never more than the threshold
            seen.popitem(last=False)
        if len(seen) < threshold:
            return []
        if self.decide_after is not None and ts < self.decide_after:
            return []
        last = self.raised.get(rec.host)
        if last is not None and ts - last < self.cfg.load_window:
            return []  # at most one signal per site per window while it lasts
        self.raised[rec.host] = ts
        return [SitePressure(rec.host, "unique_404", len(seen), self.cfg.load_window, ts)]

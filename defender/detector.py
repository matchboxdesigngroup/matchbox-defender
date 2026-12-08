"""Count qualifying 4xx responses per (host, path) and decide what to block.

Pure and I/O-free: fed parsed records in time order, with time taken from the
records and never the wall clock, so live `watch` and offline `analyze` run
exactly the same code.
"""

from collections import OrderedDict, deque
from dataclasses import dataclass, field

from defender.common import parse_iso

DEFAULT_MAX_KEYS = 200_000
SAMPLE_UAS = 3
# Hard bound on hits remembered for one key inside a window (a suppressed
# flood on a never-block path would otherwise grow with the request rate).
MAX_HITS_PER_KEY = 10_000


@dataclass
class BlockDecision:
    host: str
    path: str
    first_seen: float
    triggered_at: float
    hits: int
    clients: int
    sample_user_agents: list = field(default_factory=list)
    kind: str = "block"


@dataclass
class Suppressed:
    host: str
    path: str
    at: float
    reason: str          # never_block | pinned | recent_success | circuit_breaker | max_paths
    hits: int
    clients: int
    kind: str = "suppressed"


@dataclass
class StateChanged:
    host: str
    path: str
    at: float
    last_success: float
    run_length: int
    kind: str = "state_changed"


class _Track:
    __slots__ = ("hits", "clients", "last_qualifying", "last_seen", "suppressed_at")

    def __init__(self):
        self.hits = deque()               # (ts, client, user_agent) inside the window
        self.clients = {}                 # client -> hits from it inside the window
        self.last_qualifying = None       # last status in `statuses` (not 499)
        self.last_seen = 0.0
        self.suppressed_at = None


class _Success:
    __slots__ = ("last", "run", "changed")

    def __init__(self, last):
        self.last = last
        self.run = 0          # qualifying 404/410s since `last`, no 2xx/3xx between
        self.changed = False  # StateChanged already emitted for this run


class Detector:
    def __init__(self, cfg, max_keys=DEFAULT_MAX_KEYS):
        self.cfg = cfg
        self.max_keys = max_keys
        self.statuses = frozenset(cfg.statuses)
        self.tracks = OrderedDict()     # key -> _Track, LRU order
        self.success = OrderedDict()    # key -> _Success, LRU order
        self.blocked = {}               # key -> expiry ts (None = permanent)
        self.pinned = {}                # key -> expiry ts: unblocked by hand, leave alone
        self.recent_decisions = deque() # decision timestamps, for the breaker
        self.evictions = 0
        self.records = 0
        # Records older than this (epoch) only seed memory, never decide:
        # the watch backfill uses it so an old flood causes no blocks.
        self.decide_after = None
        self._last_sweep = 0.0

    # ------------------------------------------------------------ block set

    def set_blocked(self, blocks):
        """Replace the known block set: {(host, path): expiry_ts or None}."""
        self.blocked = dict(blocks)

    def sync_from_state(self, state):
        """Load the block set and hand-made pins from apply's state.json, so the
        detector ignores our own responses and leaves pinned paths alone.
        Call at startup and whenever the state may have changed."""
        def ts(text):
            dt = parse_iso(text)
            return dt.timestamp() if dt else None
        self.blocked = {(m["host"], m["path"]): ts(m.get("expires"))
                        for m in state.get("blocks", {}).values() if "host" in m}
        pins = {}
        for key, until in (state.get("pins") or {}).items():
            host, sep, path = key.partition("/")
            if sep and ts(until) is not None:
                pins[(host, "/" + path)] = ts(until)
        self.pinned = pins

    def is_blocked(self, key, ts):
        if key not in self.blocked:
            return False
        exp = self.blocked[key]
        if exp is not None and exp <= ts:
            del self.blocked[key]
            return False
        return True

    def _active_blocks(self, ts):
        return sum(1 for exp in self.blocked.values() if exp is None or exp > ts)

    # ------------------------------------------------------------ feeding

    def feed(self, rec):
        """Feed one access Record. Returns a list of events (often empty)."""
        if rec.path is None or rec.host is None or rec.time is None:
            return []
        self.records += 1
        ts = rec.time.timestamp()
        key = (rec.host, rec.path)
        if self.is_blocked(key, ts):
            return []  # our own response: never counts, never extends
        status = rec.status
        if 200 <= status < 400:
            self._note_success(key, ts)
            return []
        events = []
        if status in self.statuses:
            events.extend(self._note_run(key, ts))
            counted = True
        elif status == 499 and self.cfg.count_499 == "conditional":
            counted = self._499_counts(key, ts)
        else:
            counted = False
        if counted:
            events.extend(self._count(key, ts, rec, qualifying=status != 499))
        self._sweep(ts)
        return events

    def _note_success(self, key, ts):
        s = self.success.get(key)
        if s is None:
            s = self.success[key] = _Success(ts)
            if len(self.success) > self.max_keys:
                self.success.popitem(last=False)
                self.evictions += 1
        else:
            s.last, s.run, s.changed = ts, 0, False
            self.success.move_to_end(key)

    def _note_run(self, key, ts):
        s = self.success.get(key)
        if s is None:
            return []
        s.run += 1
        if s.run >= self.cfg.state_change_after and not s.changed:
            s.changed = True
            return [StateChanged(key[0], key[1], ts, s.last, s.run)]
        return []

    def has_success_memory(self, key):
        return key in self.success

    def note_success(self, key, ts):
        """Record a 2xx/3xx found outside the stream (watch's on-demand lookup)."""
        self._note_success(key, ts)
        self.blocked.pop(key, None)

    def _recent_success(self, key, ts):
        s = self.success.get(key)
        return s is not None and ts - s.last <= self.cfg.recent_success_window

    def _499_counts(self, key, ts):
        t = self.tracks.get(key)
        if t is None or t.last_qualifying is None:
            return False
        if ts - t.last_qualifying > self.cfg.window:
            return False
        return not self._recent_success(key, ts)

    def _count(self, key, ts, rec, qualifying):
        t = self.tracks.get(key)
        if t is None:
            t = self.tracks[key] = _Track()
            if len(self.tracks) > self.max_keys:
                self.tracks.popitem(last=False)
                self.evictions += 1
        else:
            self.tracks.move_to_end(key)
        t.last_seen = ts
        if qualifying:
            t.last_qualifying = ts
        t.hits.append((ts, rec.client, rec.user_agent))
        t.clients[rec.client] = t.clients.get(rec.client, 0) + 1
        horizon = ts - self.cfg.window
        while t.hits and (t.hits[0][0] <= horizon or len(t.hits) > MAX_HITS_PER_KEY):
            _, old, _ = t.hits.popleft()
            n = t.clients[old] - 1
            if n:
                t.clients[old] = n
            else:
                del t.clients[old]
        if len(t.hits) < self.cfg.threshold:
            return []
        if self.decide_after is not None and ts < self.decide_after:
            return []
        clients = len(t.clients)
        if clients < self.cfg.min_clients:
            return []
        reason = self._guard(key, ts)
        if reason:
            if t.suppressed_at is not None and ts - t.suppressed_at < self.cfg.window:
                return []
            t.suppressed_at = ts
            return [Suppressed(key[0], key[1], ts, reason, len(t.hits), clients)]
        uas = []
        for h in t.hits:
            if h[2] and h[2] not in uas:
                uas.append(h[2])
                if len(uas) == SAMPLE_UAS:
                    break
        decision = BlockDecision(key[0], key[1], t.hits[0][0], ts, len(t.hits), clients, uas)
        self.blocked[key] = ts + self.cfg.duration
        self.recent_decisions.append(ts)
        del self.tracks[key]
        return [decision]

    def _guard(self, key, ts):
        cfg = self.cfg
        if cfg.is_never_block(key[0], key[1]):
            return "never_block"
        pin = self.pinned.get(key)
        if pin is not None and pin > ts:
            return "pinned"
        s = self.success.get(key)
        if s is not None and ts - s.last <= cfg.recent_success_window \
                and s.run < cfg.state_change_after:
            return "recent_success"
        while self.recent_decisions and self.recent_decisions[0] <= ts - 60:
            self.recent_decisions.popleft()
        if len(self.recent_decisions) >= cfg.max_new_per_minute:
            return "circuit_breaker"
        if self._active_blocks(ts) >= cfg.max_paths:
            return "max_paths"
        return None

    def _sweep(self, ts):
        """Evict keys idle for longer than the window (at most once a second)."""
        if ts - self._last_sweep < 1:
            return
        self._last_sweep = ts
        horizon = ts - self.cfg.window
        while self.tracks:
            key, t = next(iter(self.tracks.items()))
            if t.last_seen > horizon:
                break
            self.tracks.popitem(last=False)
        success_horizon = ts - self.cfg.recent_success_window
        while self.success:
            key, s = next(iter(self.success.items()))
            if s.last > success_horizon:
                break
            self.success.popitem(last=False)

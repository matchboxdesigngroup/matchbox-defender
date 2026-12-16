"""Count requests per client across every site and decide which clients to block.

The path detector (detector.py) only sees 404/410s per (host, path), so one
client can flood real pages, search, cart or wp-json URLs, or pages answering
403, 5xx or a redirect, and never be counted. ClientDetector closes that gap:

- dynamic rate: requests for anything that is not a static file, any status;
- error rate: 4xx and 5xx responses;
- unique 404s: distinct (host, path) pairs answering detect.statuses (404/410),
  which catches a scanner using a new random path on every request.

Each client is keyed by its address, IPv6 widened to ip.v6_prefix (normally
its /64), and counted across all sites on the server. Over either threshold
within `clients.window`, the client gets a ClientBlock decision, which watch
hands to ipblock.block().

Like Detector it is pure and I/O-free: time comes from the records, so live
`watch` and offline `analyze` run exactly the same code.
"""

import fnmatch
import ipaddress
from collections import OrderedDict, deque
from dataclasses import dataclass, field

# Responses that are our own mitigation, not the client's doing: 444 is the
# IP blocklist, 429 the rate limiter. They count toward nothing.
MITIGATED = frozenset((429, 444))
DEFAULT_MAX_CLIENTS = 100_000
# Bound on timestamps remembered per counter: a counter never needs more than
# its threshold, so this only matters with a huge configured threshold.
MAX_HITS_PER_COUNTER = 10_000
SAMPLES = 3


@dataclass
class ClientBlock:
    client: str          # the network to block: an address, or a v6 /64
    rule: str            # dynamic | errors | unique_404
    count: int
    window: int
    first_seen: float
    triggered_at: float
    hosts: list = field(default_factory=list)
    sample_paths: list = field(default_factory=list)
    sample_user_agents: list = field(default_factory=list)
    source: str = "auto"
    duration: int = None      # None: clients.duration
    mode: str = None          # None: clients.mode
    kind: str = "client_block"

    def reason(self):
        what = {"dynamic": "dynamic requests", "errors": "error responses",
                "unique_404": "distinct 404 paths", "denied": "requests denied by rule",
                "limit_req": "requests over a rate limit",
                "dynamic_burst": "dynamic requests", "abandon_burst": "abandoned (499) requests",
                }.get(self.rule, self.rule)
        return "%d %s in %ds" % (self.count, what, self.window)


class _Client:
    __slots__ = ("dynamic", "errors", "denied", "limited", "missing", "last_seen", "hosts",
                 "paths", "uas", "burst", "abandoned")

    def __init__(self):
        self.dynamic = deque()
        self.errors = deque()
        self.burst = deque()           # dynamic requests in the short burst window
        self.abandoned = deque()       # 499s in the short burst window
        self.denied = deque()          # "access forbidden by rule" (error log)
        self.limited = deque()         # "limiting requests" (error log)
        self.missing = OrderedDict()   # (host, path) -> last 404 ts, oldest first
        self.last_seen = 0.0
        self.hosts = []
        self.paths = []
        self.uas = []


def _note(samples, value):
    if value and value not in samples and len(samples) < SAMPLES:
        samples.append(value)


def client_network(client, v6_prefix):
    """'2001:db8:1:2::5' -> '2001:db8:1:2::/64'; IPv4 stays a single address.
    None for anything that is not an IP address (a unix socket, '-')."""
    try:
        addr = ipaddress.ip_address((client or "").strip())
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    prefix = v6_prefix if addr.version == 6 else 32
    return str(ipaddress.ip_network("%s/%d" % (addr, prefix), strict=False))


def is_static(path, extensions):
    """True for a request for a static file, judged by the path's extension
    (any query string ignored: /style.css?ver=6.4 is static)."""
    last = (path or "").split("?", 1)[0].rsplit("/", 1)[-1]
    dot = last.rfind(".")
    return dot > 0 and last[dot + 1:].lower() in extensions


class NetTable:
    """{ip_network: expiry ts or None} with containment lookups that cost one
    dict probe per distinct prefix length present, not a scan of every entry."""

    def __init__(self):
        self.table = {}
        self.prefixes = {}   # (version, prefixlen) -> entries with it

    def __len__(self):
        return len(self.table)

    def __iter__(self):
        return iter(self.table)

    def __getitem__(self, net):
        return self.table[net]

    def set(self, net, exp):
        if net not in self.table:
            k = (net.version, net.prefixlen)
            self.prefixes[k] = self.prefixes.get(k, 0) + 1
        self.table[net] = exp

    def remove(self, net):
        if self.table.pop(net, False) is not False:
            k = (net.version, net.prefixlen)
            self.prefixes[k] -= 1
            if not self.prefixes[k]:
                del self.prefixes[k]

    def covers(self, net, ts):
        """Whether a live entry contains `net`; an expired one met is dropped."""
        for version, plen in list(self.prefixes):
            if version != net.version or plen > net.prefixlen:
                continue
            key = net if plen == net.prefixlen else net.supernet(new_prefix=plen)
            if key in self.table:
                exp = self.table[key]
                if exp is None or exp > ts:
                    return True
                self.remove(key)
        return False

    def purge(self, ts):
        for net in [n for n, exp in self.table.items() if exp is not None and exp <= ts]:
            self.remove(net)


class ClientDetector:
    def __init__(self, cfg, max_clients=DEFAULT_MAX_CLIENTS):
        self.cfg = cfg
        self.max_clients = max_clients
        self.clients = OrderedDict()   # network -> _Client, LRU order
        self.blocked = NetTable()      # live IP blocks from state: expiry ts or None
        self.decided = NetTable()      # decided here: leave alone until then
        self.exempt = ()               # extra ip_network objects never counted
        self.evictions = 0
        self.records = 0
        self.decide_after = None       # backfill: seed memory, decide nothing
        self._last_sweep = 0.0
        self._never = tuple(cfg.ip_never_block)

    # ------------------------------------------------------------ state

    def reconfigure(self, cfg):
        self.cfg = cfg
        self._never = tuple(cfg.ip_never_block)

    ignore_zones = frozenset()

    def ignored(self, rec):
        """True for an error response `clients.ignore` exempts: editor REST
        calls, .well-known lookups, known front-end bug URLs. Globs match the
        normalised path (what nginx has in $uri)."""
        for status, pattern in self.cfg.clients_ignore:
            if status is not None and status != rec.status:
                continue
            # The normalised path only: decoded, dot segments resolved, no
            # query string, so a client cannot dress a probe up as a bug URL.
            if fnmatch.fnmatchcase(rec.path or "", pattern):
                return True
        return False

    def set_exempt(self, networks):
        """Networks never counted on top of ip.never_block (the rate whitelist)."""
        nets = []
        for n in networks or ():
            try:
                nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                continue
        self.exempt = tuple(nets)

    def set_blocked(self, entries):
        """Replace the known IP blocks: {cidr: expiry_ts or None}."""
        self.blocked = NetTable()
        for cidr, exp in entries.items():
            try:
                self.blocked.set(ipaddress.ip_network(cidr, strict=False), exp)
            except ValueError:
                continue

    def mark_blocked(self, network, until):
        """Remember a decision so the client is not decided again before `until`
        (whatever came of it: blocked, refused by a guard, or observed). Kept
        apart from `blocked`, so a state sync does not forget it, and a client
        a guard refuses is not re-decided on every request."""
        self.decided.set(ipaddress.ip_network(network, strict=False), until)

    def _covered(self, net, ts):
        return self.decided.covers(net, ts) or self.blocked.covers(net, ts)

    def _skipped(self, net):
        return any(net.version == n.version and net.subnet_of(n)
                   for n in self._never + self.exempt)

    def is_exempt(self, client):
        """True for an address the client rules never count: ip.never_block
        and the rate whitelist. The site detector shares this."""
        cidr = client_network(client, self.cfg.ip_v6_prefix) if client else None
        return cidr is not None and self._skipped(ipaddress.ip_network(cidr))

    # ------------------------------------------------------------ feeding

    def feed(self, rec):
        """Feed one access Record. Returns a list of ClientBlocks (often empty)."""
        if rec.client is None or rec.time is None or rec.status in MITIGATED:
            return []
        cidr = client_network(rec.client, self.cfg.ip_v6_prefix)
        if cidr is None:
            return []
        self.records += 1
        ts = rec.time.timestamp()
        net = ipaddress.ip_network(cidr)
        if self._skipped(net) or self._covered(net, ts):
            return []
        dynamic = not is_static(rec.path, self.cfg.clients_static)
        # 499 (the client gave up) counts as an error, as in Wazuh's rules.
        error = rec.status >= 400 and not self.ignored(rec)
        if not (dynamic or error):
            self._sweep(ts)
            return []
        c = self._client(cidr)
        c.last_seen = ts
        _note(c.hosts, rec.host)
        _note(c.paths, rec.path)
        _note(c.uas, rec.user_agent)
        events = []
        burst = self.cfg.clients_burst_window
        if dynamic and burst:
            events += self._count(cidr, c, c.burst, ts, "dynamic_burst",
                                  self.cfg.clients_dynamic_burst, burst)
        if rec.status == 499 and error and burst and not events:
            events += self._count(cidr, c, c.abandoned, ts, "abandon_burst",
                                  self.cfg.clients_abandon_burst, burst)
        if dynamic and not events:
            events += self._count(cidr, c, c.dynamic, ts, "dynamic",
                                  self.cfg.clients_dynamic_threshold)
        if error and not events:
            events += self._count(cidr, c, c.errors, ts, "errors",
                                  self.cfg.clients_error_threshold)
        if not events and dynamic and error and rec.status in self.cfg.statuses and rec.host \
                and rec.path and not self.cfg.is_never_block(rec.host, rec.path):
            events += self._unique(cidr, c, (rec.host, rec.path), ts)
        self._sweep(ts)
        return events

    def _unique(self, cidr, c, key, ts):
        """Distinct 404 paths in the window. Bounded: never more than the
        threshold entries per client, however many random paths arrive."""
        seen = c.missing
        seen[key] = ts
        seen.move_to_end(key)
        horizon = ts - self.cfg.clients_window
        while seen and next(iter(seen.values())) <= horizon:
            seen.popitem(last=False)
        threshold = self.cfg.clients_unique_404
        while len(seen) > threshold:
            seen.popitem(last=False)
        if len(seen) < threshold:
            return []
        if self.decide_after is not None and ts < self.decide_after:
            return []
        first = next(iter(seen.values()))
        decision = ClientBlock(cidr, "unique_404", len(seen), self.cfg.clients_window, first, ts,
                               list(c.hosts), list(c.paths), list(c.uas))
        self.mark_blocked(cidr, ts + self.cfg.clients_duration)
        del self.clients[cidr]
        return [decision]

    def feed_error(self, erec):
        """Feed one ErrorRecord: requests refused by a `deny` rule, and
        requests shed by limit_req, which never reach the access-log counters
        (they end 403/429/503 or are not counted). Site cap zones are left
        out: a capped site sheds every visitor's excess, not one client's.
        So is any zone in `ignore_zones`: watch puts the rate level's zone
        there while the level is strict or lockdown, when ordinary visitors
        are expected to hit it."""
        if erec is None or erec.client is None or erec.time is None:
            return []
        if erec.kind == "access_forbidden":
            rule, threshold, window = ("denied", self.cfg.clients_deny_threshold,
                                       self.cfg.clients_deny_window)
        elif erec.kind == "limit_req" and not (erec.zone or "").startswith("sitecap") \
                and erec.zone not in self.ignore_zones:
            rule, threshold, window = ("limit_req", self.cfg.clients_limit_req_threshold,
                                       self.cfg.clients_limit_req_window)
        else:
            return []
        cidr = client_network(erec.client, self.cfg.ip_v6_prefix)
        if cidr is None:
            return []
        ts = erec.time.timestamp()
        net = ipaddress.ip_network(cidr)
        if self._skipped(net) or self._covered(net, ts):
            return []
        self.records += 1
        c = self._client(cidr)
        c.last_seen = ts
        _note(c.hosts, erec.server or erec.host)
        _note(c.paths, erec.path)
        events = self._count(cidr, c, c.denied if rule == "denied" else c.limited, ts, rule,
                             threshold, window)
        self._sweep(ts)
        return events

    def _client(self, cidr):
        c = self.clients.get(cidr)
        if c is None:
            c = self.clients[cidr] = _Client()
            if len(self.clients) > self.max_clients:
                self.clients.popitem(last=False)
                self.evictions += 1
        else:
            self.clients.move_to_end(cidr)
        return c

    def _count(self, cidr, c, hits, ts, rule, threshold, window=None):
        window = window or self.cfg.clients_window
        hits.append(ts)
        horizon = ts - window
        while hits and (hits[0] <= horizon or len(hits) > MAX_HITS_PER_COUNTER):
            hits.popleft()
        if len(hits) < threshold:
            return []
        if self.decide_after is not None and ts < self.decide_after:
            return []
        decision = ClientBlock(cidr, rule, len(hits), window, hits[0], ts,
                               list(c.hosts), list(c.paths), list(c.uas))
        self.mark_blocked(cidr, ts + self.cfg.clients_duration)
        del self.clients[cidr]
        return [decision]

    def _sweep(self, ts):
        """Forget clients idle for longer than the window (at most once a second)."""
        if ts - self._last_sweep < 1:
            return
        self._last_sweep = ts
        self.decided.purge(ts)
        horizon = ts - max(self.cfg.clients_window, self.cfg.clients_deny_window,
                           self.cfg.clients_limit_req_window)
        while self.clients:
            _, c = next(iter(self.clients.items()))
            if c.last_seen > horizon:
                break
            self.clients.popitem(last=False)

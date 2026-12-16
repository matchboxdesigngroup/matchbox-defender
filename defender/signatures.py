"""WordPress probe signatures: block clients on what they ask for.

Some probes are slow and get 200 or 301, so neither the error counter nor the
request rate sees them: password guessing on wp-login.php, plugin
fingerprinting through readme.txt, user enumeration, scans for other
platforms, admin-ajax hammering. Each signature is a regex on the request
target (path and query) and, optionally, the methods it applies to. A client
that matches one `threshold` times within its `window` is blocked like any
other client rule, with source `signature:<name>`.

The same matches also count per site. A sweep spread over many clients, each
staying under the per-client threshold, raises a SitePressure signal with
reason `signature:<name>` once a site sees `threshold * site_factor` within
the window, instead of blocking whichever client happened to be last.

Pure and I/O-free, like the other detectors.
"""

import re
from urllib.parse import unquote
from collections import OrderedDict, deque
from dataclasses import dataclass

from defender.clients import MITIGATED, ClientBlock, client_network
from defender.pressure import SitePressure

DEFAULT_MAX_CLIENTS = 50_000
DEFAULT_MAX_SITES = 10_000
MAX_SAMPLES = 3


@dataclass(frozen=True)
class Signature:
    name: str
    pattern: str
    threshold: int
    window: int
    methods: frozenset = frozenset()     # empty: every method
    exclude: str = ""                    # a regex that, if it also matches, does not count
    errors: bool = False                 # count only 4xx/5xx responses

    def matches(self, method, target, status=None):
        if self.methods and (method or "").upper() not in self.methods:
            return False
        if self.errors and (status is None or status < 400):
            return False
        if not _compiled(self.pattern).search(target):
            return False
        return not (self.exclude and _compiled(self.exclude).search(target))


ABSOLUTE_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^/?#]*", re.I)


def normalise_target(target):
    """The form signatures match: the scheme and host of an absolute-form
    target stripped, percent-escapes decoded (twice, for double encoding)
    and runs of slashes collapsed, so `//wp%2Dlogin.php` is `/wp-login.php`."""
    t = ABSOLUTE_RE.sub("", target or "") or "/"
    t = unquote(unquote(t))
    return re.sub(r"/{2,}", "/", t)


_CACHE = {}


def _compiled(pattern):
    rx = _CACHE.get(pattern)
    if rx is None:
        rx = _CACHE[pattern] = re.compile(pattern, re.I)
    return rx


# name -> (pattern, methods, default "threshold/window", exclude, errors only).
# Patterns see the normalised target (see normalise_target).
BUILTIN = {
    "login": (r"^(?:/[^?#]*)?/(?:wp-login|xmlrpc)\.php(?:[/?#]|$)", "POST", "10/30s", "", False),
    "fingerprint": (r"^(?:/[^?#]*)?/wp-content/(?:plugins|themes)/[^/?#]+/"
                    r"(?:readme|changelog)\.txt(?:[?#]|$)|^/readme\.html(?:[?#]|$)", "", "3/120s",
                    "", False),
    # The block editor lists authors (who=authors) and loads users with
    # context=edit; those are logged-in editors, not enumeration.
    "user_enum": (r"/wp-json/wp/v2/users(?!/me(?:[/?#]|$))(?:[/?#]|$)"
                  r"|[?&]rest_route=/wp/v2/users(?!/me(?:[&#/]|$))(?:[&#/?]|$)"
                  r"|[?&]author=\d+(?:[&#]|$)", "", "10/30s",
                  r"[?&](?:who=authors|context=edit)(?:[&#]|$)", False),
    "foreign_stack": (r"^[^?#]*\.(?:aspx?|jsp|jspa|do|cfm|cgi|pl)(?:[?#;]|$)"
                      r"|^[^?#]*/(?:_vti_bin|_vti_pvt|cgi-bin)/"
                      r"|^/(?:administrator|typo3|bitrix|phpmyadmin|pma|manager/html|owa|"
                      r"ecp|autodiscover|solr|actuator|console|webui|vendor/phpunit)(?:[/?#]|$)",
                      "", "6/120s", "", False),
    # Only failing calls: heartbeat, page builders and shop fragments make
    # many successful admin-ajax requests; probes for unknown actions get 400.
    "admin_ajax": (r"^(?:/[^?#]*)?/wp-admin/admin-ajax\.php(?:[/?#]|$)", "", "30/60s", "", True),
}


@dataclass
class _Hits:
    times: deque
    samples: list


class SignatureDetector:
    def __init__(self, cfg, is_exempt=None, max_clients=DEFAULT_MAX_CLIENTS,
                 max_sites=DEFAULT_MAX_SITES):
        self.cfg = cfg
        self.is_exempt = is_exempt or (lambda client: False)
        self.max_clients = max_clients
        self.max_sites = max_sites
        self.clients = OrderedDict()    # (cidr, sig) -> _Hits, LRU
        self.sites = OrderedDict()      # (host, sig) -> deque of ts, LRU
        self.decided = {}               # cidr -> ts until which it is not looked at
        self.raised = {}                # (host, sig) -> ts of the last site signal
        self.decide_after = None

    def reconfigure(self, cfg):
        self.cfg = cfg

    def mark_blocked(self, cidr, until):
        self.decided[cidr] = until

    def _lru(self, table, key, make, limit):
        value = table.get(key)
        if value is None:
            value = table[key] = make()
            if len(table) > limit:
                table.popitem(last=False)
        else:
            table.move_to_end(key)
        return value

    def feed(self, rec):
        """-> list of ClientBlocks and SitePressures (often empty)."""
        if self.cfg.signatures_mode == "off" or rec.client is None or rec.time is None \
                or rec.status in MITIGATED:
            return []
        target = normalise_target(rec.raw_target or rec.path)
        sigs = [s for s in self.cfg.signatures if s.matches(rec.method, target, rec.status)]
        if not sigs:
            return []
        if self.is_exempt(rec.client):
            return []
        cidr = client_network(rec.client, self.cfg.ip_v6_prefix)
        if cidr is None:
            return []
        ts = rec.time.timestamp()
        out = []
        for sig in sigs:
            out += self._site(sig, rec.host, ts)
            until = self.decided.get(cidr)
            if until is not None:
                if ts < until:
                    continue
                del self.decided[cidr]
            hits = self._lru(self.clients, (cidr, sig.name),
                             lambda: _Hits(deque(), []), self.max_clients)
            hits.times.append(ts)
            if len(hits.samples) < MAX_SAMPLES and (rec.host, target) not in hits.samples:
                hits.samples.append((rec.host, target))
            horizon = ts - sig.window
            while hits.times and (hits.times[0] <= horizon or len(hits.times) > sig.threshold):
                hits.times.popleft()
            if len(hits.times) < sig.threshold:
                continue
            if self.decide_after is not None and ts < self.decide_after:
                continue
            hosts = sorted({h for h, _ in hits.samples if h})
            out.append(ClientBlock(cidr, "signature:%s" % sig.name, len(hits.times), sig.window,
                                   hits.times[0], ts, hosts, [p for _, p in hits.samples],
                                   [rec.user_agent] if rec.user_agent else [],
                                   source="signature:%s" % sig.name,
                                   duration=self.cfg.signatures_duration,
                                   mode=self.cfg.signatures_mode))
            del self.clients[(cidr, sig.name)]
            self.decided[cidr] = ts + self.cfg.signatures_duration
            if len(self.decided) > self.max_clients:
                self.decided = {c: u for c, u in self.decided.items() if u > ts}
        return out

    def _site(self, sig, host, ts):
        factor = self.cfg.signatures_site_factor
        if not factor or not host:
            return []
        key = (host, sig.name)
        times = self._lru(self.sites, key, deque, self.max_sites)
        times.append(ts)
        threshold = sig.threshold * factor
        horizon = ts - sig.window
        while times and (times[0] <= horizon or len(times) > threshold):
            times.popleft()
        if len(times) < threshold:
            return []
        if self.decide_after is not None and ts < self.decide_after:
            return []
        last = self.raised.get(key)
        if last is not None and ts - last < sig.window:
            return []
        self.raised[key] = ts
        if len(self.raised) > self.max_sites:
            self.raised = {k: v for k, v in self.raised.items() if ts - v < sig.window}
        return [SitePressure(host, "signature:%s" % sig.name, len(times), sig.window, ts)]


# ---------------------------------------------------------------- config

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
SPEC_RE = re.compile(r"^\s*(\d+)\s*/\s*(\S+)\s*$")


def parse_section(errors, raw, parse_duration):
    """[signatures] -> (mode, duration, site_factor, tuple of Signatures).

    Keys: mode, duration, site_factor; NAME = THRESHOLD/WINDOW or off for a
    built-in or custom signature; NAME.pattern = regex, NAME.exclude = regex,
    NAME.methods = GET POST ... and NAME.errors = yes|no for a custom one (or
    to override a built-in).
    """
    specs, patterns, methods, excludes, errs = {}, {}, {}, {}, {}
    for key, value in raw.items():
        if key in ("mode", "duration", "site_factor"):
            continue
        name, _, attr = key.partition(".")
        tables = {"": specs, "pattern": patterns, "methods": methods, "exclude": excludes,
                  "errors": errs}
        if not NAME_RE.match(name) or attr not in tables:
            errors.append("unknown key signatures.%s" % key)
            continue
        tables[attr][name] = value.strip()
    sigs = []
    for name in sorted(set(BUILTIN) | set(specs) | set(patterns)):
        builtin = BUILTIN.get(name)
        spec = specs.get(name, builtin[2] if builtin else None)
        if spec is None:
            errors.append("signatures.%s: set `%s = THRESHOLD/WINDOW` for its pattern"
                          % (name, name))
            continue
        if spec.lower() == "off":
            continue
        pattern = patterns.get(name, builtin[0] if builtin else None)
        if pattern is None:
            errors.append("signatures.%s: a custom signature needs %s.pattern" % (name, name))
            continue
        exclude = excludes.get(name, builtin[3] if builtin else "")
        bad = False
        for attr, rx in (("pattern", pattern), ("exclude", exclude)):
            try:
                re.compile(rx)
            except re.error as exc:
                errors.append("signatures.%s.%s: %s" % (name, attr, exc))
                bad = True
        if bad:
            continue
        err_text = errs.get(name)
        if err_text is None:
            errors_only = builtin[4] if builtin else False
        elif err_text.lower() in ("yes", "true", "on", "1"):
            errors_only = True
        elif err_text.lower() in ("no", "false", "off", "0"):
            errors_only = False
        else:
            errors.append("signatures.%s.errors: expected yes or no, got %r" % (name, err_text))
            continue
        m = SPEC_RE.match(spec)
        if not m:
            errors.append("signatures.%s: expected THRESHOLD/WINDOW like 10/30s or off, got %r"
                          % (name, spec))
            continue
        try:
            window = parse_duration(m.group(2))
        except ValueError as exc:
            errors.append("signatures.%s: %s" % (name, exc))
            continue
        threshold = int(m.group(1))
        if threshold < 1 or window <= 0:
            errors.append("signatures.%s: threshold and window must be positive" % name)
            continue
        meth = methods.get(name, builtin[1] if builtin else "")
        sigs.append(Signature(name, pattern, threshold, window,
                              frozenset(x.upper() for x in meth.split()), exclude, errors_only))
    return tuple(sigs)


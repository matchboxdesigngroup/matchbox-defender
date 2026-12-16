"""Parse nginx error logs: which paths were tying up PHP workers.

V1 never blocks on these signals; `analyze` and `status` use them to show
upstream trouble while the access log is quiet (requests that never finish
are never access-logged).
"""

import datetime
import re

from defender.accesslog import normalise_host, normalise_path, open_log, split_request

HEAD_RE = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[")
LINE_RE = re.compile(
    r"^(?P<time>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(?P<level>\w+)\] "
    r"(?P<pid>\d+)#\d+: (?:\*(?P<connection>\d+) )?(?P<rest>.*)$", re.S)
# Trailing `, key: value` fields nginx appends; values may be quoted.
FIELD_RE = re.compile(r', (client|server|request|upstream|host|referrer|subrequest): '
                      r'("(?:[^"\\]|\\.)*"|[^,]*)')

CLASSES = (
    ("upstream_timeout", "upstream timed out"),
    ("upstream_prematurely_closed", "upstream prematurely closed"),
    ("upstream_connect_failed", re.compile(r"connect\(\) (?:to .* )?failed")),
    ("no_live_upstreams", "no live upstreams"),
    ("client_closed", "client prematurely closed"),
    ("limit_req", "limiting requests"),
    ("access_forbidden", "access forbidden by rule"),
)
ZONE_RE = re.compile(r'\bby zone "([^"]+)"')


class ErrorRecord:
    __slots__ = ("time", "level", "pid", "connection", "message", "kind", "client",
                 "server", "host", "method", "path", "upstream", "zone")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    def __repr__(self):
        return "ErrorRecord(%s %s %s %s)" % (self.time, self.kind, self.host, self.path)


def classify(message):
    low = message.lower()
    if "dry run" in low and "limiting requests" in low:
        return "limit_req_dry_run"   # logged, not rejected (limit_req_dry_run on)
    for kind, needle in CLASSES:
        if (needle.search(low) if hasattr(needle, "search") else needle in low):
            return kind
    return "other"


def _unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1].replace('\\"', '"')
    return value


class ErrorLogParser:
    """Parse error log lines. Continuation lines and junk are skipped, never fatal.

    nginx error_log lines carry no timezone; times are taken as local time of
    the machine reading them, which is where nginx wrote them.
    """

    def __init__(self, tz=None):
        self.tz = tz
        self.skipped = 0

    def parse(self, line):
        """Parse one logical entry (continuation lines already joined)."""
        m = LINE_RE.match(line.rstrip("\r\n"))
        if not m:
            self.skipped += 1
            return None
        try:
            time = datetime.datetime.strptime(m.group("time"), "%Y/%m/%d %H:%M:%S")
        except ValueError:
            self.skipped += 1
            return None
        time = time.replace(tzinfo=self.tz) if self.tz else time.astimezone()
        rest = m.group("rest")
        # The field chain starts at the last ", client: " so that text inside
        # a quoted FastCGI stderr message can never be mistaken for a field.
        first = rest.rfind(", client: ")
        fields = {}
        if first >= 0:
            for f in FIELD_RE.finditer(rest, first):
                fields.setdefault(f.group(1), _unquote(f.group(2)))
            message = rest[:first]
        else:
            message = rest
        method, target = split_request(fields["request"]) if "request" in fields else (None, None)
        return ErrorRecord(
            time=time, level=m.group("level"), pid=int(m.group("pid")),
            connection=int(m.group("connection")) if m.group("connection") else None,
            message=message, kind=classify(message), client=fields.get("client"),
            server=fields.get("server") or None, host=normalise_host(fields.get("host")),
            method=method, path=normalise_path(target), upstream=fields.get("upstream"),
            zone=(ZONE_RE.search(message) or [None, None])[1])


def entries(lines):
    """Join continuation lines (PHP-FPM stderr relayed with raw newlines) onto
    the entry they belong to, so a multi-line message never breaks the next."""
    pending = None
    for line in lines:
        if HEAD_RE.match(line):
            if pending is not None:
                yield pending
            pending = line.rstrip("\r\n")
        elif pending is not None:
            pending += "\n" + line.rstrip("\r\n")
    if pending is not None:
        yield pending


def parse_file(path, parser):
    with open_log(path) as fh:
        for entry in entries(fh):
            rec = parser.parse(entry)
            if rec is not None:
                yield rec

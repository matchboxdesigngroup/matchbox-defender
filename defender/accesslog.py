"""Parse nginx access logs and normalise paths exactly as nginx's `$uri` does.

The generated nginx config matches on `$server_name$uri`, so the path we count
must be the path nginx will compare: a mismatch means blocks that never fire,
or that fire on the wrong path.
"""

import datetime
import gzip
import re

COMBINED = ('$remote_addr - $remote_user [$time_local] "$request" $status '
            '$body_bytes_sent "$http_referer" "$http_user_agent"')

KNOWN_VARS = {
    "remote_addr", "remote_user", "time_local", "time_iso8601", "request",
    "status", "body_bytes_sent", "http_referer", "http_user_agent", "host",
    "server_name", "request_time", "upstream_response_time",
    "http_x_forwarded_for",
}

# `key="value"` (or bare `key=value`) fields that some setups insert into the
# combined layout, e.g. SpinupWP's `calendar_match="0" limit="-"` between the
# byte count and the referrer.
EXTRA_KV = r'(?: [\w.-]+=(?:"[^"]*"|[^\s"]*))*'

VAR_RE = re.compile(r"\$(\w+)|\$\{(\w+)\}")
MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
HEX_ESCAPE = re.compile(rb"\\x([0-9A-Fa-f]{2})")
PERCENT = re.compile(rb"%([0-9A-Fa-f]{2})")


class Record:
    __slots__ = ("time", "client", "host", "method", "raw_target", "path",
                 "status", "user_agent")

    def __init__(self, time, client, host, method, raw_target, path, status, user_agent):
        self.time = time
        self.client = client
        self.host = host
        self.method = method
        self.raw_target = raw_target
        self.path = path
        self.status = status
        self.user_agent = user_agent

    def __repr__(self):
        return "Record(%s %s %s %s %d)" % (self.time, self.client, self.host, self.path, self.status)


def compile_format(fmt):
    """Compile an nginx log_format string into a regex with named groups.

    A variable followed by a literal character matches up to that character
    (nginx escapes `"` inside values, so quoted fields cannot contain one);
    otherwise it matches a non-space token. Unknown variables are matched
    lazily and not captured.
    """
    # `combined` also accepts fields appended after it, such as the
    # `"$http_x_forwarded_for"` that SpinupWP and many distros add, and
    # extra `key="value"` fields between `$body_bytes_sent` and the referrer.
    extended = fmt == "combined"
    if extended:
        fmt = COMBINED
    parts, pos, seen = [], 0, set()
    matches = list(VAR_RE.finditer(fmt))
    for i, m in enumerate(matches):
        parts.append(re.escape(fmt[pos:m.start()]))
        name = m.group(1) or m.group(2)
        nxt = fmt[m.end():m.end() + 1]
        if nxt and not nxt.isspace():
            body = "[^%s]*" % re.escape(nxt)
        elif i == len(matches) - 1 and not fmt[m.end():].strip():
            body = ".*" if name == "request" else r"\S*"
        else:
            body = r"\S*?" if name not in KNOWN_VARS else r"\S*"
        if name in KNOWN_VARS and name not in seen:
            seen.add(name)
            parts.append("(?P<%s>%s)" % (name, body))
        else:
            parts.append("(?:%s)" % body)
        if extended and name == "body_bytes_sent":
            parts.append(EXTRA_KV)
        pos = m.end()
    parts.append(re.escape(fmt[pos:]))
    regex = "".join(parts).replace(r"\ ", " ")
    return re.compile("^" + regex + ("(?: .*)?$" if extended else "$"))


def unescape_log(value):
    """Undo nginx's `\\xHH` log escaping, returning a str (utf-8, surrogateescape)."""
    if "\\x" not in value:
        return value
    raw = HEX_ESCAPE.sub(lambda m: bytes((int(m.group(1), 16),)),
                         value.encode("utf-8", "surrogateescape"))
    return raw.decode("utf-8", "surrogateescape")


def normalise_path(target):
    """Turn a request target into the path nginx puts in `$uri`.

    Rules, each mirroring ngx_http_parse_complex_uri with nginx defaults:
    - absolute-form targets (`http://host/p`) keep only the path;
    - the query string and fragment are dropped;
    - %XX is decoded once; a decoded `/` or `.` then acts as a separator or
      dot segment, exactly as nginx does (so `%2F` becomes `/`);
    - repeated slashes are merged (`merge_slashes on`);
    - `.` and `..` segments are resolved; `..` above the root yields None
      (nginx rejects that request with 400 and leaves `$uri` empty).
    Returns None for targets that are not origin- or absolute-form.
    Every rule above was checked against nginx 1.24 by logging `$uri`.
    """
    if not target:
        return None
    if not target.startswith("/"):
        m = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*", target)
        if not m:
            return None
        target = target[m.end():] or "/"
        if not target.startswith("/"):
            target = "/" + target
    for sep in ("?", "#"):
        i = target.find(sep)
        if i >= 0:
            target = target[:i]
    raw = target.encode("utf-8", "surrogateescape")
    if b"%" in raw:
        raw = PERCENT.sub(lambda m: bytes((int(m.group(1), 16),)), raw)
    path = raw.decode("utf-8", "surrogateescape")
    if "//" not in path and "/." not in path:
        return path
    out = []
    for seg in path.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if not out:
                return None  # nginx answers 400 and $uri is empty
            out.pop()
            continue
        out.append(seg)
    trailing = path.endswith(("/", "/.", "/..")) and out
    return "/" + "/".join(out) + ("/" if trailing else "")


def normalise_host(host):
    if not host or host == "-":
        return None
    host = host.lower()
    if host.startswith("["):
        end = host.find("]")
        return host[:end + 1] if end > 0 else host
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.rstrip(".") or None


_time_cache = {}


def parse_time_local(text):
    """'08/Dec/2026:14:12:03 +0900' -> aware datetime, cached per second."""
    dt = _time_cache.get(text)
    if dt is not None:
        return dt
    try:
        day, mon, rest = text.split("/", 2)
        year, hh, mm, rest = rest.split(":", 3)
        ss, tz = rest.split(" ")
        sign = -1 if tz[0] == "-" else 1
        offset = datetime.timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5])) * sign
        dt = datetime.datetime(int(year), MONTHS[mon], int(day), int(hh), int(mm), int(ss),
                               tzinfo=datetime.timezone(offset))
    except (ValueError, KeyError, IndexError):
        return None
    if len(_time_cache) > 10000:
        _time_cache.clear()
    _time_cache[text] = dt
    return dt


def parse_time_iso(text):
    try:
        dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else None


def split_request(request):
    """'GET /p HTTP/1.1' -> (method, target). (None, None) if not a request line."""
    parts = request.split(" ")
    if len(parts) in (2, 3) and parts[0].isalpha() and parts[0].isupper() and parts[1]:
        if len(parts) == 2 or parts[2].startswith("HTTP/"):
            return parts[0], parts[1]
    return None, None


class AccessLogParser:
    """Parse lines in one log format. Lines that do not match are counted, never fatal."""

    def __init__(self, fmt="combined", ignore_query=True):
        self.regex = compile_format(fmt)
        missing = {"status", "request"} - set(self.regex.groupindex)
        if not ({"time_local", "time_iso8601"} & set(self.regex.groupindex)):
            missing.add("time_local or time_iso8601")
        if missing:
            raise ValueError("log format lacks %s" % ", ".join(sorted(missing)))
        self.ignore_query = ignore_query
        self.skipped = 0
        self.parsed = 0

    def parse(self, line, host=None):
        """-> Record or None. `host` is the site from the log filename, if any."""
        m = self.regex.match(line.rstrip("\r\n"))
        if not m:
            self.skipped += 1
            return None
        g = m.groupdict()
        try:
            status = int(g.get("status") or "")
        except ValueError:
            self.skipped += 1
            return None
        if g.get("time_local"):
            time = parse_time_local(g["time_local"])
        elif g.get("time_iso8601"):
            time = parse_time_iso(g["time_iso8601"])
        else:
            time = None
        if time is None:
            self.skipped += 1
            return None
        method, target = split_request(unescape_log(g.get("request") or "-"))
        path = normalise_path(target)
        if path is not None and not self.ignore_query and "?" in target:
            path += "?" + target.split("?", 1)[1].split("#", 1)[0]
        line_host = normalise_host(g.get("server_name") or g.get("host"))
        self.parsed += 1
        return Record(time, g.get("remote_addr"), line_host or (host.lower() if host else None),
                      method, target, path, status,
                      unescape_log(g.get("http_user_agent") or ""))


def open_log(path):
    """Open a plain or gzip log for text reading, never failing on bad bytes."""
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="surrogateescape")
    return open(path, "r", encoding="utf-8", errors="surrogateescape")


def parse_file(path, parser, host=None):
    """Yield Records from a plain or .gz access log."""
    with open_log(path) as fh:
        for line in fh:
            rec = parser.parse(line, host)
            if rec is not None:
                yield rec

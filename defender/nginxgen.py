"""Render the three nginx files that enforce path blocks.

    MAP_CONF  (http context, conf.d)   map "$server_name$uri" $defender_block {...}
    ENTRIES   (inside the map only)    "host/path" 1;  one line per block
    SNIPPET   (server context)         if ($defender_block) { return 404; }

The map and the `return` cannot share a file: `map` is http-context and
`return` is server-context. The entries file lives outside conf.d because
`include conf.d/*.conf` would also read it at http level, where a bare
`"key" 1;` is a syntax error.
"""

import re

MAP_VAR = "defender_block"
HEADER = "# Managed by matchbox-defender. Do not edit by hand.\n"
# Longest map key we write. Keys up to this size fit map_hash_bucket_size 4096
# (verified against nginx 1.24); the detector never sees longer paths in practice.
MAX_KEY_BYTES = 2000
GENERATED_RE = re.compile(r"(generated: )\S+")


class KeyError_(ValueError):
    """A host/path that cannot be written as a literal map key."""


def map_key(host, path):
    """The literal map key nginx compares `$server_name$uri` against."""
    return host + path


def key_bytes(key):
    return key.encode("utf-8", "surrogateescape")


def check_key(host, path):
    """Raise KeyError_ unless (host, path) can be blocked safely and literally."""
    if not host or not path or not path.startswith("/"):
        raise KeyError_("need a host and an absolute path")
    if host.startswith(("~", "\\")) or any(c in host for c in ' "/\;{}$'):
        raise KeyError_("server name %r cannot be matched literally" % host)
    raw = key_bytes(map_key(host, path))
    if any(b < 0x20 or b == 0x7F for b in raw):
        raise KeyError_("path contains control characters")
    if len(raw) > MAX_KEY_BYTES:
        raise KeyError_("key is %d bytes; the limit is %d" % (len(raw), MAX_KEY_BYTES))


def quote(key):
    """Double-quote a key for nginx. Inside quotes nginx unescapes only `\\\\`
    and `\\"` (and \\t \\r \\n, which cannot occur: control bytes are refused),
    so `;`, `{`, `$`, spaces and a leading `~` are all literal."""
    return '"' + key.replace("\\", "\\\\").replace('"', '\\"') + '"'


def bucket_size_for(keys):
    """Smallest power-of-two map_hash_bucket_size that holds the longest key.

    An nginx hash element is a pointer, a 2-byte length and the name, aligned
    to 8; each bucket ends with an 8-byte NULL pointer.
    """
    longest = max((len(key_bytes(k)) for k in keys), default=0)
    need = ((longest + 10 + 7) // 8) * 8 + 8
    size = 128
    while size < need:
        size *= 2
    return size


def max_size_for(keys):
    return max(2048, 4 * len(keys))


def render_wrapper(entries_path, keys, emit_hash_settings=True):
    lines = [HEADER]
    if emit_hash_settings:
        lines.append("map_hash_bucket_size %d;\n" % bucket_size_for(keys))
        lines.append("map_hash_max_size %d;\n" % max_size_for(keys))
    lines.append('map "$server_name$uri" $%s {\n' % MAP_VAR)
    lines.append("    default 0;\n")
    lines.append("    include %s;\n" % entries_path)
    lines.append("}\n")
    return "".join(lines)


def render_hash(keys, emit=True):
    """The hash-size file. emit=False leaves it empty (the operator sets the
    sizes elsewhere; ours would then be a duplicate)."""
    if not emit:
        return HEADER
    return (HEADER + "map_hash_bucket_size %d;\nmap_hash_max_size %d;\n"
            % (bucket_size_for(keys), max_size_for(keys)))


def render_snippet(response):
    return HEADER + "if ($%s) {\n    return %d;\n}\n" % (MAP_VAR, response)


def _comment_value(value):
    return re.sub(r"[^\w.:+-]", "_", str(value))


def render_entries(blocks, generated_at):
    """blocks: {key: meta}. Sorted, deterministic except the generated stamp."""
    lines = [HEADER, "# entries: %d  generated: %s\n" % (len(blocks), generated_at)]
    for key in sorted(blocks, key=key_bytes):
        meta = blocks[key]
        comment = " ".join("%s=%s" % (k, _comment_value(meta[k]))
                           for k in ("added", "expires", "hits", "clients", "source")
                           if meta.get(k) not in (None, ""))
        lines.append("%s 1;%s\n" % (quote(key), "  # " + comment if comment else ""))
    return "".join(lines)


def mask_generated(text):
    return GENERATED_RE.sub(r"\1-", text or "")


def same_config(a, b):
    return mask_generated(a) == mask_generated(b)


def parse_entries_keys(text):
    """Keys present in an entries file (for drift checks)."""
    keys = []
    for line in (text or "").splitlines():
        m = re.match(r'^"((?:[^"\\]|\\.)*)" 1;', line)
        if m:
            keys.append(re.sub(r"\\(.)", r"\1", m.group(1)))
    return keys

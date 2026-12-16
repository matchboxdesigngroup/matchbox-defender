"""`setup [--enforce]`: create the generated files and wire them into nginx.

Ported from nginx-blocklist. Three steps, each skipped if already satisfied:
  1. write the paths file, the map wrapper and the enforcement snippet;
  2. add `include <conf.d>/*.conf;` to nginx.conf if no include covers it;
  3. with --enforce, add `include <snippet>;` to every http server block of
     every file the running nginx reads.
Every write is backed up, validated with `nginx -t` and rolled back on
failure. nginx is not reloaded: an empty block list changes nothing.
"""

import difflib
import os
import re

from defender import apply, ipblock, nginxgen, ratelimit, sitecap
from defender.common import (EXIT_NO_NGINX, EXIT_OK, EXIT_USAGE, EXIT_VALIDATION,
                             ToolError, env_path, iso, nginx_args, nginx_cmd, run, utcnow)
from defender.nginxconf import glob_match, resolve, split_dump

INCLUDE_RE = re.compile(r"^\s*include\s+([^;]+);", re.M)
# nginx-blocklist's enforcement include; ours goes after it in the same block.
BLOCKLIST_INCLUDE_RE = re.compile(r"[ \t]*include\s+[^;\n]*blocklist\.conf\s*;[^\n]*\n?")


def scan_blocks(text):
    """-> list of (name, open_index, close_index, depth, enclosing names).

    Tracks brace depth and skips comments and quoted strings: enough to find
    `http` and the `server` blocks inside it.
    """
    blocks, stack, token, i, n = [], [], "", 0, len(text)
    while i < n:
        c = text[i]
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c in "\"'":
            i += 1
            while i < n and text[i] != c:
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == "{":
            parts = token.split()
            stack.append((parts[0] if parts else "", i, tuple(f[0] for f in stack)))
            token = ""
        elif c == "}":
            if stack:
                name, open_at, ctx = stack.pop()
                blocks.append((name, open_at, i, len(stack), ctx))
            token = ""
        elif c == ";":
            token = ""
        else:
            token += c
        i += 1
    return blocks


def http_server_blocks(text):
    """(open, close) of each `server` block that is not inside `stream`."""
    return sorted((o, c) for name, o, c, _d, ctx in scan_blocks(text)
                  if name == "server" and "stream" not in ctx)


def find_http_insert_point(text):
    for name, open_at, _c, depth, _ctx in sorted(scan_blocks(text), key=lambda b: b[1]):
        if name == "http" and depth == 0:
            return open_at + 1
    return None


def nginx_prefix():
    args = nginx_args()
    for i, arg in enumerate(args):
        if arg == "-p" and i + 1 < len(args):
            return args[i + 1]
    _code, out, err = run(nginx_cmd("-V"))
    m = re.search(r"--prefix=(\S+)", out + err)
    return m.group(1) if m else "/etc/nginx"


def main_config_path(dump_text):
    args = nginx_args()
    for i, arg in enumerate(args):
        if arg == "-c" and i + 1 < len(args):
            return args[i + 1]
    m = re.search(r"^# configuration file (\S+?):", dump_text or "", re.M)
    return m.group(1) if m else os.path.join(nginx_prefix(), "nginx.conf")


def conf_prefix(dump_text):
    """Directory nginx resolves relative `include` paths against: the main
    config file's directory (nginx's conf_prefix), NOT the `--prefix` from
    `nginx -V`. On Ubuntu those differ (/etc/nginx vs /usr/share/nginx), and
    mixing them up made `include conf.d/*.conf;` look like it covered nothing."""
    return os.path.dirname(main_config_path(dump_text))


def include_patterns(text, prefix):
    for m in INCLUDE_RE.finditer(re.sub(r"#[^\n]*", "", text or "")):
        pattern = m.group(1).strip().strip("\"'")
        yield pattern if os.path.isabs(pattern) else os.path.join(prefix, pattern)


def include_covers(dump_text, target, prefix):
    """Does any include anywhere glob to `target`, however it is spelled?
    (`conf.d/*.conf`, `/etc/nginx/conf.d/*` ... all count, or conf.d would be
    parsed twice and once-only directives would fail as duplicates.)"""
    return any(glob_match(target, p) for p in include_patterns(dump_text, prefix))


def include_sources(dump_text, target, prefix):
    """Every `include` that globs to `target` -> [(file, line, text)]. More
    than one means nginx parses `target` twice, and its once-only directives
    (map_hash_bucket_size) fail as duplicates."""
    found = []
    for path, body in split_dump(dump_text):
        clean = re.sub(r"#[^\n]*", "", body)
        for m in INCLUDE_RE.finditer(clean):
            pattern = m.group(1).strip().strip("\"'")
            if glob_match(target, resolve(pattern, prefix)):
                found.append((path, clean.count("\n", 0, m.start(1)) + 1, m.group(0).strip()))
    return found


def stream_config_files(dump_text, prefix):
    """Files included from inside a `stream { }` block (where `if` is invalid)."""
    sections = split_dump(dump_text)
    patterns = []
    for _path, body in sections:
        for name, o, c, _d, ctx in scan_blocks(body):
            if name == "stream" or "stream" in ctx:
                patterns.extend(include_patterns(body[o:c], prefix))
    return {path for path, _ in sections if any(glob_match(path, p) for p in patterns)}


def add_enforcement(text, snippet_line, ip_line=None):
    """Insert the snippet includes into every http server block lacking them:
    the IP blocklist's first (blocked clients get 444 before anything else),
    then defender's path snippet. -> (new text, number of blocks changed)."""
    ip_re = BLOCKLIST_INCLUDE_RE
    if ip_line:
        # Only an active include of this snippet (or nginx-blocklist's stock
        # path) counts: not a commented-out line, not some ua-blocklist.conf.
        ip_re = re.compile(r"^[ \t]*(?:%s|include\s+(?:/etc/nginx/)?snippets/blocklist\.conf\s*;)"
                           r"[^\n]*\n?" % re.escape(ip_line), re.M)
    updated, count = text, 0
    for open_at, close_at in reversed(http_server_blocks(text)):
        body = text[open_at + 1:close_at]
        m = ip_re.search(body)
        lines = ([ip_line] if ip_line and not m else []) + \
            ([snippet_line] if snippet_line not in body else [])
        if not lines:
            continue
        insert = "".join("\n        # Added by matchbox-defender setup.\n        " + line + "\n"
                         for line in lines)
        point = open_at + 1
        if m and snippet_line not in body:  # after the existing 444 include
            point = open_at + 1 + m.end()
            insert = insert.lstrip("\n")
            if not body[:m.end()].endswith("\n"):
                insert = "\n" + insert
        updated = updated[:point] + insert + updated[point:]
        count += 1
    return updated, count


def cmd_setup(args, out):
    from defender.config import load_config
    cfg = load_config(args)
    apply.require_nginx()
    map_conf, entries, snippet = env_path("MAP_CONF"), env_path("ENTRIES"), env_path("SNIPPET")
    snippet_line = "include %s;" % snippet

    code, dump, err = run(nginx_cmd("-T"))
    if code != 0:
        raise ToolError("cannot read the running configuration (nginx -T exited %d); refusing "
                        "to edit nginx.conf blind" % code, EXIT_NO_NGINX,
                        {"nginx_T": (dump + err).strip()[-2000:]})
    prefix = conf_prefix(dump)
    sources = include_sources(dump, map_conf, prefix)
    if len(sources) > 1:
        raise ToolError(
            "%s is included %d times, so nginx would read it twice and reject it. Keep "
            "one of these includes (the one in nginx.conf) and remove the others: %s"
            % (map_conf, len(sources), "; ".join("%s:%d `%s`" % src for src in sources)),
            EXIT_USAGE, {"includes": ["%s:%d" % (f, n) for f, n, _ in sources]})
    foreign = ipblock.foreign_declarations(dump)
    ip_conf, ip_entries, ip_snippet = ipblock.paths()
    state = apply.load_state()
    blocks = state["blocks"]
    hash_conf = env_path("HASH_CONF")
    external = apply.external_hash_settings(dump, {map_conf, hash_conf})
    generated = {
        entries: nginxgen.render_entries(blocks, iso(utcnow())),
        map_conf: nginxgen.render_wrapper(entries, blocks, emit_hash_settings=False),
        snippet: nginxgen.render_snippet(cfg.response),
    }
    if not external or apply.config_was_read(dump, hash_conf):
        # Emptied, not left stale, once the operator sets the sizes themselves.
        generated[hash_conf] = nginxgen.render_hash(blocks, emit=not external)
    if not foreign:
        # From the defender IP state, or (first run, takeover from the
        # standalone nginx-blocklist) from the entries file nginx reads now.
        ip_list = ipblock.load_state()["entries"]
        generated[ip_entries] = ipblock.render_entries(ip_list, iso(utcnow()))
        generated[ip_conf] = ipblock.render_wrapper(ip_entries)
        generated[ip_snippet] = ipblock.render_snippet()
    else:
        out.warn("NOTE: $%s is already declared in %s (not by defender), so defender leaves IP "
                 "blocking to it and `ip` commands stay unavailable. Remove that declaration "
                 "and re-run setup to hand IP blocks to defender."
                 % (ipblock.GEO_VAR, ", ".join(foreign)))
    planned = {p: t for p, t in generated.items()
               if apply.read_text(p) is None or not nginxgen.same_config(apply.read_text(p), t)}

    edits, notes = {}, {}

    def staged(path):
        return edits[path][1] if path in edits else apply.read_text(path)

    def stage(path, original, candidate, note):
        edits[path] = (edits[path][0] if path in edits else original, candidate)
        notes.setdefault(path, []).append(note)

    main_conf = main_config_path(dump)
    # The rate limit file is written by `rate set`, not here, but it lives in
    # conf.d too and is inert unless nginx reads that directory.
    targets = [map_conf] + ([ip_conf] if not foreign else []) + [ratelimit.conf_path(),
                                                                 sitecap.conf_path()]
    staged_includes = set()
    for target in targets:
        if apply.config_was_read(dump, target) or include_covers(dump, target, prefix):
            continue
        line = "include %s/*.conf;" % os.path.dirname(target)
        original = staged(main_conf)
        if original is None:
            raise ToolError("cannot read %s" % main_conf, EXIT_USAGE)
        if line in staged_includes:
            continue  # already staged for the other file in the same directory
        staged_includes.add(line)
        point = find_http_insert_point(original)
        if point is None:
            raise ToolError("no top-level `http { ... }` block in %s; add `%s` inside it by hand"
                            % (main_conf, line), EXIT_USAGE)
        stage(main_conf, original, original[:point] + "\n    # Added by matchbox-defender setup.\n    "
              + line + "\n" + original[point:], "conf.d include")

    # After the conf.d include, so this lands above it: the sizes must precede
    # every `map` in http, or nginx rejects them as duplicates.
    if not external and not (apply.config_was_read(dump, hash_conf)
                             or include_covers(dump, hash_conf, prefix)):
        original = staged(main_conf)
        point = find_http_insert_point(original or "")
        if point is None:
            raise ToolError("no top-level `http { ... }` block in %s; add `include %s;` at its "
                            "top by hand" % (main_conf, hash_conf), EXIT_USAGE)
        stage(main_conf, original, original[:point] + "\n    # Added by matchbox-defender setup "
              "(must stay above every map).\n    include %s;\n" % hash_conf + original[point:],
              "map_hash include")

    if args.enforce:
        streams = stream_config_files(dump, prefix)
        for path, _ in split_dump(dump):
            if path in generated or path in streams:
                continue
            if args.only and not any(glob_match(path, g) for g in args.only):
                continue
            original = staged(path)
            if original is None:
                continue
            updated, n = add_enforcement(original, snippet_line,
                                         None if foreign else "include %s;" % ip_snippet)
            if n:
                stage(path, original, updated, "+%d server block%s" % (n, "" if n == 1 else "s"))
    elif apply.enforcement_present(dump) is False:
        out.warn("NOTE: no server block acts on $%s yet, so nothing will be blocked. "
                 "Re-run with --enforce, or add `%s` to your server blocks."
                 % (nginxgen.MAP_VAR, snippet_line))

    payload = {"action": "setup", "nginx_conf": main_conf, "generated": sorted(planned),
               "edited": sorted(edits), "enforce": bool(args.enforce), "changed": False,
               "dry_run": bool(args.dry_run)}
    if not planned and not edits:
        out.say("Everything is already in place; nothing to do.")
        payload["reason"] = "already configured"
        out.emit(payload)
        return EXIT_OK

    diff = "".join(
        "".join(difflib.unified_diff((apply.read_text(p) or "").splitlines(True),
                                     t.splitlines(True), p + " (current)", p + " (candidate)"))
        for p, t in sorted(planned.items())) + "".join(
        "".join(difflib.unified_diff(o.splitlines(True), c.splitlines(True),
                                     p + " (current)", p + " (candidate)"))
        for p, (o, c) in sorted(edits.items()))
    payload["diff"] = diff
    if edits:
        out.say("Files to edit (%d):" % len(edits))
        for path in sorted(edits):
            link = " -> %s" % os.path.realpath(path) if os.path.islink(path) else ""
            out.say("  %s%s  (%s)" % (path, link, ", ".join(notes[path])))
        out.say("")

    if args.dry_run:
        out.say(diff)
        code, output = apply.validate_standalone(
            nginxgen.render_wrapper(entries, blocks, emit_hash_settings=not external),
            generated[entries], generated[snippet])
        if code == 0 and not foreign:
            code, output = apply.validate_standalone(
                generated[ip_conf], generated[ip_entries], generated[ip_snippet])
        payload.update(nginx_t_exit=code, nginx_t=output)
        out.say("nginx -t (generated files, standalone): %s" % ("ok" if code == 0 else "FAILED"))
        out.say("Dry run: nothing was written.")
        out.emit(payload)
        return EXIT_OK if code == 0 else EXIT_VALIDATION

    apply.require_root()
    with apply.Lock():
        # The paths file must exist before the wrapper that includes it is parsed.
        order = {}
        for first in (entries, ip_entries):
            if first in planned:
                order[first] = planned[first]
        order.update({p: t for p, t in planned.items() if p not in order})
        order.update({p: c for p, (_o, c) in sorted(edits.items())})
        payload["nginx_t"], _ = apply.commit(order)
    payload["changed"] = True
    out.say(diff)
    out.say("nginx -t passes. nginx was not reloaded; nothing is blocked until a block is added.")
    out.emit(payload)
    return EXIT_OK

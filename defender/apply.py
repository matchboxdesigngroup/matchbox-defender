"""The single mutation path: render, validate, commit, verify, reload.

Adapted from nginx-blocklist: nothing reaches the running nginx unless
`nginx -t` passes, every write is backed up and rolled back on failure, and
`nginx -T` must show that nginx actually reads the files before we reload.
"""

import datetime
import difflib
import fcntl
import json
import os
import re
import shutil
import stat
import tempfile
import time

from defender import nginxgen
from defender.common import (EXIT_NO_NGINX, EXIT_NOT_ROOT, EXIT_OK, EXIT_USAGE,
                             EXIT_VALIDATION, ToolError, env_path, iso, nginx_cmd,
                             parse_iso, run, skip_root_check, utcnow)

BACKUP_KEEP = 20


# ---------------------------------------------------------------- state

def state_dir():
    return env_path("STATE_DIR")


def state_path():
    return os.path.join(state_dir(), "state.json")


def default_state():
    return {"version": 1, "blocks": {}, "last_reload_epoch": None,
            "reload_count": 0, "pending_reload": False}


def load_state():
    try:
        with open(state_path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return default_state()
    except (OSError, ValueError) as exc:
        raise ToolError("cannot read state %s: %s" % (state_path(), exc), EXIT_USAGE)
    state = default_state()
    state.update(data if isinstance(data, dict) else {})
    if not isinstance(state.get("blocks"), dict):
        state["blocks"] = {}
    return state


def save_state(state):
    os.makedirs(state_dir(), exist_ok=True)
    write_atomic(state_path(), json.dumps(state, indent=2, sort_keys=True) + "\n", follow=False)


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as fh:
            return fh.read()
    except OSError:
        return None


# ---------------------------------------------------------------- files

def write_atomic(path, text, follow=True):
    """Replace `path` atomically, following symlinks and keeping mode/owner."""
    target = os.path.realpath(path) if follow else path
    directory = os.path.dirname(target) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".matchbox-defender.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write(text)
        try:
            existing = os.stat(target)
        except OSError:
            os.chmod(tmp, 0o644)
        else:
            os.chmod(tmp, stat.S_IMODE(existing.st_mode))
            try:
                os.chown(tmp, existing.st_uid, existing.st_gid)
            except (OSError, AttributeError):
                pass
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def backup_existing(paths):
    """Copy the current files aside. Returns {path: backup path or None}."""
    root = os.path.join(state_dir(), "backups")
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    directory, n = os.path.join(root, stamp), 1
    while os.path.exists(directory):
        directory, n = os.path.join(root, "%s-%d" % (stamp, n)), n + 1
    os.makedirs(directory)
    saved = {}
    for path in paths:
        if os.path.isfile(path):
            copy = os.path.join(directory, os.path.basename(path))
            shutil.copy2(path, copy)
            saved[path] = copy
        else:
            saved[path] = None
    return saved


def prune_backups(keep=BACKUP_KEEP):
    root = os.path.join(state_dir(), "backups")
    try:
        names = sorted((n for n in os.listdir(root) if os.path.isdir(os.path.join(root, n))),
                       reverse=True)
    except OSError:
        return
    for name in names[keep:]:
        shutil.rmtree(os.path.join(root, name), ignore_errors=True)


def nginx_test():
    code, out, err = run(nginx_cmd("-t"))
    return code, (out + err).strip()


def restore(saved):
    """Put the previous files back (or remove ours where there were none)."""
    for path, backup in saved.items():
        if backup is None:
            try:
                os.unlink(path)
            except OSError:
                pass
        else:
            shutil.copy2(backup, os.path.realpath(path))
    return nginx_test()


def commit(files):
    """Back up, write, `nginx -t`, and roll back on failure. -> (output, saved)."""
    saved = backup_existing(list(files))
    for path, text in files.items():
        write_atomic(path, text)
    code, output = nginx_test()
    if code == 0:
        prune_backups()
        return output, saved
    recheck, recheck_out = restore(saved)
    detail = {"nginx_t": output, "restore_verified": recheck == 0,
              "restore_nginx_t": recheck_out}
    if recheck != 0:
        raise ToolError("nginx -t failed and the restored configuration ALSO fails; "
                        "nginx was not reloaded but needs manual attention",
                        EXIT_VALIDATION, detail)
    raise ToolError("nginx -t rejected the generated configuration; rolled back, "
                    "not reloaded", EXIT_VALIDATION, detail)


class Lock:
    """Advisory lock so two runs cannot interleave write and validate."""

    def __enter__(self):
        os.makedirs(state_dir(), exist_ok=True)
        self.handle = open(os.path.join(state_dir(), "lock"), "w")
        fcntl.flock(self.handle, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.handle, fcntl.LOCK_UN)
        self.handle.close()
        return False


def wait_for_reload_window(state, interval, out):
    epoch = state.get("last_reload_epoch")
    if interval <= 0 or not isinstance(epoch, (int, float)):
        return 0.0
    remaining = min(interval - (time.time() - epoch), interval)
    if remaining <= 0:
        return 0.0
    out.say("Waiting %.1fs for the minimum reload interval (%ds)." % (remaining, interval))
    time.sleep(remaining)
    return remaining


# ---------------------------------------------------------------- nginx checks

def config_was_read(dump_text, path):
    """True/False, or None if there is no dump to tell from."""
    if not dump_text:
        return None
    return ("# configuration file %s:" % path) in dump_text


ENFORCE_RE = re.compile(r"if\s*\(\s*\$%s\s*\)" % nginxgen.MAP_VAR)


def enforcement_present(dump_text):
    if not dump_text:
        return None
    return bool(ENFORCE_RE.search(dump_text))


HASH_DIRECTIVE_RE = re.compile(
    r"""(?:^|[;{}])\s*(map_hash_bucket_size|map_hash_max_size)\s+["']?(\d+)["']?\s*;""", re.M)


def external_hash_settings(dump_text, own_paths):
    """map_hash_* directives set by files other than ours. -> {name: int}."""
    if isinstance(own_paths, str):
        own_paths = {own_paths}
    from defender.nginxconf import split_dump
    found = {}
    for path, text in split_dump(dump_text or ""):
        if path in own_paths:
            continue
        for m in HASH_DIRECTIVE_RE.finditer(re.sub(r"#[^\n]*", "", text)):
            found[m.group(1)] = int(m.group(2))
    return found


def hash_plan(dump_text, blocks):
    """Where the map_hash_* sizes go -> (external, hash_conf_text or None, wrapper_emits).

    nginx fixes the sizes at the first `map` it parses, so they must come before
    every map in http: setup includes HASH_CONF at the top of the http block.
    Without that include (an older setup) they stay in the wrapper, which only
    works when no other map is parsed first."""
    external = external_hash_settings(dump_text, {env_path("MAP_CONF"), env_path("HASH_CONF")})
    if config_was_read(dump_text, env_path("HASH_CONF")):
        # Empty when the operator sets them: ours would be a duplicate.
        return external, nginxgen.render_hash(blocks, emit=not external), False
    if external:
        return external, None, False
    return external, None, True


def soft_dump():
    code, out, _ = run(nginx_cmd("-T"))
    return out if code == 0 else ""


def nginx_running():
    pid_dump = run(["ps", "-eo", "cmd"], timeout=10)
    return pid_dump[0] == 0 and "nginx: master process" in pid_dump[1]


def require_nginx():
    code, _, err = run(nginx_cmd("-v"))
    if code == 127:
        raise ToolError("nginx not found (%s); install it or set MATCHBOX_DEFENDER_NGINX_BIN"
                        % env_path("NGINX_BIN"), EXIT_NO_NGINX)


def require_root():
    if os.geteuid() != 0 and not skip_root_check():
        raise ToolError("must run as root: this writes nginx config and reloads nginx",
                        EXIT_NOT_ROOT)


def validate_standalone(wrapper_text, entries_text, snippet_text):
    """`nginx -t` the candidate files in a throwaway http context (for --dry-run)."""
    d = tempfile.mkdtemp(prefix="matchbox-defender-check.")
    try:
        entries = os.path.join(d, "paths.conf")
        write_atomic(entries, entries_text, follow=False)
        wrapper = os.path.join(d, "wrapper.conf")
        write_atomic(wrapper, re.sub(r"(\binclude\s+)\S+;", lambda m: m.group(1) + entries + ";",
                                     wrapper_text), follow=False)
        snippet = os.path.join(d, "snippet.conf")
        write_atomic(snippet, snippet_text, follow=False)
        main = os.path.join(d, "nginx.conf")
        write_atomic(main, (
            "pid {d}/nginx.pid;\nerror_log {d}/error.log emerg;\nevents {{}}\nhttp {{\n"
            "  access_log off;\n  client_body_temp_path {d}; proxy_temp_path {d};\n"
            "  fastcgi_temp_path {d}; uwsgi_temp_path {d}; scgi_temp_path {d};\n"
            "  include {w};\n  server {{ server_name defender.invalid; include {s}; }}\n}}\n"
        ).format(d=d, w=wrapper, s=snippet), follow=False)
        # No `-e`: it only exists from nginx 1.19.5 (Ubuntu 22.04 ships 1.18).
        code, out, err = run([env_path("NGINX_BIN"), "-t", "-p", d, "-c", main])
        return code, (out + err).strip()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------- the apply path

def make_block(host, path, duration, now, hits=None, clients=None, source="", reason="",
               repeat=None):
    """A block record; raises ToolError if the key cannot be written safely."""
    try:
        nginxgen.check_key(host, path)
    except nginxgen.KeyError_ as exc:
        raise ToolError("cannot block %s%s: %s" % (host, path, exc), EXIT_USAGE)
    rec = {"host": host, "path": path, "added": iso(now), "duration": duration,
           "expires": iso(now + datetime.timedelta(seconds=duration)) if duration else None,
           "hits": hits, "clients": clients, "source": source, "reason": reason}
    if repeat:
        rec["repeat"] = repeat
    return rec


def expired_keys(blocks, now):
    out = []
    for key, meta in blocks.items():
        exp = parse_iso(meta.get("expires"))
        if exp is not None and exp <= now:
            out.append(key)
    return out


def _cap_check(cfg, blocks, new_keys, force):
    """block.max_paths caps paths blocked at once. It is documented as applying
    per host and in total; with one value the total bound implies the per-host
    one, so a single check covers both."""
    if force or not new_keys:
        return
    if len(blocks) > cfg.max_paths:
        raise ToolError("refusing: %d paths would be blocked, over block.max_paths=%d "
                        "(use --force to override)" % (len(blocks), cfg.max_paths), EXIT_USAGE)


def apply_blocks(cfg, out, add=(), remove=(), flush=False, dry_run=False, force=False,
                 defer=False, action="apply", now=None, source="manual", reason=""):
    """apply_blocks plus the audit log: block/unblock/expire on success,
    apply_failed when nginx rejected or could not load the change."""
    from defender import events
    try:
        result = _apply_blocks(cfg, out, add, remove, flush, dry_run, force, defer, action, now)
    except ToolError as exc:
        if exc.exit_code in (EXIT_VALIDATION, EXIT_NO_NGINX) and not dry_run:
            events.emit("apply_failed", source=source, reason="%s: %s" % (action, exc.message))
        raise
    if not dry_run:
        events.log_apply_result(result, cfg, source, reason,
                                blocks={r["host"] + r["path"]: r for r in add})
    return result


def _apply_blocks(cfg, out, add=(), remove=(), flush=False, dry_run=False, force=False,
                  defer=False, action="apply", now=None):
    """Change the block set and make it live. Returns a result dict.

    add: block records from make_block. remove: map keys. Expired blocks are
    always dropped. Raises ToolError (exit 1/2/3/4) on refusal or failure.
    """
    require_nginx()
    now = now or utcnow()
    state = load_state()
    blocks = dict(state["blocks"])
    expired = expired_keys(blocks, now)
    for key in expired:
        del blocks[key]
    if flush:
        remove = list(blocks)
    removed = [k for k in remove if blocks.pop(k, None) is not None]
    added, extended = [], []
    for rec in add:
        key = nginxgen.map_key(rec["host"], rec["path"])
        old = blocks.get(key)
        if old is None:
            blocks[key] = dict(rec)
            added.append(key)
        else:  # re-detected while blocked: keep the original add time, extend
            merged = dict(old)
            if rec.get("expires") is None or (old.get("expires") and rec["expires"] > old["expires"]):
                merged["expires"] = rec.get("expires")
            for k in ("hits", "clients"):
                if rec.get(k) is not None:
                    merged[k] = rec[k]
            blocks[key] = merged
            extended.append(key)
    _cap_check(cfg, blocks, added, force)

    map_conf, entries_path, snippet = (env_path("MAP_CONF"), env_path("ENTRIES"),
                                       env_path("SNIPPET"))
    dump = soft_dump()
    external, hash_text, wrapper_emits = hash_plan(dump, blocks)
    need = nginxgen.bucket_size_for(blocks)
    if external.get("map_hash_bucket_size", need) < need and not force:
        raise ToolError("map_hash_bucket_size %d is set elsewhere in the nginx config but "
                        "the longest blocked key needs %d; raise it or remove it so "
                        "matchbox-defender can manage it"
                        % (external["map_hash_bucket_size"], need), EXIT_USAGE)
    files = {
        map_conf: nginxgen.render_wrapper(entries_path, blocks, emit_hash_settings=wrapper_emits),
        entries_path: nginxgen.render_entries(blocks, iso(now)),
        snippet: nginxgen.render_snippet(cfg.response),
    }
    if hash_text is not None:
        files[env_path("HASH_CONF")] = hash_text
    current = {p: read_text(p) for p in files}
    changed = {p: t for p, t in files.items()
               if current[p] is None or not nginxgen.same_config(current[p], t)}
    diff = "".join("".join(difflib.unified_diff(
        (current[p] or "").splitlines(True), files[p].splitlines(True),
        fromfile=p + " (current)", tofile=p + " (candidate)")) for p in changed)
    result = {"action": action, "added": added, "extended": extended, "removed": removed,
              "expired": expired, "count": len(blocks), "changed": bool(changed),
              "reloaded": False, "deferred": defer, "dry_run": dry_run, "diff": diff}

    if not changed and not state.get("pending_reload"):
        if (added or extended or expired or removed) and not dry_run:
            require_root()
            state["blocks"] = blocks
            save_state(state)
        result["reason"] = "already in effect"
        return result

    if dry_run:
        # Standalone there is no earlier map, so the sizes can sit in the wrapper.
        code, output = validate_standalone(
            nginxgen.render_wrapper(entries_path, blocks, emit_hash_settings=not external),
            files[entries_path], files[snippet])
        result.update(validated=code == 0, nginx_t=output)
        if code != 0:
            raise ToolError("candidate config fails nginx -t (dry run, nothing written)",
                            EXIT_VALIDATION, {"nginx_t": output})
        return result

    require_root()
    if not defer and not nginx_running():
        raise ToolError("nginx does not appear to be running; refusing to change config "
                        "that cannot be reloaded", EXIT_NO_NGINX)
    with Lock():
        waited = 0.0 if (defer or force) else wait_for_reload_window(state, cfg.reload_interval, out)
        saved = {}
        if changed:
            result["nginx_t"], saved = commit(changed)
        state["blocks"] = blocks
        if defer:
            state["pending_reload"] = True
            save_state(state)
            result["pending_reload"] = True
            return result
        dump = soft_dump()
        for path in (map_conf, entries_path):
            if config_was_read(dump, path) is False:
                restore(saved)
                raise ToolError("%s is not read by the running nginx, so nothing would be "
                                "blocked; run `matchbox-defender setup`. Nothing was changed."
                                % path, EXIT_NO_NGINX)
        enforcing = enforcement_present(dump)
        if enforcing is False and not force:
            restore(saved)
            raise ToolError("no server block includes %s, so blocked paths would still be "
                            "served; run `matchbox-defender setup --enforce`. Nothing was "
                            "changed." % snippet, EXIT_NO_NGINX)
        code, rout, rerr = run(nginx_cmd("-s", "reload"))
        if code != 0:
            state["pending_reload"] = True
            save_state(state)
            raise ToolError("nginx -t passed but `nginx -s reload` failed; the new config is "
                            "on disk, running workers still have the old one",
                            EXIT_VALIDATION, {"reload_output": (rout + rerr).strip()})
        state.update(last_reload_epoch=time.time(), pending_reload=False,
                     reload_count=int(state.get("reload_count") or 0) + 1)
        save_state(state)
    result.update(reloaded=True, waited_seconds=round(waited, 2),
                  enforcement_present=enforcing)
    return result


def cmd_apply(args, out):
    """Make everything on disk live: path blocks, and IP blocks once setup
    has created their files (a drifted IP list is rewritten first, staged,
    so the one reload below covers both)."""
    from defender import ipblock
    from defender.config import load_config
    cfg = load_config(args)
    ip_result = ipblock.sync_files(cfg, out, dry_run=args.dry_run, force=args.force)
    result = apply_blocks(cfg, out, dry_run=args.dry_run, force=args.force)
    if ip_result is not None:
        result["ip"] = ip_result
        if args.dry_run:
            out.say(ip_result["diff"])
    if args.dry_run:
        out.say(result["diff"] or "(no change)")
        out.say("nginx -t (candidate, standalone): ok. Dry run: nothing written.")
    elif result["reloaded"]:
        out.say("%d path%s blocked. Reloaded." % (result["count"], "" if result["count"] == 1 else "s"))
    else:
        out.say("No change: %d path%s blocked." % (result["count"], "" if result["count"] == 1 else "s"))
    out.emit(result)
    return EXIT_OK

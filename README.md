# matchbox-defender

Watches nginx access logs on a Matchbox server and, when the same path on a
site collects a burst of 404/410 responses, configures nginx to answer that
path with a 4xx itself for a set time. nginx answers before PHP is touched, so
a flood of requests for dead pages costs nothing.

Companion to [nginx-blocklist](https://github.com/matchboxdesigngroup/nginx-blocklist)
and [nginx-ratelimit](https://github.com/matchboxdesigngroup/ratectl): same
flags, same exit codes, same validate-then-commit discipline. Python 3.10+,
standard library only.

## Status

V1 in progress. See the tracking issue (#1). Every subcommand is registered
but most are still stubs.

## Install

```sh
sudo install -d /usr/local/lib/matchbox-defender
sudo cp -r defender /usr/local/lib/matchbox-defender/
sudo install -m 0755 bin/matchbox-defender /usr/local/bin/matchbox-defender
```

## Configuration

`/etc/matchbox-defender/defender.conf` (INI; override with `--config` or
`MATCHBOX_DEFENDER_CONFIG`). A missing file means all defaults, and every key
is optional. `matchbox-defender config show` prints the effective config and
`matchbox-defender config check` validates it (exit 1 on error) and reports
access logs that map to no site or to several.

```ini
[detect]
statuses = 404 410        ; codes that count toward a path's total (499 is handled by count_499)
threshold = 5             ; this many qualifying responses...
window = 60s              ; ...inside this sliding window triggers a block
min_clients = 1           ; distinct client IPs required
ignore_query = true
count_499 = conditional   ; off | conditional

[block]
duration = 6h
response = 404            ; 403 404 410 444
max_paths = 500
max_new_per_minute = 50
reload_interval = 10s

[guards]
recent_success_window = 1h
state_change_after = 5
never_block = / /wp-admin/* /wp-login.php /wp-json/* /xmlrpc.php /robots.txt /favicon.ico /.well-known/*

[logs]
access = /var/log/nginx/*access.log
error = /var/log/nginx/*error.log
format = combined
host_from = nginx         ; nginx | filename | $variable
host_regex = ^(?P<host>.+?)[.-]access\.log$
```

`never_block` entries are shell globs on the normalised path, optionally
scoped to one site as `host:/glob`.

**Site attribution.** The `combined` format has no host field, so with
`host_from = nginx` each access log is mapped to its site from `nginx -T`:
the `access_log` in each `server` block is paired with that block's first
`server_name` (what `$server_name` holds). A log written by several sites, or
by none, is reported and skipped, never treated as all sites. With
`host_from = filename` the site comes from the log filename via `host_regex`.

## Log parsing

Access logs are read in nginx's `combined` format by default, or any
`log_format` string set in `[logs] format`. Plain and `.gz` files are read;
lines that do not match are counted and skipped. Paths are normalised exactly
as nginx builds `$uri` (query dropped, `%XX` decoded once with `%2F` becoming
`/`, slashes merged, `.`/`..` resolved), checked against nginx 1.24.

## How blocks reach nginx

Three generated files, each rewritten whole (same split as nginx-blocklist):

| File | Context | Contents |
|------|---------|----------|
| `/etc/nginx/conf.d/matchbox-defender.conf` | http | `map "$server_name$uri" $defender_block { default 0; include ...paths.conf; }` plus `map_hash_*` sizes |
| `/etc/nginx/matchbox-defender-paths.conf` | inside the map only | one `"host/path" 1;` line per block, sorted |
| `/etc/nginx/snippets/matchbox-defender.conf` | server | `if ($defender_block) { return 404; }` |

`map` is http-context and `return` is server-context, so they cannot share a
file; the paths file lives outside `conf.d` because `include conf.d/*.conf`
would also read it at http level, where a bare `"key" 1;` is a syntax error.
Every change is backed up (20 kept under `/var/lib/matchbox-defender/backups`),
written atomically, checked with `nginx -t`, rolled back on failure (exit 2),
and confirmed with `nginx -T` (both files read, some server block acting on
`$defender_block`) before `nginx -s reload`. Expired blocks are dropped on
every apply. `matchbox-defender apply` reloads if the files on disk are ahead
of nginx.

Verified against nginx 1.24 by `tests/integration.sh`:

- **Keys are `$server_name$uri`.** `www.` and bare-domain requests to one
  server block share a block, and a spoofed `Host` header cannot dodge it.
  Server blocks whose first `server_name` is a regex are reported and not
  blocked.
- **Quoting.** Keys are double-quoted with only `\` and `"` escaped; `;`,
  `{`, `$`, spaces, `'` and a leading `~` are then literal. Paths with control
  bytes are refused. A fuzz test blocks 60 random-byte paths, `nginx -t`
  passes, and each matches literally.
- **`map_hash_bucket_size`.** nginx's default (64) fails on keys longer than
  about 50 bytes, so the wrapper sets `map_hash_bucket_size` (power of two that
  fits the longest key) and `map_hash_max_size` before the map. 500 keys of
  1,000-character paths need 2048 and apply cleanly. Keys over 2,000 bytes are
  refused. If the operator sets `map_hash_bucket_size` elsewhere, defender
  stops emitting it and refuses keys that would not fit.
- **The server-level `if` runs before location matching**, so a blocked path
  never reaches `try_files` or the upstream; static files and
  `/.well-known/` are unaffected. The access log records the defender status.
- **Normalisation matches**: `//shop/./x/../vst%2Dbaskets/` hits the block for
  `/shop/vst-baskets/`, and query strings are ignored.
- A missing paths file is `[emerg]`, so flushing empties it and never removes it.

## Setup

```sh
sudo matchbox-defender setup --enforce --dry-run   # preview
sudo matchbox-defender setup --enforce
```

`setup` creates the three generated files (empty block list) and adds
`include /etc/nginx/conf.d/*.conf;` to nginx.conf unless an include already
covers it in any spelling (`conf.d/*.conf`, `/etc/nginx/conf.d/*`, ...), so
conf.d is never parsed twice. `--enforce` also adds
`include /etc/nginx/snippets/matchbox-defender.conf;` to every http `server`
block in every file the running nginx reads (from `nginx -T`): idempotent,
following symlinks so `sites-enabled` links survive, keeping mode and
ownership, skipping `stream` servers. Where a block already includes
nginx-blocklist's snippet, defender's include goes right after it, so a
blocked client still gets 444 first. `--only GLOB` (repeatable) narrows the
files edited. Every edit is backed up, `nginx -t`-validated and rolled back on
failure; nginx is not reloaded. **A site enabled later is unprotected until
`setup --enforce` is run again** (`check` reports uncovered server blocks).

## Manual commands

| Command | What it does |
|---------|--------------|
| `block HOST PATH... [--ttl 6h] [--reason TEXT]` | block by hand; paths are normalised like `$uri`; `never_block` matches are refused unless `--force` |
| `unblock HOST PATH... [--pin]` (`rm`, `remove`) | remove blocks; `--pin` keeps the detector off those paths for `block.duration` |
| `list [--host H]` (`ls`) | host, path, added, expiry, hits, clients, source (`auto`/`manual`), reason |
| `test URL` / `test HOST PATH` | is it blocked, by which entry, and would the detector block it (guards) |
| `prune` | drop expired entries, one reload |
| `flush --yes` | remove every block (empties the paths file, never deletes it) |
| `status` | counts per site, next expiry, last reload, pending reload, drift between state and file, whether nginx reads the files, watch heartbeat |

`HOST` is the site's first `server_name`. A `*` host is rejected: an entry
without a host would block that path on every site, including real pages.

## Audit log

Every block, unblock, expiry, near miss (`suppressed`), circuit-breaker trip,
failed apply and config reload is appended as one JSON line to
`/var/log/matchbox-defender/events.log` (fields: `ts`, `event`, `host`,
`path`, `hits`, `clients`, `window`, `duration`, `source`, `reason`,
`observe`, `defender_version`). Writes use `O_APPEND` with one `write()` per
line under 4 KiB, so concurrent writers never interleave. Rotation:
`contrib/logrotate/matchbox-defender`. Wazuh decoder and rules (alerts on
`block`, high-level on `circuit_breaker` and `apply_failed`):
`contrib/wazuh/`.

## Diagnostics

`matchbox-defender check` reports OK / WARN / FAIL (any FAIL exits 2) for:
nginx installed and running; the three generated files exist and are read by
nginx; **every http server block enforces blocks** (uncovered blocks listed as
`file:line`); config valid; every log glob matches a readable file; at least
90% of recent access-log lines parse with `logs.format` (a sample line is
printed otherwise, since a mismatch means the detector sees nothing); each
access log yields a site; blocked paths that served 2xx/3xx recently (a block
on a real page?); `map_hash_bucket_size` headroom; state and paths file in
sync; and the watch daemon's unit and heartbeat.

## Replaying logs: `analyze`

```sh
matchbox-defender analyze                                   # the configured logs
matchbox-defender analyze site-access.log.2.gz --error site-error.log \
    --since 2026-12-08T14:00 --until 2026-12-08T15:00 --threshold 8 --window 2m
matchbox-defender --json analyze ...                        # JSON lines
```

Streams one or more access logs (plain or `.gz`, interleaved by timestamp)
through the same Detector `watch` uses and reports each block decision (time,
site, path, hits, distinct clients, user agents), suppressed near misses with
their reason, paths whose state changed, top 4xx paths per site, and, from
error logs, upstream failures per path and per minute (which paths were
tying up PHP workers). Any config key can be overridden: `--threshold`,
`--window`, `--min-clients`, `--statuses`, `--count-499`, `--duration`,
`--recent-success-window`, `--state-change-after`, `--max-new-per-minute`,
`--max-paths`, `--format`, or `--set section.key=value`. Logs are attributed
to sites as `watch` does (falling back to filenames when `nginx -T` is
unavailable, or `--site FILE=HOST`). Nothing touches nginx and root is not
needed unless `--apply` is given, which blocks the decided paths through the
normal apply engine.

The synthetic incident fixture (`tests/fixtures/incident/`, regenerated by
`tests/make_fixtures.py`) matches the published Blueprint Coffee numbers; with
default settings all 30 dead paths are blocked 32 to 53 seconds after the
flood starts.

## The watch daemon

```sh
sudo install -m 0644 contrib/systemd/matchbox-defender.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now matchbox-defender
```

`watch` follows every log matching `logs.access` like `tail -F` (polling
5 times a second; rotation by inode change and by truncation, new files under
the glob, files disappearing), feeds the Detector, and applies decisions in
batches, at most one reload per `reload_interval`. Expired blocks are pruned
on schedule, so no prune timer is needed while it runs.

- **Startup backfill.** Before following, it reads `recent_success_window`
  (1h) of history from every log, including the previous rotation
  (`access.log.1`, or `access.log.1.gz`), stopping at the cutoff (binary search
  in plain files). Backfilled records seed success memory and 404 runs; only
  records inside the current `window` can trigger blocks, so an old flood does
  not block anything on startup. `--backfill DURATION` overrides it,
  `--backfill 0` disables it.
- **On-demand lookup.** If a path is about to be blocked, the detector has no
  success memory for it and LRU evictions have happened, the current and
  previous log are scanned (one batched pass, capped at 3s) for a recent
  2xx/3xx before blocking.
- `--observe` logs every decision as "would block" (and an `observe: true`
  event) and changes nothing: the first rollout step on every server.
- SIGTERM/SIGINT exit cleanly; SIGHUP (`systemctl reload`) re-reads the config
  (a bad config keeps the old one) and the site map.
- Logs are one line per event on stderr (journald); a heartbeat is written to
  `/var/lib/matchbox-defender/watch.heartbeat` every 30s for `status`/`check`.
- A failed apply is logged and retried with backoff; the circuit breaker stops
  new blocks with a loud log line and a `circuit_breaker` event until it clears.

Resource use, measured with `tests/loadgen.py` at 1,000 lines/s:
under 1% of one core and about 24 MB RSS (budget: 5% and 150 MB).

## Global flags

`--dry-run`, `--quiet`, `--json`, `--force`, `--config PATH`. Accepted before
or after the subcommand.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | ok, or nothing to do |
| 1 | usage error, or refused by a safety guard |
| 2 | nginx validation failed and the config was rolled back |
| 3 | not root |
| 4 | nginx not installed, not running, or not wired up |

## Testing

```sh
tests/run-all.sh
```

Every path and the nginx binary can be overridden with `MATCHBOX_DEFENDER_*`
environment variables (see `defender/common.py`), so tests run without root.

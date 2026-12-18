# Changelog

## Unreleased

- **Dashboard "would block"** now counts every decision a detector logged in
  observe mode: client blocks (`ip_block`), site caps (`site_cap`) and rate
  level changes (`rate_level`) as well as path blocks. It used to count path
  blocks only, so a server whose path detector enforces while the client,
  signature or load detectors observe showed no would-block events. Events
  are labelled "would block client", "would cap site" and "would change
  rate"; filtering on `ip_block`, `site_cap` or `rate_level` alone now shows
  only the ones that took effect, like `block`. `suppressed` is not counted.

- **Log parsing**: `logs.format = combined` now also accepts extra
  `key="value"` fields between the byte count and the referrer (for example
  `calendar_match="0" limit="-"` on some SpinupWP servers). Such sites used to
  fail the `format` check and were invisible to the detector. The README now
  explains how to set `logs.format` for a custom nginx `log_format`.

- **New dashboard app**: the dashboard is now a React app built with the
  Astryx design system (Vite, TypeScript; source in `dashboard/`, prebuilt
  into `defender_server/static/app/`, so installs still need no Node). Same
  pages and actions; it uses only the `/api/ui/` JSON API. The server-rendered
  HTML pages are gone (CSV/NDJSON exports stay). Page URLs are unchanged, and
  unknown pages show the app's not-found page. The CSP now allows inline
  styles, which Astryx injects at runtime; scripts are still `'self'` only.

- **Dashboard JSON API** (`/api/ui/`): every dashboard page and action as
  JSON for the browser app: session, login/logout, overview, agents,
  enrollment tokens, agent detail, remote commands, events, managed config
  and versions, fleet blocks, audit. Session cookie auth; POSTs must be same-origin JSON
  with the CSRF token in `X-CSRF-Token`.

- **Fleet IP blocks** (`[fleet]`): with `share = true` a server's automatic
  IP blocks are marked `shared` and the dashboard relays them to every server
  with `mode = observe|enforce` (default `off`), which applies them as
  `fleet` blocks for `fleet.duration` (1h, never past the original) through
  the usual guards, breaker and observe mode. Fleet blocks never escalate or
  re-share. `ip add --share` shares a manual block. New dashboard page
  **Fleet blocks** lists them and can stop sharing one.

- **Client exclusions and burst windows**: `clients.ignore` lists error
  responses that never count (`[STATUS:]GLOB`; defaults cover the block
  editor's wp-json 401/404s, `/.well-known/` and known front-end bug URLs).
  New short-window rules `dynamic_burst` (60) and `abandon_burst` (20 499s)
  within `burst_window` (10s). 499s count toward the error rate.

- **PHP-FPM saturation signal** (`logs.fpm`, default
  `/var/log/php*-fpm.log`): `watch` follows FPM's log and feeds "reached
  pm.max_children" (holds the site at the trigger for two sustain periods)
  and "seems busy" (at most half a trigger) to the load controller, mapping
  a pool to its site by name, or a shared pool to its busiest site.

- **Error-log client signals**: `watch` follows `logs.error` and blocks a
  client refused by a `deny` rule `clients.deny_threshold` (20) times in
  `deny_window` (120s), or shed by `limit_req` `limit_req_threshold` (30)
  times in `limit_req_window` (60s). Site cap zones are left out. Same mode,
  guards and breaker as the other client rules.

- **Probe signatures** (`[signatures]`): block clients on WordPress probes
  the counters miss: `login` (POST wp-login.php/xmlrpc.php, 10 in 30s),
  `fingerprint` (plugin readme.txt, 3 in 120s), `user_enum` (10 in 30s,
  never `users/me`), `foreign_stack` (.aspx, /administrator/ ..., 6 in
  120s) and `admin_ajax` (30 failing calls in 60s). Each is `THRESHOLD/WINDOW` or `off`;
  custom ones take `NAME.pattern` and `NAME.methods`. Blocks use source
  `signature:<name>` for `signatures.duration` (1h) through the usual
  guards and breaker; sweeps over many clients raise `site_pressure`.
  Starts in `mode = observe`; `analyze` reports them.

- **Load controller** (`[load]` mode, trigger, sustain, calm,
  max_auto_level): `watch` counts 499s, 5xx, upstream timeouts from the
  error log and `site_pressure` signals per site. A site at or over
  `trigger` (20/min) for `sustain` (60s) is capped, then the server's rate
  level goes up one step (at most `max_auto_level`, strict; never over a
  manual level). After `calm` (15m) under half the trigger it steps back,
  level first and cap last, and only undoes its own caps. Steps use source
  `load`, write the usual `site_cap` / `rate_level` events and share the
  rate circuit breaker. Starts in `mode = observe`.

- **Site caps** (`rate cap HOST [--rate R]`, `rate uncap HOST`): limit a
  site's total dynamic requests, so a flood spread over many clients gets a
  fast 429 instead of queueing on PHP. Static files and logged-in WordPress
  users are exempt. Rates come in tiers (5, 10, 20 default, 40, 80 r/s;
  burst twice the rate) because nginx fixes a zone's rate. The new
  `conf.d/matchbox-defender-sitecap.conf` keeps byte-identical zone lines
  whatever is capped. `rate status` lists caps; `site_cap` / `site_uncap`
  events; automatic changes share the rate circuit breaker. `setup` checks
  the file's directory is included.

- **Unique-404 caps**: a client that gets 404/410 for `clients.unique_404`
  (10) distinct paths within `clients.window` is blocked (rule
  `unique_404`, same mode and guards as the other client rules). A new
  `[load]` section watches each site: `unique_404` (50) distinct 404 paths
  within `window` (60s) from any clients logs one `site_pressure` event per
  window. `analyze` reports both.

- **Repeat-block escalation** (`[escalation]`): an automatic path or IP block
  that re-triggers within `repeat_window` (7d) of the previous one ending
  lasts `repeat_factor` (4) times longer, capped at `max_duration` (7d). A
  path goes 6h, 24h, 4d, 7d; a client 1h, 4h, 16h, 64h, 7d. History lives in
  `history.json` in the state directory, pruned after `history_days` (30).
  Manual `unblock` and `ip remove` clear it; manual, dashboard and fleet
  blocks never escalate. `list`, `ip list` and `status` show the repeat
  count, and `block` / `ip_block` events carry a `repeat` field.

- **Client detector** (`[clients]`): counts requests per client (IPv6 as
  its /64) across every site and blocks the client with 444 for `duration`
  (1h) when it sends `dynamic_threshold` (120) requests for anything but
  static files, or gets `error_threshold` (30) 4xx/5xx responses, within
  `window` (60s). 429 and 444 never count; `ip.never_block` and the rate
  whitelist are skipped. Starts in `mode = observe`; set `enforce` to block.
  `watch` and `analyze` both run it; `analyze` lists would-be client blocks
  and takes `--dynamic-threshold` and `--error-threshold`.

- **`matchbox-defender rate`** (`status`, `levels`, `set`, `up`, `down`,
  `off`, `allow`, `deny`, `auto`): ratectl's rate limit levels, built in.
  Same file (`conf.d/nginx-ratelimit.conf`), zone and `$rl_key` key as the
  standalone `nginx-ratelimit`, so a server it manages keeps its level and
  whitelist; they are read from its state on takeover. Changes share
  defender's validate, verify, reload and rollback path, lock and reload
  throttle (`block.reload_interval`; ratectl's `--reload-interval` flag is
  gone).
- A reload that the running nginx refuses after `nginx -t` passed (a changed
  zone key) is now detected from the master's error log: the previous file
  is restored and the command exits 2. `nginx -s reload` exits 0 in that
  case, so ratectl's exit-status check alone missed it. A reload that exits
  non-zero also restores the previous file, so disk, state and the running
  nginx never disagree about the level.
- A manual level change pins the level until `rate auto`; automatic changes
  stop after `rate.max_auto_changes_per_hour` (new `[rate]` config, default
  6). Python API `ratelimit.set_level(level, source, reason)` returns the
  previous level; `ratelimit.apply_level` returns the full result.
- `rate allow` refuses anything looser than /24 (IPv4) or /48 (IPv6)
  without `--force`, as `ip add` does, and says when host bits were dropped.
- `setup` adds the conf.d include for the rate file too. `check` reports
  whether nginx reads it, a duplicate `perip` zone and a missing `limit_req`
  module (warnings until `rate` is used), 429s in the last hour from the
  access logs, and zone headroom (about 8000 client states per MB). `status` (and so the dashboard agent) includes the rate level.
- New events `rate_level` (with `level` and `previous_level`), `rate_allow`,
  `rate_deny`, `rate_auto`, and Wazuh rules 100708 to 100710 (100709 fires at
  level 10 for `lockdown`).
- Fix (from ratectl): delayed requests at `lockdown` are counted from the
  error log when its level shows them; the pattern only matched rejections.

- **`matchbox-defender ip`** (`add`, `remove`, `list`, `test`, `status`,
  `prune`, `flush`): nginx-blocklist's per-client blocks, built in. Blocked
  addresses get 444 on every site. Same nginx files and `$bad_client`
  variable as the standalone tool, so wired servers keep blocking; the
  existing list and its metadata are read from `blocked_ips.conf`.
  Changes share defender's validate, verify, reload and rollback path, lock
  and reload throttle. `--defer` stages a change for the next `apply`.
  Expired IP entries are dropped by the watch daemon and by top-level
  `prune` and `apply`, so nginx-blocklist's prune timer is not needed.
- `setup --enforce` wires both snippets into every server block, the IP
  blocklist first. `check` reports IP coverage, sync, risky entries and a
  missing `real_ip` behind a proxy. `status` and `apply` include IP blocks.
- New `[ip]` config: `never_block` (default loopback and private ranges),
  `v6_prefix` and `max_new_per_minute`.
- Python API `ipblock.block(ip, ttl, reason, source)` for detectors: widens
  IPv6 to its /64, skips addresses already covered, applies the guards and a
  circuit breaker, and honours observe mode.
- New events `ip_block`, `ip_unblock`, `ip_expire` (with an `ip` field) and
  Wazuh rules 100706 and 100707.

- **Fleet dashboard** (`matchbox-defender-server`): a web UI and API for every
  server's defender. Overview analytics, agents with health and current blocks,
  a filterable event log with export, fleet and per-server config management
  with versions and rollback, remote block/unblock/prune, and an audit log.
  Installed with `install-server.sh`; see "Fleet dashboard" in the README.
- **`matchbox-defender agent`** (`enroll`, `run`, `status`) and the
  `matchbox-defender-agent` systemd unit: reports to the dashboard and applies
  its managed config and commands.
- `block`, `unblock` and `prune` accept `--source dashboard` (set by the
  agent); `unblock` accepts `--reason`.

- Fix: `list` (and other human output) crashed with `UnicodeEncodeError:
  surrogates not allowed` when a blocked path held bytes that are not valid
  UTF-8. Such bytes are now shown as `%XX`, which `unblock` and `test` accept.

- `format = combined` now accepts extra fields after the combined ones, such
  as SpinupWP's trailing `"$http_x_forwarded_for"`.

- Default log globs now include SpinupWP's `/var/log/spinupwp/*/access.log`
  and `error.log`. The server-wide `/var/log/nginx` logs are no longer read
  by default (no site owns them).
- Default `threshold` is now 2 (was 5): a path is blocked at 2 qualifying
  responses in 60 seconds.
- Fix: `setup` failed with `"map_hash_bucket_size" directive is duplicate`
  when the server already had a `map` before conf.d. The sizes now live in
  `/etc/nginx/matchbox-defender-hash.conf`, which setup includes at the top of
  the http block. setup also refuses, with file and line, when the conf.d
  wrapper is included twice.

## 1.0.0 (V1)

First release: automatically block nginx paths flooded with 4xx responses.

- `watch` daemon: follows every site's access log, counts 404/410 (and
  conditional 499s) per site and path across all clients, and blocks a path
  at 5 hits in 60 seconds for 6 hours by default. Startup backfill (including
  the previous rotation), `--observe` mode, SIGHUP reload, heartbeat.
- Guards: never-block globs, recent 2xx/3xx protection with a state-change
  rule, pins from `unblock --pin`, a circuit breaker and a cap on blocked paths.
- Blocks are served by nginx from a `map "$server_name$uri"` and a
  server-level `if`, before PHP is touched, with nginx-blocklist's
  validate-then-commit, backup and rollback discipline.
- Commands: `setup [--enforce]`, `block`, `unblock`, `list`, `test`, `status`,
  `prune`, `flush`, `apply`, `check`, `analyze`, `config show|check`.
- Audit log (`/var/log/matchbox-defender/events.log`) with Wazuh decoder and
  rules, logrotate file, systemd unit, `install.sh`.

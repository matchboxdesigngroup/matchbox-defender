# matchbox-defender

An agentic devsec tool for the Matchbox fleet.

| Version | Scope |
|---------|-------|
| **V1** (current) | Automated request-flood defence: block paths flooded with 404/410s |
| V2 | Fold in [nginx-blocklist](https://github.com/matchboxdesigngroup/nginx-blocklist) and [ratectl](https://github.com/matchboxdesigngroup/ratectl), and automate them |
| V3 | Adaptive, AI-based configuration |

V1 watches nginx access logs. When one path on a site collects a burst of
404/410 responses from any number of clients, defender has nginx answer that
path itself for a set time, so PHP is never touched. Python 3.10+, standard
library only.

V2 has started: nginx-blocklist is now built in as `matchbox-defender ip`,
which blocks client addresses with `444` on every site of the server, and
ratectl as `matchbox-defender rate`, which rate limits every site by level.

## Install

```sh
git clone https://github.com/matchboxdesigngroup/matchbox-defender.git
cd matchbox-defender && sudo ./install.sh
```

The installer copies the tool to `/usr/local`, along with a systemd unit, a
logrotate file and `/etc/matchbox-defender/defender.conf`, which is kept if it
already exists. It enables nothing and leaves nginx alone, and the clone can be
deleted afterwards. To update, clone again and re-run the installer.

## Rollout

1. **Replay history** to see what it would block:
   `matchbox-defender analyze /var/log/spinupwp/*/access.log*`
2. **Wire nginx**:
   ```sh
   sudo matchbox-defender setup --enforce --dry-run
   sudo matchbox-defender setup --enforce
   sudo nginx -t && sudo systemctl reload nginx
   sudo matchbox-defender check
   ```
3. **Observe** for a few days. Set `ExecStart=/usr/local/bin/matchbox-defender watch --observe`
   with `sudo systemctl edit matchbox-defender`, then
   `sudo systemctl enable --now matchbox-defender`. "Would block" events go to
   `/var/log/matchbox-defender/events.log`.
4. **Enforce**: `sudo systemctl revert matchbox-defender && sudo systemctl restart matchbox-defender`.
5. **If a real page is blocked**: `sudo matchbox-defender unblock HOST /path --pin`,
   then add `HOST:/path` to `never_block`.

Run `setup --enforce` again whenever a site is added.

## Configuration

`/etc/matchbox-defender/defender.conf`. Every key is optional.
`config show` prints the effective config and `config check` validates it.

```ini
[detect]
statuses = 404 410
threshold = 2             ; hits on one path...
window = 60s              ; ...within this window trigger a block
min_clients = 1
ignore_query = true
count_499 = conditional   ; off | conditional

[block]
duration = 6h
response = 404            ; 403 404 410 444
max_paths = 500
max_new_per_minute = 50   ; circuit breaker
reload_interval = 10s

[guards]
recent_success_window = 1h
state_change_after = 5
never_block = / /wp-admin/* /wp-login.php /wp-json/* /xmlrpc.php /robots.txt /favicon.ico /.well-known/*

[ip]
never_block = 127.0.0.0/8 ::1/128 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7
v6_prefix = 64            ; automatic IPv6 blocks cover the client's whole /64
max_new_per_minute = 30   ; circuit breaker for automatic IP blocks

[clients]
mode = observe            ; off | observe | enforce
window = 60s
dynamic_threshold = 120   ; page requests (not static files) from one client...
error_threshold = 30      ; ...or 4xx/5xx responses to it, across all sites
unique_404 = 10           ; ...or 404/410s for this many distinct paths
burst_window = 10s        ; a short window for floods the minute averages away:
dynamic_burst = 60        ; ...this many dynamic requests in it
abandon_burst = 20        ; ...or this many 499s (the client gave up)
; ignore = 401:/wp-json/* 404:/wp-json/wp/v2/* /.well-known/* ...  errors never counted
deny_threshold = 20       ; error log: "access forbidden by rule" per client...
deny_window = 120s
limit_req_threshold = 30  ; ...and "limiting requests" (not site cap zones)
limit_req_window = 60s
duration = 1h

[load]
window = 60s
unique_404 = 50           ; distinct 404 paths on one site: a site_pressure event
mode = observe            ; the load controller: off | observe | enforce
trigger = 20              ; 499/5xx/upstream timeouts per minute on one site...
sustain = 60s             ; ...for this long: cap the site, then raise the level
calm = 15m                ; under half the trigger this long: step back down
max_auto_level = strict   ; lockdown stays manual

[signatures]
mode = observe            ; off | observe | enforce
duration = 1h             ; how long a signature block lasts
site_factor = 5           ; site_pressure at threshold x this from any clients
; login = 10/30s          ; each signature: THRESHOLD/WINDOW, or off
; envfile = 2/5m          ; custom ones need a pattern (regex on path and query)
; envfile.pattern = /\.env(?:$|[?#])

[escalation]
repeat_window = 7d        ; a repeat block within this of the last one ending...
repeat_factor = 4         ; ...lasts this many times longer...
max_duration = 7d         ; ...up to this
history_days = 30

[rate]
max_auto_changes_per_hour = 6   ; circuit breaker for automatic level changes

[logs]
access = /var/log/spinupwp/*/access.log
error = /var/log/spinupwp/*/error.log
fpm = /var/log/php*-fpm.log   ; PHP-FPM's own log, for the load controller
format = combined         ; or any log_format string (see below)
host_from = nginx         ; nginx | filename | $variable
host_regex = ^(?P<host>.+?)[.-]access\.log$
```

With `host_from = nginx`, each log is mapped to its site's first
`server_name` from `nginx -T`.

`format = combined` also accepts lines with extra fields appended after the
user agent (such as `"$http_x_forwarded_for"`) and extra `key="value"` or
`key=value` fields between `$body_bytes_sent` and the referrer (such as
`calendar_match="0" limit="-"`). For any other layout, set `format` to the
site's nginx `log_format` string, copied from `nginx -T`, for example:

```ini
format = $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent upstream="$upstream_addr" "$http_referer" "$http_user_agent"
```

A custom format must describe the whole line: it needs `$request`, `$status`
and `$time_local` or `$time_iso8601`, and unknown variables are matched but
ignored. The setting applies to every log on the server. Run
`matchbox-defender check`; its `format` line reports how many recent lines
parse.

## Safety

- Paths in `never_block` are never blocked. A path that served 2xx/3xx within
  `recent_success_window` is also skipped, unless it then returns
  `state_change_after` 404s in a row.
- 499s count only on paths that are already returning 404s.
  401/403/429/444 responses never count.
- A circuit breaker and a cap limit how much gets blocked. Blocks expire on
  their own.
- Every nginx change is backed up, checked with `nginx -t`, rolled back on
  failure and confirmed with `nginx -T` before a reload.
- `ip add` refuses, without `--force`, any network that overlaps
  `ip.never_block`, an address of this server, the peer of your SSH session
  or a `set_real_ip_from` proxy (blocking a proxy blocks everyone behind it),
  and anything looser than /24 (IPv4) or /48 (IPv6). `check` re-runs these
  guards on the current list.
- A manual `rate set` (or `up`, `down`, `off`) pins the level: automatic
  changes leave it alone until `rate auto`. Automatic level changes stop
  after `rate.max_auto_changes_per_hour` in an hour.
- Repeat offenders escalate: an automatic block that re-triggers within
  `escalation.repeat_window` of the last one ending lasts `repeat_factor`
  times longer, capped at `max_duration` (a path: 6h, 24h, 4d, 7d). Manual,
  dashboard and fleet blocks never escalate, and a manual `unblock` or
  `ip remove` clears the history, so a false positive is not punished twice.
  `list`, `ip list` and `status` show the repeat count.
- The client detector (`[clients]`) starts in `observe`: it logs
  "would block" `ip_block` events until `mode = enforce`. Its blocks go
  through the same guards and circuit breaker as `ip add`, never count
  addresses in `ip.never_block` or the rate whitelist, and ignore 429/444
  responses. A client a guard refuses is not tried again until
  `clients.duration` has passed.
- Two short-window rules catch floods the minute-long counters average
  away: `clients.dynamic_burst` (60) dynamic requests or
  `clients.abandon_burst` (20) 499s within `clients.burst_window` (10s).
  499s also count toward `error_threshold`. Error responses matching
  `clients.ignore` never count (as error or unique-404): by default 401 on
  `/wp-json/*` and 404 on `/wp-json/wp/v2/*` (the block editor), anything
  under `/.well-known/`, and known front-end bug URLs (`undefinedwc/store/`,
  `srcset` fragments like `.jpg%20800w`). Entries are `[STATUS:]GLOB` on the
  normalised path (decoded, no query string, as nginx's `$uri`), so a probe
  cannot borrow an exemption through its query. `burst_window = 0s` turns
  the burst rules off.
- `watch` also follows the error logs (`logs.error`) for two signals the
  access-log counters cannot see: requests refused by a `deny` rule
  ("access forbidden by rule", `clients.deny_threshold` 20 in 120s) and
  requests shed by `limit_req` ("limiting requests", `limit_req_threshold`
  30 in 60s). Over either, the client is blocked like any other client rule
  (rules `denied` and `limit_req`). Site cap zones (`sitecap*`) never count,
  since a capped site sheds every visitor's excess, and neither does the
  rate level's own zone while the level is `strict` or `lockdown`, when
  ordinary visitors hit it too. `limit_req_dry_run` lines never count.
- A client that gets 404 or 410 for `clients.unique_404` (10) distinct
  paths in `clients.window` is blocked like any other client rule, so a
  scanner trying random URLs is caught before the error rule. Missing
  static files never count, so a page with broken images is safe. Across a
  whole site, `load.unique_404` (50) distinct 404 paths in `load.window`
  from any mix of clients (not static files, `ip.never_block` or the rate
  whitelist) logs a `site_pressure` event (at most one per
  site per window). It blocks nothing yet; it is the signal later load
  shedding will act on.
- In each server block the IP blocklist's include comes first and defender's
  path include after it, so blocked clients get 444 before anything else.

## How blocks reach nginx

| File | Context | Contents |
|------|---------|----------|
| `/etc/nginx/matchbox-defender-hash.conf` | top of http | `map_hash_*` sizes (they must come before any `map`) |
| `/etc/nginx/conf.d/matchbox-defender.conf` | http | `map "$server_name$uri" $defender_block {...}` |
| `/etc/nginx/matchbox-defender-paths.conf` | inside the map | one `"host/path" 1;` line per block |
| `/etc/nginx/snippets/matchbox-defender.conf` | server | `if ($defender_block) { return 404; }` |
| `/etc/nginx/conf.d/blocklist.conf` | http | `geo $bad_client { default 0; include ...; }` |
| `/etc/nginx/blocked_ips.conf` | inside the geo | one `1.2.3.4/32 1;` line per blocked network |
| `/etc/nginx/snippets/blocklist.conf` | server | `if ($bad_client) { return 444; }` |
| `/etc/nginx/conf.d/nginx-ratelimit.conf` | http | whitelist `geo`, `$rl_key` `map`, `limit_req_zone`, `limit_req` |

The IP files keep nginx-blocklist's paths, variable and format, so a server
it already wired keeps blocking unchanged. When defender has no IP state of
its own yet, it reads the existing list, including each entry's expiry,
source and reason, from `/etc/nginx/blocked_ips.conf`. If `$bad_client` is
declared somewhere else, `setup` leaves IP blocking alone and says so.

### Rate limit levels

`rate` writes one file, created by the first `rate set`. Its `limit_req`
sits in http context, so it applies to every site.

| Level | rate | burst | nodelay | Intent |
|-------|------|-------|---------|--------|
| `off` | - | - | - | zone declared, no `limit_req` |
| `relaxed` | 30r/s | 60 | yes | barely-there backstop |
| `normal` | 10r/s | 20 | yes | default steady state |
| `strict` | 3r/s | 10 | yes | elevated pressure |
| `lockdown` | 1r/s | 2 | no | queue rather than reject; last resort |

The file is byte-for-byte what ratectl's `nginx-ratelimit` writes, at the
same path, so a server it manages keeps limiting. When defender has no rate
state yet it takes the level and whitelist from
`/var/lib/nginx-ratelimit/state.json`, or failing that from the file itself,
and pins that level (a person chose it). Remove the standalone tool once
defender has taken over, so two tools do not write the same file.

The zone's name, size and key never change. nginx refuses a reload that
changes a zone's key, and `nginx -t` cannot see that, because a fresh process
has no earlier zone to compare with. Whitelist changes go through the `geo`
and `map` (`$rl_key`), so the key stays the same. `nginx -s reload` exits 0
even when the running nginx then refuses the new config, so after each
reload `rate` also looks for an `[emerg]` in nginx's main error log. If it
finds one, or the reload exits non-zero, it restores the previous file and
fails, rather than leaving a file on disk that nginx is not running. `off` keeps the zone declared, so clients' state
survives a trip through `off`.

### Probe signatures

Some WordPress probes are slow and get 200 or 301, so the request and error
counters miss them. `[signatures]` blocks a client that matches one of these
`threshold` times within `window`, with source `signature:<name>`, for
`signatures.duration` (1h):

| Name | Matches | Default |
|------|---------|---------|
| `login` | POST to `wp-login.php` or `xmlrpc.php` | 10 in 30s |
| `fingerprint` | plugin/theme `readme.txt` / `changelog.txt`, `/readme.html` | 3 in 120s |
| `user_enum` | `wp-json/wp/v2/users`, `rest_route=/wp/v2/users`, `?author=N` (never `users/me`, nor the block editor's `who=authors` / `context=edit`) | 10 in 30s |
| `foreign_stack` | `.asp(x)`, `.jsp`, `.cfm`, `.cgi`, `/_vti_bin/`, `/cgi-bin/`, `/administrator/`, `/typo3/`, `/bitrix/`, `/phpmyadmin` ... | 6 in 120s |
| `admin_ajax` | `admin-ajax.php` answered 4xx/5xx (heartbeat and plugins make many that succeed) | 30 in 60s |

Set `NAME = off` to turn one off, `NAME = 5/1m` to change it, or add your
own with `NAME = THRESHOLD/WINDOW` and `NAME.pattern = REGEX` (case
insensitive, on the path and query; `NAME.methods = POST`,
`NAME.exclude = REGEX` and `NAME.errors = yes` narrow it). Targets are
matched after decoding percent-escapes, collapsing `//` and dropping an
absolute-form `http://host`, so `/%77p-login.php` is `/wp-login.php`.
Blocks go through the same guards and circuit breaker as `ip add`, and
`ip.never_block` and the rate whitelist are never blocked. A sweep spread
over many clients raises one `site_pressure` event (reason
`signature:<name>`) when a site sees `threshold x site_factor` matches in the
window; the load controller acts on it only once `signatures.mode` is
`enforce`. Starts in `mode = observe`. The `wordpress_logged_in_` cookie is not
in nginx's access log formats, so logged-in users are not told apart here;
whitelist an office or editor address with `rate allow` if needed.
`analyze` lists would-be signature blocks.

### Load controller

`watch` also watches each site's health: 499s (clients giving up) and 5xx in
the access log, upstream timeouts in the error log (`logs.error`), and
`site_pressure` signals, and PHP-FPM's log (`logs.fpm`): a pool that
"reached pm.max_children" (logged once per episode) holds the site at the
trigger for two `sustain` periods plus 15s, usually minutes before 499s and
504s pile up, and "seems busy" adds at most half a trigger, never enough to
escalate alone. A pool named after its site (`shop`, `shop_example`) counts
for that site; `www` or any other shared pool counts for whichever of its
sites is busiest at that moment. It measures them as a per-minute rate over the last
15 seconds. When a site stays at or over `load.trigger` for `load.sustain`,
the controller caps it (`rate cap`, 20r/s). If it is still over after
another `sustain`, it raises the server's rate level one step, never past
`load.max_auto_level` and never over a level a person set (`rate auto`
hands it back). When the site stays under half the trigger for `load.calm`
it steps back: the rate level first, after another `calm` the cap. It only
removes caps it added, and only lowers the level if it is still the one it
set. Only a host that is a running server block's name counts (aliases count
toward their block's first name), and while error logs are followed 504s are
not counted twice. What it changed is kept in `load-state.json`, so a
restart still steps it back; setting `load.mode = off` and reloading undoes
it at once.

Each step goes through `rate cap` or `rate set` with source `load`, so it
writes their events, shares the `rate.max_auto_changes_per_hour` breaker,
and with `load.mode = observe` (the default) or `watch --observe` only logs
what it would do. Set `load.mode = enforce` to let it act.

### Site caps

Per-client limits cannot stop many clients each sending a few requests, the
shape that ties up PHP workers. `rate cap HOST` caps a site's *total*
dynamic requests, so nginx answers the excess with a fast 429 instead of
queueing it on PHP:

    matchbox-defender rate cap shop.example            # 20r/s, burst 40
    matchbox-defender rate cap shop.example --rate 40  # 40r/s, burst 80
    matchbox-defender rate uncap shop.example

Static files (`clients.static` extensions) and logged-in WordPress users
(a `wordpress_logged_in_` cookie) are never counted. HOST is the server
block's first `server_name`. Every site starts uncapped.

Caps live in their own file, `conf.d/matchbox-defender-sitecap.conf`. It
declares one zone per rate tier (5, 10, 20, 40 and 80 r/s, burst twice the
rate), always, so its `limit_req_zone` lines are identical whichever sites
are capped and a cap change is only a `map` edit plus a reload. nginx fixes a
zone's rate, which is why `--rate` takes a tier. The 429 comes from the rate
limit file's `limit_req_status`; `rate cap` writes that file at level `off`
if it does not exist yet. Automatic cap changes share the
`rate.max_auto_changes_per_hour` circuit breaker; manual ones do not count.

`rate cap` refuses a name that is not the first `server_name` of a running
server block (an alias is mapped to its block's first name), since
`$server_name` is the only name a cap can match. Known limits:

- nginx only passes http-level `limit_req` to a server or location with none
  of its own. `rate cap` warns when the site already has one; the cap does
  not apply inside it.
- The static and logged-in exemptions are decided from the request, before
  `try_files` runs. A request for a missing `/x.js` that falls back to
  `index.php`, or one carrying a forged `wordpress_logged_in_` cookie, is
  not counted. The per-client rules (`[clients]`, including `unique_404`)
  still see those clients.

## Commands

| Command | Purpose |
|---------|---------|
| `setup [--enforce] [--only GLOB]` | create the files and wire nginx.conf and server blocks |
| `watch [--observe] [--backfill D]` | the daemon (run by systemd) |
| `analyze [FILES] [--error F] [--since/--until] [overrides]` | replay logs through the detector; `--apply` to block |
| `block HOST PATH... [--ttl] [--reason]` | block by hand |
| `unblock HOST PATH... [--pin]` | remove blocks; `--pin` keeps the detector off them |
| `list`, `status`, `test URL` | inspect |
| `prune`, `flush --yes`, `apply` | maintenance |
| `check` | health report (OK / WARN / FAIL) |
| `config show`, `config check` | configuration |
| `ip add IP\|CIDR... [--ttl] [--reason] [--defer]` | block client addresses with 444 on every site |
| `ip remove IP\|CIDR...`, `ip list [--expired]`, `ip test IP` | unblock and inspect |
| `ip status`, `ip prune`, `ip flush --yes` | IP list maintenance (`apply` makes `--defer` changes live) |
| `rate status`, `rate levels` | current level, control and whitelist; the level table |
| `rate set LEVEL`, `rate up`, `rate down`, `rate off` | change the level (pins it) |
| `rate allow CIDR`, `rate deny CIDR` | exempt a network from rate limiting, or stop exempting it |
| `rate auto` | unpin, so automatic changes may move the level |
| `rate cap HOST [--rate R]`, `rate uncap HOST` | cap a site's total dynamic requests, or remove the cap |
| `agent enroll URL TOKEN`, `agent run`, `agent status` | report to the fleet dashboard |

Global flags: `--dry-run --quiet --json --force --config PATH`. `rate`
changes also take `--reason` and `--observe` (log the event, change
nothing). For `rate`, `--force` skips the minimum reload interval
(`block.reload_interval`, shared by every change).

Exit codes: 0 ok, 1 usage error or refused, 2 nginx validation failed and
rolled back, 3 not root, 4 nginx missing or not wired.

Every event is appended as JSON to `/var/log/matchbox-defender/events.log`.
Wazuh decoder and rules are in `contrib/wazuh/`.

## Fleet dashboard

`matchbox-defender-server` is a web dashboard for the whole fleet: every
server's agent, its event log, attack analytics, its configuration, and remote
block/unblock. It runs on one separate host. Each fleet server runs
`matchbox-defender agent`, which connects **out** to the dashboard over HTTPS,
so fleet servers open no ports. The server is Python standard library only,
with SQLite storage; the browser app is React with the
[Astryx](https://github.com/meta/astryx) design system, and ships prebuilt.

| Page | What it shows |
|------|---------------|
| Overview | agents online, paths blocked, blocks over time, top sites and paths, what needs attention |
| Agents | each server's state, mode, version, health check, current blocks; block, unblock, prune |
| Events | every event from every server, with filters, detail and CSV/NDJSON export |
| Config | fleet-wide `defender.conf`, per-server overrides, versions, diffs, restore |
| Fleet blocks | IP blocks one server shared with the others; stop sharing one |
| Audit | every admin action |

### Install the dashboard

On the dashboard host:

```sh
git clone https://github.com/matchboxdesigngroup/matchbox-defender.git
cd matchbox-defender && sudo ./install-server.sh
sudo -u matchbox-defender-server matchbox-defender-server user add admin
sudo systemctl enable --now matchbox-defender-server
```

It listens on `127.0.0.1:8640`. Put nginx in front for TLS with
`contrib/nginx/matchbox-defender-server.conf`. Settings are in
`/etc/matchbox-defender-server/server.conf` (see `contrib/server.conf.example`).
Back up `/var/lib/matchbox-defender-server/defender.db` (it holds users,
agents, events and config history), for example with
`sqlite3 defender.db ".backup backup.db"`.

### Change the browser app

The app's source is in `dashboard/` (Vite, React, TypeScript, Astryx). Its
build is committed in `defender_server/static/app/`, so installing the
dashboard needs no Node. After changing the source, rebuild and commit both:

```sh
cd dashboard && npm ci && npm run build   # type-checks, then builds
npm run dev   # live reload on :5173, proxying /api to a server on :8640
```

CI rebuilds it and fails if the committed build is out of date. The app talks
to the server only through the JSON API under `/api/ui/`.

### Enroll a fleet server

Create an enrollment token on the Agents page (or with
`matchbox-defender-server token create --uses 10`), then on each server, after
the normal install:

```sh
sudo matchbox-defender agent enroll https://defender.example TOKEN
sudo systemctl enable --now matchbox-defender-agent
```

The agent syncs every 15 seconds: heartbeat, `status`, `list` and `check`
results, and new `events.log` lines (none are lost or counted twice across
outages or log rotation). `matchbox-defender agent status` shows the last sync.

### Managed config

Enrolling never touches a server's `defender.conf`. The server's current file
is shown on its config page; to manage it, save it (or the fleet config) as
desired and click **Manage this agent's config**. On each new version the
agent validates it, backs up the old file to `defender.conf.prev`, reloads
`watch`, waits for `watch` to confirm, and restores the old file if anything
fails. The result shows on the Config page.

### Fleet IP blocks

A flood that hits every server would otherwise have to trip each server's
detectors separately. With fleet blocks, one server's automatic IP block is
handed to the others through the dashboard:

```ini
[fleet]
share = true      ; send this server's automatic IP blocks (default false)
mode = enforce    ; apply the other servers' blocks here: off (default), observe, enforce
duration = 1h     ; how long a shared block lasts here, never past the original
```

Only automatic IP blocks that were really applied are shared (not observe
mode, not manual blocks unless `ip add --share`). Networks wider than /24
(IPv4) or /48 (IPv6) are never relayed. On the receiving server a shared
block goes through the same guards, `ip.never_block`, circuit breaker and
observe mode as a local block, with source `fleet` (`ip list` shows it). Fleet
blocks never escalate and are never shared again, so nothing loops. Path blocks
stay per site.

The **Fleet blocks** page lists what was shared, by which server, and which
servers receive. **Stop sharing** stops a block being handed out; servers that
already applied it keep it until it runs out (at most their `fleet.duration`).
Remove it on one server with `matchbox-defender ip remove`.

### Security model

- Admins sign in with a password (PBKDF2); sessions are server-side, cookies
  are `HttpOnly`, `Secure`, `SameSite=Strict`; every change carries a CSRF
  token in a header and cross-site POSTs are refused; scripts load only from
  the dashboard itself (CSP `script-src 'self'`); failed logins are throttled. Only hashes of
  passwords, session tokens, enrollment tokens and agent keys are stored.
- Agents verify the dashboard's TLS certificate (`--ca-file` for a private CA),
  refuse redirects, and authenticate with their own key. Revoke a key on the
  agent's page.
- What a compromised dashboard could do to a fleet server is limited by the
  agent: write a `defender.conf` that passes defender's own validation, and
  run `block`, `unblock` or `prune` with a fixed set of arguments (never
  `--force`, `flush` or a shell), and, on a server with `[fleet] mode` on,
  hand it IP blocks of at most /24 (/48) that still pass `ip.never_block`,
  the guards and the circuit breaker, for at most `fleet.duration`. It cannot
  run commands or change nginx beyond defender's own block map.

## Testing

```sh
tests/run-all.sh   # unit (CLI, dashboard, agent), then integration (needs nginx, root)
```

Paths and the nginx binary can be overridden with `MATCHBOX_DEFENDER_*`
environment variables (see `defender/common.py`).

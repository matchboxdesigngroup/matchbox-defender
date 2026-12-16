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
which blocks client addresses with `444` on every site of the server.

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

[logs]
access = /var/log/spinupwp/*/access.log
error = /var/log/spinupwp/*/error.log
format = combined         ; or any log_format string; trailing extra fields are allowed
host_from = nginx         ; nginx | filename | $variable
host_regex = ^(?P<host>.+?)[.-]access\.log$
```

With `host_from = nginx`, each log is mapped to its site's first
`server_name` from `nginx -T`.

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

The IP files keep nginx-blocklist's paths, variable and format, so a server
it already wired keeps blocking unchanged. When defender has no IP state of
its own yet, it reads the existing list, including each entry's expiry,
source and reason, from `/etc/nginx/blocked_ips.conf`. If `$bad_client` is
declared somewhere else, `setup` leaves IP blocking alone and says so.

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
| `agent enroll URL TOKEN`, `agent run`, `agent status` | report to the fleet dashboard |

Global flags: `--dry-run --quiet --json --force --config PATH`.

Exit codes: 0 ok, 1 usage error or refused, 2 nginx validation failed and
rolled back, 3 not root, 4 nginx missing or not wired.

Every event is appended as JSON to `/var/log/matchbox-defender/events.log`.
Wazuh decoder and rules are in `contrib/wazuh/`.

## Fleet dashboard

`matchbox-defender-server` is a web dashboard for the whole fleet: every
server's agent, its event log, attack analytics, its configuration, and remote
block/unblock. It runs on one separate host. Each fleet server runs
`matchbox-defender agent`, which connects **out** to the dashboard over HTTPS,
so fleet servers open no ports. Standard library only, SQLite storage.

| Page | What it shows |
|------|---------------|
| Overview | agents online, paths blocked, blocks over time, top sites and paths, what needs attention |
| Agents | each server's state, mode, version, health check, current blocks; block, unblock, prune |
| Events | every event from every server, with filters, detail and CSV/NDJSON export |
| Config | fleet-wide `defender.conf`, per-server overrides, versions, diffs, restore |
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

### Security model

- Admins sign in with a password (PBKDF2); sessions are server-side, cookies
  are `HttpOnly`, `Secure`, `SameSite=Strict`; every form has a CSRF token and
  cross-site POSTs are refused; failed logins are throttled. Only hashes of
  passwords, session tokens, enrollment tokens and agent keys are stored.
- Agents verify the dashboard's TLS certificate (`--ca-file` for a private CA),
  refuse redirects, and authenticate with their own key. Revoke a key on the
  agent's page.
- What a compromised dashboard could do to a fleet server is limited by the
  agent: write a `defender.conf` that passes defender's own validation, and
  run `block`, `unblock` or `prune` with a fixed set of arguments (never
  `--force`, `flush` or a shell). It cannot run commands or change nginx
  beyond defender's own block map.

## Testing

```sh
tests/run-all.sh   # unit (CLI, dashboard, agent), then integration (needs nginx, root)
```

Paths and the nginx binary can be overridden with `MATCHBOX_DEFENDER_*`
environment variables (see `defender/common.py`).

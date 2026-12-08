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
- Where a server block includes nginx-blocklist's snippet, defender's
  include goes after it, so blocked clients still get 444 first.

## How blocks reach nginx

| File | Context | Contents |
|------|---------|----------|
| `/etc/nginx/matchbox-defender-hash.conf` | top of http | `map_hash_*` sizes (they must come before any `map`) |
| `/etc/nginx/conf.d/matchbox-defender.conf` | http | `map "$server_name$uri" $defender_block {...}` |
| `/etc/nginx/matchbox-defender-paths.conf` | inside the map | one `"host/path" 1;` line per block |
| `/etc/nginx/snippets/matchbox-defender.conf` | server | `if ($defender_block) { return 404; }` |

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

Global flags: `--dry-run --quiet --json --force --config PATH`.

Exit codes: 0 ok, 1 usage error or refused, 2 nginx validation failed and
rolled back, 3 not root, 4 nginx missing or not wired.

Every event is appended as JSON to `/var/log/matchbox-defender/events.log`.
Wazuh decoder and rules are in `contrib/wazuh/`.

## Testing

```sh
tests/run-all.sh   # unit, then integration (needs nginx, run as root)
```

Paths and the nginx binary can be overridden with `MATCHBOX_DEFENDER_*`
environment variables (see `defender/common.py`).

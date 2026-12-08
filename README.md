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

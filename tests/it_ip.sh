#!/usr/bin/env bash
# Integration test for `ip` commands (ported from nginx-blocklist): a private
# nginx wired by `setup --enforce`, blocks checked by connecting from a second
# loopback address. Called by tests/integration.sh.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${PORT3:-18201}"
D="$(mktemp -d "${TMPDIR:-/tmp}/defender-it-ip.XXXXXX")"; chmod 755 "$D"
pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3', got '$2'"; fi; }
NGINX=(nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log")
cleanup() { "${NGINX[@]}" -s quit 2>/dev/null; sleep 0.3; [ -n "${KEEP:-}" ] && { echo "kept $D"; return; }; rm -rf "$D"; }
trap cleanup EXIT

mkdir -p "$D/conf.d" "$D/snippets" "$D/state" "$D/sites-available" "$D/sites-enabled"
cat > "$D/nginx.conf" <<CONF
pid $D/nginx.pid;
error_log $D/error.log info;
events { worker_connections 64; }
http {
    access_log $D/access.log;
    client_body_temp_path $D/cbt; proxy_temp_path $D/pt; fastcgi_temp_path $D/ft;
    uwsgi_temp_path $D/ut; scgi_temp_path $D/st;
    include $D/sites-enabled/*;
}
CONF
cat > "$D/sites-available/a" <<CONF
server {
    listen 127.0.0.1:$PORT;
    listen 127.0.0.2:$PORT;
    server_name a.test;
    location / { return 200 "a\n"; }
}
CONF
ln -s ../sites-available/a "$D/sites-enabled/a"

export MATCHBOX_DEFENDER_CONFIG="$D/defender.conf"
export MATCHBOX_DEFENDER_MAP_CONF="$D/conf.d/matchbox-defender.conf"
export MATCHBOX_DEFENDER_ENTRIES="$D/matchbox-defender-paths.conf"
export MATCHBOX_DEFENDER_HASH_CONF="$D/matchbox-defender-hash.conf"
export MATCHBOX_DEFENDER_SNIPPET="$D/snippets/matchbox-defender.conf"
export MATCHBOX_DEFENDER_IP_CONF="$D/conf.d/blocklist.conf"
export MATCHBOX_DEFENDER_RATE_CONF="$D/conf.d/nginx-ratelimit.conf"
export MATCHBOX_DEFENDER_SITECAP_CONF="$D/conf.d/matchbox-defender-sitecap.conf"
export MATCHBOX_DEFENDER_IP_ENTRIES="$D/blocked_ips.conf"
export MATCHBOX_DEFENDER_IP_SNIPPET="$D/snippets/blocklist.conf"
export MATCHBOX_DEFENDER_STATE_DIR="$D/state"
export MATCHBOX_DEFENDER_NGINX_ARGS="-c $D/nginx.conf -p $D -e $D/error.log"
export MATCHBOX_DEFENDER_SKIP_ROOT_CHECK=1
export MATCHBOX_DEFENDER_EVENT_LOG="$D/events.log"
printf '[block]\nreload_interval = 1s\n[ip]\nnever_block = 127.0.0.0/8 203.0.113.0/24\n' > "$D/defender.conf"
T="$ROOT/bin/matchbox-defender"
run() { "$T" "$@"; local rc=$?; sleep 0.5; return $rc; }
# code [SOURCE_IP]: HTTP status, or 000 when nginx closes the connection (444).
code() { curl -s -m 3 -o /dev/null -w '%{http_code}' --interface "${1:-127.0.0.1}" -H "Host: a.test" "http://${1:-127.0.0.1}:$PORT/"; }

"${NGINX[@]}" || { echo "could not start nginx"; exit 1; }
sleep 0.5

printf '\n-- setup --\n'
run --quiet ip add 198.51.100.1 2>/dev/null; check "ip add before setup exits 1" "$?" "1"
run --quiet setup --enforce; check "setup exits 0" "$?" "0"
[ -f "$D/blocked_ips.conf" ] && ok "entries file created" || bad "entries file created"
grep -q 'geo \$bad_client' "$D/conf.d/blocklist.conf" && ok "geo wrapper written" || bad "geo wrapper written"
grep -q 'return 444' "$D/snippets/blocklist.conf" && ok "snippet written" || bad "snippet written"
check "conf.d include added once" "$(grep -c "include $D/conf.d/\*.conf;" "$D/nginx.conf")" "1"
awk -v ip="include $D/snippets/blocklist.conf;" -v df="include $D/snippets/matchbox-defender.conf;" \
    'index($0, ip){i=NR} index($0, df){d=NR} END{exit !(i && d && i < d)}' "$D/sites-available/a" \
    && ok "blocklist include precedes defender's" || bad "blocklist include precedes defender's"
[ -L "$D/sites-enabled/a" ] && ok "sites-enabled symlink survives" || bad "sites-enabled symlink survives"
run --quiet setup --enforce; check "setup is idempotent" "$?" "0"
"${NGINX[@]}" -s reload; sleep 0.5
check "not blocked before add" "$(code 127.0.0.2)" "200"

printf '\n-- add / remove --\n'
run --quiet ip add 127.0.0.2 --reason "integration test" 2>/dev/null; check "loopback refused without --force" "$?" "1"
run --quiet ip add 127.0.0.2 --reason "integration test" --force 2>/dev/null; check "add --force exits 0" "$?" "0"
check "blocked address gets 444 (connection closed)" "$(code 127.0.0.2)" "000"
check "other address still served" "$(code 127.0.0.1)" "200"
grep -q '^127.0.0.2/32 *1;' "$D/blocked_ips.conf" && ok "entry rendered as CIDR" || bad "entry rendered as CIDR"
grep -q 'reason=integration test' "$D/blocked_ips.conf" && ok "reason kept as comment" || bad "reason kept as comment"
grep -q '" 444 ' "$D/access.log" && ok "access log records 444" || bad "access log records 444"
grep -q '"event":"ip_block".*"ip":"127.0.0.2/32"' "$D/events.log" && ok "audit log records ip_block" || bad "audit log records ip_block"
"$T" --json ip test 127.0.0.2 | grep -q '"blocked": true' && ok "test reports blocked" || bad "test reports blocked"
"$T" --json ip test 198.51.100.200 | grep -q '"blocked": false' && ok "test reports not blocked" || bad "test reports not blocked"
"$T" --json ip list | grep -q '"source": "manual"' && ok "list shows the source" || bad "list shows the source"
run --quiet ip add 127.0.0.2 --force 2>/dev/null; check "re-add is a no-op" "$?" "0"
run --quiet ip remove 127.0.0.2; check "remove exits 0" "$?" "0"
check "unblocked after remove" "$(code 127.0.0.2)" "200"
grep -q '"event":"ip_unblock".*"ip":"127.0.0.2/32"' "$D/events.log" && ok "audit log records ip_unblock" || bad "audit log records ip_unblock"
run --quiet ip remove 127.0.0.2; check "remove of an absent entry exits 0" "$?" "0"

printf '\n-- safety guards --\n'
run --quiet ip add 10.0.0.0/8 2>/dev/null; check "refuses a broad prefix" "$?" "1"
run --quiet ip add 203.0.113.7 2>/dev/null; check "refuses an ip.never_block entry" "$?" "1"
run --quiet ip add not-an-ip 2>/dev/null; check "rejects a malformed address" "$?" "1"
grep -q 203.0.113 "$D/blocked_ips.conf" && bad "refused entry not written" || ok "refused entry not written"

printf '\n-- ttl, prune, flush --\n'
run --quiet ip add 198.51.100.5 --ttl 1s; check "ttl add exits 0" "$?" "0"
grep -q '198.51.100.5/32 .*expires=' "$D/blocked_ips.conf" && ok "expiry kept as comment" || bad "expiry kept as comment"
sleep 1.5
"$T" --json ip list --expired | grep -q '"expired": true' && ok "expiry detected" || bad "expiry detected"
run --quiet ip prune; check "prune exits 0" "$?" "0"
grep -q '198.51.100.5' "$D/blocked_ips.conf" && bad "prune removes expired" || ok "prune removes expired"
grep -q '"event":"ip_expire"' "$D/events.log" && ok "audit log records ip_expire" || bad "audit log records ip_expire"
run --quiet ip add 198.51.100.6 198.51.100.7 2001:db8::1; check "bulk add exits 0" "$?" "0"
grep -q '^2001:db8::1/128 ' "$D/blocked_ips.conf" && ok "IPv6 added as typed" || bad "IPv6 added as typed"
run --quiet ip flush 2>/dev/null; check "flush needs --yes" "$?" "1"
run --quiet ip flush --yes; check "flush --yes exits 0" "$?" "0"
[ -f "$D/blocked_ips.conf" ] && ok "flush leaves the file in place" || bad "flush leaves the file in place"
"${NGINX[@]}" -t >/dev/null 2>&1; check "nginx -t passes on an empty list" "$?" "0"

printf '\n-- defer / apply --\n'
run --quiet ip add 198.51.100.9 --defer; check "deferred add exits 0" "$?" "0"
grep -q '198.51.100.9' "$D/blocked_ips.conf" && ok "defer writes the file" || bad "defer writes the file"
"$T" --json ip status | grep -q '"pending_reload": true' && ok "defer marks pending" || bad "defer marks pending"
run --quiet apply; check "apply exits 0" "$?" "0"
"$T" --json ip status | grep -q '"pending_reload": false' && ok "apply clears pending" || bad "apply clears pending"

printf '\n-- rollback --\n'
cp "$D/nginx.conf" "$D/nginx.conf.orig"
# An unknown directive makes nginx -t fail, for the candidate and the restore alike.
sed -i "s|    include $D/sites-enabled/\*;|    include $D/sites-enabled/*;\n    defender_bogus_directive on;|" "$D/nginx.conf"
before=$(grep -v generated: "$D/blocked_ips.conf")
run --quiet ip add 198.51.100.10 2>/dev/null; check "add fails when the tree is broken" "$?" "2"
check "entries file rolled back" "$(grep -v generated: "$D/blocked_ips.conf")" "$before"
grep -q '"event":"apply_failed".*ip add' "$D/events.log" && ok "audit log records apply_failed" || bad "audit log records apply_failed"
"$T" --json ip list | grep -q 198.51.100.10 && bad "state rolled back" || ok "state rolled back"
cp "$D/nginx.conf.orig" "$D/nginx.conf"

printf '\n-- state recovery and takeover --\n'
rm -f "$D/state/ip-state.json"
"$T" --json ip list | grep -q '198.51.100.9/32' && ok "missing state recovered from the entries file" || bad "missing state recovered from the entries file"
# A list written by the standalone nginx-blocklist, with its banner and comments.
cat > "$D/blocked_ips.conf" <<CONF
# Managed by nginx-blocklist. Do not edit by hand.
# Included inside \`geo \$bad_client\` from /etc/nginx/conf.d/blocklist.conf.
# entries: 2  generated: 2026-09-17T16:00:00Z

127.0.0.2/32       1;  # added=2026-09-17T16:00:00Z expires=2099-01-01T00:00:00Z source=wazuh reason=rule 31151 brute force
198.51.100.0/24    1;  # added=2026-09-17T16:00:00Z source=manual
192.0.2.99 1;
CONF
rm -f "$D/state/ip-state.json"
"${NGINX[@]}" -s reload; sleep 0.5
check "standalone list blocks before takeover" "$(code 127.0.0.2)" "000"
run --quiet setup --enforce; check "setup over a standalone list exits 0" "$?" "0"
"${NGINX[@]}" -s reload; sleep 0.5
check "still blocked after takeover" "$(code 127.0.0.2)" "000"
grep -q '^127.0.0.2/32 .*expires=2099-01-01T00:00:00Z source=wazuh reason=rule 31151 brute force' "$D/blocked_ips.conf" \
    && ok "expiry, source and reason survive takeover" || bad "expiry, source and reason survive takeover"
grep -q '^198.51.100.0/24 ' "$D/blocked_ips.conf" && ok "other entries survive takeover" || bad "other entries survive takeover"
grep -q '^192.0.2.99/32 ' "$D/blocked_ips.conf" && ok "a bare address (no prefix) survives takeover" || bad "a bare address (no prefix) survives takeover"

printf '\n-- expiry without ip prune --\n'
run --quiet ip add 192.0.2.50 --ttl 1s; sleep 1.5
run --quiet prune; check "top-level prune exits 0" "$?" "0"
grep -q 192.0.2.50 "$D/blocked_ips.conf" && bad "top-level prune drops expired IPs" || ok "top-level prune drops expired IPs"
run --quiet ip add 192.0.2.51 --ttl 1s; sleep 1.5
run --quiet apply; check "apply exits 0" "$?" "0"
grep -q 192.0.2.51 "$D/blocked_ips.conf" && bad "apply drops expired IPs" || ok "apply drops expired IPs"
run --quiet ip add 192.0.2.52 --ttl 0s 2>/dev/null; check "ttl 0 refused" "$?" "1"

printf '\n-- dry run --\n'
before=$(grep -v generated: "$D/blocked_ips.conf")
run --quiet --dry-run ip add 198.51.100.77 >/dev/null; check "dry-run exits 0" "$?" "0"
check "dry-run changes nothing" "$(grep -v generated: "$D/blocked_ips.conf")" "$before"

printf '\n-- check --\n'
out=$("$T" --json check 2>/dev/null)
grep -q '"check": "ip_enforcement"' <<< "$out" && grep -q 'answer blocked addresses with 444' <<< "$out" \
    && ok "check reports IP enforcement" || bad "check reports IP enforcement"
grep -q '"check": "ip_dangerous"' <<< "$out" && ok "check flags the forced loopback entry" || bad "check flags the forced loopback entry"
cat > "$D/sites-available/late" <<CONF
server { listen 127.0.0.1:$((PORT+1)); server_name late.test; location / { return 200; } }
CONF
ln -s ../sites-available/late "$D/sites-enabled/late"
"${NGINX[@]}" -s reload; sleep 0.5
out=$("$T" --json check 2>/dev/null)
grep -q 'server blocks do not act on \$bad_client.*sites-enabled/late' <<< "$out" \
    && ok "check fails on a vhost enabled after setup" || bad "check fails on a vhost enabled after setup"
run --quiet setup --enforce; check "re-running setup --enforce exits 0" "$?" "0"
grep -q "include $D/snippets/blocklist.conf;" "$D/sites-available/late" && ok "late vhost wired" || bad "late vhost wired"

printf '\n-- Python API --\n'
python3 - "$ROOT" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from defender import ipblock
r = ipblock.block("2001:db8:1:2::abcd", ttl=3600, reason="flood", source="detector")
assert r["status"] == "blocked" and r["network"] == "2001:db8:1:2::/64", r
r = ipblock.block("2001:db8:1:2::1", ttl=3600, source="detector")
assert r["status"] == "blocked" and r["network"] == "2001:db8:1:2::/64", r  # same /64: refreshed
r = ipblock.block("198.51.100.4", source="detector")
assert r["status"] == "covered" and r["covered_by"] == "198.51.100.0/24", r
r = ipblock.block("127.0.0.9", source="detector")
assert r["status"] == "refused", r
r = ipblock.block("192.0.2.1", source="detector", observe=True)
assert r["status"] == "observe", r
assert "192.0.2.1/32" not in ipblock.load_state()["entries"]
print("api ok")
PY
check "block() widens IPv6, skips covered, refuses guarded, honours observe" "$?" "0"
grep -q '"event":"ip_block".*"ip":"2001:db8:1:2::/64".*"source":"detector"' "$D/events.log" \
    && ok "API block logged with its source" || bad "API block logged with its source"
grep -q '"event":"ip_block".*"ip":"192.0.2.1/32".*"observe":true' "$D/events.log" \
    && ok "observe logs a would-block" || bad "observe logs a would-block"

printf '\nip: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

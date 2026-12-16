#!/usr/bin/env bash
# Integration test for `rate` commands (ported from ratectl): a private nginx
# with a real static handler, level changes checked by the 429s it serves.
# Called by tests/integration.sh.
#
# NOTE: the server uses a real content handler, deliberately. `return 200` is
# handled in the rewrite phase, before the preaccess phase where limit_req
# lives, so a location that returns early is never limited and a test built
# on one passes no matter what.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${PORT4:-18301}"
D="$(mktemp -d "${TMPDIR:-/tmp}/defender-it-rate.XXXXXX")"; chmod 755 "$D"
pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3', got '$2'"; fi; }
stop() { [ -f "$1/nginx.pid" ] && kill -QUIT "$(cat "$1/nginx.pid")" 2>/dev/null; sleep 0.3; }
cleanup() { for x in "$D" "$D"/*/; do stop "$x"; done; [ -n "${KEEP:-}" ] && { echo "kept $D"; return; }; rm -rf "$D"; }
trap cleanup EXIT

# make_nginx DIR PORT [include-conf.d]: a private nginx serving a static file.
make_nginx() {
    local dir="$1" port="$2" inc="${3:-yes}"
    mkdir -p "$dir/conf.d" "$dir/html" "$dir/state" "$dir/snippets"
    echo ok > "$dir/html/index.html"
    cat > "$dir/nginx.conf" <<CONF
pid $dir/nginx.pid;
error_log $dir/error.log warn;
events { worker_connections 256; }
http {
    log_format plain '\$remote_addr [\$time_local] "\$request" \$status';
    access_log $dir/access.log plain;
    client_body_temp_path $dir/cbt; proxy_temp_path $dir/pt; fastcgi_temp_path $dir/ft;
    uwsgi_temp_path $dir/ut; scgi_temp_path $dir/st;
$( [ "$inc" = yes ] && echo "    include $dir/conf.d/*.conf;" )
    server {
        listen 127.0.0.1:$port;
        root $dir/html;
        location / { index index.html; }
    }
}
CONF
}
# use DIR: point defender at that instance.
use() {
    local dir="$1"
    export MATCHBOX_DEFENDER_MAP_CONF="$dir/conf.d/matchbox-defender.conf"
    export MATCHBOX_DEFENDER_ENTRIES="$dir/matchbox-defender-paths.conf"
    export MATCHBOX_DEFENDER_HASH_CONF="$dir/matchbox-defender-hash.conf"
    export MATCHBOX_DEFENDER_SNIPPET="$dir/snippets/matchbox-defender.conf"
    export MATCHBOX_DEFENDER_IP_CONF="$dir/conf.d/blocklist.conf"
    export MATCHBOX_DEFENDER_IP_ENTRIES="$dir/blocked_ips.conf"
    export MATCHBOX_DEFENDER_IP_SNIPPET="$dir/snippets/blocklist.conf"
    export MATCHBOX_DEFENDER_RATE_CONF="$dir/conf.d/nginx-ratelimit.conf"
    export MATCHBOX_DEFENDER_SITECAP_CONF="$dir/conf.d/matchbox-defender-sitecap.conf"
    export MATCHBOX_DEFENDER_RATE_LEGACY_STATE_DIR="$dir/legacy-state"
    export MATCHBOX_DEFENDER_STATE_DIR="$dir/state"
    export MATCHBOX_DEFENDER_NGINX_ARGS="-c $dir/nginx.conf -p $dir -e $dir/error.log"
    RC="$MATCHBOX_DEFENDER_RATE_CONF"; W="$dir"
}
start() { nginx -c "$1/nginx.conf" -p "$1" -e "$1/error.log" && sleep 0.5; }
export MATCHBOX_DEFENDER_SKIP_ROOT_CHECK=1
export MATCHBOX_DEFENDER_EVENT_LOG="$D/events.log"
export MATCHBOX_DEFENDER_CONFIG="$D/defender.conf"
printf '[block]\nreload_interval = 1s\n[logs]\nerror = %s/main/error.log\naccess = %s/main/access.log\nformat = $remote_addr [$time_local] "$request" $status\n' \
    "$D" "$D" > "$D/defender.conf"
T="$ROOT/bin/matchbox-defender"
r() { "$T" --force "$@"; }   # --force: skip the reload throttle except where tested
jget() { python3 -c 'import sys,json; d=json.load(sys.stdin); print(eval("d"+sys.argv[1]))' "$1"; }
level() { "$T" --json rate status | jget '["level"]'; }
reloads() { "$T" --json rate status | jget '["reload_count"]'; }
# burst N PORT: N requests over one keepalive connection into a fresh access log.
burst() {
    local urls=""; for _ in $(seq "$1"); do urls="$urls http://127.0.0.1:$2/"; done
    : > "$W/access.log"; curl -s -o /dev/null --max-time 60 $urls >/dev/null 2>&1; sleep 0.2
}
n_status() { grep -c " $1\$" "$W/access.log" 2>/dev/null | head -1; }
# The zone survives reloads, so excess from one burst carries into the next
# level. At 3r/s, clearing ~40 excess takes well over 10s.
DRAIN="${RATE_TEST_DRAIN:-15}"

M="$D/main"; make_nginx "$M" "$PORT"; use "$M"
start "$M" || { echo "could not start nginx"; exit 1; }

printf '\n-- every level passes nginx -t; idempotency --\n'
for lv in off relaxed normal strict lockdown; do
    out=$(r rate set "$lv" 2>&1); rc=$?
    if [ "$rc" -eq 0 ] && nginx -t -c "$M/nginx.conf" -p "$M" -e "$M/error.log" >/dev/null 2>&1; then
        ok "set $lv -> nginx -t passes"
    else bad "set $lv" "rc=$rc $out"; fi
done
r --quiet rate set normal
check "exactly one limit_req_zone" "$(grep -c '^limit_req_zone' "$RC")" "1"
before=$(reloads)
changed=$(r --json rate set normal | jget '["changed"]')
check "repeat set reports changed=False" "$changed" "False"
check "repeat set did not reload" "$(reloads)" "$before"

printf '\n-- the zone name, size and key never change --\n'
decls=""
for lv in off relaxed normal strict lockdown; do
    r --quiet rate set "$lv"; decls="$decls$(grep '^limit_req_zone' "$RC" | sed 's/ rate=.*//')"$'\n'
done
check "zone declaration identical across all 5 levels" "$(printf '%s' "$decls" | sort -u | grep -c .)" "1"
check "no [emerg] across all level changes" "$(grep -c emerg "$M/error.log")" "0"

printf '\n-- a config nginx rejects is rolled back --\n'
r --quiet rate set normal
orig=$(sha256sum "$RC" | cut -d' ' -f1)
cat > "$D/fake-nginx" <<FAKE
#!/usr/bin/env bash
for a in "\$@"; do [ "\$a" = "-t" ] && mode=t; [ "\$a" = "-T" ] && mode=T; [ "\$a" = "reload" ] && mode=reload; done
if [ "\${mode:-}" = t ]; then
    grep -q 'rate=3r/s' "$RC" && { echo "nginx: [emerg] simulated rejection" >&2; exit 1; }
    exit 0
fi
[ "\${mode:-}" = T ] && exec nginx -c "$M/nginx.conf" -p "$M" -e "$M/error.log" -T
[ "\${mode:-}" = reload ] && { echo "UNEXPECTED RELOAD" >&2; exit 0; }
exit 0
FAKE
chmod +x "$D/fake-nginx"
before=$(reloads)
out=$(MATCHBOX_DEFENDER_NGINX_BIN="$D/fake-nginx" MATCHBOX_DEFENDER_NGINX_ARGS="" r rate set strict 2>&1); rc=$?
check "rejected config exits 2" "$rc" "2"
check "original restored byte-for-byte" "$(sha256sum "$RC" | cut -d' ' -f1)" "$orig"
echo "$out" | grep -qi 'rolled back' && ok "reports the rollback" || bad "reports the rollback" "$out"
echo "$out" | grep -q 'UNEXPECTED RELOAD' && bad "failed nginx -t reached a reload" || ok "failed nginx -t never reached a reload"
check "reload count unchanged" "$(reloads)" "$before"
check "level unchanged" "$(level)" "normal"
grep -q '"event":"apply_failed"' "$D/events.log" && ok "apply_failed logged" || bad "apply_failed logged"

printf '\n-- the reload interval (block.reload_interval) applies --\n'
printf '[block]\nreload_interval = 3s\n' > "$D/slow.conf"
epoch() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["last_reload_epoch"])' "$M/state/state.json"; }
r --quiet rate set normal; t0=$(epoch)
"$T" --quiet --config "$D/slow.conf" rate set strict; t1=$(epoch)
awk -v a="$t0" -v b="$t1" 'BEGIN{exit !(b - a >= 3.0)}' && ok "consecutive reloads >= 3s apart" \
    || bad "reloads only $(echo "$t1 - $t0" | bc)s apart"
r --quiet rate set normal; t0=$(epoch)
"$T" --quiet --force --config "$D/slow.conf" rate set strict; t1=$(epoch)
awk -v a="$t0" -v b="$t1" 'BEGIN{exit !(b - a < 2.0)}' && ok "--force skips the interval" \
    || bad "--force still waited"

printf '\n-- --dry-run and --observe change nothing --\n'
r --quiet rate set normal
h=$(sha256sum "$RC" | cut -d' ' -f1); before=$(reloads)
out=$(r rate --dry-run set lockdown 2>&1); rc=$?
check "dry-run exits 0" "$rc" "0"
echo "$out" | grep -q '^+limit_req zone=perip burst=2;' && ok "dry-run prints the diff" || bad "dry-run diff" "$out"
r --quiet rate set lockdown --observe; check "observe exits 0" "$?" "0"
check "config untouched" "$(sha256sum "$RC" | cut -d' ' -f1)" "$h"
check "no reload" "$(reloads)" "$before"
check "level unchanged" "$(level)" "normal"
tail -1 "$D/events.log" | grep -q '"event":"rate_level".*"observe":true' && ok "observe logged a rate_level event" \
    || bad "observe event" "$(tail -1 "$D/events.log")"

printf '\n-- state recovery --\n'
r --quiet rate set strict
rm -f "$M/state/rate-state.json"
check "level recovered from the config after state loss" "$(level)" "strict"
echo "{ corrupt" > "$M/state/rate-state.json"
check "level recovered from corrupt state" "$(level)" "strict"

printf '\n-- up / down --\n'
r --quiet rate set relaxed; r --quiet rate down; check "down from relaxed is off" "$(level)" "off"
r --quiet rate up; check "up from off is relaxed" "$(level)" "relaxed"
r --quiet rate set lockdown; r --quiet rate up; check "up from lockdown stays" "$(level)" "lockdown"

printf '\n-- pinning --\n'
check "manual set pins" "$("$T" --json rate status | jget '["pinned"]')" "True"
r --quiet rate auto; check "rate auto unpins" "$("$T" --json rate status | jget '["pinned"]')" "False"
grep -q '"event":"rate_auto"' "$D/events.log" && ok "rate_auto logged" || bad "rate_auto logged"

printf '\n-- behaviour: 429s rise with the level --\n'
declare -A rej
for lv in off relaxed normal strict; do
    r --quiet rate set "$lv"; sleep "$DRAIN"; burst 40 "$PORT"; rej[$lv]=$(n_status 429)
    printf '  %-9s 200=%-3s 429=%s\n' "$lv" "$(n_status 200)" "${rej[$lv]}"
done
check "off rejects nothing" "${rej[off]}" "0"
[ "${rej[strict]}" -gt "${rej[normal]}" ] && ok "strict rejects more than normal" || bad "strict > normal"
[ "${rej[normal]}" -gt "${rej[relaxed]}" ] && ok "normal rejects more than relaxed" || bad "normal > relaxed"

printf '\n-- lockdown queues rather than rejects --\n'
r --quiet rate set lockdown; sleep "$DRAIN"
start_t=$(date +%s.%N); burst 6 "$PORT"; el=$(echo "$(date +%s.%N) - $start_t" | bc)
awk -v e="$el" 'BEGIN{exit !(e >= 3.0)}' && ok "6 requests took ${el}s (throttled)" || bad "expected throttling, took ${el}s"
check "lockdown returned no 429s" "$(n_status 429)" "0"

printf '\n-- whitelist --\n'
r --quiet rate set strict; sleep "$DRAIN"; burst 40 "$PORT"
[ "$(n_status 429)" -gt 0 ] && ok "strict limits 127.0.0.1 before allow" || bad "expected 429s before allow"
r --quiet rate allow 127.0.0.1; sleep "$DRAIN"; burst 40 "$PORT"
check "whitelisted 127.0.0.1 is exempt" "$(n_status 429)" "0"
grep -q '127.0.0.1/32 1;' "$RC" && ok "entry in the geo block" || bad "entry in the geo block"
r --quiet rate deny 127.0.0.1
grep -q '127.0.0.1/32 1;' "$RC" && bad "deny removed the entry" || ok "deny removed the entry"

printf '\n-- off keeps the zone --\n'
r --quiet rate set off
grep -q '^limit_req_zone' "$RC" && ok "off keeps limit_req_zone" || bad "off keeps limit_req_zone"
grep -q '^limit_req zone=' "$RC" && bad "off omits limit_req" || ok "off omits limit_req"
check "no warning or emerg from nginx" "$(grep -ciE 'emerg|unused' "$M/error.log")" "0"

printf '\n-- check and status --\n'
r --quiet rate set strict
out=$("$T" --json check 2>&1)
echo "$out" | grep -q '"check": "rate_included"' && ok "check reports the rate file" || bad "check rate_included" "$out"
echo "$out" | grep -q '"check": "rate_429s"' && ok "check counts 429s" || bad "check rate_429s"
burst 40 "$PORT"; n=$("$T" --json check | jget '["details"]["rate_429_last_hour"]')
[ "$n" -gt 0 ] && ok "check sees the 429s in the access log ($n)" || bad "check 429 count" "$n"
out=$("$T" rate allow 198.51.0.0/16 2>&1); check "broad allow refused without --force" "$?" "1"
"$T" --json status | jget '["rate"]["level"]' | grep -qx strict && ok "top-level status has the rate level" \
    || bad "top-level status rate"
stop "$M"

printf '\n-- a missing conf.d include is refused, and setup repairs it --\n'
N="$D/noinc"; make_nginx "$N" $((PORT + 1)) no; use "$N"; start "$N"
out=$(r rate set strict 2>&1); rc=$?
check "refuses with exit 4" "$rc" "4"
echo "$out" | grep -q 'would limit nothing' && ok "explains the consequence" || bad "explains" "$out"
[ -f "$RC" ] && bad "left no config behind" || ok "left no config behind"
r --quiet setup; check "setup exits 0" "$?" "0"
check "one conf.d include added" "$(grep -c 'conf.d/\*.conf;' "$N/nginx.conf")" "1"
r --quiet rate set strict; check "set strict now succeeds" "$?" "0"
sleep 1; W="$N"; burst 40 $((PORT + 1))
[ "$(n_status 429)" -gt 0 ] && ok "limiting is live after setup" || bad "limiting is live after setup"
stop "$N"

printf '\n-- takeover from the standalone nginx-ratelimit --\n'
S="$D/standalone"; make_nginx "$S" $((PORT + 2)); use "$S"
cp "$ROOT/tests/fixtures/ratectl/strict-mixed.conf" "$RC"
mkdir -p "$S/legacy-state"
printf '{"level": "strict", "whitelist": ["10.0.0.0/8", "127.0.0.1/32", "192.168.0.0/16", "2001:db8::/32"], "pinned": false, "reload_count": 4}\n' \
    > "$S/legacy-state/state.json"
start "$S"
zone_before=$(grep '^limit_req_zone' "$RC")
check "level kept" "$(level)" "strict"
check "whitelist kept" "$("$T" --json rate status | jget '["whitelist"]')" \
    "['10.0.0.0/8', '127.0.0.1/32', '192.168.0.0/16', '2001:db8::/32']"
check "taken-over level is pinned" "$("$T" --json rate status | jget '["pinned"]')" "True"
r --quiet rate deny 127.0.0.1; check "first change after takeover exits 0" "$?" "0"
check "zone line unchanged" "$(grep '^limit_req_zone' "$RC")" "$zone_before"
check "no [emerg] on the reload" "$(grep -c emerg "$S/error.log")" "0"
grep -q '10.0.0.0/8 1;' "$RC" && ok "rest of the whitelist kept" || bad "rest of the whitelist kept"
sleep 1; W="$S"; burst 40 $((PORT + 2))
[ "$(n_status 429)" -gt 0 ] && ok "still limiting at strict" || bad "still limiting at strict"
stop "$S"

printf '\n-- a reload the running nginx refuses (changed zone key) is caught --\n'
K="$D/key"; make_nginx "$K" $((PORT + 3)); use "$K"
printf 'limit_req_zone $binary_remote_addr zone=perip:10m rate=5r/s;\n' > "$RC"
start "$K"
orig=$(sha256sum "$RC" | cut -d' ' -f1)
out=$(r rate set normal 2>&1); rc=$?
check "exits 2" "$rc" "2"
echo "$out" | grep -q 'refused the reload' && ok "reports the refusal" || bad "reports the refusal" "$out"
echo "$out" | grep -q 'previously it used' && ok "shows nginx's reason" || bad "shows nginx's reason" "$out"
check "file restored to what nginx runs" "$(sha256sum "$RC" | cut -d' ' -f1)" "$orig"
stop "$K"

printf '\n-- site caps: total dynamic requests per site (#41) --\n'
C="$D/cap"; CP=$((PORT + 4)); use "$C"
mkdir -p "$C/conf.d" "$C/html" "$C/state" "$C/snippets"
echo php > "$C/html/index.php"; echo css > "$C/html/style.css"
cat > "$C/nginx.conf" <<CONF
pid $C/nginx.pid;
error_log $C/error.log warn;
events { worker_connections 1024; }
http {
    log_format plain '\$remote_addr [\$time_local] "\$request" \$status \$host';
    access_log $C/access.log plain;
    client_body_temp_path $C/cbt; proxy_temp_path $C/pt; fastcgi_temp_path $C/ft;
    uwsgi_temp_path $C/ut; scgi_temp_path $C/st;
    include $C/conf.d/*.conf;
    server { listen 127.0.0.1:$CP; server_name a.test; root $C/html; location / { index index.php; } }
    server { listen 127.0.0.1:$CP; server_name b.test; root $C/html; location / { index index.php; } }
}
CONF
start "$C" || bad "start cap nginx"
CAPC="$MATCHBOX_DEFENDER_SITECAP_CONF"
zones() { grep -E '^limit_req(_zone)? ' "$CAPC"; }
# flood HOST PATH [COOKIE]: 50 clients (127.0.0.2-51), 6 requests each, at once.
# -> how many of the 300 got 429.
flood() {
    python3 - "$CP" "$1" "$2" "${3:-}" <<'PY'
import http.client, sys, threading
port, host, path, cookie = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
codes = []
def client(n):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10, source_address=("127.0.0.%d" % n, 0))
    for _ in range(6):
        h = {"Host": host}
        if cookie:
            h["Cookie"] = cookie
        c.request("GET", path, headers=h); r = c.getresponse(); r.read(); codes.append(r.status)
ts = [threading.Thread(target=client, args=(n,)) for n in range(2, 52)]
[t.start() for t in ts]; [t.join() for t in ts]
print(codes.count(429))
PY
}
r --quiet rate cap a.test --rate 5; r --quiet rate uncap a.test
z0=$(zones)
r --quiet rate cap a.test; check "cap a.test exits 0" "$?" "0"
z1=$(zones)
r --quiet rate cap c.test --rate 5; r --quiet rate cap d.test --rate 80; r --quiet rate cap e.test
zn=$(zones)
check "zone lines identical with 0 and 1 capped sites" "$z1" "$z0"
check "zone lines identical with 0 and many capped sites" "$zn" "$z0"
r --quiet rate uncap c.test; r --quiet rate uncap d.test; r --quiet rate uncap e.test
check "no [emerg] across cap changes" "$(grep -c emerg "$C/error.log")" "0"
grep -q 'limit_req_status 429;' "$RC" && ok "rate file written so caps answer 429" || bad "rate file written"
sleep 3
n=$(flood a.test /index.php); [ "$n" -gt 100 ] && ok "flood of a capped PHP page gets 429s ($n/300)" || bad "capped flood" "$n 429s"
n=$(flood a.test /style.css); check "static files on the capped site are never capped" "$n" "0"
n=$(flood b.test /index.php); check "an uncapped site is unaffected" "$n" "0"
n=$(flood a.test /index.php "wordpress_logged_in_0123456789abcdef0123456789abcdef=admin%7C1765000000%7Ct%7Ch"); check "logged-in WordPress users are exempt" "$n" "0"
sleep 3
n=$(flood a.test /index.php "wordpress_logged_in_x=1"); [ "$n" -gt 100 ] && ok "a cookie without WordPress's shape is not exempt ($n/300)" || bad "fake cookie" "$n 429s"
out=$("$T" rate cap typo.test 2>&1); rc=$?
check "a name nginx does not serve is refused" "$rc" "1"
echo "$out" | grep -q 'would limit nothing' && ok "explains why" || bad "explains why" "$out"
"$T" rate status | grep -q 'site caps:.*a.test 20r/s burst 40' && ok "rate status shows the cap" || bad "rate status shows the cap" "$("$T" rate status)"
grep -q '"event":"site_cap".*"host":"a.test"\|"host":"a.test".*"event":"site_cap"' "$D/events.log" && ok "site_cap logged" || bad "site_cap logged"
r --quiet rate uncap a.test; sleep 1
n=$(flood a.test /index.php); check "uncapped again: no 429s" "$n" "0"
stop "$C"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

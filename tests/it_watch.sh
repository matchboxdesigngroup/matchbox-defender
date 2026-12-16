#!/usr/bin/env bash
# Integration test for `watch`: a private nginx whose upstream answers 404 for
# /dead* and 200 otherwise, floods from several loopback source addresses,
# log rotation mid-test, --observe, and the startup backfill. Called by
# tests/integration.sh.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${PORT3:-18201}"; UP_PORT="${UP_PORT3:-18202}"
D="$(mktemp -d "${TMPDIR:-/tmp}/defender-it-watch.XXXXXX")"; chmod 755 "$D"
pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3', got '$2'"; fi; }
NGINX=(nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log")
WATCH_PID=""
cleanup() {
    [ -n "$WATCH_PID" ] && kill "$WATCH_PID" 2>/dev/null
    "${NGINX[@]}" -s quit 2>/dev/null; sleep 0.3
    [ -n "${UP_PID:-}" ] && kill "$UP_PID" 2>/dev/null
    rm -rf "$D"
}
trap cleanup EXIT

mkdir -p "$D/conf.d" "$D/snippets" "$D/state"
echo 0 > "$D/hits"
cat > "$D/upstream.py" <<PY
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        n = int(open("$D/hits").read()) + 1
        open("$D/hits", "w").write(str(n))
        self.send_response(404 if self.path.startswith("/dead") else 200)
        self.end_headers(); self.wfile.write(b"x\n")
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", $UP_PORT), H).serve_forever()
PY
python3 "$D/upstream.py" & UP_PID=$!
cat > "$D/nginx.conf" <<CONF
pid $D/nginx.pid;
error_log $D/error.log info;
events { worker_connections 256; }
http {
    access_log off;
    client_body_temp_path $D/cbt; proxy_temp_path $D/pt; fastcgi_temp_path $D/ft;
    uwsgi_temp_path $D/ut; scgi_temp_path $D/st;
    include $D/conf.d/*.conf;
    server {
        listen 127.0.0.1:$PORT;
        listen 127.0.0.2:$PORT; listen 127.0.0.3:$PORT; listen 127.0.0.4:$PORT;
        server_name shop.test;
        access_log $D/shop.test-access.log;
        include $D/snippets/matchbox-defender.conf;
        location / { proxy_pass http://127.0.0.1:$UP_PORT; }
    }
}
CONF
cat > "$D/defender.conf" <<CONF
[detect]
threshold = 5
[block]
reload_interval = 1s
[guards]
state_change_after = 8
[logs]
access = $D/*-access.log
error = $D/error.log
host_from = nginx
CONF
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
export MATCHBOX_DEFENDER_EVENT_LOG="$D/events.log"
export MATCHBOX_DEFENDER_NGINX_ARGS="-c $D/nginx.conf -p $D -e $D/error.log"
export MATCHBOX_DEFENDER_SKIP_ROOT_CHECK=1
TOOL="$ROOT/bin/matchbox-defender"
LOG="$D/shop.test-access.log"
code() { curl -s -m 3 -o /dev/null -w '%{http_code}' --interface "${2:-127.0.0.1}" "http://${2:-127.0.0.1}:$PORT$1"; }
flood() { local i; for i in 1 2 3 4; do for ip in 127.0.0.1 127.0.0.2 127.0.0.3 127.0.0.4; do code "$1" "$ip" >/dev/null; done; done; }
start_watch() { "$TOOL" watch "$@" 2>>"$D/watch.log" & WATCH_PID=$!; sleep 1.5; }
stop_watch() { kill -TERM "$WATCH_PID"; wait "$WATCH_PID"; local rc=$?; WATCH_PID=""; return $rc; }
blocked() { grep -q "\"shop.test$1\" 1;" "$D/matchbox-defender-paths.conf" 2>/dev/null && echo yes || echo no; }
wait_blocked() { local i; for i in $(seq 1 30); do [ "$(blocked "$1")" = yes ] && { echo yes; return; }; sleep 0.2; done; echo no; }
# nginx line in combined format, timestamped $1 seconds ago
logline() { printf '%s - - [%s] "GET %s HTTP/1.1" %s 0 "-" "test"\n' "$4" "$(date -d "@$(( $(date +%s) - $1 ))" '+%d/%b/%Y:%H:%M:%S %z')" "$2" "$3"; }

printf 'if ($defender_block) { return 404; }\n' > "$D/snippets/matchbox-defender.conf"
printf 'map "$server_name$uri" $defender_block { default 0; }\n' > "$D/conf.d/matchbox-defender.conf"
"${NGINX[@]}" || { echo "could not start nginx"; exit 1; }
sleep 0.5
"$TOOL" --quiet setup >/dev/null 2>&1

printf '\n-- observe --\n'
code /real >/dev/null
start_watch --observe
flood /dead-observe; sleep 1.5
check "observe changes nothing" "$(blocked /dead-observe)" "no"
grep -q '"event":"block".*"observe":true.*"path":"/dead-observe"' "$D/events.log" \
    && ok "observe logs a would-block event" || bad "observe logs a would-block event"
grep -q "would block.*path=/dead-observe" "$D/watch.log" && ok "observe logs 'would block'" || bad "observe logs 'would block'"
stop_watch; check "SIGTERM exits 0" "$?" "0"

printf '\n-- live blocking --\n'
start_watch
for i in 1 2 3; do code /real >/dev/null; done
flood /dead-one & p1=$!; flood /dead-two & p2=$!; flood /real & p3=$!; wait $p1 $p2 $p3
check "first dead path blocked within seconds" "$(wait_blocked /dead-one)" "yes"
check "second dead path blocked within seconds" "$(wait_blocked /dead-two)" "yes"
check "real page under the same flood not blocked" "$(blocked /real)" "no"
sleep 0.5
h=$(cat "$D/hits"); code /dead-one >/dev/null; code /dead-two >/dev/null
check "blocked paths no longer reach upstream" "$(cat "$D/hits")" "$h"
check "blocked path answers 404 from nginx" "$(code /dead-one)" "404"
[ -f "$D/state/watch.heartbeat" ] && ok "heartbeat written" || bad "heartbeat written"

printf '\n-- rotation --\n'
mv "$LOG" "$LOG.1"; "${NGINX[@]}" -s reopen; sleep 0.5
flood /dead-three
check "path flooded after rotation blocked" "$(wait_blocked /dead-three)" "yes"
: > "$LOG"; sleep 0.3   # truncation in place
flood /dead-four
check "path flooded after truncation blocked" "$(wait_blocked /dead-four)" "yes"
kill -HUP "$WATCH_PID"; sleep 0.5
grep -q "config reloaded" "$D/watch.log" && ok "SIGHUP reloads the config" || bad "SIGHUP reloads the config"
stop_watch

run_backfill_case() {   # $1 = label, $2 = gzip the rotated file?
    "$TOOL" --quiet flush --yes >/dev/null 2>&1
    rm -f "$LOG" "$LOG.1" "$LOG.1.gz"
    # The real page's success sits only in the rotated file, 20 minutes ago.
    logline 1200 /product/real 200 10.0.0.1 > "$LOG.1"
    [ "$2" = gz ] && gzip "$LOG.1"
    # An old flood, older than the window: must cause no block.
    : > "$LOG"
    for i in 1 2 3 4 5 6 7 8; do logline 600 /dead-old 404 "10.0.1.$i" >> "$LOG"; done
    "${NGINX[@]}" -s reopen; sleep 0.3
    start_watch
    # Fewer than state_change_after 404s on the real page, plus a dead path.
    for i in 1 2 3 4 5 6; do
        logline 0 /product/real 404 "10.0.2.$i" >> "$LOG"
        logline 0 /dead-new 404 "10.0.3.$i" >> "$LOG"
    done
    check "$1: dead path blocked" "$(wait_blocked /dead-new)" "yes"
    check "$1: real page remembered from rotated file, not blocked" "$(blocked /product/real)" "no"
    check "$1: old flood in backfill caused no block" "$(blocked /dead-old)" "no"
    stop_watch
}
printf '\n-- backfill --\n'
run_backfill_case "plain .1" plain
run_backfill_case "gzipped .1.gz" gz

printf '\nwatch: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

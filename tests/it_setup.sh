#!/usr/bin/env bash
# Integration test for `setup --enforce` on a Debian-style layout, alongside
# nginx-blocklist. Called by tests/integration.sh.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${PORT2:-18191}"; PORT_B="${PORT2B:-18192}"
D="$(mktemp -d "${TMPDIR:-/tmp}/defender-it-setup.XXXXXX")"; chmod 755 "$D"
pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3', got '$2'"; fi; }
NGINX=(nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log")
cleanup() { "${NGINX[@]}" -s quit 2>/dev/null; sleep 0.3; rm -rf "$D"; }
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
    geo \$bad_client { default 0; 127.0.0.2/32 1; }
    # A site map parsed before ours fixes nginx's map_hash_* sizes (as on staging).
    map \$http_upgrade \$connection_upgrade { default upgrade; "" close; }
    include $D/sites-enabled/*;
}
CONF
printf 'if ($bad_client) { return 444; }\n' > "$D/snippets/blocklist.conf"
cat > "$D/sites-available/a" <<CONF
server {
    listen 127.0.0.1:$PORT;
    listen 127.0.0.2:$PORT;
    server_name a.test www.a.test;
    access_log $D/a.test-access.log;
    include $D/snippets/blocklist.conf;
    location / { return 200 "a\n"; }
}
server {
    listen 127.0.0.1:$PORT_B;
    server_name a.test;
    location / { return 200 "a-alt\n"; }
}
CONF
cat > "$D/sites-available/b" <<CONF
server { listen 127.0.0.1:$PORT; server_name b.test; access_log $D/b.test-access.log; location / { return 200 "b\n"; } }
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
printf '[block]\nreload_interval = 1s\n' > "$D/defender.conf"
TOOL="$ROOT/bin/matchbox-defender"
helper() { python3 "$ROOT/tests/it_helper.py" "$@"; local rc=$?; sleep 0.5; return $rc; }
# code PATH HOST [SOURCE_IP] [PORT]
code() { curl -s -m 3 -o /dev/null -w '%{http_code}' ${3:+--interface $3} -H "Host: $2" "http://${3:-127.0.0.1}:${4:-$PORT}$1"; }
reload() { "${NGINX[@]}" -s reload; sleep 0.5; }

"${NGINX[@]}" || { echo "could not start nginx"; exit 1; }
sleep 0.5

printf '\n-- setup --enforce --\n'
"$TOOL" --quiet setup --enforce --dry-run >/dev/null; check "dry run exits 0" "$?" "0"
[ -f "$D/conf.d/matchbox-defender.conf" ] && bad "dry run wrote nothing" || ok "dry run wrote nothing"
"$TOOL" --quiet setup --enforce; check "setup exits 0" "$?" "0"
for f in conf.d/matchbox-defender.conf matchbox-defender-paths.conf snippets/matchbox-defender.conf; do
    [ -f "$D/$f" ] && ok "created $f" || bad "created $f"
done
check "map_hash include added once" "$(grep -c "include $D/matchbox-defender-hash.conf;" "$D/nginx.conf")" "1"
awk '/matchbox-defender-hash.conf;/{h=NR} /map \$http_upgrade/{m=NR} END{exit !(h && h < m)}' "$D/nginx.conf" \
    && ok "map_hash include precedes the site map" || bad "map_hash include precedes the site map"
grep -q map_hash "$D/conf.d/matchbox-defender.conf" && bad "wrapper leaves map_hash to the hash file" \
    || ok "wrapper leaves map_hash to the hash file"
check "conf.d include added once" "$(grep -c "include $D/conf.d/\*.conf;" "$D/nginx.conf")" "1"
[ -L "$D/sites-enabled/a" ] && ok "sites-enabled symlink survives" || bad "sites-enabled symlink survives"
check "both server blocks enforced" "$(grep -c "include $D/snippets/matchbox-defender.conf;" "$D/sites-available/a")" "2"
awk '/blocklist.conf;/{b=NR} /matchbox-defender.conf;/{if(!d)d=NR} END{exit !(b && d > b)}' "$D/sites-available/a" \
    && ok "defender include follows nginx-blocklist's" || bad "defender include follows nginx-blocklist's"
out=$("$TOOL" setup --enforce 2>&1); check "second run is a no-op" "$(echo "$out" | grep -c 'nothing to do')" "1"
"${NGINX[@]}" -t >/dev/null 2>&1 && ok "nginx -t passes" || bad "nginx -t passes"
reload

printf '\n-- enforcement --\n'
helper block a.test /gone; check "block exits 0" "$?" "0"
check "blocked on a (first server block)" "$(code /gone www.a.test)" "404"
check "blocked on a (second server block)" "$(code /gone a.test "" "$PORT_B")" "404"
check "other path served" "$(code /fine a.test)" "200"
check "nginx-blocklist still answers 444 first" "$(code /gone a.test 127.0.0.2)" "000"

printf '\n-- site enabled later --\n'
ln -s ../sites-available/b "$D/sites-enabled/b"; reload
helper block b.test /gone; check "block on b exits 0" "$?" "0"
check "new site uncovered before setup" "$(code /gone b.test)" "200"
"$TOOL" --quiet setup --enforce --only "$D/sites-enabled/*"; check "re-run setup exits 0" "$?" "0"
[ -L "$D/sites-enabled/b" ] && ok "new symlink survives" || bad "new symlink survives"
reload
check "new site covered after setup" "$(code /gone b.test)" "404"

printf '\n-- check --\n'
printf '[block]\nreload_interval = 1s\n[logs]\naccess = %s/*-access.log\nerror = %s/error.log\nhost_from = filename\n' "$D" "$D" > "$D/defender.conf"
for i in 1 2 3; do code /fine a.test >/dev/null; code /fine b.test >/dev/null; done
"$TOOL" check > "$D/check.out" 2>&1; check "healthy check exits 0" "$?" "0"
grep -q '^\[FAIL' "$D/check.out" && bad "healthy check has no FAIL" "$(grep FAIL "$D/check.out")" || ok "healthy check has no FAIL"

cat > "$D/sites-available/c" <<CONF
server { listen 127.0.0.1:$PORT; server_name c.test; location / { return 200; } }
CONF
ln -s ../sites-available/c "$D/sites-enabled/c"; reload
out=$("$TOOL" check 2>&1); check "uncovered server block exits 2" "$?" "2"
echo "$out" | grep -q "FAIL.*enforcement.*sites-enabled/c:1" && ok "uncovered block named with file:line" || bad "uncovered block named with file:line" "$out"
rm "$D/sites-enabled/c"; reload

ln -s "$D/nonexistent" "$D/broken-access.log"
out=$("$TOOL" check 2>&1); check "unreadable log exits 2" "$?" "2"
echo "$out" | grep -q "FAIL.*broken-access.log is not readable" && ok "unreadable log reported" || bad "unreadable log reported" "$out"
rm "$D/broken-access.log"

cp "$D/defender.conf" "$D/defender.conf.good"
printf 'format = $remote_addr [$time_iso8601] "$request" $status\n' >> "$D/defender.conf"
out=$("$TOOL" check 2>&1); check "mismatched format exits 2" "$?" "2"
echo "$out" | grep -q "FAIL.*format.*parse with logs.format.*Sample: 127.0.0.1" && ok "format mismatch shows a sample" || bad "format mismatch shows a sample" "$out"
cp "$D/defender.conf.good" "$D/defender.conf"

mv "$D/matchbox-defender-paths.conf" "$D/paths.away"
out=$("$TOOL" check 2>&1); check "missing paths file exits 2" "$?" "2"
echo "$out" | grep -q "FAIL.*matchbox-defender-paths.conf (paths file) is missing" && ok "missing paths file reported" || bad "missing paths file reported" "$out"
mv "$D/paths.away" "$D/matchbox-defender-paths.conf"

printf '\n-- relative includes (prefix differs from the conf dir, as on Ubuntu) --\n'
# Ubuntu: --prefix=/usr/share/nginx but nginx.conf lives in /etc/nginx, and
# relative includes resolve against the conf dir. Reproduces the staging
# failure: setup added a second conf.d include, so conf.d was parsed twice
# and map_hash_bucket_size came out duplicate.
R="$D/rel"; mkdir -p "$R/prefix" "$R/etc/conf.d" "$R/etc/snippets" "$R/etc/sites-enabled" "$R/state"
cat > "$R/etc/nginx.conf" <<CONF
pid $R/nginx.pid;
error_log $R/error.log;
events { worker_connections 16; }
http {
    access_log off;
    client_body_temp_path $R/t; proxy_temp_path $R/t; fastcgi_temp_path $R/t; uwsgi_temp_path $R/t; scgi_temp_path $R/t;
    include conf.d/*.conf;
    include sites-enabled/*;
}
CONF
printf 'server { listen 127.0.0.1:18199; server_name rel.test; return 200; }\n' > "$R/etc/sites-enabled/rel"
printf '# an unrelated conf.d file\n' > "$R/etc/conf.d/other.conf"
(
    export MATCHBOX_DEFENDER_MAP_CONF="$R/etc/conf.d/matchbox-defender.conf"
    export MATCHBOX_DEFENDER_ENTRIES="$R/etc/matchbox-defender-paths.conf"
    export MATCHBOX_DEFENDER_HASH_CONF="$R/etc/matchbox-defender-hash.conf"
    export MATCHBOX_DEFENDER_SNIPPET="$R/etc/snippets/matchbox-defender.conf"
    export MATCHBOX_DEFENDER_IP_CONF="$R/etc/conf.d/blocklist.conf"
    export MATCHBOX_DEFENDER_RATE_CONF="$R/etc/conf.d/nginx-ratelimit.conf"
    export MATCHBOX_DEFENDER_SITECAP_CONF="$R/etc/conf.d/matchbox-defender-sitecap.conf"
    export MATCHBOX_DEFENDER_IP_ENTRIES="$R/etc/blocked_ips.conf"
    export MATCHBOX_DEFENDER_IP_SNIPPET="$R/etc/snippets/blocklist.conf"
    export MATCHBOX_DEFENDER_STATE_DIR="$R/state"
    export MATCHBOX_DEFENDER_NGINX_ARGS="-p $R/prefix -c $R/etc/nginx.conf"
    "$TOOL" --quiet setup --enforce
) ; check "setup with relative includes exits 0" "$?" "0"
check "no second conf.d include added" "$(grep -c 'conf.d' "$R/etc/nginx.conf")" "1"
grep -q "include $R/etc/snippets/matchbox-defender.conf;" "$R/etc/sites-enabled/rel" \
    && ok "relative-include site enforced" || bad "relative-include site enforced"
nginx -p "$R/prefix" -c "$R/etc/nginx.conf" -t >/dev/null 2>&1 && ok "nginx -t passes" || bad "nginx -t passes"

printf '\nsetup: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

#!/usr/bin/env bash
# Integration tests: a private, unprivileged nginx on 127.0.0.1 with a static
# location and a location proxied to a tiny Python upstream that counts hits.
# Asserts on what the running server does, not just on what was written.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${PORT:-18181}"; UP_PORT="${UP_PORT:-18182}"
D="$(mktemp -d "${TMPDIR:-/tmp}/defender-it.XXXXXX")"
pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
check(){ if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3', got '$2'"; fi; }
NGINX=(nginx -c "$D/nginx.conf" -p "$D" -e "$D/error.log")
cleanup() {
    [ -n "${KEEP:-}" ] && { echo "kept $D"; "${NGINX[@]}" -s quit; kill "$UP_PID"; return; }
    "${NGINX[@]}" -s quit 2>/dev/null; sleep 0.3
    [ -f "$D/nginx.pid" ] && kill "$(cat "$D/nginx.pid")" 2>/dev/null
    [ -n "${UP_PID:-}" ] && kill "$UP_PID" 2>/dev/null
    rm -rf "$D"
}
trap cleanup EXIT
command -v nginx >/dev/null 2>&1 || { echo "nginx not found; skipping"; exit 0; }

chmod 755 "$D"
mkdir -p "$D/conf.d" "$D/snippets" "$D/state" "$D/static"
echo static > "$D/static/file.txt"
echo 0 > "$D/hits"
cat > "$D/upstream.py" <<PY
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        n = int(open("$D/hits").read()) + 1
        open("$D/hits", "w").write(str(n))
        self.send_response(200); self.end_headers(); self.wfile.write(b"upstream\n")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", $UP_PORT), H).serve_forever()
PY
python3 "$D/upstream.py" & UP_PID=$!

cat > "$D/nginx.conf" <<EOF2
pid $D/nginx.pid;
error_log $D/error.log info;
events { worker_connections 64; }
http {
    access_log $D/access.log;
    client_body_temp_path $D/cbt; proxy_temp_path $D/pt; fastcgi_temp_path $D/ft;
    uwsgi_temp_path $D/ut; scgi_temp_path $D/st;
    include $D/conf.d/*.conf;
    server {
        listen 127.0.0.1:$PORT;
        server_name site.test www.site.test;
        include $D/snippets/matchbox-defender.conf;
        location /static/ { alias $D/static/; }
        location /.well-known/ { return 200 "acme\n"; }
        location / { try_files /nonexistent @php; }
        location @php { proxy_pass http://127.0.0.1:$UP_PORT; }
    }
}
EOF2
printf '[block]\nresponse = 410\nreload_interval = 1s\n' > "$D/defender.conf"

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
H="$ROOT/tests/it_helper.py"
# Reloads are asynchronous: give old workers a moment to hand over.
helper() { python3 "$H" "$@"; local rc=$?; sleep 0.5; return $rc; }
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: ${2:-site.test}" --path-as-is "http://127.0.0.1:$PORT$1"; }
hits() { cat "$D/hits"; }

# The snippet and empty map must exist before nginx can start with the include.
printf 'if ($defender_block) { return 410; }\n' > "$D/snippets/matchbox-defender.conf"
printf 'map "$server_name$uri" $defender_block { default 0; }\n' > "$D/conf.d/matchbox-defender.conf"
"${NGINX[@]}" || { echo "could not start nginx"; exit 1; }
sleep 0.5

printf '\n-- block and unblock --\n'
check "unblocked path reaches upstream" "$(code /product/gone)" "200"
check "upstream counted it" "$(hits)" "1"
helper block site.test /product/gone /shop/vst-baskets/ ; check "block exits 0" "$?" "0"
grep -q '"site.test/product/gone" 1;' "$D/matchbox-defender-paths.conf" && ok "entry written" || bad "entry written"
check "blocked path gets configured status" "$(code /product/gone)" "410"
check "blocked request never hit upstream" "$(hits)" "1"
check "www alias shares the block (\$server_name)" "$(code /product/gone www.site.test)" "410"
check "spoofed Host still blocked" "$(code /product/gone evil.example)" "410"
check "query string ignored" "$(code '/product/gone?utm=1')" "410"
check "normalised variant blocked" "$(code '//shop/./x/../vst%2Dbaskets/')" "410"
check "other path still reaches upstream" "$(code /product/live)" "200"
check "static file unaffected" "$(code /static/file.txt)" "200"
check "acme unaffected" "$(code /.well-known/acme-challenge/x)" "200"
grep -q '"GET /product/gone HTTP/1.1" 410' "$D/access.log" && ok "access log records defender response" || bad "access log records defender response"
before=$(cat "$D/matchbox-defender-paths.conf" | grep -v generated:)
"$ROOT/bin/matchbox-defender" --quiet apply; check "apply with nothing pending exits 0" "$?" "0"
check "repeat run is byte-identical" "$(grep -v generated: "$D/matchbox-defender-paths.conf")" "$before"
helper unblock site.test /product/gone; check "unblock exits 0" "$?" "0"
check "unblocked path reaches upstream again" "$(code /product/gone)" "200"

printf '\n-- manual commands --\n'
T="$ROOT/bin/matchbox-defender"
h0=$(hits)
"$T" --quiet block site.test /manual/gone --reason "test"; check "cli block exits 0" "$?" "0"; sleep 0.5
check "cli-blocked path gets configured status" "$(code /manual/gone)" "410"
check "cli-blocked request never hit upstream" "$(hits)" "$h0"
grep -q '"event":"block","hits":null,"host":"site.test","observe":false,"path":"/manual/gone"' "$D/events.log" && ok "audit log records the block" || bad "audit log records the block"
"$T" --json list | grep -q '"source": "manual"' && ok "list shows manual source" || bad "list shows manual source"
"$T" test site.test/manual/gone | grep -q BLOCKED && ok "test reports the block" || bad "test reports the block"
"$T" --quiet unblock site.test /manual/gone --pin; check "cli unblock exits 0" "$?" "0"; sleep 0.5
check "unblocked path reaches upstream" "$(code /manual/gone)" "200"
"$T" test site.test/manual/gone | grep -q pinned && ok "unblocked path is pinned" || bad "unblocked path is pinned"
"$T" --quiet block site.test /short-lived --ttl 1s; sleep 2
"$T" --quiet prune; check "prune exits 0" "$?" "0"; sleep 0.5
grep -q short-lived "$D/matchbox-defender-paths.conf" && bad "expired entry pruned" || ok "expired entry pruned"
check "pruned path reaches upstream" "$(code /short-lived)" "200"
"$T" --json status | grep -q '"enforcement_present": true' && ok "status sees enforcement" || bad "status sees enforcement"
"$T" --quiet flush --yes; check "flush exits 0" "$?" "0"
"${NGINX[@]}" -t >/dev/null 2>&1 && ok "nginx -t passes after flush" || bad "nginx -t passes after flush"

printf '\n-- hostile keys (fuzz) --\n'
python3 - "$D/fuzz.txt" "$D/fuzz-urls.txt" <<'PY'
import random, sys
random.seed(7)
alphabet = [b for b in range(0x21, 0x100) if b not in (0x2f, 0x7f)]
with open(sys.argv[1], "wb") as paths, open(sys.argv[2], "w") as urls:
    for _ in range(60):
        segs = []
        for _ in range(random.randint(1, 3)):
            seg = bytes(random.choice(alphabet) for _ in range(random.randint(1, 12)))
            if seg in (b".", b".."):
                seg += b"x"
            segs.append(seg)
        path = b"/" + b"/".join(segs)
        paths.write(path + b"\n")
        urls.write("".join("%%%02X" % b if b != 0x2f else "/" for b in path) + "\n")
PY
helper block site.test "@$D/fuzz.txt"; check "fuzz block exits 0" "$?" "0"
"${NGINX[@]}" -t >/dev/null 2>&1 && ok "nginx -t passes with hostile keys" || bad "nginx -t passes with hostile keys"
miss=0; while read -r u; do [ "$(code "$u")" = "410" ] || miss=$((miss+1)); done < "$D/fuzz-urls.txt"
check "every fuzz key matches literally" "$miss" "0"
[ "$miss" = 0 ] || while read -r u; do [ "$(code "$u")" = "410" ] || echo "       miss: $u"; done < "$D/fuzz-urls.txt"
check "near-miss not blocked" "$(code /fuzz-not-there)" "200"
helper block site.test $'/bad\x01ctl' 2>/dev/null; check "control chars refused" "$?" "1"
helper flush; check "flush exits 0" "$?" "0"
[ -f "$D/matchbox-defender-paths.conf" ] && ok "flush keeps the paths file" || bad "flush keeps the paths file"

printf '\n-- map_hash_bucket_size --\n'
python3 -c "
for i in range(500): print('/' + 'y' * 1000 + str(i))" > "$D/long.txt"
helper block site.test "@$D/long.txt"; check "500 x 1000-char keys apply" "$?" "0"
grep -q 'map_hash_bucket_size 2048;' "$D/conf.d/matchbox-defender.conf" && ok "bucket size emitted" || bad "bucket size emitted"
check "long key blocked" "$(code "/$(printf 'y%.0s' $(seq 1000))7")" "410"
helper flush >/dev/null 2>&1

printf '\n-- rollback --\n'
helper block site.test /keep-me >/dev/null 2>&1
# An operator adds their own map_hash_bucket_size: the candidate now fails
# nginx -t (duplicate directive), and everything must roll back.
cp "$D/nginx.conf" "$D/nginx.conf.orig"
sed -i "s|    include $D/conf.d/\*.conf;|    include $D/conf.d/*.conf;\n    types_hash_max_size 4096; map_hash_bucket_size 64;|" "$D/nginx.conf"
"${NGINX[@]}" -t >/dev/null 2>&1 || true
IT_FLAGS=--force helper block site.test "/$(printf 'z%.0s' $(seq 300))" 2>/dev/null
check "broken candidate exits 2" "$?" "2"
grep -q '"event":"apply_failed"' "$D/events.log" && ok "audit log records apply_failed" || bad "audit log records apply_failed"
grep -q keep-me "$D/matchbox-defender-paths.conf" && ok "previous entries restored" || bad "previous entries restored"
grep -q zzzz "$D/matchbox-defender-paths.conf" && bad "candidate removed" || ok "candidate removed"
check "previous block still served" "$(code /keep-me)" "410"
cp "$D/nginx.conf.orig" "$D/nginx.conf"

printf '\n-- enforcement guard --\n'
sed -i "s|        include $D/snippets/matchbox-defender.conf;||" "$D/nginx.conf"
"${NGINX[@]}" -s reload; sleep 0.3
helper block site.test /new-path 2>/dev/null; check "no enforcement exits 4" "$?" "4"
grep -q new-path "$D/matchbox-defender-paths.conf" && bad "nothing changed" || ok "nothing changed"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
"$ROOT/tests/it_setup.sh"; setup_rc=$?
"$ROOT/tests/it_watch.sh"; watch_rc=$?
"$ROOT/tests/it_ip.sh"; ip_rc=$?
"$ROOT/tests/it_rate.sh"; rate_rc=$?
[ "$fail" -eq 0 ] && [ "$setup_rc" -eq 0 ] && [ "$watch_rc" -eq 0 ] && [ "$ip_rc" -eq 0 ] \
    && [ "$rate_rc" -eq 0 ]

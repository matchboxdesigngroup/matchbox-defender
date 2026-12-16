#!/usr/bin/env bash
# Follow the README on a fresh Ubuntu container, from install to a blocked path.
#   docker run --rm -v "$PWD":/src -w /src ubuntu:22.04 tests/smoke_install.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq nginx python3 curl >/dev/null
cp -r /src /tmp/defender && cd /tmp/defender

./install.sh
nginx                                    # Ubuntu's stock config and default site
matchbox-defender --version
matchbox-defender-server --version      # the dashboard ships in the same install
matchbox-defender setup --enforce --dry-run | tail -3
matchbox-defender setup --enforce
nginx -t && nginx -s reload && sleep 1
before=$(curl -s -o /dev/null -w '%{http_code}' http://localhost/index.nginx-debian.html)
[ "$before" = 200 ] || { echo "expected 200 before blocking, got $before"; exit 1; }
# The stock default site's first server_name is `_`.
matchbox-defender block _ /index.nginx-debian.html --reason smoke
sleep 1
after=$(curl -s -o /dev/null -w '%{http_code}' http://localhost/index.nginx-debian.html)
[ "$after" = 404 ] || { echo "expected 404 after blocking, got $after"; exit 1; }
matchbox-defender list
matchbox-defender check || true          # no watch daemon here: WARN/FAIL expected for it
matchbox-defender unblock _ /index.nginx-debian.html
sleep 1
[ "$(curl -s -o /dev/null -w '%{http_code}' http://localhost/index.nginx-debian.html)" = 200 ]
# IP blocks: loopback is guarded, so --force; a blocked client gets 444 (curl: 000).
matchbox-defender ip add 127.0.0.1 && { echo "expected loopback to be refused"; exit 1; }
matchbox-defender ip add 127.0.0.1 --force --reason smoke
sleep 1
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 000 ] || { echo "expected 444 for a blocked client"; exit 1; }
matchbox-defender ip list
matchbox-defender ip remove 127.0.0.1
sleep 1
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/)" = 200 ]
# Rate limit levels: strict on the stock site, then back off.
matchbox-defender rate set strict --reason smoke
matchbox-defender rate status
grep -q 'limit_req zone=perip burst=10 nodelay;' /etc/nginx/conf.d/nginx-ratelimit.conf
matchbox-defender rate off
echo "smoke install: ok"
tests/smoke_dashboard.sh

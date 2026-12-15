#!/usr/bin/env bash
# After smoke_install.sh: install the dashboard on the same container, enroll
# this server's agent with it, sync once, and see the agent and its events.
set -euo pipefail
cd /tmp/defender
./install-server.sh
export MATCHBOX_DEFENDER_SERVER_SECURE_COOKIES=false   # plain http on localhost
echo 'a long smoke-test password' | runuser -u matchbox-defender-server -- \
    matchbox-defender-server user add admin --password-stdin
runuser -u matchbox-defender-server -- env MATCHBOX_DEFENDER_SERVER_SECURE_COOKIES=false \
    matchbox-defender-server serve >/tmp/dashboard.log 2>&1 &
for _ in $(seq 1 50); do curl -sf -o /dev/null http://127.0.0.1:8640/login && break; sleep 0.2; done
token=$(runuser -u matchbox-defender-server -- matchbox-defender-server token create --note smoke)
matchbox-defender agent enroll http://127.0.0.1:8640 "$token" --name smoke-01
matchbox-defender agent run --once
matchbox-defender agent status | tee /tmp/agent-status
grep -q "last sync:" /tmp/agent-status && ! grep -q "last sync:      never" /tmp/agent-status
# Log in and check the agent and the block/unblock events from smoke_install.sh.
jar=$(mktemp)
curl -sf -c "$jar" -o /dev/null -d 'username=admin&password=a long smoke-test password' \
    http://127.0.0.1:8640/login
curl -sf -b "$jar" http://127.0.0.1:8640/agents | grep -q smoke-01
curl -sf -b "$jar" 'http://127.0.0.1:8640/events?range=all' | grep -q index.nginx-debian.html
echo "smoke dashboard: ok"

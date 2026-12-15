#!/usr/bin/env bash
# Install matchbox-defender: launcher, package, systemd units (watch and the
# dashboard agent), logrotate file
# and a commented default config. Enables nothing and touches no nginx config.
#   sudo ./install.sh            # install
#   PREFIX=/opt ./install.sh     # different prefix (default /usr/local)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
LIB="$PREFIX/lib/matchbox-defender"

python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
    || { echo "matchbox-defender needs Python 3.10+" >&2; exit 1; }

install -d "$PREFIX/bin" "$LIB" /etc/matchbox-defender /var/lib/matchbox-defender /var/log/matchbox-defender
rm -rf "$LIB/defender" "$LIB/defender_server"
# defender_server is the fleet dashboard; it is inert unless run on the
# dashboard host (see install-server.sh).
cp -r "$ROOT/defender" "$ROOT/defender_server" "$LIB/"
find "$LIB" -name __pycache__ -prune -exec rm -rf {} +
install -m 0755 "$ROOT/bin/matchbox-defender" "$PREFIX/bin/matchbox-defender"
install -m 0755 "$ROOT/bin/matchbox-defender-server" "$PREFIX/bin/matchbox-defender-server"
[ -f /etc/matchbox-defender/defender.conf ] \
    || install -m 0644 "$ROOT/contrib/defender.conf.example" /etc/matchbox-defender/defender.conf

if [ -d /etc/systemd/system ]; then
    for unit in matchbox-defender.service matchbox-defender-agent.service; do
        install -m 0644 "$ROOT/contrib/systemd/$unit" /etc/systemd/system/
        sed -i "s|/usr/local/bin/matchbox-defender|$PREFIX/bin/matchbox-defender|" \
            "/etc/systemd/system/$unit"
    done
fi
[ -d /etc/logrotate.d ] && install -m 0644 "$ROOT/contrib/logrotate/matchbox-defender" /etc/logrotate.d/
echo "Installed $("$PREFIX/bin/matchbox-defender" --version). Nothing is enabled yet; see the rollout guide in README.md."

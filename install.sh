#!/usr/bin/env bash
# Install matchbox-defender: launcher, package, systemd unit, logrotate file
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
rm -rf "$LIB/defender"
cp -r "$ROOT/defender" "$LIB/"
find "$LIB/defender" -name __pycache__ -prune -exec rm -rf {} +
install -m 0755 "$ROOT/bin/matchbox-defender" "$PREFIX/bin/matchbox-defender"
[ -f /etc/matchbox-defender/defender.conf ] \
    || install -m 0644 "$ROOT/contrib/defender.conf.example" /etc/matchbox-defender/defender.conf

if [ -d /etc/systemd/system ]; then
    install -m 0644 "$ROOT/contrib/systemd/matchbox-defender.service" /etc/systemd/system/
    sed -i "s|/usr/local/bin/matchbox-defender|$PREFIX/bin/matchbox-defender|" \
        /etc/systemd/system/matchbox-defender.service
fi
[ -d /etc/logrotate.d ] && install -m 0644 "$ROOT/contrib/logrotate/matchbox-defender" /etc/logrotate.d/
echo "Installed $("$PREFIX/bin/matchbox-defender" --version). Nothing is enabled yet; see the rollout guide in README.md."

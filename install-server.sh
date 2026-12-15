#!/usr/bin/env bash
# Install the Matchbox Defender dashboard on its own host (not on fleet servers).
#   sudo ./install-server.sh
#   PREFIX=/opt sudo ./install-server.sh
# Installs the package and launcher (via install.sh's layout), a system user,
# /etc/matchbox-defender-server/server.conf (kept if present), the database and
# a systemd unit. It enables nothing.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
LIB="$PREFIX/lib/matchbox-defender"
USER_NAME=matchbox-defender-server
STATE=/var/lib/matchbox-defender-server

python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
    || { echo "matchbox-defender-server needs Python 3.10+" >&2; exit 1; }

install -d "$PREFIX/bin" "$LIB" /etc/matchbox-defender-server
rm -rf "$LIB/defender" "$LIB/defender_server"
cp -r "$ROOT/defender" "$ROOT/defender_server" "$LIB/"
find "$LIB" -name __pycache__ -prune -exec rm -rf {} +
install -m 0755 "$ROOT/bin/matchbox-defender-server" "$PREFIX/bin/matchbox-defender-server"
[ -f /etc/matchbox-defender-server/server.conf ] \
    || install -m 0644 "$ROOT/contrib/server.conf.example" /etc/matchbox-defender-server/server.conf

if ! id "$USER_NAME" >/dev/null 2>&1; then
    useradd --system --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
fi
install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$STATE"
# Run as the service user so the database and its WAL files belong to it.
runuser -u "$USER_NAME" -- "$PREFIX/bin/matchbox-defender-server" init

if [ -d /etc/systemd/system ]; then
    install -m 0644 "$ROOT/contrib/systemd/matchbox-defender-server.service" /etc/systemd/system/
    sed -i "s|/usr/local/bin/matchbox-defender-server|$PREFIX/bin/matchbox-defender-server|" \
        /etc/systemd/system/matchbox-defender-server.service
fi
cat <<MSG
Installed $("$PREFIX/bin/matchbox-defender-server" --version).
Next:
  sudo -u $USER_NAME matchbox-defender-server user add admin
  sudo systemctl enable --now matchbox-defender-server
  put contrib/nginx/matchbox-defender-server.conf in front of it for TLS
MSG

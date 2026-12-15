"""matchbox-defender-server: the fleet dashboard's command line."""

import argparse
import getpass
import os
import sys

from defender import __version__
from defender_server import auth
from defender_server.db import Database
from defender_server.settings import SettingsError, config_path, load_settings

PROG = "matchbox-defender-server"


def _db(settings):
    db = Database(settings.database)
    db.migrate()
    return db


def _read_password(args):
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Again: "):
        raise auth.AuthError("passwords do not match")
    return first


def cmd_init(args, settings):
    db = _db(settings)
    os.chmod(settings.database, 0o600)
    print("database %s ready (schema %d)" % (settings.database, db.version()))
    if not db.scalar("SELECT COUNT(*) FROM users"):
        print("no users yet: run `%s user add NAME`" % PROG)
    return 0


def cmd_user(args, settings):
    db = _db(settings)
    if args.action == "list":
        for row in db.all("SELECT username, disabled FROM users ORDER BY username"):
            print(row["username"] + (" (disabled)" if row["disabled"] else ""))
        return 0
    if not args.username:
        raise auth.AuthError("a username is required")
    if args.action == "add":
        auth.add_user(db, args.username, _read_password(args))
        print("added %s" % args.username)
    elif args.action == "passwd":
        auth.set_password(db, args.username, _read_password(args))
        print("password changed for %s; their sessions were ended" % args.username)
    elif args.action in ("disable", "enable"):
        auth.set_disabled(db, args.username, args.action == "disable")
        print("%sd %s" % (args.action, args.username))
    return 0


def cmd_token(args, settings):
    from defender.common import parse_duration
    from defender_server.agents import create_token
    db = _db(settings)
    try:
        ttl = parse_duration(args.ttl)
    except ValueError as exc:
        raise auth.AuthError(str(exc))
    if not 60 <= ttl <= 30 * 86400:
        raise auth.AuthError("--ttl must be between 1m and 30d")
    if not 1 <= args.uses <= 1000:
        raise auth.AuthError("--uses must be between 1 and 1000")
    token = create_token(db, ttl, args.uses, args.note or "", "cli")
    print(token)
    return 0


def cmd_serve(args, settings):
    from defender_server.web import App, make_server
    db = _db(settings)
    auth.prune(db)
    app = App(settings, db)
    host = args.listen or settings.listen
    port = args.port if args.port is not None else settings.port
    server = make_server(app, host, port)
    from defender_server import maintenance
    maintenance.start(app)
    print("%s %s listening on http://%s:%d" % (PROG, __version__, host, server.server_port),
          file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog=PROG, description="Matchbox Defender fleet dashboard.")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    p.add_argument("--config", help="server config (default: $MATCHBOX_DEFENDER_SERVER_CONFIG "
                                    "or %s)" % config_path())
    sub = p.add_subparsers(dest="command", metavar="COMMAND")
    sub.add_parser("init", help="create or upgrade the database")
    u = sub.add_parser("user", help="manage admin users")
    u.add_argument("action", choices=("add", "passwd", "list", "disable", "enable"))
    u.add_argument("username", nargs="?")
    u.add_argument("--password-stdin", action="store_true",
                   help="read the password from the first line of stdin")
    t = sub.add_parser("token", help="create an agent enrollment token (printed once)")
    t.add_argument("action", choices=("create",))
    t.add_argument("--ttl", default="24h", help="how long it stays valid (default 24h)")
    t.add_argument("--uses", type=int, default=1, help="how many servers may enroll with it")
    t.add_argument("--note", help="shown on the Agents page")
    s = sub.add_parser("serve", help="run the web server")
    s.add_argument("--listen", help="address to bind (default: server.listen)")
    s.add_argument("--port", type=int, help="port (default: server.port; 0 picks one)")
    return p


COMMANDS = {"init": cmd_init, "user": cmd_user, "token": cmd_token, "serve": cmd_serve}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return 1
    try:
        settings = load_settings(args.config)
        return COMMANDS[args.command](args, settings)
    except (SettingsError, auth.AuthError) as exc:
        print("%s: %s" % (PROG, exc), file=sys.stderr)
        return 1

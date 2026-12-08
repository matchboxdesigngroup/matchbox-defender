"""Command-line entry point: argparse wiring and dispatch."""

import argparse
import sys

from defender import __version__, apply, config, setup
from defender.common import EXIT_USAGE, Out, ToolError

PROG = "matchbox-defender"

# name -> help. Each later issue replaces its stub in COMMANDS.
SUBCOMMANDS = [
    ("watch", "tail nginx logs and block flooded paths in real time"),
    ("analyze", "replay logs offline through the detector to tune thresholds"),
    ("block", "block a path on a site by hand"),
    ("unblock", "remove a path block"),
    ("list", "show current path blocks"),
    ("test", "is this host and path blocked, and by which entry"),
    ("status", "counts, pending changes, drift"),
    ("prune", "remove blocks past their expiry"),
    ("flush", "remove every block"),
    ("apply", "reload if the block list on disk is ahead of nginx"),
    ("check", "diagnostics"),
    ("setup", "create the nginx files and wire them in"),
    ("config", "show or validate the defender config"),
]


class Parser(argparse.ArgumentParser):
    """argparse exits 2 on a usage error; 2 is our "rolled back" code."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, "%s: error: %s\n" % (self.prog, message))


def add_global_flags(parser, suppress=False):
    """Global flags, accepted before or after the subcommand."""
    default = argparse.SUPPRESS if suppress else False
    parser.add_argument("--dry-run", action="store_true", default=default,
                        help="show what would change; change nothing")
    parser.add_argument("--quiet", action="store_true", default=default,
                        help="suppress human-readable output")
    parser.add_argument("--json", dest="json_mode", action="store_true",
                        default=default, help="machine-readable output")
    parser.add_argument("--force", action="store_true", default=default,
                        help="bypass the safety guards")
    parser.add_argument("--config", metavar="PATH",
                        default=argparse.SUPPRESS if suppress else None,
                        help="defender config file (default: "
                             "$MATCHBOX_DEFENDER_CONFIG or "
                             "/etc/matchbox-defender/defender.conf)")


def build_parser():
    parser = Parser(prog=PROG,
                    description="Block nginx paths flooded with 4xx responses "
                                "before they reach PHP.")
    parser.add_argument("--version", action="version",
                        version="%(prog)s " + __version__)
    add_global_flags(parser)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND",
                                parser_class=Parser)
    parsers = {}
    for name, help_text in SUBCOMMANDS:
        p = sub.add_parser(name, help=help_text, description=help_text)
        add_global_flags(p, suppress=True)
        parsers[name] = p
    parsers["setup"].add_argument("--enforce", action="store_true",
                                  help="also add the snippet include to every http server "
                                       "block of every config file nginx reads")
    parsers["setup"].add_argument("--only", action="append", metavar="GLOB",
                                  help="with --enforce, only edit files matching this glob "
                                       "(repeatable)")
    parsers["config"].add_argument("action", choices=("show", "check"),
                                   help="show the effective config, or validate it")
    return parser, parsers


def not_implemented(name):
    def handler(args, out):
        raise ToolError("`%s` is not implemented yet" % name, EXIT_USAGE)
    return handler


COMMANDS = {name: not_implemented(name) for name, _ in SUBCOMMANDS}
COMMANDS["config"] = config.cmd_config
COMMANDS["apply"] = apply.cmd_apply
COMMANDS["setup"] = setup.cmd_setup


def main(argv=None):
    parser, _ = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    out = Out(json_mode=args.json_mode, quiet=args.quiet)
    try:
        return COMMANDS[args.command](args, out)
    except ToolError as exc:
        out.error(exc, PROG)
        return exc.exit_code
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_USAGE

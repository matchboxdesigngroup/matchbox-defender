#!/usr/bin/env python3
"""Drive apply_blocks from integration tests until the manual commands land.

usage: it_helper.py block HOST PATH...   (paths may be @file: one per line, raw bytes ok)
       it_helper.py unblock HOST PATH...
       it_helper.py flush
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender import apply  # noqa: E402
from defender.common import Out, ToolError, utcnow  # noqa: E402
from defender.config import load_config  # noqa: E402


def paths(args):
    for a in args:
        if a.startswith("@"):
            with open(a[1:], encoding="utf-8", errors="surrogateescape") as fh:
                yield from (line.rstrip("\n") for line in fh if line.strip())
        else:
            yield a


def main(argv):
    cfg, out, now = load_config(), Out(quiet=True), utcnow()
    try:
        if argv[0] == "block":
            recs = [apply.make_block(argv[1], p, cfg.duration, now, source="test") for p in paths(argv[2:])]
            apply.apply_blocks(cfg, out, add=recs, force="--force" in os.environ.get("IT_FLAGS", ""))
        elif argv[0] == "unblock":
            apply.apply_blocks(cfg, out, remove=[argv[1] + p for p in paths(argv[2:])])
        elif argv[0] == "flush":
            apply.apply_blocks(cfg, out, flush=True, action="flush")
    except ToolError as exc:
        print(exc.message, file=sys.stderr)
        return exc.exit_code
    return 0


sys.exit(main(sys.argv[1:]))

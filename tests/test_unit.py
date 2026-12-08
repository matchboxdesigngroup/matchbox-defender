#!/usr/bin/env python3
"""Unit tests. No nginx and no root needed."""

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from defender import cli, common  # noqa: E402


def run_cli(*argv):
    """Run main() in-process; return (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class TestScaffold(unittest.TestCase):
    def test_help_lists_every_subcommand(self):
        code, out, _ = run_cli("--help")
        self.assertEqual(code, 0)
        for name, _ in cli.SUBCOMMANDS:
            self.assertIn(name, out)

    def test_launcher_help(self):
        for cmd in ([sys.executable, "-m", "defender", "--help"],
                    [sys.executable, os.path.join(ROOT, "bin", "matchbox-defender"), "--help"]):
            res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("analyze", res.stdout)

    def test_no_command_is_usage_error(self):
        self.assertEqual(run_cli()[0], common.EXIT_USAGE)

    def test_unknown_command_exits_1(self):
        self.assertEqual(run_cli("bogus")[0], common.EXIT_USAGE)

    def test_global_flags_before_and_after(self):
        parser, _ = cli.build_parser()
        a = parser.parse_args(["--json", "--config", "/x", "list"])
        b = parser.parse_args(["list", "--json", "--config", "/x"])
        for args in (a, b):
            self.assertTrue(args.json_mode)
            self.assertEqual(args.config, "/x")
            self.assertFalse(args.dry_run)

    def test_stub_exit_code_and_json(self):
        for name, _ in cli.SUBCOMMANDS:
            if cli.COMMANDS[name].__name__ != "handler":
                continue  # implemented by a later issue
            code, _, err = run_cli(name)
            self.assertEqual(code, 1)
            self.assertIn("not implemented yet", err)
            code, out, _ = run_cli("--json", name)
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertEqual(payload["exit_code"], 1)
            self.assertIn("not implemented", payload["error"])


class TestCommon(unittest.TestCase):
    def test_env_overrides(self):
        os.environ["MATCHBOX_DEFENDER_NGINX_BIN"] = "/opt/nginx"
        try:
            self.assertEqual(common.env_path("NGINX_BIN"), "/opt/nginx")
        finally:
            del os.environ["MATCHBOX_DEFENDER_NGINX_BIN"]
        self.assertEqual(common.env_path("NGINX_BIN"), "nginx")

    def test_tool_error_carries_code(self):
        exc = common.ToolError("nope", common.EXIT_NO_NGINX)
        self.assertEqual(exc.exit_code, 4)
        self.assertEqual(exc.message, "nope")


if __name__ == "__main__":
    unittest.main(verbosity=1)

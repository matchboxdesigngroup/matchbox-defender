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

import tempfile  # noqa: E402

from defender import cli, common, config, nginxconf, sites  # noqa: E402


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


DUMP = """nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
# configuration file /etc/nginx/nginx.conf:
http {
    access_log /var/log/nginx/access.log;
    include /etc/nginx/sites-enabled/*;
}

# configuration file /etc/nginx/sites-enabled/blue:
server {
    listen 443 ssl;
    server_name bluecoffee.com www.bluecoffee.com;
    access_log logs/blue-access.log combined;  # relative to prefix
    location / { try_files $uri /index.php?$args; }
}
server {
    listen 80;
    server_name bluecoffee.com;
    access_log /etc/nginx/logs/blue-access.log;
}

# configuration file /etc/nginx/sites-enabled/shared:
server { server_name a.com; access_log "/var/log/nginx/shared.log"; }
server { server_name b.com; access_log /var/log/nginx/shared.log; }
server { server_name quiet.com; access_log off; }
server { server_name inherit.com; }
server { server_name _; access_log /var/log/nginx/default.log; }
"""


class TestConfig(unittest.TestCase):
    def errors(self, text):
        with self.assertRaises(config.ConfigError) as ctx:
            config.parse_config(text)
        return " | ".join(ctx.exception.errors)

    def test_defaults(self):
        cfg = config.parse_config("")
        self.assertEqual(cfg.statuses, (404, 410))
        self.assertEqual((cfg.threshold, cfg.window, cfg.min_clients), (5, 60, 1))
        self.assertTrue(cfg.ignore_query)
        self.assertEqual(cfg.count_499, "conditional")
        self.assertEqual((cfg.duration, cfg.response, cfg.max_paths), (21600, 404, 500))
        self.assertEqual((cfg.max_new_per_minute, cfg.reload_interval), (50, 10))
        self.assertEqual((cfg.recent_success_window, cfg.state_change_after), (3600, 5))
        self.assertEqual(cfg.access, ("/var/log/nginx/*access.log",))
        self.assertEqual((cfg.format, cfg.host_from), ("combined", "nginx"))
        self.assertTrue(cfg.is_never_block("x", "/wp-admin/edit.php"))
        self.assertTrue(cfg.is_never_block("x", "/"))
        self.assertFalse(cfg.is_never_block("x", "/shop/gone"))

    def test_every_key_parses(self):
        cfg = config.parse_config("""
[detect]
statuses = 404 410 400
threshold = 3      ; inline comment
window = 2m
min_clients = 2
ignore_query = false
count_499 = off
[block]
duration = 1d
response = 444
max_paths = 10
max_new_per_minute = 5
reload_interval = 30s
[guards]
recent_success_window = 30m
state_change_after = 2
never_block = /keep/* shop.com:/cart /a:b*
[logs]
access = /a/*.log /b/*.log
error = /a/err.log
format = $remote_addr [$time_local] "$request" $status
host_from = $host
host_regex = ^(?P<host>[^_]+)_
""")
        self.assertEqual(cfg.statuses, (404, 410, 400))
        self.assertEqual((cfg.threshold, cfg.window, cfg.min_clients), (3, 120, 2))
        self.assertFalse(cfg.ignore_query)
        self.assertEqual(cfg.count_499, "off")
        self.assertEqual((cfg.duration, cfg.response, cfg.max_paths), (86400, 444, 10))
        self.assertEqual((cfg.max_new_per_minute, cfg.reload_interval), (5, 30))
        self.assertEqual((cfg.recent_success_window, cfg.state_change_after), (1800, 2))
        self.assertTrue(cfg.is_never_block("any", "/keep/x"))
        self.assertTrue(cfg.is_never_block("shop.com", "/cart"))
        self.assertFalse(cfg.is_never_block("other.com", "/cart"))
        self.assertTrue(cfg.is_never_block("any", "/a:bc"))
        self.assertEqual(cfg.access, ("/a/*.log", "/b/*.log"))
        self.assertEqual(cfg.error, ("/a/err.log",))
        self.assertIn('"$request"', cfg.format)
        self.assertEqual(cfg.host_from, "$host")
        self.assertEqual(cfg.host_regex, "^(?P<host>[^_]+)_")

    def test_validation_errors(self):
        cases = {
            "[nope]\nx = 1": "unknown section [nope]",
            "[detect]\nbogus = 1": "unknown key detect.bogus",
            "[detect]\nwindow = soon": "unparseable duration",
            "[block]\nduration = 0": "greater than zero",
            "[detect]\nstatuses = 404 500": "500 is not a 4xx",
            "[detect]\nstatuses = 404 499": "499 is handled by count_499",
            "[detect]\nstatuses = abc": "not an integer",
            "[block]\nresponse = 418": "block.response: must be one of",
            "[detect]\nthreshold = 1": "detect.threshold: must be at least 2",
            "[guards]\nstate_change_after = 0": "state_change_after: must be at least 1",
            "[detect]\ncount_499 = always": "detect.count_499: must be one of",
            "[detect]\nignore_query = maybe": "not a boolean",
            "[logs]\nhost_from = guess": "logs.host_from",
            "[logs]\nhost_regex = ^(.+)$": "needs a (?P<host>...) group",
            "[guards]\nnever_block = wp-admin": "must be /glob or host:/glob",
            "[block]\nmax_paths = 0": "block.max_paths: must be at least 1",
            "garbage without section": "File contains no section headers",
        }
        for text, needle in cases.items():
            with self.subTest(text=text):
                self.assertIn(needle, self.errors(text))

    def test_all_errors_reported_together(self):
        msg = self.errors("[detect]\nthreshold = 1\nwindow = x\n[block]\nresponse = 200")
        self.assertIn("threshold", msg)
        self.assertIn("window", msg)
        self.assertIn("response", msg)

    def test_config_show_and_check(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write("[detect]\nthreshold = 7\n[logs]\nhost_from = filename\naccess = /nonexistent/*.log\n")
        try:
            code, out, _ = run_cli("--json", "--config", fh.name, "config", "show")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["config"]["detect"]["threshold"], 7)
            code, out, _ = run_cli("config", "show", "--config", fh.name)
            self.assertIn("threshold = 7", out)
            self.assertIn("window = 1m", out)
            self.assertEqual(run_cli("--config", fh.name, "config", "check")[0], 0)
            with open(fh.name, "w") as f2:
                f2.write("[detect]\nthreshold = 1\n")
            code, out, _ = run_cli("--json", "--config", fh.name, "config", "check")
            self.assertEqual(code, 1)
            self.assertIn("threshold", json.loads(out)["error"])
        finally:
            os.unlink(fh.name)
        self.assertEqual(run_cli("--config", "/nonexistent.conf", "config", "show")[0], 1)

    def test_duration_parser(self):
        self.assertEqual([common.parse_duration(x) for x in ("30s", "5m", "6h", "1d", "90")],
                         [30, 300, 21600, 86400, 90])
        self.assertEqual(common.human_duration(21600), "6h")
        self.assertEqual(common.human_duration(90), "90s")


class TestSiteAttribution(unittest.TestCase):
    def test_tokenizer_handles_quotes_comments_vars(self):
        toks = list(nginxconf.tokenize('a "b c" \'d;\' ${x}y; # z {\n}'))
        self.assertEqual(toks, ["a", "b c", "d;", "${x}y", ";", "}"])

    def test_from_nginx_dump(self):
        m = sites.from_nginx_dump(DUMP)
        # relative path resolved against the prefix; 80 and 443 blocks agree
        self.assertEqual(m.site_for("/etc/nginx/logs/blue-access.log"), "bluecoffee.com")
        # shared log with different first names is ambiguous and skipped
        self.assertIsNone(m.site_for("/var/log/nginx/shared.log"))
        self.assertEqual(m.ambiguous[os.path.realpath("/var/log/nginx/shared.log")],
                         ["a.com", "b.com"])
        self.assertTrue(any("shared.log" in p for p in m.problems()))
        # http-level access_log is inherited; off and catch-all `_` are skipped
        self.assertEqual(m.site_for("/var/log/nginx/access.log"), "inherit.com")
        self.assertIsNone(m.site_for("/var/log/nginx/default.log"))
        self.assertNotIn("quiet.com", m.sites.values())

    def test_symlinked_log_resolves(self):
        d = tempfile.mkdtemp()
        real = os.path.join(d, "real.log")
        open(real, "w").close()
        link = os.path.join(d, "link.log")
        os.symlink(real, link)
        dump = "# configuration file /etc/nginx/nginx.conf:\nhttp { server { server_name s.com; access_log %s; } }\n" % link
        self.assertEqual(sites.from_nginx_dump(dump).site_for(real), "s.com")

    def test_from_filenames(self):
        m = sites.from_filenames(["/l/shop.com-access.log", "/l/blog.org.access.log", "/l/x.log"],
                                 config.DEFAULTS["logs"]["host_regex"])
        self.assertEqual(m.site_for("/l/shop.com-access.log"), "shop.com")
        self.assertEqual(m.site_for("/l/blog.org.access.log"), "blog.org")
        self.assertIsNone(m.site_for("/l/x.log"))


if __name__ == "__main__":
    unittest.main(verbosity=1)

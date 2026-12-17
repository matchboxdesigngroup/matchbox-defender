#!/usr/bin/env python3
"""Unit tests. No nginx and no root needed."""

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import tempfile  # noqa: E402

import datetime  # noqa: E402
import gzip  # noqa: E402
import shutil  # noqa: E402
import time  # noqa: E402

from defender import accesslog, apply, errorlog, events, watch, nginxgen, setup, cli, common, config, nginxconf, sites  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures")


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

    def test_display_escapes_raw_bytes(self):
        self.assertEqual(common.display("/plain/caf\u00e9"), "/plain/caf\u00e9")
        raw = b"/a\xc0b".decode("utf-8", "surrogateescape")
        self.assertEqual(common.display(raw), "/a%C0b")
        self.assertEqual(common.display("x\ud800y"), "x\\ud800y")
        self.assertEqual(common.display(7), "7")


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
server { server_name ~^(www\\.)?rx\\.com$; access_log /var/log/nginx/rx.log; }
"""


class TestConfig(unittest.TestCase):
    def errors(self, text):
        with self.assertRaises(config.ConfigError) as ctx:
            config.parse_config(text)
        return " | ".join(ctx.exception.errors)

    def test_defaults(self):
        cfg = config.parse_config("")
        self.assertEqual(cfg.statuses, (404, 410))
        self.assertEqual((cfg.threshold, cfg.window, cfg.min_clients), (2, 60, 1))
        self.assertTrue(cfg.ignore_query)
        self.assertEqual(cfg.count_499, "conditional")
        self.assertEqual((cfg.duration, cfg.response, cfg.max_paths), (21600, 404, 500))
        self.assertEqual((cfg.max_new_per_minute, cfg.reload_interval), (50, 10))
        self.assertEqual((cfg.recent_success_window, cfg.state_change_after), (3600, 5))
        self.assertEqual(cfg.access, ("/var/log/spinupwp/*/access.log",))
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
            "[logs]\nformat = $remote_addr $request": "logs.format: log format lacks",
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
        self.assertTrue(any("regex server_name" in p for p in m.problems()))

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


class TestNormalisePath(unittest.TestCase):
    # (target, $uri) pairs; every pair was checked against nginx 1.24.
    CASES = [
        ("/a//b", "/a/b"), ("/a/./b/../c", "/a/c"), ("/c%2Fd", "/c/d"),
        ("/x%2e%2e/y", "/x../y"), ("/a%252F", "/a%2F"), ("/%7Euser/", "/~user/"),
        ("/a/b/..", "/a/"), ("/a/.", "/a/"), ("/q?x=1#f", "/q"),
        ("/..%2F..%2Fetc", None), ("/sp%20ace", "/sp ace"), ("/a+b", "/a+b"),
        ("/a/%2e/b", "/a/b"), ("/caf%C3%A9", "/caf\u00e9"),
        ("http://h.example:8080/p?q", "/p"), ("https://h.example", "/"),
        ("*", None), ("", None), ("/plain/path", "/plain/path"),
    ]

    def test_rules(self):
        for target, uri in self.CASES:
            with self.subTest(target=target):
                self.assertEqual(accesslog.normalise_path(target), uri)

    def test_normalise_host(self):
        self.assertEqual(accesslog.normalise_host("Shop.COM:443"), "shop.com")
        self.assertEqual(accesslog.normalise_host("[2001:db8::1]:80"), "[2001:db8::1]")
        self.assertIsNone(accesslog.normalise_host("-"))


class TestAccessLog(unittest.TestCase):
    def test_combined_fixture(self):
        parser = accesslog.AccessLogParser()
        recs = list(accesslog.parse_file(os.path.join(FIXTURES, "combined.log"), parser, "Blue.com"))
        self.assertEqual(parser.skipped, 1)  # the garbage line
        self.assertEqual(len(recs), 7)
        r = recs[0]
        self.assertEqual((r.client, r.host, r.method, r.path, r.status),
                         ("203.0.113.9", "blue.com", "GET", "/product/old-blend", 404))
        self.assertEqual(r.raw_target, "/product/old-blend?utm=x")
        self.assertEqual(r.time, datetime.datetime(2026, 12, 8, 5, 12, 3, tzinfo=datetime.timezone.utc))
        self.assertEqual(r.user_agent, "Mozilla/5.0")
        self.assertEqual((recs[1].client, recs[1].status), ("2001:db8::7", 410))
        for junk in recs[2:5]:  # "-", TLS bytes, empty request
            self.assertEqual((junk.method, junk.path, junk.status), (None, None, 400))
        self.assertEqual(recs[5].path, "/abs/path")
        self.assertEqual(recs[5].user_agent, 'Agent "quoted"')

    def test_combined_with_trailing_fields(self):
        rx = accesslog.compile_format("combined")
        line = ('44.196.172.251 - - [08/Dec/2026:00:18:53 -0600] "GET /robots.txt HTTP/2.0" 301 '
                '162 "-" "Mozilla/5.0 (Gort)" "44.196.172.251"')
        m = rx.match(line)
        self.assertEqual((m.group("status"), m.group("http_user_agent")), ("301", "Mozilla/5.0 (Gort)"))
        self.assertTrue(rx.match(line.rsplit(" ", 1)[0]))
        self.assertIsNone(rx.match(line.replace('" 301', '"x 301')))

    def test_combined_with_inserted_key_value_fields(self):
        # SpinupWP server whose log_format adds fields between bytes and referrer.
        p = accesslog.AccessLogParser()
        line = ('198.51.100.23 - - [17/Dec/2026:07:26:33 -0600] "GET /2015/11/registration-now-open-'
                'for-2016-multiethnic-symposium HTTP/2.0" 301 0 calendar_match="0" limit="-" '
                '"https://college.example/2015/11/registration-now-open-for-2016-multiethnic-symposium" '
                '"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1)" "-"')
        r = p.parse(line)
        self.assertIsNotNone(r)
        self.assertEqual((r.client, r.method, r.status), ("198.51.100.23", "GET", 301))
        self.assertEqual(r.path, "/2015/11/registration-now-open-for-2016-multiethnic-symposium")
        self.assertTrue(r.user_agent.endswith("Googlebot/2.1)"))
        m = accesslog.compile_format("combined").match(line)
        self.assertTrue(m.group("http_referer").startswith("https://college.example/"))
        # Bare values, values with spaces, and no trailing fields.
        self.assertIsNotNone(p.parse('1.2.3.4 - - [17/Dec/2026:07:26:33 -0600] "GET /x HTTP/1.1" 404 5 '
                                     'a=1 b.c="x y" "-" "ua"'))
        # A stray non key=value token there is still rejected.
        self.assertIsNone(p.parse('1.2.3.4 - - [17/Dec/2026:07:26:33 -0600] "GET /x HTTP/1.1" 404 5 '
                                  'junk "-" "ua"'))

    def test_gzip(self):
        d = tempfile.mkdtemp()
        gz = os.path.join(d, "access.log.2.gz")
        with open(os.path.join(FIXTURES, "combined.log"), "rb") as src, gzip.open(gz, "wb") as dst:
            shutil.copyfileobj(src, dst)
        self.assertEqual(len(list(accesslog.parse_file(gz, accesslog.AccessLogParser()))), 7)

    def test_custom_format_with_host(self):
        fmt = ('$remote_addr - $remote_user [$time_iso8601] $host "$request" $status '
               '$body_bytes_sent $request_time "$http_user_agent" "$http_x_forwarded_for" $upstream_response_time $foo')
        p = accesslog.AccessLogParser(fmt)
        r = p.parse('10.0.0.1 - - [2026-12-08T14:12:03+09:00] WWW.Shop.com:443 "GET /x HTTP/1.1" 404 0 0.002 '
                    '"ua" "1.2.3.4, 5.6.7.8" 0.001 bar\n', host="ignored.com")
        self.assertIsNotNone(r)
        self.assertEqual((r.host, r.path, r.status), ("www.shop.com", "/x", 404))
        self.assertEqual(r.time.utcoffset(), datetime.timedelta(hours=9))

    def test_unmatched_and_bad_time_are_skipped(self):
        p = accesslog.AccessLogParser()
        self.assertIsNone(p.parse("nope"))
        self.assertIsNone(p.parse('1.2.3.4 - - [99/Foo/2026:00:00:00 +0000] "GET / HTTP/1.1" 404 0 "-" "-"'))
        self.assertEqual(p.skipped, 2)

    def test_unescape_keeps_non_ascii(self):
        self.assertEqual(accesslog.unescape_log("\u20ac \\x22a\\x22 \u00e9"), '\u20ac "a" \u00e9')
        self.assertEqual(accesslog.unescape_log("\\xC3\\xA9"), "\u00e9")

    def test_format_without_status_is_rejected(self):
        with self.assertRaises(ValueError):
            accesslog.AccessLogParser('$remote_addr "$request"')

    @unittest.skipUnless(os.environ.get("DEFENDER_BENCH"), "set DEFENDER_BENCH=1 to run")
    def test_benchmark_1m_lines(self):
        line = '203.0.113.9 - - [08/Dec/2026:14:12:03 +0900] "GET /shop/a?x=1 HTTP/1.1" 404 162 "-" "Mozilla/5.0"'
        p = accesslog.AccessLogParser()
        start = time.time()
        for _ in range(1000000):
            p.parse(line)
        elapsed = time.time() - start
        print("\n1M lines: %.1fs" % elapsed)
        self.assertLess(elapsed, 10)


class TestErrorLog(unittest.TestCase):
    def test_fixture(self):
        p = errorlog.ErrorLogParser(tz=datetime.timezone(datetime.timedelta(hours=9)))
        recs = list(errorlog.parse_file(os.path.join(FIXTURES, "error.log"), p))
        self.assertEqual([r.kind for r in recs], [
            "upstream_timeout", "upstream_prematurely_closed", "upstream_connect_failed",
            "no_live_upstreams", "client_closed", "limit_req", "other", "other", "other"])
        r = recs[0]
        self.assertEqual((r.level, r.pid, r.connection, r.client, r.server, r.host, r.method, r.path),
                         ("error", 1234, 5678, "203.0.113.9", "blueprintcoffee.com",
                          "www.blueprintcoffee.com", "GET", "/product/old-blend/"))
        self.assertEqual(r.upstream, "fastcgi://unix:/run/php/php8.1-fpm.sock")
        self.assertEqual(r.time.hour, 14)
        self.assertEqual(recs[1].client, "2001:db8::7")
        self.assertIsNone(recs[6].path)  # no request: field
        self.assertEqual(recs[6].client, "198.51.100.5")
        # FastCGI stderr with quotes, a fake client and a newline
        self.assertEqual((recs[7].client, recs[7].path), ("198.51.100.6", "/f"))
        self.assertIn("second line", recs[7].message)
        self.assertTrue(recs[7].message.startswith("FastCGI sent in stderr"))
        self.assertEqual(recs[8].connection, None)
        self.assertEqual(p.skipped, 0)
        self.assertEqual(p.parse("junk"), None)
        self.assertEqual(p.skipped, 1)

    def test_gzip(self):
        d = tempfile.mkdtemp()
        gz = os.path.join(d, "error.log.2.gz")
        with open(os.path.join(FIXTURES, "error.log"), "rb") as src, gzip.open(gz, "wb") as dst:
            shutil.copyfileobj(src, dst)
        self.assertEqual(len(list(errorlog.parse_file(gz, errorlog.ErrorLogParser()))), 9)


class TestNginxGen(unittest.TestCase):
    def test_quote_escapes_only_backslash_and_quote(self):
        self.assertEqual(nginxgen.quote('h/a"b\\c;{$x} ~'), '"h/a\\"b\\\\c;{$x} ~"')

    def test_check_key(self):
        nginxgen.check_key("shop.com", "/ok path/;{}")
        for host, path in (("shop.com", "/a\nb"), ("~rx", "/a"), ("shop.com", "rel"),
                           ("", "/a"), ("shop.com", "/" + "x" * 2000), ("a b", "/x")):
            with self.subTest(host=host, path=path[:20]):
                with self.assertRaises(nginxgen.KeyError_):
                    nginxgen.check_key(host, path)

    def test_bucket_size(self):
        self.assertEqual(nginxgen.bucket_size_for([]), 128)
        self.assertEqual(nginxgen.bucket_size_for(["h/" + "x" * 100]), 128)
        # verified on nginx 1.24: ~1010-byte keys fail at 1024 and pass at 2048
        self.assertEqual(nginxgen.bucket_size_for(["site.test/" + "y" * 1003]), 2048)
        self.assertEqual(nginxgen.max_size_for(range(1000)), 4000)

    def test_render_is_sorted_and_deterministic(self):
        blocks = {"b.com/z": {"added": "T1", "hits": 3}, "a.com/y": {"added": "T2", "source": "x y"}}
        one = nginxgen.render_entries(blocks, "2026-01-01T00:00:00Z")
        two = nginxgen.render_entries(dict(reversed(list(blocks.items()))), "2026-02-02T00:00:00Z")
        self.assertNotEqual(one, two)
        self.assertTrue(nginxgen.same_config(one, two))
        self.assertLess(one.index("a.com/y"), one.index("b.com/z"))
        self.assertIn("source=x_y", one)
        self.assertEqual(nginxgen.parse_entries_keys(one), ["a.com/y", "b.com/z"])
        self.assertIn("return 444;", nginxgen.render_snippet(444))
        wrapper = nginxgen.render_wrapper("/e.conf", blocks)
        self.assertIn("include /e.conf;", wrapper)
        self.assertLess(wrapper.index("map_hash_bucket_size"), wrapper.index("map "))
        self.assertNotIn("map_hash", nginxgen.render_wrapper("/e.conf", blocks, False))

    def test_hash_plan(self):
        blocks = {"s.com/x": {}}
        own = {"MATCHBOX_DEFENDER_MAP_CONF": "/n/conf.d/ours.conf",
               "MATCHBOX_DEFENDER_HASH_CONF": "/n/hash.conf"}
        with mock.patch.dict(os.environ, own):
            head = "# configuration file /n/nginx.conf:\nhttp {}\n"
            wired = head + "# configuration file /n/hash.conf:\nmap_hash_bucket_size 128;\n"
            ext, text, emits = apply.hash_plan(wired, blocks)
            self.assertEqual((ext, emits), ({}, False))
            self.assertIn("map_hash_bucket_size 128;", text)
            self.assertEqual(apply.hash_plan(head, blocks), ({}, None, True))
            other = head.replace("http {}", "http { map_hash_bucket_size '512'; }")
            self.assertEqual(apply.hash_plan(other, blocks),
                             ({"map_hash_bucket_size": 512}, None, False))
            both = wired.replace("http {}", "http { map_hash_bucket_size 512; }")
            self.assertEqual(apply.hash_plan(both, blocks),
                             ({"map_hash_bucket_size": 512}, nginxgen.HEADER, False))

    def test_external_hash_settings(self):
        dump = ("# configuration file /etc/nginx/nginx.conf:\nhttp { map_hash_bucket_size 256; "
                "# map_hash_max_size 9;\n}\n# configuration file /etc/nginx/conf.d/ours.conf:\n"
                "map_hash_bucket_size 128;\n")
        self.assertEqual(apply.external_hash_settings(dump, "/etc/nginx/conf.d/ours.conf"),
                         {"map_hash_bucket_size": 256})

    def test_expired_and_make_block(self):
        now = common.parse_iso("2026-12-08T00:00:00Z")
        rec = apply.make_block("s.com", "/x", 60, now)
        self.assertEqual(rec["expires"], "2026-12-08T00:01:00Z")
        later = now + datetime.timedelta(seconds=61)
        self.assertEqual(apply.expired_keys({"s.com/x": rec}, later), ["s.com/x"])
        with self.assertRaises(common.ToolError):
            apply.make_block("s.com", "/a\x00", 60, now)


class TestSetup(unittest.TestCase):
    LINE = "include /etc/nginx/snippets/matchbox-defender.conf;"

    def test_add_enforcement(self):
        text = ("server {\n    listen 80;\n}\n"
                "server { # c {\n    include /etc/nginx/snippets/blocklist.conf;\n    root \"/x{\";\n}\n"
                "stream { server { listen 53; } }\n")
        out, n = setup.add_enforcement(text, self.LINE)
        self.assertEqual(n, 2)
        self.assertEqual(out.count(self.LINE), 2)
        self.assertLess(out.index("blocklist.conf;"), out.rindex(self.LINE))
        self.assertNotIn(self.LINE, out[out.index("stream"):])
        again, n2 = setup.add_enforcement(out, self.LINE)
        self.assertEqual((again, n2), (out, 0))

    def test_include_covers_any_spelling(self):
        for inc in ("include conf.d/*.conf;", "include /etc/nginx/conf.d/*;",
                    "include /etc/nginx/conf.d/*.conf;"):
            self.assertTrue(setup.include_covers("http {\n    %s\n}" % inc,
                                                 "/etc/nginx/conf.d/matchbox-defender.conf",
                                                 "/etc/nginx"), inc)
        self.assertFalse(setup.include_covers("include /etc/nginx/*.conf;",
                                              "/etc/nginx/conf.d/x.conf", "/etc/nginx"))
        self.assertTrue(nginxconf.glob_match("/a/b.conf", "/a/[ab].conf"))
        self.assertFalse(nginxconf.glob_match("/a/x/b.conf", "/a/*.conf"))
        self.assertFalse(setup.include_covers("# include conf.d/*.conf;\n",
                                              "/etc/nginx/conf.d/x.conf", "/etc/nginx"))

    def test_include_sources_finds_double_include(self):
        target = "/etc/nginx/conf.d/matchbox-defender.conf"
        dump = ("# configuration file /etc/nginx/nginx.conf:\nhttp {\n"
                "    # include /etc/nginx/conf.d/old/*.conf;\n"
                "    include /etc/nginx/conf.d/*.conf;\n    include sites-enabled/*;\n}\n"
                "# configuration file /etc/nginx/sites-enabled/a:\n"
                "include conf.d/*.conf;\nserver { listen 80; }\n")
        found = setup.include_sources(dump, target, "/etc/nginx")
        self.assertEqual([(f, n) for f, n, _ in found],
                         [("/etc/nginx/nginx.conf", 3), ("/etc/nginx/sites-enabled/a", 1)])
        single = dump.split("# configuration file /etc/nginx/sites-enabled")[0]
        self.assertEqual(len(setup.include_sources(single, target, "/etc/nginx")), 1)

    def test_http_insert_point(self):
        text = "events {}\nhttp {\n}\n"
        self.assertEqual(text[setup.find_http_insert_point(text) - 1], "{")
        self.assertIsNone(setup.find_http_insert_point("events {}"))


class TestManual(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.env = {"MATCHBOX_DEFENDER_STATE_DIR": self.d,
                    "MATCHBOX_DEFENDER_CONFIG": os.path.join(self.d, "none.conf"),
                    "MATCHBOX_DEFENDER_ENTRIES": os.path.join(self.d, "paths.conf"),
                    "MATCHBOX_DEFENDER_NGINX_BIN": "/nonexistent/nginx",
                    "MATCHBOX_DEFENDER_EVENT_LOG": os.path.join(self.d, "events.log")}
        os.environ.update(self.env)

    def tearDown(self):
        for k in self.env:
            os.environ.pop(k, None)
        shutil.rmtree(self.d, ignore_errors=True)

    def seed(self, blocks, **extra):
        state = apply.default_state()
        state["blocks"] = blocks
        state.update(extra)
        apply.save_state(state)

    def test_aliases_parse(self):
        parser, _ = cli.build_parser()
        for alias in ("rm", "remove", "unblock"):
            args = parser.parse_args([alias, "s.com", "/a", "/b", "--pin"])
            self.assertEqual((args.host, args.path, args.pin), ("s.com", ["/a", "/b"], True))
            self.assertIs(cli.COMMANDS[args.command], cli.COMMANDS["unblock"])

    def test_block_refusals(self):
        code, _, err = run_cli("block", "*", "/x")
        self.assertEqual(code, 1)
        self.assertIn("per site", err)
        code, out, _ = run_cli("--json", "block", "s.com", "/wp-login.php")
        self.assertEqual(code, 1)
        self.assertIn("never_block", json.loads(out)["error"])
        self.assertEqual(run_cli("block", "s.com", "/x", "--ttl", "soon")[0], 1)
        # nginx missing is exit 4, after argument checks pass
        self.assertEqual(run_cli("block", "s.com", "/x")[0], 4)

    def test_flush_needs_yes(self):
        code, _, err = run_cli("flush")
        self.assertEqual(code, 1)
        self.assertIn("--yes", err)

    def test_list_and_filter(self):
        self.seed({"a.com/x": {"host": "a.com", "path": "/x", "added": "2026-12-08T00:00:00Z",
                               "expires": "2000-01-01T00:00:00Z", "hits": 9, "clients": 7,
                               "source": "auto"},
                   "b.com/y": {"host": "b.com", "path": "/y", "added": "2026-12-08T00:00:00Z",
                               "expires": None, "source": "manual", "reason": "ops"}})
        code, out, _ = run_cli("list")
        self.assertEqual(code, 0)
        self.assertIn("(expired)", out)
        self.assertIn("never", out)
        code, out, _ = run_cli("--json", "ls", "--host", "B.com")
        rows = json.loads(out)["blocks"]
        self.assertEqual([(r["path"], r["source"], r["reason"]) for r in rows], [("/y", "manual", "ops")])
        self.assertIn("No paths blocked", run_cli("list", "--host", "c.com")[1])

    def test_list_non_utf8_path(self):
        # Access logs can carry raw non-UTF-8 bytes; they reach state as lone
        # surrogates and used to crash `list` on a strict UTF-8 stdout.
        path = b"/wp-\xc0.php".decode("utf-8", "surrogateescape")
        self.seed({"a.com" + path: {"host": "a.com", "path": path,
                                     "expires": "2999-01-01T00:00:00Z", "source": "auto"}})
        buf = io.BytesIO()
        stdout = io.TextIOWrapper(buf, encoding="utf-8", errors="strict")
        with contextlib.redirect_stdout(stdout):
            code = cli.main(["list"])
        stdout.flush()
        self.assertEqual(code, 0)
        self.assertIn(b"/wp-%C0.php", buf.getvalue())
        # The shown form names the same block when pasted back.
        self.assertTrue(json.loads(run_cli("--json", "test", "a.com", "/wp-%C0.php")[1])["blocked"])

    def test_test_command(self):
        far = "2999-01-01T00:00:00Z"
        self.seed({"a.com/gone": {"host": "a.com", "path": "/gone", "expires": far, "source": "auto"}},
                  pins={"a.com/pinned": far})
        for argv in (["https://A.com/x/../gone?q=1"], ["a.com/gone"], ["a.com", "gone"]):
            res = json.loads(run_cli("--json", "test", *argv)[1])
            self.assertTrue(res["blocked"], argv)
            self.assertTrue(res["detector_would_block"])
        res = json.loads(run_cli("--json", "test", "a.com/wp-admin/x")[1])
        self.assertFalse(res["blocked"])
        self.assertIn("never_block", res["guards"][0])
        res = json.loads(run_cli("--json", "test", "a.com/pinned")[1])
        self.assertIn("pinned", res["guards"][0])
        self.assertIn("not blocked", run_cli("test", "a.com/other")[1])

    def test_status_reports_drift_and_heartbeat(self):
        self.seed({"a.com/x": {"host": "a.com", "path": "/x", "expires": "2999-01-01T00:00:00Z"}},
                  pending_reload=True)
        with open(self.env["MATCHBOX_DEFENDER_ENTRIES"], "w") as fh:
            fh.write(nginxgen.render_entries({"a.com/y": {}}, "now"))
        res = json.loads(run_cli("--json", "status")[1])
        self.assertEqual(res["per_host"], {"a.com": 1})
        self.assertEqual(res["drift"], {"only_in_state": ["a.com/x"], "only_in_file": ["a.com/y"]})
        self.assertTrue(res["pending_reload"])
        self.assertIsNone(res["watch_heartbeat"])
        open(os.path.join(self.d, "watch.heartbeat"), "w").close()
        code, out, _ = run_cli("status")
        self.assertEqual(code, 0)
        self.assertIn("last heartbeat", out)
        self.assertIn("1 only in state", out)


class TestEvents(unittest.TestCase):
    def test_record_shape(self):
        rec = events.make_record("block", host="a.com", path="/x", hits=9, clients=7, window=60,
                                 duration=21600, ts="2026-12-08T00:00:00Z")
        self.assertEqual(set(rec), set(events.FIELDS))
        line = events.encode(rec)
        self.assertTrue(line.startswith(b'{"clients":7,'))
        self.assertTrue(line.endswith(b"\n"))
        self.assertEqual(json.loads(line), rec)
        with self.assertRaises(ValueError):
            events.make_record("bogus")

    def test_long_path_kept_under_pipe_buf(self):
        line = events.encode(events.make_record("block", host="a.com", path="/" + "x" * 9000))
        self.assertLessEqual(len(line), events.PIPE_BUF)
        self.assertTrue(json.loads(line)["path_truncated"])

    def test_concurrent_writers_produce_whole_lines(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "events.log")
        script = ("import sys; sys.path.insert(0, %r)\n"
                  "from defender import events\n"
                  "for i in range(500):\n"
                  "    events.write(events.make_record('block', host='w%%s' %% sys.argv[1], "
                  "path='/' + 'p' * (i %% 3000)), %r)\n") % (ROOT, path)
        procs = [subprocess.Popen([sys.executable, "-c", script, str(n)]) for n in range(4)]
        for p in procs:
            self.assertEqual(p.wait(), 0)
        with open(path, "rb") as fh:
            lines = fh.read().split(b"\n")
        self.assertEqual(lines[-1], b"")
        self.assertEqual(len(lines) - 1, 2000)
        for line in lines[:-1]:
            json.loads(line)
        shutil.rmtree(d)

    def test_unwritable_log_never_raises(self):
        self.assertFalse(events.write(events.make_record("block"), "/proc/nope/events.log"))


class TestFollow(unittest.TestCase):
    def test_tail_rotation_truncation_partial_lines(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "a.log")
        with open(path, "w") as fh:
            fh.write("old\n")
        f = watch.Followed(path)               # starts at the end
        self.assertEqual(f.poll(), [])
        with open(path, "a") as fh:
            fh.write("one\ntw")
        self.assertEqual(f.poll(), ["one"])     # partial line held back
        with open(path, "a") as fh:
            fh.write("o\n")
        self.assertEqual(f.poll(), ["two"])
        with open(path, "a") as fh:
            fh.write("last-before-rotate\n")
        os.rename(path, path + ".1")
        with open(path, "w") as fh:
            fh.write("fresh\n")
        self.assertEqual(f.poll(), ["last-before-rotate", "fresh"])
        with open(path, "w") as fh:           # truncate in place, same inode
            fh.write("x\n")                   # (seen before it outgrows the old offset)
        self.assertEqual(f.poll(), ["x"])
        f.close()
        shutil.rmtree(d)

    def test_previous_rotation_and_seek(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "a.log")
        self.assertIsNone(watch.previous_rotation(path))
        open(path + ".1.gz", "w").close()
        self.assertEqual(watch.previous_rotation(path), path + ".1.gz")
        open(path + ".1", "w").close()
        self.assertEqual(watch.previous_rotation(path), path + ".1")
        base = datetime.datetime(2026, 12, 8, 0, 0, 0, tzinfo=datetime.timezone.utc)
        with open(path, "w") as fh:
            for i in range(20000):
                t = (base + datetime.timedelta(seconds=i)).strftime("%d/%b/%Y:%H:%M:%S +0000")
                fh.write('1.1.1.1 - - [%s] "GET /p%d HTTP/1.1" 200 0 "-" "-"\n' % (t, i))
        parser = accesslog.AccessLogParser()
        cutoff = (base + datetime.timedelta(seconds=15000)).timestamp()
        self.assertGreater(watch.seek_plain(path, parser, cutoff), 0)
        recs = list(watch.backfill_records(path, parser, "h", cutoff))
        self.assertEqual(len(recs), 5000)
        self.assertEqual(recs[0][2].path, "/p15000")
        shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main(verbosity=1)

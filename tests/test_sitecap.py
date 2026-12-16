#!/usr/bin/env python3
"""Per-site caps on dynamic requests (`rate cap|uncap`, #41). Stub nginx for
the change path, as in test_ratelimit; the generated file is also checked
with a real `nginx -t` when nginx is installed."""

import datetime
import os
import re
import unittest
from unittest import mock

from defender import cli, config, ratelimit as rl, sitecap as sc
from defender.common import EXIT_NO_NGINX, ToolError, Out, utcnow

from tests.test_ratelimit import NGINX, STUB, Base

STATIC = config.parse_config("").clients_static


def zone_part(text):
    return [line for line in text.splitlines() if line.startswith(("limit_req_zone", "limit_req "))]


class TestRendering(unittest.TestCase):
    def test_zone_lines_identical_with_zero_one_and_many_caps(self):
        none = sc.generate_config({}, STATIC)
        one = sc.generate_config({"shop.example": 20}, STATIC)
        many = sc.generate_config({"a.example": 5, "b.example": 80, "c.example": 20,
                                   "d.example": 20}, STATIC)
        self.assertEqual(zone_part(none), zone_part(one))
        self.assertEqual(zone_part(none), zone_part(many))
        self.assertEqual(zone_part(none), sc.zone_lines())
        self.assertEqual(len([z for z in zone_part(none) if z.startswith("limit_req_zone")]),
                         len(sc.TIERS))

    def test_entries_and_round_trip(self):
        caps = {"shop.example": 20, "blog.example": 5}
        text = sc.generate_config(caps, STATIC)
        self.assertIn('    "00:shop.example" $server_name;', text)
        self.assertEqual(sc.parse_config(text), caps)
        block20 = re.search(r"\$mbd_cap_20 \{(.*?)\n\}", text, re.S).group(1)
        self.assertNotIn("blog.example", block20)

    def test_static_and_logged_in_maps(self):
        text = sc.generate_config({}, {"css", "png", "bad ext;"})
        self.assertIn('"~*\\.(css|png)$" 1;', text)
        self.assertNotIn("bad ext", text)
        self.assertIn("wordpress_logged_in_[0-9a-f]{32}", text)

    def test_generated_header_is_ignored_for_sameness(self):
        a = sc.generate_config({"x.example": 10}, STATIC, datetime.datetime(2026, 1, 1))
        b = sc.generate_config({"x.example": 10}, STATIC, datetime.datetime(2026, 2, 1))
        self.assertNotEqual(a, b)
        self.assertTrue(sc.same_config(a, b))

    def test_tiers_and_hosts_are_validated(self):
        self.assertEqual(sc.tier_for(None), 20)
        self.assertEqual(sc.tier_for("40r/s"), 40)
        self.assertEqual(sc.tier_for(5), 5)
        for bad in ("15", "fast", "0", "-5"):
            with self.assertRaises(ToolError):
                sc.tier_for(bad)
        self.assertEqual(sc.normalise_host("Shop.Example."), "shop.example")
        for bad in ("", "a b", 'x";', "$host", "x" * 300):
            with self.assertRaises(ToolError):
                sc.normalise_host(bad)

    def test_logged_in_cookie_shape(self):
        pat = re.compile(sc.LOGGED_IN_RE[1:])
        real = "wordpress_logged_in_%s=admin%%7C1765000000%%7Ctok%%7Chmac" % ("a" * 32)
        self.assertTrue(pat.search(real))
        self.assertTrue(pat.search("x=1; " + real.replace("%7C", "|")))
        for fake in ("wordpress_logged_in_x=1", "q=wordpress_logged_in_%s=a|1|" % ("a" * 32),
                     "wordpress_logged_in_%s=nope" % ("a" * 32)):
            self.assertFalse(pat.search(fake), fake)

    def test_nginx_sites_and_resolve_host(self):
        dump = ("# configuration file /etc/nginx/nginx.conf:\n"
                "http {\n"
                " server { server_name shop.example www.shop.example; }\n"
                " server { server_name blog.example; location ~ \\.php$ { limit_req zone=x; } }\n"
                " server { server_name _; }\n"
                "}\n")
        primary, aliases, own = sc.nginx_sites(dump)
        self.assertEqual(primary, {"shop.example", "blog.example"})
        self.assertEqual(aliases, {"www.shop.example": "shop.example"})
        self.assertEqual(own, {"blog.example"})
        self.assertEqual(sc.resolve_host("shop.example", dump), ("shop.example", []))
        host, warn = sc.resolve_host("www.shop.example", dump)
        self.assertEqual(host, "shop.example")
        self.assertIn("alias", warn[0])
        self.assertIn("own limit_req", sc.resolve_host("blog.example", dump)[1][0])
        with self.assertRaises(ToolError):
            sc.resolve_host("typo.example", dump)
        self.assertEqual(sc.resolve_host("typo.example", dump, force=True)[0], "typo.example")
        self.assertEqual(sc.resolve_host("x.example", ""), ("x.example", []))

    @unittest.skipUnless(NGINX, "nginx not installed")
    def test_real_nginx_accepts_it(self):
        text = sc.generate_config({"shop.example": 20, "b.example": 80}, STATIC)
        code, output = rl.validate_standalone(text)
        self.assertEqual(code, 0, output)


class CapBase(Base):
    def setUp(self):
        super().setUp()
        self.capconf = os.path.join(self.tmp, "conf.d", "matchbox-defender-sitecap.conf")
        os.environ["MATCHBOX_DEFENDER_SITECAP_CONF"] = self.capconf
        stub = STUB % {"d": self.tmp, "conf": self.conf}
        stub = stub.replace('echo "# configuration file %s:"' % self.conf,
                            'echo "# configuration file %s:"; echo "# configuration file %s:"'
                            % (self.conf, self.capconf))
        with open(self.stub, "w") as fh:
            fh.write(stub)

    def cap(self, host="shop.example", rate=20, **kw):
        kw.setdefault("cfg", self.cfg)
        kw.setdefault("out", Out(quiet=True))
        return sc.change(host, rate, **kw)

    def read(self, path):
        with open(path) as fh:
            return fh.read()


class TestChange(CapBase):
    def test_cap_and_uncap(self):
        r = self.cap(rate="40")
        self.assertEqual((r["status"], r["rate"], r["burst"]), ("set", 40, 80))
        self.assertEqual(sc.parse_config(self.read(self.capconf)), {"shop.example": 40})
        self.assertEqual(sc.load_state()["caps"], {"shop.example": 40})
        self.assertEqual(self.reloads(), 1)
        ev = self.events_of("site_cap")
        self.assertEqual((ev[0]["host"], ev[0]["rate"], ev[0]["burst"]), ("shop.example", "40r/s", 80))
        r = sc.change("shop.example", None, cfg=self.cfg, out=Out(quiet=True))
        self.assertEqual(r["status"], "set")
        self.assertEqual(sc.load_state()["caps"], {})
        self.assertEqual(len(self.events_of("site_uncap")), 1)

    def test_repeat_is_unchanged_and_does_not_reload(self):
        self.cap()
        self.assertEqual(self.cap()["status"], "unchanged")
        self.assertEqual(self.reloads(), 1)
        self.assertEqual(len(self.events_of("site_cap")), 1)

    def test_writes_rate_file_when_missing_so_status_is_429(self):
        self.assertFalse(os.path.exists(self.conf))
        self.cap()
        text = self.read(self.conf)
        self.assertIn("limit_req_status 429;", text)
        self.assertIn("level: off", text)
        self.assertNotIn("limit_req_status", self.read(self.capconf))

    def test_missing_rate_file_is_written_at_off_whatever_the_state_says(self):
        rl.apply_level("strict", cfg=self.cfg, out=Out(quiet=True))
        os.unlink(self.conf)
        self.cap()
        self.assertIn("level: off", self.read(self.conf))
        self.assertNotIn("limit_req zone=perip", self.read(self.conf))

    def test_existing_rate_file_is_left_alone(self):
        rl.apply_level("strict", cfg=self.cfg, out=Out(quiet=True))
        before = self.read(self.conf)
        self.cap()
        self.assertEqual(self.read(self.conf), before)

    def test_observe_and_dry_run_write_nothing(self):
        r = self.cap(observe=True)
        self.assertEqual(r["status"], "observe")
        self.assertFalse(os.path.exists(self.capconf))
        self.assertTrue(self.events_of("site_cap")[0]["observe"])
        r = self.cap(dry_run=True)
        self.assertEqual(r["status"], "dry_run")
        self.assertFalse(os.path.exists(self.capconf))
        self.assertEqual(self.reloads(), 0)

    def test_nginx_t_failure_restores_and_logs(self):
        self.cap("a.example")
        before = self.read(self.capconf)
        self.flag("FAIL_T")
        with self.assertRaises(ToolError):
            self.cap("b.example")
        self.assertEqual(self.read(self.capconf), before)
        self.assertEqual(sc.load_state()["caps"], {"a.example": 20})
        self.assertEqual(len(self.events_of("apply_failed")), 1)

    def test_unread_file_is_refused(self):
        self.flag("NOT_READ")
        with self.assertRaises(ToolError) as ctx:
            self.cap()
        self.assertEqual(ctx.exception.exit_code, EXIT_NO_NGINX)
        self.assertIn("limit nothing", ctx.exception.message)
        self.assertFalse(os.path.exists(self.capconf))

    def test_automatic_changes_hit_the_breaker_and_manual_ones_do_not(self):
        cfg = config.parse_config("[block]\nreload_interval = 1s\n"
                                  "[rate]\nmax_auto_changes_per_hour = 2\n")
        go = lambda h: self.cap(h, source="auto", cfg=cfg)  # noqa: E731
        self.assertEqual(go("a.example")["status"], "set")
        self.assertEqual(go("b.example")["status"], "set")
        self.assertEqual(go("c.example")["status"], "circuit_breaker")
        self.assertNotIn("c.example", sc.load_state()["caps"])
        self.assertEqual(len(self.events_of("circuit_breaker")), 1)
        self.assertEqual(self.cap("d.example", cfg=cfg)["status"], "set")

    def test_bad_rate_or_host_raise(self):
        with self.assertRaises(ToolError):
            self.cap(rate="15")
        with self.assertRaises(ToolError):
            self.cap(host="bad host")


class TestCommands(CapBase):
    def cli(self, *argv):
        return cli.main(["--quiet"] + list(argv))

    def test_cap_uncap_and_status(self):
        self.write(os.environ["MATCHBOX_DEFENDER_CONFIG"], "[block]\nreload_interval = 1s\n")
        self.assertEqual(self.cli("rate", "cap", "shop.example", "--rate", "10"), 0)
        self.assertEqual(sc.load_state()["caps"], {"shop.example": 10})
        s = sc.status()
        self.assertEqual(s["caps"], [{"host": "shop.example", "rate": "10r/s", "burst": 20}])
        self.assertIsNone(s["drift"])
        self.assertEqual(self.cli("rate", "status"), 0)
        self.assertEqual(self.cli("rate", "uncap", "shop.example"), 0)
        self.assertEqual(sc.load_state()["caps"], {})


if __name__ == "__main__":
    unittest.main()

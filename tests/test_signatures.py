#!/usr/bin/env python3
"""WordPress probe signatures (#65)."""

import dataclasses
import datetime
import os
import random
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defender.accesslog import Record  # noqa: E402
from defender.clients import ClientBlock, ClientDetector  # noqa: E402
from defender.config import ConfigError, parse_config  # noqa: E402
from defender.pressure import SitePressure  # noqa: E402
from defender.signatures import SignatureDetector  # noqa: E402

T0 = datetime.datetime(2026, 12, 16, 9, 0, 0, tzinfo=datetime.timezone.utc)
HOST = "shop.example"


def rec(t, target, method="GET", status=200, client="203.0.113.7", host=HOST):
    path = target.split("?", 1)[0]
    return Record(T0 + datetime.timedelta(seconds=t), client, host, method, target, path,
                  status, "ua")


def cfg(text="", **over):
    return dataclasses.replace(parse_config(text), **over)


def run(det, records):
    out = []
    for r in records:
        out.extend(det.feed(r))
    return out


def blocks(evts):
    return [e for e in evts if isinstance(e, ClientBlock)]


# (signature, request maker, threshold, window)
EDGES = [
    ("login", lambda i: ("/wp-login.php", "POST"), 10, 30),
    ("login", lambda i: ("/xmlrpc.php", "POST"), 10, 30),
    ("fingerprint", lambda i: ("/wp-content/plugins/p%d/readme.txt" % i, "GET"), 3, 120),
    ("fingerprint", lambda i: ("/readme.html", "GET"), 3, 120),
    ("user_enum", lambda i: ("/wp-json/wp/v2/users/%d" % i, "GET"), 10, 30),
    ("user_enum", lambda i: ("/?rest_route=/wp/v2/users", "GET"), 10, 30),
    ("user_enum", lambda i: ("/?rest_route=%2Fwp%2Fv2%2Fusers", "GET"), 10, 30),
    ("user_enum", lambda i: ("/?author=%d" % i, "GET"), 10, 30),
    ("foreign_stack", lambda i: ("/default%d.aspx" % i, "GET"), 6, 120),
    ("foreign_stack", lambda i: ("/_vti_bin/x%d" % i, "GET"), 6, 120),
    ("foreign_stack", lambda i: ("/administrator/index.php", "GET"), 6, 120),
    ("foreign_stack", lambda i: ("/bitrix/admin/", "GET"), 6, 120),
    ("admin_ajax", lambda i: ("/wp-admin/admin-ajax.php?action=x", "POST", 400), 30, 60),
    ("login", lambda i: ("/wp-login.php/", "POST"), 10, 30),
    ("login", lambda i: ("/%77p-login.php", "POST"), 10, 30),
    ("login", lambda i: ("http://shop.example/xmlrpc.php", "POST"), 10, 30),
    ("foreign_stack", lambda i: ("//administrator/", "GET"), 6, 120),
]


class TestDefaults(unittest.TestCase):
    def test_threshold_edges(self):
        for name, make, threshold, window in EDGES:
            with self.subTest(name=name, example=make(0)[0]):
                step = (window - 1) / threshold
                under = [rec(i * step, *make(i)) for i in range(threshold - 1)]
                self.assertEqual(blocks(run(SignatureDetector(cfg()), under)), [])
                at = [rec(i * step, *make(i)) for i in range(threshold)]
                got = blocks(run(SignatureDetector(cfg()), at))
                self.assertEqual([(b.rule, b.count, b.source) for b in got],
                                 [("signature:" + name, threshold, "signature:" + name)])
                # spread just past the window: never threshold inside it
                slow = [rec(i * (window / (threshold - 1) + 0.01), *make(i))
                        for i in range(threshold * 3)]
                self.assertEqual(blocks(run(SignatureDetector(cfg()), slow)), [], name)

    def test_users_me_does_not_count(self):
        recs = [rec(i, t) for i in range(30) for t in
                ("/wp-json/wp/v2/users/me", "/?rest_route=/wp/v2/users/me",
                 "/wp-json/wp/v2/users/me?context=edit")]
        self.assertEqual(run(SignatureDetector(cfg()), recs), [])

    def test_block_editor_user_lookups_do_not_count(self):
        recs = [rec(i, t) for i in range(30) for t in
                ("/wp-json/wp/v2/users?context=view&who=authors&per_page=50",
                 "/wp-json/wp/v2/users/3?context=edit",
                 "/?rest_route=/wp/v2/users&who=authors")]
        self.assertEqual(run(SignatureDetector(cfg()), recs), [])

    def test_successful_admin_ajax_does_not_count(self):
        recs = [rec(i * 0.5, "/wp-admin/admin-ajax.php", "POST", 200) for i in range(200)]
        self.assertEqual(run(SignatureDetector(cfg()), recs), [])

    def test_get_wp_login_does_not_count(self):
        recs = [rec(i, "/wp-login.php") for i in range(40)]
        self.assertEqual(run(SignatureDetector(cfg()), recs), [])

    def test_lookalikes_do_not_match(self):
        recs = [rec(i, t) for i in range(40) for t in
                ("/blog/aspx-tips/", "/shop/?author_name=x", "/readme.html.bak",
                 "/wp-content/plugins/x/readme.txt.old", "/my-administrator/",
                 "/wp-json/wp/v2/users-guide")]
        self.assertEqual(run(SignatureDetector(cfg()), recs), [])

    def test_normal_traffic_blocks_nobody(self):
        rng = random.Random(65)
        pages = ["/", "/shop/", "/product/%d/", "/blog/post-%d/", "/cart/", "/?s=coffee",
                 "/wp-content/uploads/2026/12/img%d.jpg", "/wp-json/wc/store/v1/cart",
                 "/wp-admin/admin-ajax.php?action=wc_fragments"]
        recs = []
        for i in range(20000):
            target = rng.choice(pages)
            if "%d" in target:
                target = target % rng.randint(1, 500)
            recs.append(rec(i * 0.18, target, "POST" if "ajax" in target else "GET",
                            client="198.51.100.%d" % rng.randint(1, 250)))
        # an editor saving often: one admin-ajax every 3s, all day
        recs += [rec(i * 3, "/wp-admin/admin-ajax.php?action=heartbeat", "POST",
                     client="192.0.2.50") for i in range(1200)]
        recs.sort(key=lambda r: r.time)
        self.assertEqual(blocks(run(SignatureDetector(cfg()), recs)), [])


class TestBehaviour(unittest.TestCase):
    def test_exempt_clients_and_mitigated_responses(self):
        cdet = ClientDetector(cfg())
        cdet.set_exempt(["192.0.2.10"])
        det = SignatureDetector(cfg(), is_exempt=cdet.is_exempt)
        for client in ("192.0.2.10", "127.0.0.1"):
            self.assertEqual(run(det, [rec(i, "/wp-login.php", "POST", client=client)
                                       for i in range(20)]), [])
        self.assertEqual(run(det, [rec(i, "/wp-login.php", "POST", 444) for i in range(20)]), [])

    def test_a_blocked_client_is_not_decided_again_until_duration(self):
        det = SignatureDetector(cfg())
        recs = [rec(i, "/wp-login.php", "POST") for i in range(40)]
        self.assertEqual(len(blocks(run(det, recs))), 1)
        later = [rec(3700 + i, "/wp-login.php", "POST") for i in range(10)]
        self.assertEqual(len(blocks(run(det, later))), 1)

    def test_ipv6_widened_to_prefix(self):
        recs = [rec(i, "/xmlrpc.php", "POST", client="2001:db8::%x" % i) for i in range(10)]
        self.assertEqual([b.client for b in blocks(run(SignatureDetector(cfg()), recs))],
                         ["2001:db8::/64"])

    def test_sweep_over_many_clients_raises_site_pressure(self):
        recs = [rec(i * 0.5, "/wp-content/plugins/p%d/readme.txt" % i,
                    client="198.51.100.%d" % i) for i in range(20)]
        evts = run(SignatureDetector(cfg()), recs)
        self.assertEqual(blocks(evts), [])
        sp = [e for e in evts if isinstance(e, SitePressure)]
        self.assertEqual([(e.host, e.reason, e.count) for e in sp],
                         [(HOST, "signature:fingerprint", 15)])
        self.assertEqual(run(SignatureDetector(cfg(signatures_site_factor=0)), recs), [])

    def test_off_mode_does_nothing(self):
        recs = [rec(i, "/wp-login.php", "POST") for i in range(40)]
        self.assertEqual(run(SignatureDetector(cfg("[signatures]\nmode = off\n")), recs), [])

    def test_memory_is_bounded(self):
        det = SignatureDetector(cfg(), max_clients=100, max_sites=10)
        for i in range(5000):
            det.feed(rec(i * 0.01, "/xmlrpc.php", "POST", client="10.%d.%d.1" % (i // 250, i % 250),
                         host="h%d.example" % (i % 50)))
        self.assertLessEqual(len(det.clients), 100)
        self.assertLessEqual(len(det.sites), 10)


class TestConfig(unittest.TestCase):
    def test_override_disable_and_custom(self):
        c = parse_config("[signatures]\nmode = enforce\nlogin = 5/1m\nadmin_ajax = off\n"
                         "envfile = 2/5m\nenvfile.pattern = /\\.env(?:$|[?#])\n"
                         "user_enum.exclude = \nadmin_ajax.errors = no\n")
        sigs = {s.name: s for s in c.signatures}
        self.assertEqual((sigs["login"].threshold, sigs["login"].window), (5, 60))
        self.assertEqual(sigs["login"].methods, frozenset({"POST"}))
        self.assertNotIn("admin_ajax", sigs)
        self.assertTrue(sigs["envfile"].matches("GET", "/.env"))
        show = c.as_ini_dict()["signatures"]
        self.assertEqual((show["admin_ajax"], show["envfile.pattern"]), ("off", "/\\.env(?:$|[?#])"))
        again = parse_config("[signatures]\n" + "".join("%s = %s\n" % kv for kv in show.items()))
        self.assertEqual(again.signatures, c.signatures)
        self.assertEqual(sigs["user_enum"].exclude, "")

    def test_errors(self):
        with self.assertRaises(ConfigError) as ctx:
            parse_config("[signatures]\nlogin = lots\nnew = 3/1m\nbad.thing = x\nlogin.errors = maybe\n"
                         "rx = 1/1m\nrx.pattern = (\nmode = sometimes\n")
        msg = str(ctx.exception)
        for part in ("signatures.login", "signatures.new", "signatures.bad.thing",
                     "signatures.rx.pattern", "signatures.mode", "signatures.login.errors"):
            self.assertIn(part, msg)


class TestWatch(unittest.TestCase):
    def test_observed_signature_pressure_does_not_reach_the_load_controller(self):
        from defender import watch
        w = watch.Watcher.__new__(watch.Watcher)
        w.observe, w.breaker_open = False, False
        w.lctl = mock.Mock()
        sp = SitePressure(HOST, "signature:login", 50, 30, 0.0)
        with mock.patch("defender.events.emit"):
            w.cfg = cfg("[load]\nmode = enforce\n")
            w.handle([sp])
            w.lctl.feed_pressure.assert_not_called()
            w.cfg = cfg("[load]\nmode = enforce\n[signatures]\nmode = enforce\n")
            w.handle([sp])
            w.lctl.feed_pressure.assert_called_once()

    def test_signature_blocks_use_their_source_duration_and_mode(self):
        from defender import watch
        w = watch.Watcher.__new__(watch.Watcher)
        w.observe = False
        w.cfg = cfg("[clients]\nmode = observe\n[signatures]\nmode = enforce\nduration = 2h\n")
        w.last_client_apply = 0.0
        w.cdet, w.sigdet = mock.Mock(), mock.Mock()
        w.client_pending = blocks(run(SignatureDetector(w.cfg), [
            rec(i, "/wp-login.php", "POST") for i in range(10)]))
        with mock.patch("defender.ipblock.block", return_value={"status": "failed"}) as blk, \
                mock.patch("defender.ipblock._dump_for_guards", return_value=""):
            w.flush_clients(1e10)
        kw = blk.call_args[1]
        self.assertEqual((kw["source"], kw["ttl"], kw["observe"]), ("signature:login", 7200, False))
        self.assertIn("signature signature:login", kw["reason"])
        w.sigdet.mark_blocked.assert_called_once()
        w.cdet.mark_blocked.assert_not_called()


if __name__ == "__main__":
    unittest.main()

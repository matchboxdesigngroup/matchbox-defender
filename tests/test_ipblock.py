#!/usr/bin/env python3
"""IP blocks (`ip` commands): parsing, rendering, state recovery, the safety
guards, setup wiring and the detector API. Ported from nginx-blocklist's unit
tests. Needs neither root nor a running nginx; the standalone `nginx -t` case
is skipped when nginx is absent."""

import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from defender import apply, config, ipblock, setup
from defender.common import Out, ToolError, parse_iso, utcnow

NGINX = shutil.which("nginx")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ipblock-test-")
        env = {"MATCHBOX_DEFENDER_STATE_DIR": os.path.join(self.tmp, "state"),
               "MATCHBOX_DEFENDER_EVENT_LOG": os.path.join(self.tmp, "events.log"),
               "MATCHBOX_DEFENDER_CONFIG": os.path.join(self.tmp, "defender.conf"),
               "MATCHBOX_DEFENDER_IP_CONF": os.path.join(self.tmp, "conf.d", "blocklist.conf"),
               "MATCHBOX_DEFENDER_IP_ENTRIES": os.path.join(self.tmp, "blocked_ips.conf"),
               "MATCHBOX_DEFENDER_IP_SNIPPET": os.path.join(self.tmp, "blocklist-snippet.conf"),
               "MATCHBOX_DEFENDER_SKIP_ROOT_CHECK": "1"}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        self.cfg = config.parse_config("")
        # The host's own addresses are always protected; keep tests independent of them.
        self.local = mock.patch.object(ipblock, "local_addresses", return_value=set())
        self.local.start()
        os.environ.pop("SSH_CLIENT", None)
        os.environ.pop("SSH_CONNECTION", None)

    def tearDown(self):
        self.local.stop()
        self.env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)


class TestAddresses(Base):
    def test_bare_address_gains_a_prefix(self):
        self.assertEqual(ipblock.normalise_cidr("3.234.7.246"), "3.234.7.246/32")
        self.assertEqual(ipblock.normalise_cidr("2001:db8::1"), "2001:db8::1/128")

    def test_host_bits_are_normalised_away(self):
        self.assertEqual(ipblock.normalise_cidr("198.51.100.77/24"), "198.51.100.0/24")

    def test_rejects_nonsense(self):
        for bad in ("not-an-ip", "300.1.1.1", "1.2.3.4/33", ""):
            with self.assertRaises(ToolError, msg=bad):
                ipblock.normalise_cidr(bad)

    def test_sort_is_v4_then_v6_then_numeric(self):
        got = ipblock.sort_networks(["2001:db8::/64", "10.0.0.2/32", "9.0.0.0/8", "10.0.0.2/32"])
        self.assertEqual(got, ["9.0.0.0/8", "10.0.0.2/32", "2001:db8::/64"])

    def test_ipv6_widened_to_its_64(self):
        self.assertEqual(ipblock.widen("2001:db8:1:2::abcd/128", 64), "2001:db8:1:2::/64")
        self.assertEqual(ipblock.widen("2001:db8::/48", 64), "2001:db8::/48")
        self.assertEqual(ipblock.widen("192.0.2.1/32", 64), "192.0.2.1/32")

    def test_covering_entry_skips_expired(self):
        entries = {"198.51.100.0/24": {"expires": None},
                   "203.0.113.0/24": {"expires": "2000-01-01T00:00:00Z"}}
        self.assertEqual(ipblock.covering_entry(entries, "198.51.100.9/32"), "198.51.100.0/24")
        self.assertIsNone(ipblock.covering_entry(entries, "203.0.113.9/32"))
        self.assertIsNone(ipblock.covering_entry(entries, "2001:db8::1/128"))


class TestRendering(Base):
    def test_entries_file_has_a_header_when_empty(self):
        text = ipblock.render_entries({}, "2026-01-01T00:00:00Z")
        self.assertIn("entries: 0", text)
        self.assertNotIn(" 1;", text)

    def test_entry_shape_matches_what_geo_expects(self):
        text = ipblock.render_entries({"3.234.7.246/32": {}}, "t")
        self.assertIn("3.234.7.246/32     1;\n", text)

    def test_metadata_becomes_a_trailing_comment(self):
        text = ipblock.render_entries({"3.234.7.246/32": {
            "added": "2026-09-17T16:00:00Z", "expires": "2026-09-18T16:00:00Z",
            "source": "wazuh", "reason": "rule 31151"}}, "t")
        self.assertIn("# added=2026-09-17T16:00:00Z expires=2026-09-18T16:00:00Z "
                      "source=wazuh reason=rule 31151", text)

    def test_a_newline_in_a_reason_cannot_escape_the_comment(self):
        text = ipblock.render_entries({"3.234.7.246/32": {"reason": "x\n1.1.1.1/32 1;"}}, "t")
        self.assertEqual([l for l in text.splitlines() if l.startswith("1.1.1.1")], [])

    def test_rendering_is_stable_modulo_the_timestamp(self):
        from defender.nginxgen import same_config
        entries = {"3.234.7.246/32": {"added": "2026-09-17T16:00:00Z"}}
        self.assertTrue(same_config(ipblock.render_entries(entries, "2026-01-01T00:00:00Z"),
                                    ipblock.render_entries(entries, "2027-01-01T00:00:00Z")))
        self.assertFalse(same_config(ipblock.render_entries(entries, "t"),
                                     ipblock.render_entries({}, "t")))

    def test_wrapper_and_snippet(self):
        wrapper = ipblock.render_wrapper("/x/blocked_ips.conf")
        self.assertIn("geo $bad_client {", wrapper)
        self.assertIn("include /x/blocked_ips.conf;", wrapper)
        self.assertIn("return 444;", ipblock.render_snippet())
        self.assertTrue(ipblock.ENFORCE_RE.search(ipblock.render_snippet()))

    def test_round_trip_keeps_metadata(self):
        entries = {"3.234.7.246/32": {"added": "2026-09-17T16:00:00Z",
                                      "expires": "2026-09-18T16:00:00Z",
                                      "source": "wazuh", "reason": "rule 31151 brute force"},
                   "2001:db8::/64": {"added": None, "expires": None, "source": "", "reason": ""}}
        self.assertEqual(ipblock.parse_entries(ipblock.render_entries(entries, "t")), entries)

    def test_parses_a_standalone_nginx_blocklist_file(self):
        text = ("# Managed by nginx-blocklist. Do not edit by hand.\n"
                "# entries: 2  generated: 2026-09-17T16:00:00Z\n\n"
                "3.234.7.246/32     1;  # added=2026-09-17T16:00:00Z expires=2026-09-18T16:00:00Z "
                "source=wazuh reason=rule 31151\n"
                "198.51.100.0/24    1;\n"
                "# 9.9.9.9/32 1;\n")
        got = ipblock.parse_entries(text)
        self.assertEqual(sorted(got), ["198.51.100.0/24", "3.234.7.246/32"])
        self.assertEqual(got["3.234.7.246/32"]["expires"], "2026-09-18T16:00:00Z")
        self.assertEqual(got["3.234.7.246/32"]["reason"], "rule 31151")


class TestReviewFixes(Base):
    def test_bare_address_entry_is_parsed(self):
        self.assertIn("203.0.113.9/32", ipblock.parse_entries("203.0.113.9 1;\n"))

    def test_ttl_zero_rejected(self):
        with self.assertRaises(ToolError):
            ipblock.check_ttl(0)
        with mock.patch.object(ipblock, "_dump_for_guards", return_value=""):
            self.assertEqual(ipblock.block("192.0.2.1", ttl=0, cfg=self.cfg)["status"], "refused")

    def test_ssh_peer_from_who_when_sudo_dropped_env(self):
        with mock.patch.object(ipblock, "run", return_value=(0, "alice pts/0  2026-12-16 06:00 (198.51.100.7)\n", "")):
            self.assertEqual(ipblock.ssh_peer(), "198.51.100.7/32")

    def test_ipv4_mapped_peer_is_unwrapped(self):
        with mock.patch.dict(os.environ, {"SSH_CLIENT": "::ffff:198.51.100.7 5 22"}):
            self.assertEqual(ipblock.ssh_peer(), "198.51.100.7/32")

    def test_commented_or_unrelated_blocklist_include_does_not_count(self):
        ip = "include /etc/nginx/snippets/blocklist.conf;"
        df = "include /etc/nginx/snippets/matchbox-defender.conf;"
        for line in ("# include /etc/nginx/snippets/blocklist.conf;",
                     "include /etc/nginx/bots/ua-blocklist.conf;"):
            text, _ = setup.add_enforcement("server {\n    %s\n}\n" % line, df, ip)
            self.assertIn("\n        " + ip, text, line)

    def test_concurrent_change_does_not_lose_a_block(self):
        """A mutate runs on state read under the lock, not a stale snapshot."""
        ipblock.save_state({"entries": {"192.0.2.1/32": {"added": None, "expires": None,
                                                        "source": "auto", "reason": ""}}})
        seen = {}

        def fake_apply(cfg, out, entries, *a, **k):
            seen.update(entries)
            return {"reloaded": True}
        with mock.patch.object(ipblock, "apply_entries", side_effect=fake_apply), \
                mock.patch.object(ipblock, "require_setup"):
            ipblock.change(self.cfg, Out(quiet=True),
                           lambda e: (dict(e, **{"192.0.2.2/32": {"source": "manual"}}), {}),
                           "add", "manual")
        self.assertEqual(sorted(seen), ["192.0.2.1/32", "192.0.2.2/32"])


class TestState(Base):
    def test_missing_state_recovers_from_the_entries_file(self):
        self.write(os.environ["MATCHBOX_DEFENDER_IP_ENTRIES"], ipblock.render_entries(
            {"3.234.7.246/32": {"expires": "2099-01-01T00:00:00Z", "source": "wazuh"},
             "198.51.100.0/24": {}}, "t"))
        state = ipblock.load_state()
        self.assertTrue(state["_recovered"])
        self.assertEqual(state["entries"]["3.234.7.246/32"]["source"], "wazuh")
        self.assertEqual(state["entries"]["198.51.100.0/24"]["source"], "recovered")

    def test_corrupt_state_recovers_rather_than_failing(self):
        self.write(ipblock.state_path(), "{not json")
        self.write(os.environ["MATCHBOX_DEFENDER_IP_ENTRIES"],
                   ipblock.render_entries({"3.234.7.246/32": {}}, "t"))
        self.assertIn("3.234.7.246/32", ipblock.load_state()["entries"])

    def test_garbage_entries_are_dropped_not_fatal(self):
        self.write(ipblock.state_path(), json.dumps({"entries": {"nope": {}, "1.2.3.4": "x"}}))
        self.assertEqual(list(ipblock.load_state()["entries"]), ["1.2.3.4/32"])

    def test_save_and_load_round_trip(self):
        entries = {"3.234.7.246/32": {"added": "a", "expires": None, "reason": "r", "source": "s"}}
        ipblock.save_state({"entries": entries})
        state = ipblock.load_state()
        self.assertFalse(state["_recovered"])
        self.assertEqual(state["entries"], entries)

    def test_expiry(self):
        entries = {"1.1.1.1/32": {"expires": "2000-01-01T00:00:00Z"},
                   "2.2.2.2/32": {"expires": "2099-01-01T00:00:00Z"}, "3.3.3.3/32": {}}
        self.assertEqual(ipblock.expired_entries(entries, utcnow()), ["1.1.1.1/32"])


class TestSafety(Base):
    def test_never_block_defaults_cover_loopback_and_private(self):
        for addr in ("127.0.0.1/32", "::1/128", "10.1.2.3/32", "192.168.1.1/32", "fd00::1/128"):
            self.assertTrue(ipblock.safety_findings(addr, self.cfg), addr)

    def test_broad_prefixes_need_force(self):
        self.assertTrue(ipblock.safety_findings("198.51.0.0/16", self.cfg))
        self.assertTrue(ipblock.safety_findings("2001:db8::/32", self.cfg))
        self.assertFalse(ipblock.safety_findings("2001:db8::/48", self.cfg))

    def test_a_single_public_address_is_fine(self):
        self.assertEqual(ipblock.safety_findings("3.234.7.246/32", self.cfg), [])

    def test_trusted_proxies_are_protected(self):
        dump = "http {\n    set_real_ip_from 173.245.48.0/20;\n}\n"
        reasons = ipblock.safety_findings("173.245.48.10/32", self.cfg, dump)
        self.assertTrue(any("trusted proxy" in r for r in reasons))

    def test_config_never_block_is_honoured(self):
        cfg = config.parse_config("[ip]\nnever_block = 203.0.113.0/24\n")
        self.assertTrue(ipblock.safety_findings("203.0.113.5/32", cfg))
        self.assertFalse(ipblock.safety_findings("10.0.0.1/32", cfg))  # list replaced

    def test_an_enclosing_block_still_trips_the_guard(self):
        cfg = config.parse_config("[ip]\nnever_block = 203.0.113.5\n")
        self.assertTrue(ipblock.safety_findings("203.0.113.0/24", cfg))

    def test_host_addresses_and_ssh_peer(self):
        with mock.patch.object(ipblock, "local_addresses", return_value={"198.51.100.4/32"}), \
                mock.patch.dict(os.environ, {"SSH_CLIENT": "192.0.2.9 50000 22"}):
            self.assertTrue(ipblock.safety_findings("198.51.100.4/32", self.cfg))
            self.assertTrue(ipblock.safety_findings("192.0.2.9/32", self.cfg))

    def test_foreign_declaration(self):
        dump = ("# configuration file /etc/nginx/nginx.conf:\nhttp { geo $bad_client { default 0; } }\n"
                "# configuration file %s:\ngeo $bad_client {\n}\n" % os.environ["MATCHBOX_DEFENDER_IP_CONF"])
        self.assertEqual(ipblock.foreign_declarations(dump), ["/etc/nginx/nginx.conf"])


class TestConfig(Base):
    def test_defaults_and_show(self):
        self.assertEqual(self.cfg.ip_v6_prefix, 64)
        self.assertEqual(self.cfg.ip_max_new_per_minute, 30)
        self.assertIn("ip", self.cfg.as_ini_dict())
        again = config.parse_config("[ip]\n" + "\n".join(
            "%s = %s" % kv for kv in self.cfg.as_ini_dict()["ip"].items()))
        self.assertEqual(again, self.cfg)

    def test_rejects_bad_values(self):
        with self.assertRaises(config.ConfigError) as ctx:
            config.parse_config("[ip]\nnever_block = nope\nv6_prefix = 32\nmax_new_per_minute = 0\n")
        self.assertEqual(len(ctx.exception.errors), 3)


class TestSetupWiring(Base):
    IP = "include /etc/nginx/snippets/blocklist.conf;"
    DEF = "include /etc/nginx/snippets/matchbox-defender.conf;"

    def test_both_includes_blocklist_first(self):
        text, n = setup.add_enforcement("server {\n    listen 80;\n}\n", self.DEF, self.IP)
        self.assertEqual(n, 1)
        self.assertLess(text.index(self.IP), text.index(self.DEF))

    def test_existing_blocklist_include_is_kept_and_defender_follows(self):
        src = "server {\n    %s\n    listen 80;\n}\n" % self.IP
        text, n = setup.add_enforcement(src, self.DEF, self.IP)
        self.assertEqual(text.count(self.IP), 1)
        self.assertLess(text.index(self.IP), text.index(self.DEF))

    def test_existing_defender_include_gets_blocklist_above_it(self):
        src = "server {\n    %s\n}\n" % self.DEF
        text, n = setup.add_enforcement(src, self.DEF, self.IP)
        self.assertEqual((n, text.count(self.DEF)), (1, 1))
        self.assertLess(text.index(self.IP), text.index(self.DEF))

    def test_idempotent(self):
        once, _ = setup.add_enforcement("server { listen 80; }\nserver { listen 81; }\n",
                                        self.DEF, self.IP)
        twice, n = setup.add_enforcement(once, self.DEF, self.IP)
        self.assertEqual((twice, n), (once, 0))

    def test_without_ip_only_defender(self):
        text, _ = setup.add_enforcement("server { listen 80; }\n", self.DEF, None)
        self.assertNotIn("blocklist", text)


class TestApi(Base):
    def setUp(self):
        super().setUp()
        self.change = mock.patch.object(ipblock, "change", return_value={"reloaded": True})
        self.change_mock = self.change.start()
        self.dump = mock.patch.object(ipblock, "_dump_for_guards", return_value="")
        self.dump.start()

    def tearDown(self):
        self.dump.stop()
        self.change.stop()
        super().tearDown()

    def events(self):
        try:
            with open(os.environ["MATCHBOX_DEFENDER_EVENT_LOG"]) as fh:
                return [json.loads(line) for line in fh]
        except FileNotFoundError:
            return []

    def test_block_widens_and_applies(self):
        r = ipblock.block("2001:db8:1:2::abcd", ttl=3600, reason="flood", cfg=self.cfg)
        self.assertEqual((r["status"], r["network"]), ("blocked", "2001:db8:1:2::/64"))
        entries, _ = self.change_mock.call_args[0][2]({})
        self.assertEqual(entries["2001:db8:1:2::/64"]["source"], "auto")
        self.assertIsNotNone(parse_iso(entries["2001:db8:1:2::/64"]["expires"]))

    def test_refused_is_logged_not_raised(self):
        r = ipblock.block("127.0.0.1", cfg=self.cfg)
        self.assertEqual(r["status"], "refused")
        self.assertFalse(self.change_mock.called)
        self.assertEqual(self.events()[-1]["event"], "suppressed")
        self.assertEqual(self.events()[-1]["ip"], "127.0.0.1/32")

    def test_observe_changes_nothing(self):
        r = ipblock.block("192.0.2.1", cfg=self.cfg, observe=True)
        self.assertEqual(r["status"], "observe")
        self.assertFalse(self.change_mock.called)
        ev = self.events()[-1]
        self.assertEqual((ev["event"], ev["observe"], ev["ip"]), ("ip_block", True, "192.0.2.1/32"))

    def test_covered(self):
        ipblock.save_state({"entries": {"198.51.100.0/24": {"added": None, "expires": None,
                                                           "source": "manual", "reason": ""}}})
        r = ipblock.block("198.51.100.4", cfg=self.cfg)
        self.assertEqual((r["status"], r["covered_by"]), ("covered", "198.51.100.0/24"))

    def test_circuit_breaker(self):
        cfg = config.parse_config("[ip]\nmax_new_per_minute = 2\n")
        now = utcnow()
        stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        ipblock.save_state({"entries": {c: {"added": stamp, "expires": None, "source": "auto",
                                            "reason": ""} for c in ("192.0.2.1/32", "192.0.2.2/32")}})
        r = ipblock.block("192.0.2.3", cfg=cfg, now=now)
        self.assertEqual(r["status"], "circuit_breaker")
        self.assertEqual(self.events()[-1]["event"], "circuit_breaker")
        # A human block is not held back by the breaker.
        self.assertEqual(ipblock.block("192.0.2.3", cfg=cfg, now=now, source="manual")["status"],
                         "blocked")

    def test_failure_is_returned(self):
        self.change_mock.side_effect = ToolError("nginx -t failed", 2)
        r = ipblock.block("192.0.2.1", cfg=self.cfg)
        self.assertEqual((r["status"], r["exit_code"]), ("failed", 2))


class TestCommands(Base):
    def test_add_refuses_never_block_with_exit_1(self):
        from defender import cli
        with mock.patch.object(ipblock, "_dump_for_guards", return_value=""), \
                mock.patch.object(apply, "require_nginx"):
            self.assertEqual(cli.main(["--quiet", "ip", "add", "10.0.0.5"]), 1)

    def test_add_before_setup_exits_1(self):
        from defender import cli
        with mock.patch.object(ipblock, "_dump_for_guards", return_value=""), \
                mock.patch.object(apply, "require_nginx"):
            self.assertEqual(cli.main(["--quiet", "ip", "add", "192.0.2.1"]), 1)

    def test_parser(self):
        from defender import cli
        parser, _ = cli.build_parser()
        args = parser.parse_args(["ip", "add", "192.0.2.1", "--ttl", "1h", "--defer", "--json"])
        self.assertEqual((args.ip_command, args.ttl, args.defer, args.json_mode),
                         ("add", "1h", True, True))
        self.assertEqual(parser.parse_args(["ip", "rm", "192.0.2.1"]).ip_command, "rm")


@unittest.skipUnless(NGINX, "nginx not installed")
class TestStandaloneValidation(Base):
    def test_a_good_candidate_validates(self):
        code, out = apply.validate_standalone(
            ipblock.render_wrapper("/x"),
            ipblock.render_entries({"3.234.7.246/32": {}, "2001:db8::/64": {}}, "t"),
            ipblock.render_snippet())
        self.assertEqual(code, 0, out)

    def test_a_malformed_entry_is_caught(self):
        code, _ = apply.validate_standalone(ipblock.render_wrapper("/x"), "not-an-ip 1;\n",
                                            ipblock.render_snippet())
        self.assertNotEqual(code, 0)

    def test_an_empty_list_validates(self):
        code, out = apply.validate_standalone(ipblock.render_wrapper("/x"),
                                              ipblock.render_entries({}, "t"),
                                              ipblock.render_snippet())
        self.assertEqual(code, 0, out)


if __name__ == "__main__":
    unittest.main()

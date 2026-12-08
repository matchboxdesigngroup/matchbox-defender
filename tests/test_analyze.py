#!/usr/bin/env python3
"""analyze against the committed incident and normal-day fixtures."""

import contextlib
import datetime
import gzip
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from defender import cli  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures")
INCIDENT = os.path.join(FIX, "incident", "blueprintcoffee.example-access.log")
INCIDENT_ERR = os.path.join(FIX, "incident", "blueprintcoffee.example-error.log")
NORMAL = os.path.join(FIX, "normal", "blueprintcoffee.example-access.log.gz")
FLOOD_START = datetime.datetime(2026, 12, 8, 14, 12, 32,
                                tzinfo=datetime.timezone(datetime.timedelta(hours=9)))


def analyze(*argv):
    out, err = io.StringIO(), io.StringIO()
    env = {"MATCHBOX_DEFENDER_NGINX_BIN": "/nonexistent/nginx",
           "MATCHBOX_DEFENDER_CONFIG": "/nonexistent/defender.conf"}
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--json", "analyze"] + list(argv))
    finally:
        for k, v in old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
    if code != 0:
        return code, json.loads(out.getvalue()), err.getvalue()
    rows = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    return code, rows, err.getvalue()


def of(rows, kind):
    return [r for r in rows if r["type"] == kind]


class TestAnalyze(unittest.TestCase):
    def test_incident_blocks_every_dead_path_within_60s(self):
        code, rows, _ = analyze(INCIDENT, "--error", INCIDENT_ERR)
        self.assertEqual(code, 0)
        blocks = of(rows, "block")
        self.assertEqual({b["path"] for b in blocks},
                         {"/product/retired-%02d/" % i for i in range(30)})
        for b in blocks:
            delay = datetime.datetime.fromisoformat(b["at"]) - FLOOD_START
            self.assertLess(delay.total_seconds(), 60, b)
            self.assertEqual(b["host"], "blueprintcoffee.example")
            self.assertTrue(b["user_agents"])
        self.assertTrue(of(rows, "top_4xx"))
        upstream = of(rows, "upstream")
        self.assertTrue(upstream and upstream[0]["kind"] == "upstream_timeout")
        self.assertTrue(of(rows, "upstream_minute"))
        self.assertEqual(of(rows, "summary")[0]["blocks"], 30)

    def test_fixture_matches_published_numbers(self):
        clients, n404 = {}, 0
        with open(INCIDENT) as fh:
            for line in fh:
                if "/product/retired-" in line and '" 404 ' in line:
                    n404 += 1
                    ip = line.split()[0]
                    clients[ip] = clients.get(ip, 0) + 1
        self.assertEqual(n404, 296)
        self.assertEqual(len(clients), 247)
        self.assertLessEqual(max(clients.values()), 6)

    def test_normal_day_blocks_no_real_page(self):
        code, rows, _ = analyze(NORMAL)
        self.assertEqual(code, 0)
        served = set()
        with gzip.open(NORMAL, "rt") as fh:
            for line in fh:
                parts = line.split('"')
                if parts[2].split()[0].startswith(("2", "3")):
                    served.add(parts[1].split()[1])
        blocked = {b["path"] for b in of(rows, "block")}
        self.assertFalse(blocked & served, blocked & served)

    def test_overrides_and_window_filters(self):
        _, rows, _ = analyze(INCIDENT, "--threshold", "50")
        self.assertEqual(of(rows, "block"), [])
        _, rows, _ = analyze(INCIDENT, "--set", "detect.threshold=50")
        self.assertEqual(of(rows, "block"), [])
        _, rows, _ = analyze(INCIDENT, "--until", "2026-12-08T14:12:30+09:00")
        self.assertEqual(of(rows, "block"), [])
        _, rows, _ = analyze(INCIDENT, "--host", "other.example")
        self.assertEqual(of(rows, "summary")[0]["records"], 0)
        code, rows, _ = analyze(INCIDENT, "--set", "nope")
        self.assertEqual(code, 1)

    def test_interleaves_files_by_time(self):
        d = tempfile.mkdtemp()
        try:
            a, b = os.path.join(d, "one.log"), os.path.join(d, "two.log")
            with open(INCIDENT) as src, open(a, "w") as fa, open(b, "w") as fb:
                for i, line in enumerate(src):
                    (fa if i % 2 else fb).write(line)
            _, rows, err = analyze(a, b, "--site", a + "=blueprintcoffee.example",
                                   "--site", b + "=blueprintcoffee.example")
            self.assertEqual(len(of(rows, "block")), 30)
            _, rows, _ = analyze(a, b)  # names carry no site: reported, nothing counted
            self.assertEqual(sorted(of(rows, "summary")[0]["unattributed_files"]), sorted([a, b]))
            self.assertEqual(of(rows, "block"), [])
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main(verbosity=1)

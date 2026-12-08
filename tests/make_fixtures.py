#!/usr/bin/env python3
"""Regenerate the synthetic, anonymised analyze fixtures (deterministic).

incident/: shaped like the Blueprint Coffee outage: flood starts 14:12:32 JST,
  247 clients, at most 6 requests each, 30 dead product pages, 296 logged
  404s front-loaded over ~4 minutes, then a 499-only saturation phase, mixed
  with normal traffic and organic 404s. Plus a matching error log.
normal/: a quiet day: real pages, organic 404s, a crawler.
"""
import datetime
import gzip
import os
import random

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
JST = datetime.timezone(datetime.timedelta(hours=9))
SITE = "blueprintcoffee.example"
REAL = ["/", "/shop/", "/product/espresso-blend/", "/product/house-beans/", "/cart/",
        "/about/", "/wp-content/themes/bp/style.css"]


def line(t, ip, path, status, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"):
    stamp = t.strftime("%d/%b/%Y:%H:%M:%S %z")
    return '%s - - [%s] "GET %s HTTP/1.1" %d %d "-" "%s"\n' % (
        ip, stamp, path, status, 0 if status >= 400 else 5120, ua)


def incident():
    rnd = random.Random(20261208)
    start = datetime.datetime(2026, 12, 8, 14, 12, 32, tzinfo=JST)
    dead = ["/product/retired-%02d/" % i for i in range(30)]
    clients = ["203.0.%d.%d" % (113 + i // 250, i % 250 + 1) for i in range(247)]
    # Every client appears at least once and none more than six times.
    pool = list(clients)
    while len(pool) < 296:
        c = rnd.choice(clients)
        if pool.count(c) < 6:
            pool.append(c)
    rnd.shuffle(pool)
    uas = ["Mozilla/5.0 (Linux; Android 10)", "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0)",
           "python-requests/2.31", "Go-http-client/1.1"]
    rows = []
    for s in range(-1800, 900, 3):
        rows.append((start + datetime.timedelta(seconds=s),
                     line(start + datetime.timedelta(seconds=s), "198.51.100.%d" % rnd.randint(1, 60),
                          rnd.choice(REAL), 200)))
    for s in range(-1800, 900, 97):
        t = start + datetime.timedelta(seconds=s)
        rows.append((t, line(t, "192.0.2.%d" % rnd.randint(1, 20), "/typo-%d/" % s, 404)))
    for i in range(296):
        t = start + datetime.timedelta(seconds=240 * (i / 296) ** 2.2)
        rows.append((t, line(t, pool[i], dead[i % 30], 404, uas[i % 4])))
    for i in range(400):  # saturation: dead paths log only 499s
        t = start + datetime.timedelta(seconds=470 + i)
        rows.append((t, line(t, rnd.choice(clients), dead[i % 30], 499, uas[i % 4])))
    rows.sort(key=lambda r: r[0])
    with open(os.path.join(HERE, "incident", SITE + "-access.log"), "w") as fh:
        fh.writelines(r[1] for r in rows)
    with open(os.path.join(HERE, "incident", SITE + "-error.log"), "w") as fh:
        for i in range(120):
            t = (start + datetime.timedelta(seconds=480 + i * 3)).strftime("%Y/%m/%d %H:%M:%S")
            fh.write('%s [error] 811#811: *%d upstream timed out (110: Connection timed out) while '
                     'reading response header from upstream, client: %s, server: %s, request: '
                     '"GET %s HTTP/1.1", upstream: "fastcgi://unix:/run/php/php8.1-fpm.sock", '
                     'host: "%s"\n' % (t, 9000 + i, clients[i], SITE, dead[i % 30], SITE))


def normal():
    rnd = random.Random(1)
    day = datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=JST)
    rows = []
    for s in range(0, 86400, 20):
        t = day + datetime.timedelta(seconds=s)
        rows.append((t, line(t, "198.51.100.%d" % rnd.randint(1, 200), rnd.choice(REAL), 200)))
    for s in range(0, 86400, 300):
        t = day + datetime.timedelta(seconds=s)
        rows.append((t, line(t, "192.0.2.%d" % rnd.randint(1, 50), "/old-%d/" % rnd.randint(1, 40), 404)))
    # A crawler re-checks a removed page a few times an hour (under threshold).
    for s in range(0, 86400, 900):
        t = day + datetime.timedelta(seconds=s)
        rows.append((t, line(t, "66.249.66.1", "/product/discontinued/", 410, "Googlebot/2.1")))
    rows.sort(key=lambda r: r[0])
    # Gzipped like a rotated log (and to keep the repo small).
    with gzip.open(os.path.join(HERE, "normal", SITE + "-access.log.gz"), "wt") as fh:
        fh.writelines(r[1] for r in rows)


if __name__ == "__main__":
    incident()
    normal()

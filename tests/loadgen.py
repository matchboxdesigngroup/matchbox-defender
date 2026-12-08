#!/usr/bin/env python3
"""Append combined-format lines to a log at a given rate, for watch load tests.

usage: loadgen.py LOGFILE [--rate 1000] [--seconds 60] [--paths 5000]

Then measure the daemon, e.g.:
    matchbox-defender watch --observe &  ;  python3 tests/loadgen.py /var/log/nginx/x-access.log
    pidstat -u -r -p $! 5
"""
import argparse
import random
import time

p = argparse.ArgumentParser()
p.add_argument("log")
p.add_argument("--rate", type=int, default=1000)
p.add_argument("--seconds", type=int, default=60)
p.add_argument("--paths", type=int, default=5000)
a = p.parse_args()
rnd = random.Random(0)
with open(a.log, "a", buffering=1) as fh:
    end = time.time() + a.seconds
    while time.time() < end:
        tick = time.time()
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S %z")
        chunk = []
        for _ in range(a.rate // 10):
            status = rnd.choice((200, 200, 200, 301, 404))
            chunk.append('10.%d.%d.%d - - [%s] "GET /p/%d HTTP/1.1" %d 512 "-" "load"\n' % (
                rnd.randint(0, 255), rnd.randint(0, 255), rnd.randint(1, 254), stamp,
                rnd.randint(1, a.paths), status))
        fh.write("".join(chunk))
        time.sleep(max(0, 0.1 - (time.time() - tick)))

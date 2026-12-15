"""Periodic housekeeping in a background thread: expired sessions, old data.

Each feature adds a task with `TASKS.append(fn)`; fn(app) is called every
INTERVAL seconds and must not raise for ordinary failures.
"""

import sys
import threading
import time
import traceback

from defender_server import auth

INTERVAL = 3600
TASKS = [lambda app: auth.prune(app.db)]


def run_once(app):
    for task in TASKS:
        try:
            task(app)
        except Exception:  # noqa: BLE001 - housekeeping must never stop the server
            traceback.print_exc(file=sys.stderr)


def start(app):
    def loop():
        while True:
            run_once(app)
            time.sleep(INTERVAL)
    thread = threading.Thread(target=loop, name="maintenance", daemon=True)
    thread.start()
    return thread

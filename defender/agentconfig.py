"""Apply the dashboard's managed defender.conf on this server, safely.

Called from the agent with each sync reply. A new version is applied only
when it differs from what was last applied (or attempted):

1. validate it with defender's own parse_config;
2. back up the current file to defender.conf.prev;
3. write the new file atomically;
4. if `watch` is running, reload it and wait for its `config_reloaded` event;
5. on any failure restore the backup (and reload again), and report `failed`.

The outcome is kept in the agent state and reported with every sync, and the
current file's text is reported whenever it changes, so an admin can see a
hand-edited config before deciding to manage it.
"""

import hashlib
import os
import time

from defender.common import env_path, iso, run, utcnow
from defender.config import ConfigError, parse_config

RELOAD_TIMEOUT = 15
# A failed write or reload is tried again after this long (invalid text is not).
RETRY_AFTER = 600
MAX_LOCAL = 64 * 1024
DEFAULT_RELOAD = ["systemctl", "reload", "matchbox-defender"]
DEFAULT_IS_ACTIVE = ["systemctl", "is-active", "--quiet", "matchbox-defender"]


def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_file(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def write_file(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _event_log_size():
    try:
        return os.path.getsize(env_path("EVENT_LOG"))
    except OSError:
        return 0


def _reloaded_since(offset):
    try:
        with open(env_path("EVENT_LOG"), "rb") as fh:
            fh.seek(offset)
            return b'"event":"config_reloaded"' in fh.read()
    except OSError:
        return False


class Applier:
    def __init__(self, agent, reload_cmd=None, is_active_cmd=None, timeout=RELOAD_TIMEOUT,
                 sleep=time.sleep):
        conf = agent.conf
        self.agent = agent
        self.reload_cmd = reload_cmd or conf.get("reload_command") or DEFAULT_RELOAD
        self.is_active_cmd = is_active_cmd or conf.get("is_active_command") or DEFAULT_IS_ACTIVE
        self.timeout = timeout
        self.sleep = sleep

    @property
    def path(self):
        return env_path("CONFIG")

    def report(self, version, digest, status, error=None, note=None, permanent=False):
        self.agent.state["config"] = {"version": version, "sha256": digest, "status": status,
                                      "error": error, "note": note, "at": iso(utcnow()),
                                      "permanent": permanent, "tried": time.time()}
        self.agent.save_state()

    def handle(self, desired):
        """Apply a {version, sha256, text} from the dashboard if it is new."""
        if not isinstance(desired, dict) or not isinstance(desired.get("text"), str):
            return
        version, text = desired.get("version"), desired["text"]
        digest = sha256(text)
        if desired.get("sha256") and desired["sha256"] != digest:
            return self.report(version, digest, "failed", "checksum mismatch in transit",
                               permanent=True)
        last = self.agent.state.get("config") or {}
        current = read_file(self.path)
        if last.get("version") == version and last.get("sha256") == digest:
            if last.get("status") == "applied" and current == text:
                return
            if last.get("status") == "failed" and last.get("permanent"):
                return  # invalid text is not retried until a new version arrives
            if last.get("status") == "failed" and \
                    time.time() - last.get("tried", 0) < RETRY_AFTER:
                return  # a transient failure is retried, but not on every sync
        try:
            parse_config(text, "<dashboard v%s>" % version)
        except ConfigError as exc:
            return self.report(version, digest, "failed", "invalid: " + "; ".join(exc.errors),
                               permanent=True)
        if current == text:
            return self.report(version, digest, "applied", note="file already matched")
        drifted = last.get("version") == version and last.get("status") == "applied"
        backup = self.path + ".prev"
        try:
            if current is not None:
                write_file(backup, current)
            write_file(self.path, text)
        except OSError as exc:
            self._restore(current, backup, reload=False)
            return self.report(version, digest, "failed", "cannot write %s: %s"
                               % (self.path, exc.strerror))
        if run(self.is_active_cmd, timeout=10)[0] != 0:
            return self.report(version, digest, "applied",
                               note="watch is not running; used at its next start")
        error = self._reload_and_confirm()
        if error:
            self._restore(current, backup, reload=True)
            return self.report(version, digest, "failed", error + "; previous config restored")
        self.report(version, digest, "applied",
                    note="re-applied: the file had been changed on the server" if drifted else None)

    def _reload_and_confirm(self):
        offset = _event_log_size()
        code, out, err = run(self.reload_cmd, timeout=30)
        if code != 0:
            return "reload failed: %s" % ((err or out).strip()[:500] or "exit %d" % code)
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if _reloaded_since(offset):
                return None
            self.sleep(0.5)
        return "watch did not confirm the reload within %ds" % self.timeout

    def _restore(self, previous, backup, reload):
        try:
            if previous is None:
                if os.path.exists(self.path):
                    os.remove(self.path)
            else:
                write_file(self.path, previous)
        except OSError:
            return
        if reload:
            run(self.reload_cmd, timeout=30)


def response_handler(agent, response):
    if isinstance(response, dict) and response.get("config"):
        Applier(agent).handle(response["config"])


def payload_hook(agent, payload):
    rep = agent.state.get("config")
    if rep:
        payload["config"] = rep
    text = read_file(env_path("CONFIG"))
    if text is not None and len(text) <= MAX_LOCAL:
        digest = sha256(text)
        if digest != agent.state.get("config_local_sha") or \
                agent.clock() - agent.state.get("config_local_sent", 0) > 3600:
            payload["config_local"] = {"text": text}
            agent.pending_local = digest


def after_sync(agent):
    digest = getattr(agent, "pending_local", None)
    if digest:
        agent.state["config_local_sha"] = digest
        agent.state["config_local_sent"] = agent.clock()
        agent.pending_local = None


def status_hook(state, result):
    rep = state.get("config") or {}
    result["config_version"] = rep.get("version")
    result["config_status"] = rep.get("status")
    result["config_error"] = rep.get("error")

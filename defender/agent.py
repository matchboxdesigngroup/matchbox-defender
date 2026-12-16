"""`matchbox-defender agent`: report to the fleet dashboard and take its orders.

The agent connects out to the dashboard over HTTPS; nothing listens on this
server. Every sync carries a heartbeat, the latest status, block list and
health check, and the event log lines written since the last acknowledged
sync. The event log offset only moves forward once the dashboard has stored
the batch, and the dashboard ignores resent lines, so nothing is lost or
counted twice across network failures, restarts or log rotation.

The agent never runs a shell and never stops `watch` from working: if the
dashboard is unreachable it backs off and keeps the events for later.
"""

import contextlib
import hashlib
import io
import ipaddress
import json
import os
import random
import ssl
import sys
import http.client
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from defender import __version__
from defender.common import EXIT_OK, EXIT_USAGE, ToolError, env_path, iso, utcnow

MAX_BATCH_LINES = 1000
MAX_LINE = 64 * 1024
MAX_BLOCKS = 5000
BLOCKS_EVERY = 300
MAX_BATCH_BYTES = 4 * 1024 * 1024
STATUS_EVERY = 60
CHECK_EVERY = 300
MAX_BACKOFF = 300
TIMEOUT = 30

# Functions f(agent, response) called with every successful sync reply.
# Config management and remote commands register here. A handler may add to
# agent.outbox, which is sent with the next sync.
RESPONSE_HANDLERS = []
# Functions f(agent, payload) that add fields to every sync request.
PAYLOAD_HOOKS = []
# Functions f(agent) called once the dashboard has acknowledged a sync.
AFTER_SYNC = []


def agent_conf_path():
    return env_path("AGENT_CONF")


def agent_state_path():
    return os.path.join(env_path("STATE_DIR"), "agent-state.json")


def log(level, msg, **kw):
    extra = " ".join("%s=%s" % (k, v) for k, v in kw.items() if v is not None)
    print("%s agent: %s%s" % (level, msg, (" " + extra) if extra else ""),
          file=sys.stderr, flush=True)


def check_url(url):
    """Normalised dashboard base URL. HTTPS is required except for loopback."""
    parts = urlsplit((url or "").strip())
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ToolError("dashboard URL must look like https://dashboard.example", EXIT_USAGE)
    if parts.scheme == "http" and not _loopback(parts.hostname):
        raise ToolError("the dashboard must be reached over https (http is only allowed "
                        "for localhost)", EXIT_USAGE)
    if parts.query or parts.fragment or parts.username:
        raise ToolError("dashboard URL must not carry a query, fragment or credentials",
                        EXIT_USAGE)
    return "%s://%s%s" % (parts.scheme, parts.netloc, parts.path.rstrip("/"))


def _loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def write_private(path, payload):
    """Atomically write JSON readable by root only (it holds the agent key)."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            value = json.load(fh)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        raise ToolError("cannot read %s: %s" % (path, exc), EXIT_USAGE)
    return value


def load_agent_conf():
    conf = read_json(agent_conf_path())
    if not isinstance(conf, dict) or not conf.get("url") or not conf.get("agent_key"):
        raise ToolError("not enrolled: run `matchbox-defender agent enroll URL TOKEN`",
                        EXIT_USAGE)
    return conf


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are refused: urllib would resend the Authorization header to
    wherever the Location points, including another host or plain http."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect to %s refused" % newurl,
                                     headers, fp)


class Transport:
    """JSON over HTTPS with certificate verification and no redirects."""

    def __init__(self, base_url, ca_file=None, key=None):
        self.base = check_url(base_url)
        self.key = key
        handlers = [_NoRedirect()]
        if self.base.startswith("https:"):
            try:
                context = ssl.create_default_context(cafile=ca_file)
            except (OSError, ssl.SSLError) as exc:
                raise ToolError("cannot load CA file %s: %s" % (ca_file, exc), EXIT_USAGE)
            handlers.append(urllib.request.HTTPSHandler(context=context))
        self.opener = urllib.request.build_opener(*handlers)

    def post(self, path, payload):
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers = {"Content-Type": "application/json",
                   "User-Agent": "matchbox-defender-agent/" + __version__}
        if self.key:
            headers["Authorization"] = "Bearer " + self.key
        req = urllib.request.Request(self.base + path, data=body, headers=headers, method="POST")
        try:
            with self.opener.open(req, timeout=TIMEOUT) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            try:
                message = json.loads(exc.read()).get("error")
            except (ValueError, AttributeError):
                message = None
            raise ToolError("dashboard answered %d: %s" % (exc.code, message or exc.reason),
                            EXIT_USAGE, {"status": exc.code})
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            raise ToolError("cannot reach the dashboard: %s" % reason, EXIT_USAGE)


# ------------------------------------------------------------- event log

def stream_id(path, st):
    """Identity of one log file: inode plus a hash of its first line, or None.

    The first record carries a timestamp, so the hash keeps a reused inode
    (after rotation and deletion) from looking like the old file, whose
    offsets the dashboard has already stored. While the file has no complete
    first line there is no identity yet (and nothing to send).
    """
    try:
        with open(path, "rb") as fh:
            first = fh.readline(MAX_LINE)
    except OSError:
        return None
    if not first.endswith(b"\n") and len(first) < MAX_LINE:
        return None
    # No st_dev: device numbers can change across reboots (LVM, btrfs).
    return "%d:%s" % (st.st_ino, hashlib.sha256(first).hexdigest()[:16])


class EventReader:
    """Reads complete new lines from events.log, following logrotate's rename.

    State is {"stream", "ino", "offset"}. On rotation (new inode) the rest of
    the old file is read from `<log>.1` first, if it is still there.
    """

    def __init__(self, path, state):
        self.path = path
        self.state = dict(state or {})

    def _open_current(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        return st

    def read_batch(self, max_lines=MAX_BATCH_LINES, max_bytes=MAX_BATCH_BYTES):
        """Return (items, new_state). Items are {"stream", "seq", "record"}."""
        st = self._open_current()
        if st is None:
            return [], self.state
        state = dict(self.state)
        replaced = (state.get("ino") == st.st_ino and state.get("stream")
                    and stream_id(self.path, st) != state["stream"])
        if replaced:
            # Same inode, different first line: a new file that reused the inode.
            state = {"stream": stream_id(self.path, st), "ino": st.st_ino, "offset": 0}
        elif state.get("ino") != st.st_ino or st.st_size < state.get("offset", 0):
            rotated = self.path + ".1"
            try:
                rst = os.stat(rotated)
            except OSError:
                rst = None
            if (rst is not None and state.get("ino") == rst.st_ino
                    and rst.st_size > state.get("offset", 0)):
                if not state.get("stream"):
                    # Last seen empty: its identity comes from its first line now.
                    state["stream"] = stream_id(rotated, rst)
                items, offset = self._read(rotated, state["stream"], state.get("offset", 0),
                                           max_lines, max_bytes)
                if state["offset"] < offset < rst.st_size:
                    return items, dict(state, offset=offset)
                # Old file finished (or its tail is an incomplete line): move on.
                pending = items
            else:
                pending = []
            state = {"stream": stream_id(self.path, st), "ino": st.st_ino, "offset": 0}
            if pending:
                # Send the old file's tail now; the new file starts next time.
                return pending, state
        if not state.get("stream"):
            state["stream"] = stream_id(self.path, st)
            if not state["stream"]:
                return [], state
        items, offset = self._read(self.path, state["stream"], state.get("offset", 0),
                                   max_lines, max_bytes)
        return items, dict(state, offset=offset)

    @staticmethod
    def _read(path, stream, offset, max_lines, max_bytes):
        items = []
        try:
            fh = open(path, "rb")
        except OSError:
            return items, offset
        with fh:
            fh.seek(offset)
            used = 0
            while len(items) < max_lines and used < max_bytes:
                line = fh.readline(MAX_LINE)
                if len(line) == MAX_LINE and not line.endswith(b"\n"):
                    # An oversized record: skip to its end rather than stall on it.
                    skipped = _skip_line(fh)
                    if skipped is None:
                        break  # still being written
                    offset += len(line) + skipped
                    continue
                if not line or not line.endswith(b"\n"):
                    break  # nothing more, or a line still being written
                seq = offset
                offset += len(line)
                used += len(line)
                try:
                    record = json.loads(line.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if isinstance(record, dict):
                    items.append({"stream": stream, "seq": seq, "record": record})
        return items, offset

    def pending_bytes(self):
        st = self._open_current()
        if st is None:
            return 0
        if self.state.get("ino") != st.st_ino:
            return st.st_size
        return max(0, st.st_size - self.state.get("offset", 0))


def _mtime(path):
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def _skip_line(fh):
    """Read to the next newline. Bytes consumed, or None if the line has no end yet."""
    consumed = 0
    while True:
        chunk = fh.readline(MAX_LINE)
        consumed += len(chunk)
        if not chunk:
            return None
        if chunk.endswith(b"\n"):
            return consumed


# ------------------------------------------------------------ collectors

def run_cli_json(argv):
    """Run a defender command in-process with --json; return (exit_code, payload)."""
    from defender import cli
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = cli.main(["--json"] + list(argv))
        except SystemExit as exc:  # argparse
            code = exc.code
    try:
        return code, json.loads(buf.getvalue() or "null")
    except ValueError:
        return code, None


def detect_mode(status):
    """'enforce' | 'observe' | 'stopped' | 'unknown' for the watch daemon."""
    from defender.common import run
    hb = status.get("watch_heartbeat") if isinstance(status, dict) else None
    if not hb or hb.get("age_seconds", 10 ** 9) > 300:
        return "stopped"
    code, out, _ = run(["systemctl", "show", "-p", "ExecStart", "matchbox-defender"], timeout=10)
    if code != 0 or "ExecStart=" not in out:
        return "unknown"
    return "observe" if "--observe" in out else "enforce"


def collect_status():
    code, payload = run_cli_json(["status"])
    if not isinstance(payload, dict) or "error" in payload:
        return None
    payload["mode"] = detect_mode(payload)
    return payload


def collect_blocks():
    code, payload = run_cli_json(["list"])
    if isinstance(payload, dict) and isinstance(payload.get("blocks"), list):
        # The dashboard keeps at most this many; sending more only risks a 413.
        return payload["blocks"][:MAX_BLOCKS]
    return None


def collect_check():
    code, payload = run_cli_json(["check"])
    return payload if isinstance(payload, dict) and "findings" in payload else None


# ------------------------------------------------------------------ agent

class Agent:
    def __init__(self, conf, collectors=None, sleep=time.sleep, clock=time.time):
        self.conf = conf
        self.transport = Transport(conf["url"], conf.get("ca_file"), conf["agent_key"])
        self.state = read_json(agent_state_path(), {}) or {}
        if self.state.get("enrolled") != conf.get("enrolled"):
            # State from an earlier enrollment: start a fresh event history.
            self.state = {"enrolled": conf.get("enrolled")}
        self.conf_mtime = _mtime(agent_conf_path())
        self.reader = EventReader(env_path("EVENT_LOG"), self.state.get("events"))
        self.collectors = collectors or {"status": collect_status, "blocks": collect_blocks,
                                         "check": collect_check}
        self.sleep = sleep
        self.clock = clock
        self.interval = int(conf.get("interval") or 15)
        self.max_lines = MAX_BATCH_LINES
        self.blocks_limit = MAX_BLOCKS
        self.blocks_digest = None
        self.failures = 0
        self.last_collect = {}
        self.pending_collect = {}
        self.pending_digest = None
        self.pending_local = None
        self.pending_acks = []
        self.sync_soon = False  # e.g. to report command results right away
        self.outbox = {}
        self.stop = False

    def build_payload(self):
        payload = {"hostname": os.uname().nodename, "version": __version__,
                   "agent_time": iso(utcnow())}
        t = self.clock()
        every = {"status": STATUS_EVERY, "blocks": 0, "check": CHECK_EVERY}
        collected = {}
        for name, fn in self.collectors.items():
            if t - self.last_collect.get(name, -10 ** 9) >= every.get(name, 0):
                try:
                    value = fn()
                except Exception as exc:  # noqa: BLE001 - one collector must not stop syncs
                    log("warn", "collector failed", name=name, reason=exc)
                    value = None
                if value is not None:
                    payload[name] = value
                    collected[name] = t
        if isinstance(payload.get("blocks"), list):
            payload["blocks"] = payload["blocks"][:self.blocks_limit]
        if "blocks" in payload:
            # The block list is sent when it changes, and every BLOCKS_EVERY anyway.
            digest = hashlib.sha256(json.dumps(payload["blocks"], sort_keys=True)
                                    .encode()).hexdigest()
            if digest == self.blocks_digest and \
                    t - self.last_collect.get("blocks_sent", -10 ** 9) < BLOCKS_EVERY:
                del payload["blocks"]
            else:
                collected["blocks_sent"] = t
                self.pending_digest = digest
        self.pending_collect = collected
        items, new_events_state = self.reader.read_batch(max_lines=self.max_lines)
        payload["events"] = items
        payload.update(self.outbox)
        for hook in PAYLOAD_HOOKS:
            hook(self, payload)
        return payload, new_events_state

    def sync_once(self):
        """One sync. Returns the dashboard's reply; raises ToolError on failure."""
        payload, new_events_state = self.build_payload()
        sent_outbox = dict(self.outbox)
        try:
            response = self.transport.post("/api/v1/sync", payload)
        except ToolError as exc:
            if (exc.detail or {}).get("status") == 413:
                if self.max_lines > 10:
                    self.max_lines = max(10, self.max_lines // 2)
                    log("warn", "sync too large; smaller event batches", lines=self.max_lines)
                elif self.blocks_limit > 100:
                    self.blocks_limit = max(100, self.blocks_limit // 2)
                    log("warn", "sync too large; sending fewer blocks", blocks=self.blocks_limit)
            raise
        # Only now has the dashboard stored the batch.
        if self.max_lines < MAX_BATCH_LINES:  # recover slowly after a 413
            self.max_lines = min(MAX_BATCH_LINES, self.max_lines * 2)
        self.last_collect.update(self.pending_collect)
        if "blocks_sent" in self.pending_collect:
            self.blocks_digest = self.pending_digest
        self.reader.state = new_events_state
        for key in sent_outbox:
            if self.outbox.get(key) is sent_outbox[key]:
                self.outbox.pop(key, None)
        for hook in AFTER_SYNC:
            hook(self)
        self.state.update(events=new_events_state, last_sync=iso(utcnow()), last_error=None)
        self.save_state()
        if isinstance(response, dict):
            if isinstance(response.get("sync_interval"), int) and 5 <= response["sync_interval"] <= 600:
                self.interval = response["sync_interval"]
            for handler in RESPONSE_HANDLERS:
                try:
                    handler(self, response)
                except Exception as exc:  # noqa: BLE001
                    log("error", "handling the dashboard reply failed", reason=exc)
        return response, len(payload["events"])

    def save_state(self):
        self.state["enrolled"] = self.conf.get("enrolled")
        if _mtime(agent_conf_path()) != self.conf_mtime:
            return  # re-enrolled under us: never write old offsets into the new state
        try:
            write_private(agent_state_path(), self.state)
        except OSError as exc:
            log("warn", "cannot save agent state", reason=exc.strerror)

    def backoff(self):
        base = min(MAX_BACKOFF, self.interval * (2 ** min(self.failures, 10)))
        return base * random.uniform(0.8, 1.0)

    def run(self):
        import signal
        signal.signal(signal.SIGTERM, self._on_stop)
        signal.signal(signal.SIGINT, self._on_stop)
        log("info", "reporting to the dashboard", url=self.transport.base,
            agent=self.conf.get("name"))
        while not self.stop:
            if _mtime(agent_conf_path()) != self.conf_mtime:
                # Re-enrolled (or removed): exit so systemd restarts with the new key.
                log("info", "enrollment changed; restarting")
                return EXIT_OK
            try:
                _, sent = self.sync_once()
                if self.failures:
                    log("info", "dashboard reachable again")
                self.failures = 0
                # Catch up quickly when a full batch was sent.
                wait = 1 if sent >= self.max_lines or self.sync_soon else self.interval
                self.sync_soon = False
            except Exception as exc:  # noqa: BLE001 - the loop must outlive any one sync
                message = exc.message if isinstance(exc, ToolError) else repr(exc)
                self.failures += 1
                self.state["last_error"] = message
                self.save_state()
                wait = self.backoff()
                log("warn", "sync failed", reason=message, retry_in="%ds" % wait)
            self._sleep(wait)
        log("info", "stopped")
        return EXIT_OK

    def _sleep(self, seconds):
        end = self.clock() + seconds
        while not self.stop and self.clock() < end:
            if _mtime(agent_conf_path()) != self.conf_mtime:
                return
            self.sleep(min(1.0, max(0.0, end - self.clock())))

    def _on_stop(self, *_):
        self.stop = True


# --------------------------------------------------------------- commands

def cmd_enroll(args, out):
    from defender.apply import require_root
    require_root()
    path = agent_conf_path()
    if os.path.exists(path) and not args.force:
        raise ToolError("already enrolled (%s); use --force to enroll again" % path, EXIT_USAGE)
    url = check_url(args.url)
    name = args.name or os.uname().nodename
    if args.ca_file:
        # systemd runs the agent from /, so a relative path would not resolve.
        args.ca_file = os.path.abspath(args.ca_file)
        if not os.path.isfile(args.ca_file):
            raise ToolError("CA file %s does not exist" % args.ca_file, EXIT_USAGE)
    if args.dry_run:
        out.emit({"enrolled": False, "dry_run": True, "url": url, "name": name})
        out.say("Would enroll as %s with %s (dry run: the token is not used)." % (name, url))
        return EXIT_OK
    reply = Transport(url, args.ca_file).post("/api/v1/enroll", {
        "token": args.token, "name": name, "hostname": os.uname().nodename,
        "version": __version__})
    if not isinstance(reply, dict) or not reply.get("agent_key"):
        raise ToolError("unexpected reply from the dashboard", EXIT_USAGE)
    conf = {"url": url, "agent_id": reply.get("agent_id"), "agent_key": reply["agent_key"],
            "name": reply.get("name", name), "ca_file": args.ca_file,
            "enrolled": iso(utcnow())}
    write_private(path, conf)
    # A new enrollment starts a new event history on the dashboard.
    with contextlib.suppress(FileNotFoundError):
        os.remove(agent_state_path())
    out.emit({"enrolled": True, "url": url, "agent_id": conf["agent_id"], "name": conf["name"]})
    out.say("Enrolled as %s (agent #%s) with %s." % (conf["name"], conf["agent_id"], url))
    out.say("Start it with: systemctl enable --now matchbox-defender-agent")
    out.say("(A running agent notices the new enrollment and restarts itself.)")
    return EXIT_OK


def cmd_run(args, out):
    from defender.apply import require_root
    if args.dry_run:
        raise ToolError("agent run has no --dry-run; use `agent status`", EXIT_USAGE)
    require_root()
    agent = Agent(load_agent_conf())
    if args.once:
        response, sent = agent.sync_once()
        out.emit({"synced": True, "events_sent": sent})
        out.say("Synced; %d event%s sent." % (sent, "" if sent == 1 else "s"))
        return EXIT_OK
    return agent.run()


def cmd_status(args, out):
    conf = read_json(agent_conf_path())
    if not isinstance(conf, dict):
        out.emit({"enrolled": False})
        out.say("Not enrolled.")
        return EXIT_OK
    state = read_json(agent_state_path(), {}) or {}
    pending = EventReader(env_path("EVENT_LOG"), state.get("events")).pending_bytes()
    result = {"enrolled": True, "url": conf.get("url"), "name": conf.get("name"),
              "agent_id": conf.get("agent_id"), "last_sync": state.get("last_sync"),
              "last_error": state.get("last_error"), "pending_event_bytes": pending}
    for hook in STATUS_HOOKS:
        hook(state, result)
    out.emit(result)
    out.say("Enrolled as %s (agent #%s) with %s" % (result["name"], result["agent_id"],
                                                     result["url"]))
    out.say("last sync:      %s" % (result["last_sync"] or "never"))
    if result["last_error"]:
        out.say("last error:     %s" % result["last_error"])
    out.say("events pending: %d bytes" % pending)
    for key, value in result.items():
        if key.startswith("config_") and value is not None:
            out.say("%-15s %s" % (key.replace("_", " ") + ":", value))
    return EXIT_OK


# f(state, result) adds lines to `agent status`.
STATUS_HOOKS = []


def add_arguments(p, add_flags):
    sub = p.add_subparsers(dest="agent_command", metavar="ACTION", parser_class=type(p))
    sub.required = True
    e = sub.add_parser("enroll", help="register this server with the dashboard")
    e.add_argument("url", help="dashboard base URL, e.g. https://defender.example")
    e.add_argument("token", help="enrollment token from the dashboard's Agents page")
    e.add_argument("--name", help="name shown in the dashboard (default: hostname)")
    e.add_argument("--ca-file", help="CA bundle for a privately signed dashboard certificate")
    r = sub.add_parser("run", help="sync with the dashboard until stopped (systemd runs this)")
    r.add_argument("--once", action="store_true", help="sync once and exit")
    st = sub.add_parser("status", help="enrollment and last sync")
    for parser in (e, r, st):
        add_flags(parser, suppress=True)
    return {"enroll": e, "run": r, "status": st}


def cmd_agent(args, out):
    return {"enroll": cmd_enroll, "run": cmd_run, "status": cmd_status}[args.agent_command](
        args, out)


def _register_features():
    from defender import agentconfig
    RESPONSE_HANDLERS.append(agentconfig.response_handler)
    PAYLOAD_HOOKS.append(agentconfig.payload_hook)
    AFTER_SYNC.append(agentconfig.after_sync)
    STATUS_HOOKS.append(agentconfig.status_hook)
    from defender import agentcommands
    RESPONSE_HANDLERS.append(agentcommands.response_handler)
    PAYLOAD_HOOKS.append(agentcommands.payload_hook)
    AFTER_SYNC.append(agentcommands.after_sync)
    from defender import agentfleet
    RESPONSE_HANDLERS.append(agentfleet.response_handler)
    PAYLOAD_HOOKS.append(agentfleet.payload_hook)


_register_features()

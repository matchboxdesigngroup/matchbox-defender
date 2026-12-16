"""SQLite storage: one file, a versioned schema, one connection per thread.

Times are stored as integer Unix seconds (UTC) so range queries stay simple.
Each later feature appends a migration to MIGRATIONS; a migration is never
edited once released.
"""

import os
import sqlite3
import threading
import time

MIGRATIONS = [
    # 1: users, sessions, login throttling, admin audit trail.
    """
    CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created INTEGER NOT NULL,
        disabled INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        csrf TEXT NOT NULL,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL,
        ip TEXT
    );
    CREATE INDEX sessions_expires ON sessions(expires);
    CREATE TABLE login_attempts (
        id INTEGER PRIMARY KEY,
        ts INTEGER NOT NULL,
        ip TEXT,
        username TEXT,
        ok INTEGER NOT NULL
    );
    CREATE INDEX login_attempts_ts ON login_attempts(ts);
    CREATE TABLE audit (
        id INTEGER PRIMARY KEY,
        ts INTEGER NOT NULL,
        username TEXT,
        action TEXT NOT NULL,
        target TEXT,
        detail TEXT,
        ip TEXT
    );
    CREATE INDEX audit_ts ON audit(ts);
    """,
    # 2: agent enrollment, agents and their shipped events.
    """
    CREATE TABLE enroll_tokens (
        id INTEGER PRIMARY KEY,
        token_hash TEXT NOT NULL UNIQUE,
        note TEXT,
        created INTEGER NOT NULL,
        created_by TEXT,
        expires INTEGER NOT NULL,
        uses_left INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE agents (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        hostname TEXT,
        key_hash TEXT NOT NULL UNIQUE,
        enrolled INTEGER NOT NULL,
        token_id INTEGER,
        revoked INTEGER NOT NULL DEFAULT 0,
        last_seen INTEGER,
        last_ip TEXT,
        version TEXT,
        status_json TEXT,
        blocks_json TEXT,
        check_json TEXT,
        blocked_count INTEGER NOT NULL DEFAULT 0,
        check_worst TEXT
    );
    CREATE TABLE events (
        id INTEGER PRIMARY KEY,
        agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        ts INTEGER NOT NULL,
        event TEXT NOT NULL,
        host TEXT,
        path TEXT,
        source TEXT,
        reason TEXT,
        observe INTEGER NOT NULL DEFAULT 0,
        hits INTEGER,
        clients INTEGER,
        duration INTEGER,
        raw TEXT NOT NULL,
        stream TEXT NOT NULL,
        seq INTEGER NOT NULL,
        received INTEGER NOT NULL,
        UNIQUE (agent_id, stream, seq)
    );
    CREATE INDEX events_ts ON events(ts);
    CREATE INDEX events_agent_ts ON events(agent_id, ts);
    CREATE INDEX events_host_ts ON events(host, ts);
    CREATE INDEX events_event_ts ON events(event, ts);
    """,
    # 3: retention prunes by arrival time.
    """
    CREATE INDEX events_received ON events(received);
    """,
    # 4: managed configuration. A version with agent_id NULL is fleet-wide; one
    # with an agent_id overrides it for that agent (text NULL ends the override).
    """
    CREATE TABLE config_versions (
        id INTEGER PRIMARY KEY,
        agent_id INTEGER REFERENCES agents(id) ON DELETE CASCADE,
        text TEXT,
        sha256 TEXT,
        created INTEGER NOT NULL,
        author TEXT,
        comment TEXT
    );
    CREATE INDEX config_versions_agent ON config_versions(agent_id, id);
    ALTER TABLE agents ADD COLUMN config_managed INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE agents ADD COLUMN config_report TEXT;
    ALTER TABLE agents ADD COLUMN config_local TEXT;
    """,
    # 5: remote commands (block, unblock, prune) queued for agents.
    """
    CREATE TABLE commands (
        id INTEGER PRIMARY KEY,
        agent_id INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        action TEXT NOT NULL,
        args TEXT NOT NULL,
        state TEXT NOT NULL,
        created INTEGER NOT NULL,
        created_by TEXT,
        sent_at INTEGER,
        finished_at INTEGER,
        exit_code INTEGER,
        output TEXT
    );
    CREATE INDEX commands_agent_state ON commands(agent_id, state);
    """,
    # 6: IP blocks one server shared, relayed to the others.
    """
    CREATE TABLE fleet_blocks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        origin_agent INTEGER REFERENCES agents(id) ON DELETE SET NULL,
        origin_name TEXT,
        source TEXT,
        reason TEXT,
        created INTEGER NOT NULL,
        expires INTEGER,
        cancelled_by TEXT,
        event_key TEXT UNIQUE
    );
    CREATE INDEX fleet_blocks_ip ON fleet_blocks(ip);
    CREATE INDEX fleet_blocks_expires ON fleet_blocks(expires);
    ALTER TABLE agents ADD COLUMN fleet_mode TEXT;
    """,
]


class Database:
    def __init__(self, path):
        self.path = path
        self._local = threading.local()

    def connect(self):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            if self.path != ":memory:":
                _create_private(self.path)
            conn = sqlite3.connect(self.path, timeout=30, isolation_level=None,
                                   check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 30000")
            if self.path != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
            self._local.conn = conn
        return conn

    def execute(self, sql, params=()):
        return self.connect().execute(sql, params)

    def one(self, sql, params=()):
        return self.connect().execute(sql, params).fetchone()

    def all(self, sql, params=()):
        return self.connect().execute(sql, params).fetchall()

    def scalar(self, sql, params=()):
        row = self.one(sql, params)
        return None if row is None else row[0]

    def transaction(self):
        return _Transaction(self.connect())

    def version(self):
        conn = self.connect()
        conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        row = conn.execute("SELECT version FROM schema_version").fetchone()
        return row[0] if row else 0

    def migrate(self):
        """Apply every migration newer than the database. Returns the new version."""
        current = self.version()
        conn = self.connect()
        for number, sql in enumerate(MIGRATIONS[current:], start=current + 1):
            with self.transaction():
                for statement in _statements(sql):
                    conn.execute(statement)
                conn.execute("DELETE FROM schema_version")
                conn.execute("INSERT INTO schema_version (version) VALUES (?)", (number,))
        return len(MIGRATIONS)

    def close(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None


def _create_private(path):
    """Create the database file 0600 (in a 0700 directory if we make it).

    SQLite gives its -wal and -shm files the main file's permissions, so the
    password hashes and session data stay private to the service user.
    """
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        os.makedirs(directory, mode=0o700)
    if not os.path.exists(path):
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))


def _statements(sql):
    """Split a migration into statements (no semicolons inside our literals)."""
    return [s.strip() for s in sql.split(";") if s.strip()]


class _Transaction:
    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        self.conn.execute("BEGIN IMMEDIATE")
        return self.conn

    def __exit__(self, exc_type, *_):
        self.conn.execute("ROLLBACK" if exc_type else "COMMIT")
        return False


def now():
    return int(time.time())


def audit(db, action, username=None, target=None, detail=None, ip=None):
    db.execute("INSERT INTO audit (ts, username, action, target, detail, ip) "
               "VALUES (?, ?, ?, ?, ?, ?)", (now(), username, action, target, detail, ip))

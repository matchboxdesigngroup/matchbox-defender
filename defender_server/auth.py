"""Admin users, password hashing, sessions, CSRF and login throttling.

Only hashes are stored: PBKDF2-SHA256 for passwords, SHA-256 for random
session tokens (they carry 256 bits of entropy, so a fast hash is enough).
"""

import base64
import hashlib
import hmac
import re
import secrets

from defender_server.db import audit, now

PBKDF2_ITERATIONS = 600_000
MIN_PASSWORD = 12
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
# Failed logins allowed per IP, and per username from one IP, inside
# THROTTLE_WINDOW. The username limit is per IP so that nobody can lock an
# admin out by guessing their username from elsewhere.
THROTTLE_WINDOW = 15 * 60
THROTTLE_PER_IP = 20
THROTTLE_PER_USER = 10


class AuthError(Exception):
    pass


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def hash_password(password, iterations=None, salt=None):
    iterations = iterations or PBKDF2_ITERATIONS
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256$%d$%s$%s" % (iterations, _b64(salt), _b64(digest))


def verify_password(password, stored):
    try:
        scheme, iterations, salt, digest = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        expected = base64.b64decode(digest)
        got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                  base64.b64decode(salt), int(iterations))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, expected)


# A valid hash of a random password, verified against when the username does
# not exist, so a login takes the same time whether or not the user exists.
_DUMMY_HASH = None


def _dummy_hash():
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    return _DUMMY_HASH


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def check_username(username):
    if not USERNAME_RE.match(username or ""):
        raise AuthError("username must be 1-64 letters, digits or . _ @ -")


def check_password(password):
    if len(password or "") < MIN_PASSWORD:
        raise AuthError("password must be at least %d characters" % MIN_PASSWORD)


def add_user(db, username, password):
    check_username(username)
    check_password(password)
    if db.one("SELECT 1 FROM users WHERE username = ?", (username,)):
        raise AuthError("user %s already exists" % username)
    db.execute("INSERT INTO users (username, password_hash, created) VALUES (?, ?, ?)",
               (username, hash_password(password), now()))
    audit(db, "user_added", target=username)


def set_password(db, username, password):
    check_password(password)
    cur = db.execute("UPDATE users SET password_hash = ? WHERE username = ?",
                     (hash_password(password), username))
    if cur.rowcount == 0:
        raise AuthError("no such user %s" % username)
    # A new password ends every existing session for that user.
    db.execute("DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = ?)",
               (username,))
    audit(db, "password_changed", target=username)


def set_disabled(db, username, disabled):
    cur = db.execute("UPDATE users SET disabled = ? WHERE username = ?",
                     (1 if disabled else 0, username))
    if cur.rowcount == 0:
        raise AuthError("no such user %s" % username)
    if disabled:
        db.execute("DELETE FROM sessions WHERE user_id = "
                   "(SELECT id FROM users WHERE username = ?)", (username,))
    audit(db, "user_disabled" if disabled else "user_enabled", target=username)


def throttled(db, ip, username):
    since = now() - THROTTLE_WINDOW
    by_ip = db.scalar("SELECT COUNT(*) FROM login_attempts WHERE ts >= ? AND ok = 0 AND ip = ?",
                      (since, ip))
    by_user = db.scalar("SELECT COUNT(*) FROM login_attempts WHERE ts >= ? AND ok = 0 "
                        "AND username = ? AND ip = ?", (since, username, ip))
    return by_ip >= THROTTLE_PER_IP or by_user >= THROTTLE_PER_USER


def authenticate(db, username, password, ip):
    """Return the user row, or None. Raises AuthError when throttled."""
    username = (username or "")[:64]  # longer names never exist; keep rows small
    # Check and record the attempt (as a failure) in one write transaction
    # before the slow hash, so parallel guesses each use up a slot.
    with db.transaction():
        if throttled(db, ip, username):
            blocked = True
        else:
            blocked = False
            attempt = db.execute("INSERT INTO login_attempts (ts, ip, username, ok) "
                                 "VALUES (?, ?, ?, 0)", (now(), ip, username)).lastrowid
    if blocked:
        # One audit row per IP per minute while throttled, not one per request.
        recent = db.scalar("SELECT 1 FROM audit WHERE action = 'login_throttled' AND ip = ? "
                           "AND ts >= ?", (ip, now() - 60))
        if not recent:
            audit(db, "login_throttled", username=username, ip=ip)
        raise AuthError("too many failed logins; try again in a few minutes")
    user = db.one("SELECT * FROM users WHERE username = ?", (username,))
    ok = verify_password(password, user["password_hash"] if user else _dummy_hash())
    ok = ok and user is not None and not user["disabled"]
    if ok:
        db.execute("UPDATE login_attempts SET ok = 1 WHERE id = ?", (attempt,))
    audit(db, "login" if ok else "login_failed", username=username, ip=ip)
    return user if ok else None


def create_session(db, user_id, lifetime, ip):
    """Return (token, csrf). Only the token's hash is stored."""
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions (token_hash, user_id, csrf, created, expires, ip) "
               "VALUES (?, ?, ?, ?, ?, ?)",
               (token_hash(token), user_id, csrf, now(), now() + lifetime, ip))
    return token, csrf


def load_session(db, token):
    """Return a row with session and user columns, or None."""
    if not token:
        return None
    return db.one("SELECT s.token_hash, s.csrf, s.expires, u.id AS user_id, u.username "
                  "FROM sessions s JOIN users u ON u.id = s.user_id "
                  "WHERE s.token_hash = ? AND s.expires > ? AND u.disabled = 0",
                  (token_hash(token), now()))


def end_session(db, token):
    if token:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(token),))


def csrf_ok(session, submitted):
    return bool(session and submitted) and hmac.compare_digest(
        session["csrf"].encode(), str(submitted).encode())


AUDIT_KEEP_DAYS = 365


def prune(db):
    """Drop expired sessions, old login attempts and audit rows older than a year."""
    db.execute("DELETE FROM audit WHERE ts < ?", (now() - AUDIT_KEEP_DAYS * 86400,))
    db.execute("DELETE FROM sessions WHERE expires <= ?", (now(),))
    db.execute("DELETE FROM login_attempts WHERE ts < ?", (now() - 7 * 86400,))

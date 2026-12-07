"""Accounts: users, password login, server-side sessions and personal API tokens for the hub.

Deliberately stdlib-only: PBKDF2-HMAC-SHA256 via hashlib, secrets for ids and tokens. Passwords are never stored
or logged (only their salted hash); personal tokens are stored as SHA-256 hashes and shown exactly once. Sessions
are server-side rows with an expiry, so logging out actually revokes access. In SaaS mode each user maps to one
tenant workspace; the future Postgres backend enforces tenant scoping with row-level security on top of this.

Threat model notes: this file never logs a password, token or hash. A failed password costs the caller a short
constant delay (brute-force retardant). Token lookup is a hash then a constant-time compare, never a plaintext
LIKE. User ids are random, never sequential (no enumeration via the path)."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from pathlib import Path

PBKDF2_ITERS = 600_000            # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
SESSION_TTL = 7 * 24 * 3600       # one week; refreshed on use
BAD_LOGIN_DELAY = 0.3             # constant cost for a wrong password, so guessing is not free

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
                                  is_admin INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(sid TEXT PRIMARY KEY, user_id TEXT NOT NULL, created TEXT NOT NULL,
                                     last_seen TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tokens(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, label TEXT NOT NULL,
                                  tok_hash TEXT NOT NULL UNIQUE, created TEXT NOT NULL, last_used TEXT);
"""


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERS)
    return f"pbkdf2_sha256${PBKDF2_ITERS}${salt.hex()}${digest.hex()}"


def verify_password(pw_hash: str, password: str) -> bool:
    try:
        _, iters, salt_hex, want_hex = pw_hash.split("$")
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(got.hex(), want_hex)
    except (ValueError, TypeError):
        return False


class Accounts:
    """User directory + sessions + API tokens, in one small SQLite file next to the tenants' workspaces."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(self.path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self._lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(SCHEMA)

    def close(self):
        with self._lock:
            self.db.close()

    # -- users --------------------------------------------------------------------------------------------
    @property
    def has_users(self) -> bool:
        with self._lock:
            return self.db.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None

    def create_user(self, username: str, password: str, is_admin: bool = False) -> dict:
        username = (username or "").strip().lower()
        if not (3 <= len(username) <= 60) or not username.replace("_", "").replace(".", "").replace("-", "").isalnum():
            raise ValueError("username must be 3-60 characters: letters, digits, dot, dash or underscore")
        if len(password or "") < 8:
            raise ValueError("password must be at least 8 characters")
        uid = "usr-" + secrets.token_hex(8)
        with self._lock:
            try:
                self.db.execute("INSERT INTO users(id, username, pw_hash, is_admin, created) VALUES(?,?,?,?,?)",
                                (uid, username, hash_password(password), 1 if is_admin else 0, _now()))
                self.db.commit()
            except sqlite3.IntegrityError:
                raise ValueError("that username is taken") from None
        return self.get_user(uid)

    def get_user(self, uid: str) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT id, username, is_admin, created FROM users WHERE id=?", (uid,)).fetchone()
            return dict(r) if r else None

    def user_by_name(self, username: str) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT id, username, is_admin, created FROM users WHERE username=?", ((username or "").strip().lower(),)).fetchone()
            return dict(r) if r else None

    def verify_login(self, username: str, password: str) -> dict | None:
        """-> the user dict on success; None on any failure (the delay makes guessing expensive either way)."""
        with self._lock:
            r = self.db.execute("SELECT id, pw_hash FROM users WHERE username=?", ((username or "").strip().lower(),)).fetchone()
        ok = bool(r) and verify_password(r["pw_hash"], password or "")
        if not ok:
            time.sleep(BAD_LOGIN_DELAY)
            return None
        return self.get_user(r["id"])

    # -- sessions ------------------------------------------------------------------------------------------
    def open_session(self, uid: str) -> str:
        sid = "ses-" + secrets.token_hex(24)
        with self._lock:
            now = time.time()
            self.db.execute("INSERT INTO sessions(sid, user_id, created, last_seen, expires) VALUES(?,?,?,?,?)",
                            (sid, uid, _now(), _now(), now + SESSION_TTL))
            self.db.commit()
        return sid

    def session_user(self, sid: str) -> dict | None:
        if not sid:
            return None
        with self._lock:
            r = self.db.execute("SELECT user_id, expires FROM sessions WHERE sid=?", (sid,)).fetchone()
            if not r or r["expires"] < time.time():
                if r:                                          # expired: drop it, it is not a valid credential
                    self.db.execute("DELETE FROM sessions WHERE sid=?", (sid,))
                    self.db.commit()
                return None
            self.db.execute("UPDATE sessions SET last_seen=?, expires=? WHERE sid=?", (_now(), time.time() + SESSION_TTL, sid))
            self.db.commit()
            return self.get_user(r["user_id"])

    def close_session(self, sid: str):
        with self._lock:
            self.db.execute("DELETE FROM sessions WHERE sid=?", (sid,))
            self.db.commit()

    # -- personal API tokens (the future MCP authenticates with these) -------------------------------------
    def issue_token(self, uid: str, label: str) -> dict:
        """Create a token; the plaintext is returned ONCE here and never stored (only its SHA-256)."""
        label = (label or "").strip() or "api token"
        tid = "tok-" + secrets.token_hex(6)
        secret = "pqc_" + secrets.token_hex(24)
        with self._lock:
            self.db.execute("INSERT INTO tokens(id, user_id, label, tok_hash, created) VALUES(?,?,?,?,?)",
                            (tid, uid, label[:60], hashlib.sha256(secret.encode()).hexdigest(), _now()))
            self.db.commit()
        return {"id": tid, "label": label[:60], "token": secret}      # the only time the plaintext exists

    def token_user(self, secret: str) -> dict | None:
        if not secret:
            return None
        with self._lock:
            r = self.db.execute("SELECT id, user_id FROM tokens WHERE tok_hash=?",
                                (hashlib.sha256(secret.encode()).hexdigest(),)).fetchone()
            if not r:
                return None
            self.db.execute("UPDATE tokens SET last_used=? WHERE id=?", (_now(), r["id"]))
            self.db.commit()
            return self.get_user(r["user_id"])

    def list_tokens(self, uid: str) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute(
                "SELECT id, label, created, last_used FROM tokens WHERE user_id=? ORDER BY created", (uid,))]

    def delete_token(self, uid: str, tid: str) -> bool:
        with self._lock:
            cur = self.db.execute("DELETE FROM tokens WHERE id=? AND user_id=?", (tid, uid))
            self.db.commit()
            return cur.rowcount > 0

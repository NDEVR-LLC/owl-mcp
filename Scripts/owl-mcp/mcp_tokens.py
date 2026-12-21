"""SQLite storage for legacy token records.

The HTTP service keeps owner listing and revocation for old records. It returns 410 for
new token creation. MCP requests use the OAuth sessions managed by mcp_oauth.py.
"""
import hashlib
import os
import secrets
import sqlite3
import threading
import time

DEFAULT_DB = os.environ.get("OWL_MCP_TOKEN_DB", os.path.expanduser("~/.owl-mcp/tokens.sqlite"))

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_tokens (
    token_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash      TEXT    NOT NULL UNIQUE,   -- SHA-256 hex of the raw bearer secret
    resource_id     INTEGER NOT NULL,
    conversation_id INTEGER NOT NULL,
    owner_user_id   INTEGER NOT NULL,          -- who minted it (validated OWL session at mint time)
    agent_user_id   INTEGER NOT NULL,          -- the reused hidden agent account the sidecar acts as
    link_permission_id INTEGER DEFAULT NULL,   -- the ResourcePermissions link the agent claimed (unshare on revoke)
    allow_groups    TEXT    NOT NULL DEFAULT 'design',  -- comma-sep subset of design/file/ui
    command_set     TEXT    DEFAULT NULL,       -- optional comma-sep allowlist of group/verb keys
    label           TEXT    DEFAULT NULL,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER DEFAULT NULL,       -- unix seconds; NULL = never
    is_active       INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_ai_tokens_lookup ON ai_tokens(token_hash, is_active);
CREATE INDEX IF NOT EXISTS idx_ai_tokens_owner  ON ai_tokens(owner_user_id, is_active);
"""


def hash_secret(secret):
    """SHA-256 hex of the raw bearer secret (accepts str or bytes)."""
    if isinstance(secret, str):
        secret = secret.encode()
    return hashlib.sha256(secret).hexdigest()


def new_secret():
    """A fresh 32-byte bearer as URL-safe text (what the owner pastes into their AI connector)."""
    return secrets.token_urlsafe(32)


class TokenStore:
    def __init__(self, path=DEFAULT_DB):
        self.path = path
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        # check_same_thread=False + a lock: the sidecar's ThreadingHTTPServer serves each request on its
        # own thread, so the single connection is shared across threads and every access is serialized.
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.executescript(_SCHEMA)
            self._db.commit()

    def close(self):
        self._db.close()

    def mint(self, *, resource_id, conversation_id, owner_user_id, agent_user_id,
             link_permission_id=None, allow_groups="design", command_set=None, label=None,
             expires_at=None):
        """Insert a token row. Returns (token_id, raw_secret). The raw secret is shown ONCE."""
        secret = new_secret()
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO ai_tokens (token_hash, resource_id, conversation_id, owner_user_id, "
                "agent_user_id, link_permission_id, allow_groups, command_set, label, created_at, "
                "expires_at, is_active) VALUES (?,?,?,?,?,?,?,?,?,?,?,1)",
                (hash_secret(secret), int(resource_id), int(conversation_id), int(owner_user_id),
                 int(agent_user_id), link_permission_id, allow_groups, command_set, label,
                 int(time.time()), expires_at))
            self._db.commit()
            return cur.lastrowid, secret

    def resolve(self, secret):
        """Look up an ACTIVE, UNEXPIRED token by its raw bearer secret. Returns the row dict or None."""
        if not secret:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM ai_tokens WHERE token_hash = ? AND is_active = 1",
                (hash_secret(secret),)).fetchone()
        if row is None:
            return None
        exp = row["expires_at"]
        if exp is not None and int(exp) <= int(time.time()):
            return None
        return dict(row)

    def list_for_owner(self, owner_user_id, include_inactive=False):
        q = "SELECT token_id, resource_id, conversation_id, agent_user_id, allow_groups, command_set, " \
            "label, created_at, expires_at, is_active FROM ai_tokens WHERE owner_user_id = ?"
        if not include_inactive:
            q += " AND is_active = 1"
        q += " ORDER BY token_id"
        with self._lock:
            return [dict(r) for r in self._db.execute(q, (int(owner_user_id),)).fetchall()]

    def revoke(self, token_id, owner_user_id):
        """Deactivate a token the caller owns. Returns the revoked row (for un-sharing) or None."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM ai_tokens WHERE token_id = ? AND owner_user_id = ?",
                (int(token_id), int(owner_user_id))).fetchone()
            if row is None:
                return None
            self._db.execute("UPDATE ai_tokens SET is_active = 0 WHERE token_id = ?", (int(token_id),))
            self._db.commit()
            return dict(row)

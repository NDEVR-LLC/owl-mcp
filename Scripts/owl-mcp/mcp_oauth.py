"""mcp_oauth.py — OAuth 2.1 for remote MCP clients (ChatGPT, Claude, …) in front of OWL Connect v2.

A remote AI cannot be an OWL Connect v2 client itself: Connect requires the consumer to hand the
approving browser a relay secret in the URL fragment and to seal every request with it. So this sidecar
is the Connect consumer, and it presents a standard MCP authorization server to the AI:

  AI  --(OAuth 2.1 + PKCE, dynamic client registration)-->  sidecar  --(Connect v2 code + PKCE)-->  OWL

  1. /oauth/authorize validates the AI's request, invents a relay secret and its own PKCE verifier, and
     redirects the user to /owl/connect-authorize with the secret in the fragment (never sent to a server).
  2. The user approves there; that tab becomes the key-owning provider and stays open. Its "return" link
     opens /oauth/callback, where the sidecar redeems the Connect code with its confidential client secret.
  3. The sidecar then issues its own single-use code to the AI's redirect_uri; /oauth/token trades it (PKCE)
     for an opaque access token mapped to the in-memory Connect session.

Sessions, relay secrets and tokens live in memory only: a restart ends every connection, as Connect
sessions do on a File-Server restart. Only dynamically registered client metadata is persisted.

Besides public (PKCE) clients registered dynamically, the server knows configured confidential clients:
the "NDEVR OWL" Custom GPT, whose GPT Actions OAuth sends a client secret and whose callback URL embeds a
GPT id that is only known after the GPT is saved, so it matches a ChatGPT callback pattern instead of an
exact URI. Only the secret's SHA-256 is configured.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass

import action_catalog

_FALLBACK_SCOPES = ("files:read", "files:write", "files:edit", "mail:drafts", "editors:read", "editors:edit")


def _load_scopes():
    try:
        found = tuple(action_catalog.scopes("web").keys())
        return found or _FALLBACK_SCOPES
    except Exception:
        return _FALLBACK_SCOPES


# Match the isolated preview's read-only Connect registration during discovery and consent.
SCOPES = ("files:read",) if os.environ.get("OWL_MCP_READ_ONLY") == "1" else _load_scopes()
PENDING_TTL_S = 15 * 60       # user reads the consent page, signs in, approves
CODE_TTL_S = 5 * 60           # our authorization code (AI exchanges it immediately)
MAX_PENDING = 5000
MAX_SESSIONS = 5000
MAX_CLIENTS = 50000
MAX_REDIRECT_URIS = 10
REQUESTER_NAME_MAX = 64       # a self-asserted client_name shown on the consent page
# GPT Actions OAuth redirects to https://chatgpt.com/aip/<gpt id>/oauth/callback (older GPTs: chat.openai.com).
CHATGPT_ACTION_CALLBACK = re.compile(r"https://(?:chatgpt\.com|chat\.openai\.com)/aip/g-[A-Za-z0-9_-]{1,100}/oauth/callback")
# Google Connected Apps (Gemini / Search) OAuth redirects use app-specific paths under googleusercontent.com.
GOOGLE_CONNECTED_APPS_CALLBACK = re.compile(
    r"https://oauth-redirect(?:-(?:test|sandbox))?\.googleusercontent\.com/[ra]/[A-Za-z0-9._-]{1,200}")
# Meta Muse (consumer agent, Muse app, and developer portal credential test) OAuth redirects.
MUSE_CALLBACK = re.compile(
    r"https://(?:(?:agent\.meta|muse)\.ai/api/hatch/oauth/callback|platform\.muse\.ai/oauth/credential-test/callback)")
# OAuth/OIDC clients (Meta Muse, some Google flows) commonly append offline_access even when refresh tokens
# are not advertised. OWL Connect sessions are browser-tab-bound (no refresh tokens), so ignore it rather
# than rejecting the handshake with invalid_scope.
_IGNORED_SCOPES = frozenset(("offline_access",))


class OAuthError(Exception):
    """An RFC 6749 error (error code + optional description) with its HTTP status."""

    def __init__(self, error, description="", status=400):
        super().__init__(description or error)
        self.error, self.description, self.status = error, description, status

    def body(self):
        out = {"error": self.error}
        if self.description:
            out["error_description"] = self.description
        return out


def s256(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def append_query(url, params):
    """Add params to a redirect URI, keeping its own query (RFC 6749 §3.1.2) and dropping no fragment."""
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query.extend((k, v) for k, v in params.items() if v is not None and v != "")
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))


def valid_redirect_uri(uri):
    """https anywhere; http only to loopback (local MCP inspectors). No fragments, no credentials."""
    if not isinstance(uri, str) or not uri or len(uri) > 2000:
        return False
    try:
        parts = urllib.parse.urlsplit(uri)
    except ValueError:
        return False
    if parts.fragment or parts.username or parts.password or not parts.hostname:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")


def display_name(raw):
    """A client's self-asserted name as plain display text: control, format (bidi overrides, zero-width)
    and separator characters become spaces, whitespace collapses, and the result is capped."""
    text = "".join(" " if unicodedata.category(c)[0] in "CZ" else c for c in str(raw or ""))
    text = " ".join(text.split())
    return text if len(text) <= REQUESTER_NAME_MAX else text[:REQUESTER_NAME_MAX - 1].rstrip() + "\u2026"


def redirect_host(uri):
    """The host a redirect URI returns to, in ASCII (IDNA) form so look-alike Unicode hosts show as xn--."""
    try:
        host = (urllib.parse.urlsplit(uri).hostname or "").lower()
    except ValueError:
        return ""
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def secret_hash(secret):
    return hashlib.sha256(str(secret).encode()).hexdigest()


def confidential_client(client_id, secret_sha256, client_name, redirect_pattern, redirect_uris=None):
    """A configured confidential client: authenticates at /oauth/token with its secret; PKCE optional."""
    if not client_id or not re.fullmatch(r"[0-9a-f]{64}", secret_sha256 or ""):
        return {}
    uris = [u for u in (redirect_uris or ()) if valid_redirect_uri(u)]
    if not uris and not redirect_pattern:
        return {}
    return {client_id: {"client_id": client_id, "client_name": client_name, "redirect_uris": uris,
                        "redirect_pattern": redirect_pattern, "secret_sha256": secret_sha256}}


def static_client(client_id, client_name, redirect_pattern=None, redirect_uris=None, secret_sha256=""):
    """A configured platform client (Gemini, Muse, …): confidential when secret_sha256 is set, otherwise public+PKCE."""
    if not client_id:
        return {}
    if secret_sha256:
        return confidential_client(client_id, secret_sha256, client_name, redirect_pattern, redirect_uris)
    uris = [u for u in (redirect_uris or ()) if valid_redirect_uri(u)]
    if not uris and not redirect_pattern:
        return {}
    return {client_id: {"client_id": client_id, "client_name": client_name, "redirect_uris": uris,
                        "redirect_pattern": redirect_pattern}}


def parse_scope(raw):
    """Requested scopes, limited to what Connect offers. Nothing requested (or only offline_access) means every
    scope: the OWL consent page lists exactly what the user grants before anything is approved."""
    wanted = [s for s in str(raw or "").split() if s and s not in _IGNORED_SCOPES]
    if not wanted:
        return list(SCOPES)
    unknown = [s for s in wanted if s not in SCOPES]
    if unknown:
        raise OAuthError("invalid_scope", "unsupported scope: " + " ".join(unknown))
    return [s for s in SCOPES if s in wanted]


class ClientStore:
    """Dynamically registered (RFC 7591) public clients. Metadata only: public clients have no secret."""

    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS oauth_clients (
        client_id     TEXT PRIMARY KEY,
        client_name   TEXT NOT NULL DEFAULT '',
        redirect_uris TEXT NOT NULL,              -- JSON array of exact-match redirect URIs
        created_at    INTEGER NOT NULL
    );
    """

    def __init__(self, path):
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.executescript(self._SCHEMA)
        self._db.commit()

    def close(self):
        with self._lock:
            self._db.close()

    def register(self, body):
        if not isinstance(body, dict):
            raise OAuthError("invalid_client_metadata", "registration body must be a JSON object")
        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris or len(uris) > MAX_REDIRECT_URIS:
            raise OAuthError("invalid_redirect_uri", f"redirect_uris must list 1-{MAX_REDIRECT_URIS} URIs")
        bad = [u for u in uris if not valid_redirect_uri(u)]
        if bad:
            raise OAuthError("invalid_redirect_uri", "redirect URIs must be https (or http to loopback) without a fragment")
        # The metadata advertises client_secret_* for the configured GPT client, so DCR clients (Claude among
        # them) may ask for a confidential registration. Refusing it failed their connector setup outright;
        # RFC 7591 §3.2.1 lets us substitute "none" instead, and PKCE still protects the public client.
        method = body.get("token_endpoint_auth_method") or "none"
        if method != "none":
            print(f"oauth register: requested token_endpoint_auth_method={str(method)[:40]!r}; issuing public client",
                  file=sys.stderr, flush=True)
        grants = body.get("grant_types") or ["authorization_code"]
        if not isinstance(grants, list) or "authorization_code" not in grants:
            raise OAuthError("invalid_client_metadata", "grant_types must include authorization_code")
        name = str(body.get("client_name") or "").strip()[:200]
        client_id = "mcp-" + secrets.token_urlsafe(18)
        now = int(time.time())
        with self._lock:
            (count,) = self._db.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()
            if count >= MAX_CLIENTS:
                # Evict stale clients (older than 7 days first, then oldest entries) so unauthenticated
                # registration floods cannot permanently lock out new MCP clients across restarts.
                self._db.execute("DELETE FROM oauth_clients WHERE created_at < ?", (now - 7 * 86400,))
                (count,) = self._db.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()
                if count >= MAX_CLIENTS:
                    drop = max(1, count - MAX_CLIENTS + max(1, MAX_CLIENTS // 10))
                    self._db.execute(
                        "DELETE FROM oauth_clients WHERE client_id IN "
                        "(SELECT client_id FROM oauth_clients ORDER BY created_at ASC LIMIT ?)",
                        (drop,),
                    )
            self._db.execute("INSERT INTO oauth_clients(client_id, client_name, redirect_uris, created_at) "
                             "VALUES (?,?,?,?)", (client_id, name, json.dumps(uris), now))
            self._db.commit()
        return {"client_id": client_id, "client_id_issued_at": now, "client_name": name,
                "redirect_uris": uris, "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code"], "response_types": ["code"],
                "scope": " ".join(SCOPES)}

    def get(self, client_id):
        if not isinstance(client_id, str) or not client_id:
            return None
        with self._lock:
            row = self._db.execute("SELECT client_id, client_name, redirect_uris FROM oauth_clients "
                                   "WHERE client_id = ?", (client_id,)).fetchone()
        if not row:
            return None
        return {"client_id": row[0], "client_name": row[1], "redirect_uris": json.loads(row[2])}


@dataclass(frozen=True)
class ApprovalTab:
    """Same-origin continuation for a client that closes its OAuth popup."""
    url: str


class Session:
    """One approved Connect session as seen by the AI: its relay plus the scopes the user granted."""

    def __init__(self, relay, scopes, expires_at, client_id):
        self.relay, self.scopes, self.expires_at, self.client_id = relay, list(scopes), expires_at, client_id
        self.dead = False

    def alive(self, now=None):
        return not self.dead and (now or time.time()) < self.expires_at

    def has(self, scope):
        return scope in self.scopes


class AuthServer:
    """In-memory authorization state plus the persistent client registry.

    ``connect_exchange(code, verifier)`` redeems a Connect authorization code and returns
    ``(connect_access_token, expires_in, scopes)``; ``make_relay(token, secret)`` builds the relay client.
    Both are injected so tests never reach a server."""

    def __init__(self, public_mcp_url, clients, connect_client_id, connect_exchange, make_relay,
                 static_clients=None):
        self.resource = public_mcp_url.rstrip("/")
        parts = urllib.parse.urlsplit(self.resource)
        # Keep the test connector distinguishable alongside a saved production grant.
        self.resource_name, self.server_name = {
            "/api/owl/mcp-preview": ("OWL Preview", "owl-ndevr-preview"),
            "/api/owl/mcp-preview-public": ("OWL Public Preview", "owl-ndevr-preview-public"),
        }.get(parts.path, ("NDEVR OWL", "owl-ndevr"))
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.issuer = self.resource
        self.callback_url = self.resource + "/oauth/callback"
        self.clients = clients
        self.static_clients = dict(static_clients or {})
        self.connect_client_id = connect_client_id
        self.connect_exchange = connect_exchange
        self.make_relay = make_relay
        self._lock = threading.Lock()
        self._pending = {}    # state id -> pending authorization (includes the relay secret)
        self._codes = {}      # sha256(our code) -> issued code record
        self._sessions = {}   # sha256(access token) -> Session

    # --------------------------------------------------------------------------------- discovery
    @property
    def resource_metadata_url(self):
        return self.origin + "/.well-known/oauth-protected-resource" + urllib.parse.urlsplit(self.resource).path

    def protected_resource_metadata(self):
        """RFC 9728: tells an MCP client which authorization server guards this endpoint."""
        return {"resource": self.resource, "authorization_servers": [self.issuer],
                "scopes_supported": list(SCOPES), "bearer_methods_supported": ["header"],
                "resource_name": self.resource_name,
                "resource_documentation": self.origin + "/cli/"}

    def authorization_server_metadata(self):
        """RFC 8414 metadata for the MCP-facing authorization server (issuer = the MCP endpoint)."""
        return {"issuer": self.issuer,
                "authorization_endpoint": self.resource + "/oauth/authorize",
                "token_endpoint": self.resource + "/oauth/token",
                "registration_endpoint": self.resource + "/oauth/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                "scopes_supported": list(SCOPES),
                "service_documentation": self.origin + "/cli/"}

    def challenge(self, error=None):
        """The WWW-Authenticate value that starts (or restarts) an MCP client's OAuth flow."""
        value = f'Bearer resource_metadata="{self.resource_metadata_url}", scope="{" ".join(SCOPES)}"'
        if error:
            value += f', error="{error}"'
        return value

    # --------------------------------------------------------------------------------- clients
    def client(self, client_id):
        return self.static_clients.get(client_id) if isinstance(client_id, str) and client_id in \
            self.static_clients else self.clients.get(client_id)

    @staticmethod
    def _redirect_allowed(client, uri):
        if not isinstance(uri, str) or not uri:
            return False
        if uri in client["redirect_uris"]:
            return True
        pattern = client.get("redirect_pattern")
        return bool(pattern and pattern.fullmatch(uri))

    def _authenticate(self, client, form):
        """Confidential clients must prove their secret (client_secret_post or _basic); public ones have none."""
        expected = client.get("secret_sha256")
        if not expected:
            return
        given = form.get("client_secret") or ""
        if not given or not hmac.compare_digest(secret_hash(given), expected):
            raise OAuthError("invalid_client", "client authentication failed", 401)

    # --------------------------------------------------------------------------------- flow
    def _sweep(self, now):
        self._pending = {k: v for k, v in self._pending.items() if v["expires_at"] > now}
        self._codes = {k: v for k, v in self._codes.items() if v["expires_at"] > now}
        self._sessions = {k: s for k, s in self._sessions.items() if s.alive(now)}

    def authorize(self, params):
        """GET /oauth/authorize. Returns a redirect or an independent-tab continuation.
        Raises OAuthError before the redirect URI is trusted (shown to the user, never redirected)."""
        if not self.connect_client_id:
            raise OAuthError("temporarily_unavailable", "OWL MCP sign-in is not configured on this server", 503)
        client = self.client(params.get("client_id"))
        if not client:
            raise OAuthError("invalid_client", "unknown client_id; register the client first")
        redirect_uri = params.get("redirect_uri")
        if not redirect_uri and len(client["redirect_uris"]) == 1:
            redirect_uri = client["redirect_uris"][0]
        if not self._redirect_allowed(client, redirect_uri):
            raise OAuthError("invalid_request", "redirect_uri is not registered for this client")
        state = params.get("state")
        # From here on, errors go back to the (now trusted) client redirect URI.
        try:
            if params.get("response_type") != "code":
                raise OAuthError("unsupported_response_type", "response_type must be code")
            challenge = params.get("code_challenge") or ""
            # PKCE is mandatory for public clients. A confidential client (the GPT, which GPT Actions never
            # gives a PKCE option) is bound by its secret instead; if it does send PKCE, it must be S256.
            if challenge or not client.get("secret_sha256"):
                if params.get("code_challenge_method", "plain") != "S256" or not 43 <= len(challenge) <= 128:
                    raise OAuthError("invalid_request", "PKCE with code_challenge_method=S256 is required")
            resource = (params.get("resource") or self.resource).rstrip("/")
            if resource != self.resource:
                raise OAuthError("invalid_target", "unknown resource")
            scopes = parse_scope(params.get("scope"))
        except OAuthError as e:
            return append_query(redirect_uri, {"error": e.error, "error_description": e.description, "state": state})
        # Grok closes the window it owns on callback. Start the normal consent flow in a
        # separate tab before allocating any pending state, code, verifier or relay secret.
        independent_tab = urllib.parse.urlsplit(redirect_uri).hostname == "grok.com"
        if independent_tab and params.get("approval_tab") != "1":
            fields = {key: params[key] for key in ("client_id", "response_type", "redirect_uri", "state",
                      "scope", "resource", "code_challenge", "code_challenge_method") if key in params}
            fields["approval_tab"] = "1"
            return ApprovalTab(self.resource + "/oauth/authorize?" + urllib.parse.urlencode(fields))
        pending_id = secrets.token_urlsafe(24)
        relay_secret = os.urandom(32).hex()
        verifier = secrets.token_urlsafe(48)
        now = time.time()
        with self._lock:
            self._sweep(now)
            if len(self._pending) >= MAX_PENDING:
                return append_query(redirect_uri, {"error": "temporarily_unavailable", "state": state})
            self._pending[pending_id] = {
                "client_id": client["client_id"], "redirect_uri": redirect_uri, "state": state,
                "code_challenge": challenge, "scopes": scopes, "relay_secret": relay_secret,
                "verifier": verifier, "expires_at": now + PENDING_TTL_S}
        query = urllib.parse.urlencode({
            "client_id": self.connect_client_id, "redirect_uri": self.callback_url,
            "scope": " ".join(scopes), "state": pending_id,
            "code_challenge": s256(verifier), "code_challenge_method": "S256"})
        # The relay secret rides only in the fragment: browsers never send it to any server.
        if independent_tab:
            query += "&approval_tab=1"
        return self.origin + "/owl/connect-authorize?" + query + "#connect_secret=" + relay_secret

    def requester(self, state):
        """GET /oauth/requester: who started a live pending authorization, for the OWL consent page (which
        otherwise only sees this sidecar's own callback). redirect_host comes from the registered redirect URI
        and is trustworthy; a DCR client_name is self-asserted, so name_verified is true only for configured
        clients. Holds nothing secret: no relay secret, verifier, state or full redirect URI. None when the
        pending authorization is unknown or expired."""
        if not isinstance(state, str) or not state:
            return None
        with self._lock:
            pending = self._pending.get(state)
            if not pending or pending["expires_at"] <= time.time():
                return None
            client_id, redirect_uri = pending["client_id"], pending["redirect_uri"]
        client = self.client(client_id) or {}
        return {"client_name": display_name(client.get("client_name")), "redirect_host": redirect_host(redirect_uri),
                "name_verified": client_id in self.static_clients}

    def callback(self, params):
        """GET /oauth/callback (opened from the OWL consent page). Returns the Location back to the AI.
        Raises OAuthError when the pending authorization is unknown (nothing to redirect to)."""
        with self._lock:
            self._sweep(time.time())
            pending = self._pending.pop(params.get("state") or "", None)
        if not pending:
            raise OAuthError("invalid_request", "this sign-in link expired or was already used; start again from the AI app")
        back = pending["redirect_uri"]
        if params.get("error"):
            return append_query(back, {"error": "access_denied", "state": pending["state"]})
        code = params.get("code")
        if not code:
            return append_query(back, {"error": "server_error", "state": pending["state"]})
        try:
            connect_token, expires_in, granted = self.connect_exchange(code, pending["verifier"])
        except Exception:
            return append_query(back, {"error": "server_error",
                                       "error_description": "OWL did not accept the approval; try again",
                                       "state": pending["state"]})
        scopes = [s for s in pending["scopes"] if s in (granted or [])]
        now = time.time()
        session = Session(self.make_relay(connect_token, pending["relay_secret"]), scopes,
                          now + max(60, int(expires_in or 0)), pending["client_id"])
        ours = secrets.token_urlsafe(32)
        with self._lock:
            self._codes[_token_hash(ours)] = {
                "session": session, "client_id": pending["client_id"], "redirect_uri": back,
                "code_challenge": pending["code_challenge"], "expires_at": now + CODE_TTL_S}
        return append_query(back, {"code": ours, "state": pending["state"]})

    def token(self, form):
        """POST /oauth/token (authorization_code + PKCE). Returns the RFC 6749 token response."""
        if form.get("grant_type") != "authorization_code":
            raise OAuthError("unsupported_grant_type", "only authorization_code is supported")
        code, verifier = form.get("code") or "", form.get("code_verifier") or ""
        if not code:
            raise OAuthError("invalid_request", "code is required")
        with self._lock:
            self._sweep(time.time())
            record = self._codes.pop(_token_hash(code), None)  # single use, even when the checks fail
        if not record:
            raise OAuthError("invalid_grant", "unknown, expired or used authorization code")
        if form.get("client_id") and form.get("client_id") != record["client_id"]:
            raise OAuthError("invalid_grant", "code was issued to another client")
        if form.get("redirect_uri") and form.get("redirect_uri") != record["redirect_uri"]:
            raise OAuthError("invalid_grant", "redirect_uri does not match the authorization request")
        client = self.client(record["client_id"])
        if not client:
            raise OAuthError("invalid_client", "client is no longer registered", 401)
        self._authenticate(client, form)
        if record["code_challenge"] or not client.get("secret_sha256"):
            if not verifier or not hmac.compare_digest(s256(verifier), record["code_challenge"]):
                raise OAuthError("invalid_grant", "PKCE verification failed")
        session = record["session"]
        access = secrets.token_urlsafe(32)
        with self._lock:
            if len(self._sessions) >= MAX_SESSIONS:
                raise OAuthError("temporarily_unavailable", "too many active connections", 503)
            self._sessions[_token_hash(access)] = session
        return {"access_token": access, "token_type": "Bearer",
                "expires_in": max(0, int(session.expires_at - time.time())),
                "scope": " ".join(session.scopes)}

    def resolve(self, bearer):
        """The live Session for an access token, or None."""
        if not bearer:
            return None
        with self._lock:
            session = self._sessions.get(_token_hash(bearer))
            if session and not session.alive():
                self._sessions.pop(_token_hash(bearer), None)
                return None
        return session

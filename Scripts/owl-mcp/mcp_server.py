#!/usr/bin/env python3
"""mcp_server.py — the OWL MCP sidecar.

A small HTTP service (stdlib only) that lets an external AI work with a user's NDEVR OWL drive and discover
the registered actions of NDEVR apps. File tools run in the user's approving browser tab over OWL Connect;
the action tools read the generated action catalogs (mcp_actions.py). It speaks these surfaces —

  owner-facing (Bearer = the owner's OWL session), used by `owl ai token …`:
    POST /api/owl/mcp/token         retired (410): link-based agent tokens are no longer minted
    GET  /api/owl/mcp/tokens        list the owner's remaining legacy tokens
    POST /api/owl/mcp/token/revoke  deactivate a legacy token (+ delete the link permission it claimed)

  AI-facing, added to an AI (ChatGPT, Claude, …) as a remote MCP connector by URL alone:
    POST /api/owl/mcp               JSON-RPC 2.0: initialize | tools/list | tools/call
                                    Bearer = an OAuth access token from the flow below.
                                    Protected requests and invalid credentials get the OAuth 401 challenge.
                                    OWL_MCP_PUBLIC_DISCOVERY=catalog publishes typed schemas only.
                                    Set to 1 to also defer sign-in until the first tool call.
    GET  /.well-known/oauth-protected-resource[/api/owl/mcp]     RFC 9728 (nginx routes these here)
    GET  /.well-known/oauth-authorization-server/api/owl/mcp     RFC 8414
    POST /api/owl/mcp/oauth/register | GET …/oauth/authorize | GET …/oauth/callback | POST …/oauth/token
    GET  /api/owl/mcp/oauth/requester?state=…    the AI client behind a pending consent (name + redirect host)
         OAuth 2.1 + PKCE in front of OWL Connect v2 — see mcp_oauth.py. File tools run through the user's
         approving browser tab (mcp_connect.py); the File-Server relays only ciphertext. list_actions and
         describe_action answer from the action catalogs; no tool runs an action (that needs an editor host).

  ChatGPT Custom GPT (GPT Actions), the same tools and the same OAuth sessions as plain REST:
    GET  /api/owl/mcp/gpt                setup values for the GPT builder (no secrets)
    GET  /api/owl/mcp/gpt/openapi.json   the Actions schema
    POST /api/owl/mcp/gpt/<tool>         file tools and create_draft; Bearer = OAuth access token
         The GPT is a configured confidential client (OWL_MCP_GPT_CLIENT_ID + _SECRET_SHA256).

  Retired: pasted share-link authentication, link-scoped token minting, and the agent-account tools that
  rode the OWLCMD1/OWLOFFICE chat bridges (editors refuse those bridges).

Both hosted endpoints route to the internal /api/owl/mcp prefix in separate processes.
The registered public URL controls OAuth metadata and callbacks. See README.md for local discovery.
"""
import argparse
import base64
import ipaddress
import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "owl"))
import owl_core as oc  # noqa: E402

import mcp_actions     # noqa: E402
import mcp_connect     # noqa: E402
import mcp_oauth       # noqa: E402
import mcp_tokens      # noqa: E402

BASE = os.environ.get("OWL_MCP_BASE") or "https://ndevr.org/api"
PUBLIC_MCP_URL = os.environ.get("OWL_MCP_PUBLIC_URL") or "https://ndevr.org/api/owl/mcp"
PUBLIC_GPT_URL = PUBLIC_MCP_URL.rstrip("/") + "/gpt"
DB_PATH = os.environ.get("OWL_MCP_TOKEN_DB", os.path.expanduser("~/.owl-mcp/tokens.sqlite"))
MCP_PROTOCOL_DEFAULT = "2025-06-18"

# Every owl_core.Api here carries a caller's token in memory; never read or write the host's ~/.ndevr session.
oc.save_config = lambda cfg: None
oc.load_config = lambda: {}
TOKENS = mcp_tokens.TokenStore(DB_PATH)
# The sidecar's own confidential OWL Connect client (`owl admin connect register`), whose only redirect URI
# is <PUBLIC_MCP_URL>/oauth/callback. Without it the OAuth endpoints answer 503 and nothing else changes.
CONNECT_CLIENT_ID = os.environ.get("OWL_MCP_CONNECT_CLIENT_ID", "")
CONNECT_CLIENT_SECRET = os.environ.get("OWL_MCP_CONNECT_CLIENT_SECRET", "")
# Pre-registered OAuth clients for platforms that require or support static credentials (Custom GPT,
# Google Connected Apps / Gemini, Meta Muse). Only secret SHA-256 hashes live in /etc/owl-mcp.env.
GPT_CLIENT_ID = os.environ.get("OWL_MCP_GPT_CLIENT_ID", "")


def _csv_env(name):
    return [item.strip() for item in os.environ.get(name, "").split(",") if item.strip()]


def _configured_static_clients():
    clients = {}
    clients.update(mcp_oauth.confidential_client(
        GPT_CLIENT_ID, os.environ.get("OWL_MCP_GPT_CLIENT_SECRET_SHA256", ""),
        "NDEVR OWL GPT", mcp_oauth.CHATGPT_ACTION_CALLBACK))
    gemini_uris = _csv_env("OWL_MCP_GEMINI_REDIRECT_URIS")
    clients.update(mcp_oauth.static_client(
        os.environ.get("OWL_MCP_GEMINI_CLIENT_ID", ""), "Google Gemini",
        redirect_pattern=None if gemini_uris else mcp_oauth.GOOGLE_CONNECTED_APPS_CALLBACK,
        redirect_uris=gemini_uris,
        secret_sha256=os.environ.get("OWL_MCP_GEMINI_CLIENT_SECRET_SHA256", "")))
    muse_uris = _csv_env("OWL_MCP_MUSE_REDIRECT_URIS")
    clients.update(mcp_oauth.static_client(
        os.environ.get("OWL_MCP_MUSE_CLIENT_ID", ""), "Meta Muse",
        redirect_pattern=None if muse_uris else mcp_oauth.MUSE_CALLBACK,
        redirect_uris=muse_uris,
        secret_sha256=os.environ.get("OWL_MCP_MUSE_CLIENT_SECRET_SHA256", "")))
    return clients


AUTH = mcp_oauth.AuthServer(
    PUBLIC_MCP_URL, mcp_oauth.ClientStore(DB_PATH), CONNECT_CLIENT_ID if CONNECT_CLIENT_SECRET else "",
    mcp_connect.connect_exchange(BASE, CONNECT_CLIENT_ID, CONNECT_CLIENT_SECRET,
                                 PUBLIC_MCP_URL.rstrip("/") + "/oauth/callback"),
    lambda token, secret: mcp_connect.ConnectRelay(BASE, token, secret),
    _configured_static_clients())
WELL_KNOWN_RESOURCE = ("/.well-known/oauth-protected-resource",
                       "/.well-known/oauth-protected-resource/api/owl/mcp")
WELL_KNOWN_AS = "/.well-known/oauth-authorization-server/api/owl/mcp"


# ----------------------------------------------------------------------------- helpers
def _owner_id_from_bearer(bearer):
    """Validate an owner OWL session token via GET /auth/me. Returns user_id or None."""
    if not bearer:
        return None
    api = oc.Api(BASE)
    api.cfg["token"] = bearer
    try:
        status, me = api.call("GET", "/auth/me")
    except Exception:
        return None
    if status != 200:
        return None
    return me.get("id") or me.get("user_id")


def _owner_api(bearer):
    api = oc.Api(BASE)
    api.cfg["token"] = bearer
    return api


# ----------------------------------------------------------------------------- MCP tools
def _mcp_error(rid, code, message):
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _titled(tools):
    """Mirror each tool's top-level title into annotations.title: directory listings read the annotation."""
    out = []
    for tool in tools:
        tool = dict(tool)
        notes = dict(tool.get("annotations") or {})
        if tool.get("title") and not notes.get("title"):
            notes["title"] = tool["title"]
        tool["annotations"] = notes
        out.append(tool)
    return out


def _mcp_result(rid, result):
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _tool_text(text, is_error=False):
    return {"content": [{"type": "text", "text": text}], "isError": bool(is_error)}


class _AllScopes:
    """Render the full catalog for documentation only. Never used for execution."""
    @staticmethod
    def has(scope):
        return True


# Some directories enumerate these catalogs even though OWL advertises only tools.
# Only publish empty protocol results here. OWL data always goes through a tool.
_EMPTY_CATALOGS = {
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}


def _public_discovery(req):
    # Some clients start OAuth only on initialize. Keep their existing flow unless explicitly testing
    # deferred sign-in, and never make a new RPC method public by default.
    mode = os.environ.get("OWL_MCP_PUBLIC_DISCOVERY")
    if not isinstance(req, dict) or not mcp_actions.ai_tools_enabled():
        return False
    method = req.get("method")
    if not isinstance(method, str):
        return False
    if method == "tools/list":
        return mode in ("catalog", "1")
    return mode == "1" and (method in ("initialize", "notifications/initialized", "ping")
                            or method in _EMPTY_CATALOGS)


def _handle_oauth_mcp(req, session):
    """Discovery can run without a session. Execution always needs the approving OWL tab."""
    rid = req.get("id")
    method = req.get("method")
    if req.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method:
        return _mcp_error(rid, -32600, "invalid JSON-RPC request")
    if method == "initialize":
        params = req.get("params", {})
        if not isinstance(params, dict):
            return _mcp_error(rid, -32602, "invalid initialize parameters")
        client_ver = params.get("protocolVersion") or MCP_PROTOCOL_DEFAULT
        instructions = mcp_actions.server_instructions()
        if session is None:
            instructions = "Sign in to OWL to call tools. Available tools depend on your grant. " + instructions
        return _mcp_result(rid, {
            "protocolVersion": client_ver,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": AUTH.server_name, "title": AUTH.resource_name, "version": "0.8.1"},
            "instructions": instructions})
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        return _mcp_result(rid, {})
    if method in _EMPTY_CATALOGS:
        return _mcp_result(rid, {_EMPTY_CATALOGS[method]: []})
    if method == "tools/list":
        catalog = session if session is not None else _AllScopes()
        return _mcp_result(rid, {"tools": _titled(mcp_connect.tool_defs(catalog))})
    if method == "tools/call" and session is not None:
        params = req.get("params") or {}
        try:
            return _mcp_result(rid, mcp_connect.call_tool(session, params.get("name"), params.get("arguments")))
        except mcp_connect.RelayGone:
            session.dead = True  # the next request gets 401 + WWW-Authenticate, prompting a reconnect
            return _mcp_result(rid, _tool_text("The OWL connection ended (the approval tab was closed, it sat "
                                               f"idle for 30 minutes, or 8 hours passed). Reconnect {AUTH.resource_name} "
                                               "in the AI app's connector settings.", is_error=True))
    return _mcp_error(rid, -32601, f"method not found: {method}")


# ----------------------------------------------------------------------------- GPT Actions
# A Custom GPT calls the exact same 4 unified action tools as REST operations. ChatGPT caps an Action
# response near 100k characters, so read_actions pages file text in 48 KB chunks and returns images as
# openaiFileResponse.
GPT_TEXT_BYTES = 48 * 1024
GPT_TOOLS = ("list_actions", "describe_action", "read_actions", "run_actions")
GPT_INSTRUCTIONS = (
    "You work with the user's NDEVR OWL account through four unified action tools: list_actions, "
    "describe_action, read_actions (read-only), and run_actions (mutating). Call list_actions first to see "
    "what actions are granted in this session (such as files.list, files.read, files.create, files.save, "
    "mail.draft.create, session.undo, workspace.tabs.list, and actions in open OWL editors). Use read_actions "
    "for read-only operations and run_actions for edits; pass expected_version from files.read when calling "
    "files.save, and reuse request_id when retrying mail.draft.create. Reversible batches return a batch_id "
    "you can undo via session.undo. Access runs through the ndevr.org \"Authorize access\" tab: it must stay "
    "open, and the connection ends when it closes, after 30 minutes idle, or after 8 hours.")


def _gpt_openapi():
    defs = {t["name"]: t for t in mcp_actions.legacy_tool_defs(_AllScopes())}
    common = {"ok": {"type": "boolean"}, "error": {"type": "string", "description": "why the call failed"}}
    responses = {
        "list_actions": {"count": {"type": "integer"}, "actions": {"type": "array", "items": {"type": "object"}},
                         "tabs": {"type": "array", "items": {"type": "object"}}},
        "describe_action": {"id": {"type": "string"}, "actions": {"type": "array", "items": {"type": "object"}}},
        "read_actions": {"results": {"type": "array", "items": {"type": "object"}}},
        "run_actions": {"results": {"type": "array", "items": {"type": "object"}},
                        "batch_id": {"type": "string", "description": "session undo batch id when reversible"}},
    }
    paths = {}
    for name in GPT_TOOLS:
        tool = defs[name]
        paths["/" + name] = {"post": {
            "operationId": name,
            "summary": tool["title"],
            "description": tool["description"][:300],
            "x-openai-isConsequential": name == "run_actions",
            "requestBody": {"required": True, "content": {"application/json": {"schema": tool["inputSchema"]}}},
            "responses": {"200": {"description": "result", "content": {"application/json": {"schema": {
                "type": "object", "properties": {**common, **responses[name]}}}}},
                "401": {"description": "not signed in, or the OWL connection ended; sign in again"}}}}
    return {"openapi": "3.1.0",
            "info": {"title": "NDEVR OWL", "version": "3.2.0",
                     "description": "Unified NDEVR OWL action tools (files, mail drafts, open editors, and undo)."},
            "servers": [{"url": PUBLIC_GPT_URL}],
            "paths": paths,
            "components": {"schemas": {}}}


def _gpt_manifest():
    """What to paste into the GPT builder. The client secret is never served."""
    return {"name": "NDEVR OWL",
            "description": "Read and save OWL files and create unsent OWL Mail drafts.",
            "instructions": GPT_INSTRUCTIONS,
            "openapi_schema_url": PUBLIC_GPT_URL + "/openapi.json",
            "privacy_policy_url": AUTH.origin + "/privacy/",
            "authentication": {"type": "oauth", "client_id": GPT_CLIENT_ID or None,
                               "authorization_url": AUTH.resource + "/oauth/authorize",
                               "token_url": AUTH.resource + "/oauth/token",
                               "scope": " ".join(mcp_oauth.SCOPES),
                               "token_exchange_method": "Default (POST request)"},
            "configured": bool(GPT_CLIENT_ID and GPT_CLIENT_ID in AUTH.static_clients)}


def _gpt_response(result):
    """An MCP tool result as one GPT Action JSON object."""
    content = result.get("content") or []
    text = "\n".join(c.get("text", "") for c in content if c.get("type") == "text")
    if result.get("isError"):
        return {"ok": False, "error": text or "The OWL action failed."}
    out = {"ok": True}
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        out.update(structured)
    else:
        out["text"] = text
    files = [{"name": text.rsplit(" (", 1)[0] or "image", "mime_type": c.get("mimeType"), "content": c.get("data")}
             for c in content if c.get("type") == "image"]
    if files:
        out["openaiFileResponse"] = files
    return out


def _handle_gpt_action(session, action, body):
    """(status, body) for POST /api/owl/mcp/gpt/<action>; status 401 means sign in again."""
    if action not in GPT_TOOLS:
        return 404, {"ok": False, "error": f"unknown action '{action}'"}
    if not isinstance(body, dict):
        return 400, {"ok": False, "error": "the request body must be a JSON object"}
    try:
        return 200, _gpt_response(mcp_connect.call_tool(session, action, body, text_limit=GPT_TEXT_BYTES, typed=False))
    except mcp_connect.RelayGone:
        session.dead = True
        return 401, {"ok": False, "error": "The OWL connection ended (the approval tab was closed, it sat idle "
                                            "for 30 minutes, or 8 hours passed). Sign in to NDEVR OWL again."}


# ----------------------------------------------------------------------------- owner endpoints
def _do_mint(owner_id, owner_bearer, body):
    return 410, {"error": "legacy_share_link_retired", "message": "Link-based agent tokens are retired."}


def _do_list(owner_id):
    return 200, {"tokens": TOKENS.list_for_owner(owner_id)}


def _do_revoke(owner_id, owner_bearer, body):
    token_id = body.get("token_id")
    if not token_id:
        return 400, {"error": "token_id is required"}
    row = TOKENS.revoke(int(token_id), int(owner_id))
    if not row:
        return 404, {"error": "no such token for this owner"}
    # Best-effort unshare: drop the ResourcePermissions link the agent claimed (cascades its access).
    unshared = False
    if row.get("link_permission_id"):
        try:
            _owner_api(owner_bearer).ok("POST", "/owl/link/delete",
                                        {"permission_id": int(row["link_permission_id"])})
            unshared = True
        except Exception:
            unshared = False
    return 200, {"revoked": int(token_id), "unshared": unshared}


# ----------------------------------------------------------------------------- HTTP glue
# Per-client request budget. The sidecar is reachable anonymously through nginx, so one source gets a bounded
# share: a fixed one-minute window per forwarded client address, 120 requests, table pruned as it goes.
_RATE_LIMIT = 120
_RATE_WINDOW_S = 60
_rate_lock = threading.Lock()
_rate_windows = {}  # client ip -> [window_start_epoch, count]


def _client_ip(handler):
    # nginx forwards the real client in X-Forwarded-For (rightmost hop is the one it appended).
    # Mask IPv6 to /64 so host-bit rotation cannot bypass per-IP rate limits.
    xff = handler.headers.get("X-Forwarded-For", "")
    raw = xff.rsplit(",", 1)[-1].strip() if xff else (handler.client_address[0] if handler.client_address else "?")
    try:
        addr = ipaddress.ip_address(raw)
        if isinstance(addr, ipaddress.IPv6Address):
            if addr.ipv4_mapped:
                return str(addr.ipv4_mapped)
            return str(ipaddress.ip_network(f"{addr}/64", strict=False))
        return str(addr)
    except ValueError:
        return raw


def _rate_ok(handler, bucket="default", limit=None):
    now = time.time()
    ip = _client_ip(handler)
    cap = _RATE_LIMIT if limit is None else limit
    key = f"{bucket}:{ip}"
    with _rate_lock:
        if len(_rate_windows) > 10000:
            for k in [k for k, w in _rate_windows.items() if now - w[0] >= _RATE_WINDOW_S]:
                del _rate_windows[k]
        w = _rate_windows.get(key)
        if w is None or now - w[0] >= _RATE_WINDOW_S:
            _rate_windows[key] = [now, 1]
            return True
        if w[1] >= cap:
            return False
        w[1] += 1
        return True


class Handler(BaseHTTPRequestHandler):
    server_version = "owl-mcp/0.6.0"

    def _bearer(self):
        h = self.headers.get("Authorization", "")
        if h[:7].lower() == "bearer ":
            return h[7:].strip()
        return h.strip() or None

    # Anonymous callers reach this sidecar through nginx with no body limit of its own, so the request body
    # is bounded here (a tool call is a few KB; 256 KB leaves room for a long prompt) and never read past it.
    MAX_BODY_BYTES = 256 * 1024

    def _body_raw(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if n <= 0:
            return b""
        if n > self.MAX_BODY_BYTES:
            return None
        return self.rfile.read(n)

    def _body_json(self, raw):
        try:
            return json.loads(raw.decode() or "{}") if raw is not None else None
        except Exception:
            return None

    def _body_form(self, raw):
        """OAuth token requests are form-encoded (RFC 6749 §4.1.3); accept JSON too."""
        if raw is None:
            return None
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            body = self._body_json(raw)
            return {k: str(v) for k, v in body.items()} if isinstance(body, dict) else None
        try:
            return dict(urllib.parse.parse_qsl(raw.decode(), keep_blank_values=True))
        except Exception:
            return None

    def _basic_credentials(self):
        """client_secret_basic (RFC 6749 §2.3.1): form-urlencoded id and secret in an HTTP Basic header."""
        h = self.headers.get("Authorization") or ""
        if not h.lower().startswith("basic "):
            return None
        try:
            user, _, pw = base64.b64decode(h[6:].strip(), validate=True).decode().partition(":")
        except Exception:
            return None
        return urllib.parse.unquote_plus(user), urllib.parse.unquote_plus(pw)

    def _send(self, status, obj, headers=None):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _approval_tab(self, continuation):
        import html
        link = html.escape(continuation.url, quote=True)
        data = ("<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'>"
                "<title>Connect Grok to OWL</title><main><h1>Connect Grok to OWL</h1>"
                "<p>Open OWL in a separate tab to review access. Keep that tab open while Grok uses your files.</p>"
                f'<p><a href="{link}" target="_blank" rel="noopener noreferrer">Open OWL approval tab</a></p>'
                "</main></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_page(self, status, message):
        """A plain page for OAuth errors the user sees in their browser (nothing safe to redirect to)."""
        import html
        data = ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
                "<title>NDEVR OWL connection</title><body style='font:16px system-ui;max-width:32em;"
                f"margin:3em auto;padding:0 1em'><h1>Could not connect</h1><p>{html.escape(message)}</p>").encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _unauthorized(self, error=None):
        return self._send(401, {"error": error or "unauthorized",
                                "error_description": "Sign in to NDEVR OWL to use this connector."},
                          {"WWW-Authenticate": AUTH.challenge(error)})

    def log_message(self, fmt, *args):
        # Requests can contain private identifiers or link secrets.
        pass

    def do_HEAD(self):
        # Route checks (deploy_origin_proxy.sh) probe with HEAD; answer as GET without a body.
        return self.do_GET()

    def do_GET(self):
        if not _rate_ok(self):
            return self._send(429, {"error": "too many requests; slow down"})
        try:
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path.rstrip("/")
            query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            if path in WELL_KNOWN_RESOURCE:
                return self._send(200, AUTH.protected_resource_metadata(), {"Cache-Control": "max-age=300"})
            if path == WELL_KNOWN_AS:
                return self._send(200, AUTH.authorization_server_metadata(), {"Cache-Control": "max-age=300"})
            if path == "/api/owl/mcp/oauth/authorize":
                if not _rate_ok(self, bucket="oauth-authorize", limit=60):
                    return self._send(429, {"error": "too many authorization requests; slow down"})
                try:
                    destination = AUTH.authorize(query)
                    if isinstance(destination, mcp_oauth.ApprovalTab):
                        return self._approval_tab(destination)
                    return self._redirect(destination)
                except mcp_oauth.OAuthError as e:
                    return self._send_page(e.status, e.description or e.error)
            if path == "/api/owl/mcp/oauth/requester":
                # Read by the OWL consent page to name the AI client behind this sidecar's callback.
                if not _rate_ok(self, bucket="oauth-requester", limit=60):
                    return self._send(429, {"error": "too many requests; slow down"}, {"Cache-Control": "no-store"})
                who = AUTH.requester(query.get("state"))
                if not who:
                    return self._send(404, {"error": "not_found", "error_description": "no pending authorization"},
                                      {"Cache-Control": "no-store"})
                return self._send(200, who, {"Cache-Control": "no-store"})
            if path == "/api/owl/mcp/oauth/callback":
                try:
                    return self._redirect(AUTH.callback(query))
                except mcp_oauth.OAuthError as e:
                    return self._send_page(e.status, e.description or e.error)
            if path == "/api/owl/mcp":
                # Streamable HTTP: no server-initiated stream; every response comes back on its POST.
                return self._send(405, {"error": "use POST"}, {"Allow": "POST"})
            if path == "/api/owl/mcp/gpt":
                return self._send(200, _gpt_manifest())
            if path == "/api/owl/mcp/gpt/openapi.json":
                return self._send(200, _gpt_openapi())
            if path == "/api/owl/mcp/tokens":
                owner_id = _owner_id_from_bearer(self._bearer())
                if not owner_id:
                    return self._send(401, {"error": "invalid OWL session"})
                return self._send(*_do_list(owner_id))
            return self._send(404, {"error": "not found"})
        except Exception as e:
            return self._send(500, {"error": f"internal error: {e}"})

    def do_POST(self):
        if not _rate_ok(self):
            return self._send(429, {"error": "too many requests; slow down"})
        path = urllib.parse.urlsplit(self.path).path.rstrip("/")
        raw = self._body_raw()
        if path == "/api/owl/mcp/oauth/token":
            form = self._body_form(raw)
            if form is None:
                return self._send(400, {"error": "invalid_request"})
            basic = self._basic_credentials()
            if basic:
                form.setdefault("client_id", basic[0])
                form["client_secret"] = basic[1]
            try:
                return self._send(200, AUTH.token(form), {"Cache-Control": "no-store"})
            except mcp_oauth.OAuthError as e:
                return self._send(e.status, e.body(), {"Cache-Control": "no-store"})
        body = self._body_json(raw)
        if body is None:
            return self._send(400, {"error": "invalid JSON body"})
        if path == "/api/owl/mcp/oauth/register":
            if not _rate_ok(self, bucket="oauth-register", limit=30):
                return self._send(429, {"error": "too many client registrations; slow down"})
            try:
                return self._send(201, AUTH.clients.register(body), {"Cache-Control": "no-store"})
            except mcp_oauth.OAuthError as e:
                return self._send(e.status, e.body())

        if path == "/api/owl/mcp":
            bearer = self._bearer()
            session = AUTH.resolve(bearer)
            if session is None:
                # Never downgrade a stale or malformed credential to anonymous discovery.
                if "Authorization" in self.headers:
                    return self._unauthorized("invalid_token")
                if not _public_discovery(body):
                    return self._unauthorized()
            if not isinstance(body, dict):
                return self._send(400, _mcp_error(None, -32600, "batch requests are not supported"))
            try:
                resp = _handle_oauth_mcp(body, session)
            except Exception as e:
                if session is None:
                    return self._send(200, _mcp_error(body.get("id"), -32603, "discovery unavailable"))
                return self._send(200, _mcp_error(body.get("id"), -32603, f"internal error: {e}"))
            if resp is None:
                return self._send(202, {})  # notification: accepted, no body
            return self._send(200, resp)

        if path.startswith("/api/owl/mcp/gpt/"):
            session = AUTH.resolve(self._bearer())
            if not session:
                return self._send(401, {"ok": False, "error": "Sign in to NDEVR OWL to use this action."},
                                  {"WWW-Authenticate": AUTH.challenge("invalid_token" if self._bearer() else None)})
            try:
                status, out = _handle_gpt_action(session, path.rsplit("/", 1)[-1], body)
            except Exception as e:
                return self._send(500, {"ok": False, "error": f"internal error: {e}"})
            return self._send(status, out, {"WWW-Authenticate": AUTH.challenge("invalid_token")} if status == 401 else None)

        # owner endpoints (Bearer = owner OWL session)
        owner_id = _owner_id_from_bearer(self._bearer())
        if not owner_id:
            return self._send(401, {"error": "invalid OWL session"})
        try:
            if path == "/api/owl/mcp/token":
                return self._send(*_do_mint(owner_id, self._bearer(), body))
            if path == "/api/owl/mcp/token/revoke":
                return self._send(*_do_revoke(owner_id, self._bearer(), body))
        except SystemExit as e:              # owl_core.die() raises SystemExit
            return self._send(400, {"error": str(e) or "operation failed"})
        except Exception as e:
            return self._send(500, {"error": f"internal error: {e}"})
        return self._send(404, {"error": "not found"})


class PrivacyHTTPServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        sys.stderr.write("owl-mcp request failed\n")


def main():
    ap = argparse.ArgumentParser(description="OWL MCP sidecar")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=int(os.environ.get("OWL_MCP_PORT", "8790")))
    args = ap.parse_args()
    srv = PrivacyHTTPServer((args.host, args.port), Handler)
    sys.stderr.write(f"owl-mcp sidecar on http://{args.host}:{args.port}  (base={BASE}, db={DB_PATH})\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

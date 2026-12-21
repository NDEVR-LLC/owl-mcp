"""mcp_connect.py — Connect v2 relay client and unified action-tool bridge.

Every tool call (`list_actions`, `describe_action`, `read_actions`, `run_actions`) is sealed with the
session's relay secret (Scripts/owl/connect_relay.py) and executed by the user's approving browser tab,
which holds the account key and runs the exact same registered-action engine as Web QUAIL.
The File-Server only ever relays ciphertext.
"""
import json
import threading
import time

import owl_core as oc
import connect_relay as sealer
import mcp_actions

CALL_TIMEOUT_S = 50            # one relayed operation; an MCP client waits ~60 s per tool call
MAX_TEXT_BYTES = 256 * 1024    # default text page size for files.read (GPT Actions passes 48 KB)

_OP_FOR_TOOL = {
    "list_actions": "action_list",
    "describe_action": "action_describe",
    "read_actions": "action_read",
    "run_actions": "action_run",
}


class RelayGone(Exception):
    """The Connect session ended (expired, revoked, or the File-Server restarted)."""


class RelayTimeout(Exception):
    """The approving tab did not answer in time (closed, asleep or locked)."""


class RelayFailed(Exception):
    """The approving tab ran the operation and reported an error."""


class ConnectRelay:
    """One Connect v2 consumer session. Calls are serialized: the relay holds one request at a time."""

    def __init__(self, base, access_token, secret, api_factory=None):
        self._api = (api_factory or oc.Api)(base)
        self._token, self._secret = access_token, secret
        self._lock = threading.Lock()
        self._sequence = 0
        self._pending = None  # (sequence, cipher) still awaiting its response after a timeout

    def _exchange(self, sequence, cipher, deadline):
        while time.monotonic() < deadline:
            try:
                status, _, raw = self._api.raw(
                    "POST", "/connect/relay", body={"sequence": str(sequence), "cipher": cipher}, auth=False,
                    extra_headers={"Authorization": "Bearer " + self._token},
                    max_response_bytes=sealer.MAX_ENVELOPE + 4096)
            except (Exception, SystemExit):  # transient transport failure: keep polling until the deadline
                time.sleep(1)
                continue
            if status == 401:
                raise RelayGone("the OWL connection ended")
            if status in (202, 429, 502, 503, 504):
                time.sleep(.15 if status == 202 else 1)
                continue
            if status != 200:
                raise RelayFailed(f"OWL relay answered HTTP {status}")
            envelope = json.loads(raw)
            if str(envelope.get("sequence")) != str(sequence):
                raise RelayFailed("OWL relay returned a mismatched response")
            return sealer.open_message(self._secret, "response", sequence, envelope.get("cipher"))
        raise RelayTimeout("the approving OWL tab did not respond")

    def call(self, value, timeout=CALL_TIMEOUT_S):
        with self._lock:
            deadline = time.monotonic() + timeout
            if self._pending:
                # A request that timed out earlier still occupies the relay: finish it first, then send the new one.
                sequence, cipher = self._pending
                self._exchange(sequence, cipher, deadline)
                self._sequence, self._pending = sequence, None
            sequence = self._sequence + 1
            cipher = sealer.seal(self._secret, "request", sequence, value)
            self._pending = (sequence, cipher)
            reply = self._exchange(sequence, cipher, deadline)
            self._sequence, self._pending = sequence, None
        if reply.get("ok") is not True:
            raise RelayFailed(reply.get("error") or "the OWL operation failed")
        return reply.get("value")


def connect_exchange(base, client_id, client_secret, callback_url):
    """Build the Connect authorization-code redeemer used by mcp_oauth.AuthServer."""
    def exchange(code, verifier):
        status, reply = oc.Api(base).call("POST", "/connect/token", {
            "grant_type": "authorization_code", "client_id": client_id, "client_secret": client_secret,
            "code": code, "code_verifier": verifier, "redirect_uri": callback_url}, auth=False, retries=False)
        if status != 200 or not reply.get("access_token") or reply.get("connect_contract") != 2:
            raise RuntimeError(f"Connect token exchange failed (HTTP {status})")
        return reply["access_token"], int(reply.get("expires_in") or 0), str(reply.get("scope") or "").split()
    return exchange


def tool_defs(session):
    """The session's MCP tools (mcp_actions.tool_defs), filtered to its scopes."""
    return mcp_actions.tool_defs(session)


def _text(text, is_error=False, structured=None):
    out = {"content": [{"type": "text", "text": text}], "isError": bool(is_error)}
    if structured is not None:
        out["structuredContent"] = structured
    return out


def _format_action_reply(value):
    """Convert a unified action-engine reply into MCP content blocks (hoisting images into native image blocks)."""
    if not isinstance(value, dict):
        return _text(json.dumps(value, ensure_ascii=False))
    payload = dict(value)
    images = payload.pop("images", None)
    content = []
    if isinstance(images, list):
        for img in images:
            if isinstance(img, dict) and img.get("media_type") and (img.get("data_b64") or img.get("data")):
                content.append({
                    "type": "image",
                    "mimeType": str(img["media_type"]),
                    "data": str(img.get("data_b64") or img.get("data")),
                })
    content.append({"type": "text", "text": json.dumps(payload, ensure_ascii=False)})
    is_error = payload.get("ok") is False
    return {"content": content, "structuredContent": payload, "isError": is_error}


def call_tool(session, name, args, text_limit=MAX_TEXT_BYTES, typed=None):
    """Run one tool for an OAuth session: a typed AI tool when OWL_MCP_AI_TOOLS=1, else one of the 4 dispatcher tools.
    `typed=False` keeps the dispatcher (the Custom GPT's OpenAPI schema lists only those). Raises RelayGone when the
    Connect session ended."""
    if mcp_actions.ai_tools_enabled() if typed is None else typed:
        # Only a tool this grant lists may run; the OWL tab re-checks scopes and asks for Allow itself.
        if name not in {t["name"] for t in mcp_actions.ai_tool_defs(session)}:
            return _text(f"unknown tool '{name}' or not permitted by this session's scopes", True)
        req = {"operation": "tool_call", "args": {"tool": name, "args": dict(args or {})}, "max_text_bytes": int(text_limit)}
    else:
        op = _OP_FOR_TOOL.get(name)
        if not op:
            return _text(f"unknown tool '{name}'", True)
        if name == "run_actions" and not mcp_actions.has_write_scope(session):
            return _text("This session has read-only scopes; run_actions is not permitted.", True)
        req = {"operation": op, "args": dict(args or {}), "max_text_bytes": int(text_limit)}
    try:
        value = session.relay.call(req)
        return _format_action_reply(value)
    except RelayTimeout:
        return _text("The OWL approval tab is not responding. Ask the user to keep the ndevr.org "
                     "\"Authorize access\" tab open and their computer awake and unlocked, then try again.", True)
    except RelayFailed as e:
        return _text(f"OWL: {e}", True)
    except (ValueError, KeyError) as e:
        return _text(f"invalid arguments: {e}", True)

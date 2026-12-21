#!/usr/bin/env python3
"""End-to-end tests for MCP OAuth: discovery, the 401 challenge, DCR, the Connect-backed authorization
code flow, and the 4 unified action tools (`list_actions`, `describe_action`, `read_actions`, `run_actions`)
sealed through a fake approving tab. No network: Connect is faked."""
import base64
import hashlib
import importlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "owl"))
import connect_relay as sealer  # noqa: E402


VERSIONS = {}


class FakeTab:
    """The approving browser tab: opens unified action requests with the relay secret and runs them on fake state."""

    def __init__(self, secret, files, scopes):
        self.secret, self.files, self.scopes = secret, files, set(scopes)
        self.uploads = []
        self.drafts = {}
        self.versions = VERSIONS  # resource id -> version number
        self.history = {}  # (rid, version) -> bytes
        for rid, (_, data) in files.items():
            self.history.setdefault((rid, 1), data)
        self.batches = []
        self.editor_text = "Original heading"
        self.editor_undo_stack = []

    def _allowed(self, action_id):
        norm = action_id.replace("/", ".")
        needed = {
            "files.list": "files:read",
            "files.read": "files:read",
            "files.create": "files:write",
            "files.save": "files:edit",
            "files.version.restore": "files:edit",
            "mail.draft.create": "mail:drafts",
            "mail.draft.discard": "mail:drafts",
            "workspace.tabs.list": "editors:read",
            "doc.text.replace": "editors:edit",
        }.get(norm)
        if norm in ("session.undo", "session.undo.list"):
            return bool(self.scopes & {"files:write", "files:edit", "mail:drafts", "editors:edit"})
        return bool(needed and needed in self.scopes)

    def _run_step(self, action_id, args, max_text_bytes):
        norm = action_id.replace("/", ".")
        if not self._allowed(norm):
            return {"id": norm, "success": False, "refusal": True, "message": f"Action '{norm}' is not permitted."}
        if norm == "files.list":
            search = str(args.get("search") or "").strip().lower()
            rows = [{"resource_id": rid, "name": name, "mime_type": "", "size": len(data),
                     "version": str(self.versions.get(rid, 1))}
                    for rid, (name, data) in self.files.items() if not search or search in name.lower()]
            return {"id": norm, "success": True, "message": "List OWL files", "result": {"scope": "owned", "files": rows, "next": None}}
        if norm == "files.read":
            rid = str(args.get("resource_id") or "")
            if rid not in self.files:
                return {"id": norm, "success": False, "refusal": True, "message": "Invalid resource_id"}
            name, data = self.files[rid]
            ver = str(self.versions.get(rid, 1))
            if name.endswith(".png"):
                return {"id": norm, "success": True, "message": "Read an OWL file", "result": {
                    "resource_id": rid, "name": name, "mime_type": "image/png", "size": len(data), "version": ver,
                    "images": [{"media_type": "image/png", "data_b64": base64.b64encode(data).decode(), "label": name}],
                }}
            if b"\0" in data[:64]:
                return {"id": norm, "success": True, "message": "Read an OWL file", "result": {
                    "resource_id": rid, "name": name, "mime_type": "application/octet-stream", "size": len(data), "version": ver,
                    "binary": True, "text": f"{name} ({len(data)} bytes) — binary file; cannot be displayed as text.",
                }}
            offset = int(args.get("offset") or 0)
            limit = min(int(args.get("max_bytes") or max_text_bytes), max_text_bytes)
            piece = data[offset:offset + limit].decode("utf-8")
            next_off = offset + len(piece.encode("utf-8"))
            trunc = next_off < len(data)
            return {"id": norm, "success": True, "message": "Read an OWL file", "result": {
                "resource_id": rid, "name": name, "mime_type": "text/plain", "size": len(data), "version": ver,
                "text": piece, "truncated": trunc, **({"next_offset": next_off} if trunc else {}),
            }}
        if norm == "files.create":
            name = str(args.get("name") or "")
            data = str(args.get("content") or "").encode("utf-8")
            self.uploads.append((name, data))
            return {"id": norm, "success": True, "message": "Create a new OWL file",
                    "result": {"resource_id": "900", "resource_version": "1", "name": name}}
        if norm == "files.save":
            rid = str(args.get("resource_id") or "")
            cur = self.versions.get(rid, 1)
            if args.get("expected_version") and int(args["expected_version"]) != cur:
                return {"id": norm, "success": False, "refusal": True, "message": "The original file version is unavailable."}
            nxt = cur + 1
            data = str(args.get("content") or "").encode("utf-8")
            self.versions[rid] = nxt
            self.files[rid] = (self.files[rid][0], data)
            self.history[(rid, nxt)] = data
            return {"id": norm, "success": True, "message": "Save a new file version",
                    "result": {"resource_id": rid, "resource_version": str(nxt), "previous_version": str(cur)},
                    "_undo": ("files.version.restore", {"resource_id": rid, "version": str(cur)})}
        if norm == "files.version.restore":
            rid = str(args.get("resource_id") or "")
            target_v = int(args["version"])
            prev_data = self.history[(rid, target_v)]
            cur = self.versions.get(rid, 1)
            nxt = cur + 1
            self.versions[rid] = nxt
            self.files[rid] = (self.files[rid][0], prev_data)
            self.history[(rid, nxt)] = prev_data
            return {"id": norm, "success": True, "message": "Restore a previous file version",
                    "result": {"resource_id": rid, "resource_version": str(nxt), "restored_from": str(target_v)}}
        if norm == "mail.draft.create":
            req_id = args["request_id"]
            self.drafts[req_id] = dict(args)
            return {"id": norm, "success": True, "message": "Create email draft",
                    "result": {"message_id": req_id, "status": "draft"},
                    "_undo": ("mail.draft.discard", {"message_id": req_id})}
        if norm == "mail.draft.discard":
            mid = args["message_id"]
            self.drafts.pop(mid, None)
            return {"id": norm, "success": True, "message": "Discard email draft",
                    "result": {"message_id": mid, "discarded": True}}
        if norm == "workspace.tabs.list":
            return {"id": norm, "success": True, "message": "List open editor tabs", "result": {
                "tabs": [{"tab_id": "tab-doc-1", "app": "document-editor", "title": "Plan.docx", "resource_id": "23", "groups": ["doc"]}],
            }}
        if norm == "doc.text.replace":
            self.editor_undo_stack.append(self.editor_text)
            self.editor_text = self.editor_text.replace(args["find"], args["replace"])
            return {"id": norm, "success": True, "message": "Replace text", "result": {"text": self.editor_text},
                    "_undo": ("_editor_undo", {})}
        if norm == "session.undo":
            bid = args.get("batch_id")
            target = next((b for b in reversed(self.batches) if not b["undone"] and (not bid or b["batch_id"] == bid)), None)
            if not target:
                return {"id": norm, "success": True, "message": "Undo session batch", "result": {"undone": False}}
            for inv_id, inv_args in reversed(target["undos"]):
                if inv_id == "_editor_undo":
                    self.editor_text = self.editor_undo_stack.pop()
                else:
                    self._run_step(inv_id, inv_args, max_text_bytes)
            target["undone"] = True
            return {"id": norm, "success": True, "message": "Undo session batch",
                    "result": {"undone": True, "batch_id": target["batch_id"]}}
        return {"id": norm, "success": False, "refusal": True, "message": f"Unknown action '{norm}'."}

    def handle(self, sequence, cipher):
        value = sealer.open_message(self.secret, "request", sequence, cipher)
        op = value["operation"]
        args = value.get("args") or {}
        max_text_bytes = int(value.get("max_text_bytes") or 262144)
        if op == "action_list":
            all_ids = ["files.list", "files.read", "files.create", "files.save", "files.version.restore",
                       "mail.draft.create", "mail.draft.discard", "session.undo.list", "session.undo",
                       "workspace.tabs.list", "doc.text.replace"]
            group = str(args.get("group") or "").strip().lower()
            actions = [{"id": aid, "name": aid, "effect": "read" if aid.endswith((".list", ".read")) else "edit"}
                       for aid in all_ids if self._allowed(aid) and (not group or aid.startswith(group + "."))]
            reply = {"ok": True, "value": {"count": len(actions), "actions": actions}}
        elif op == "action_describe":
            aid = str(args.get("id") or "").replace("/", ".")
            if self._allowed(aid):
                reply = {"ok": True, "value": {"ok": True, "id": aid, "input_schema": {"type": "object"}}}
            else:
                reply = {"ok": True, "value": {"ok": False, "error": f"No action '{aid}'"}}
        elif op in ("action_read", "action_run"):
            steps = args.get("steps") or []
            if op == "action_read":
                for step in steps:
                    norm = str(step.get("id") or "").replace("/", ".")
                    if not norm.endswith((".list", ".read")):
                        return sealer.seal(self.secret, "response", sequence, {
                            "ok": True, "value": {"ok": False, "results": [], "message": f"Action '{norm}' is not read-only."},
                        })
            results, images, undos = [], [], []
            all_ok = True
            for step in steps:
                out = self._run_step(str(step.get("id") or ""), step.get("args") or {}, max_text_bytes)
                undo = out.pop("_undo", None)
                res = out.get("result")
                if isinstance(res, dict) and isinstance(res.get("images"), list):
                    images.extend(res.pop("images"))
                results.append(out)
                if undo:
                    undos.append(undo)
                if not out.get("success"):
                    all_ok = False
                    break
            batch_id = None
            if op == "action_run" and undos:
                batch_id = f"batch-{len(self.batches) + 1}"
                self.batches.append({"batch_id": batch_id, "undos": undos, "undone": False})
            payload = {"ok": all_ok and len(results) == len(steps), "results": results}
            if batch_id:
                payload["batch_id"] = batch_id
            if images:
                payload["images"] = images
            reply = {"ok": True, "value": payload}
        else:
            reply = {"ok": False, "error": "Unknown Connect operation"}
        return sealer.seal(self.secret, "response", sequence, reply)


class FakeRelayApi:
    """Stands in for owl_core.Api against /connect/relay: answers synchronously from the fake tab."""

    def __init__(self, tab, gone=False):
        self.tab, self.gone = tab, gone

    def raw(self, method, path, body=None, auth=True, extra_headers=None, max_response_bytes=None):
        assert path == "/connect/relay" and extra_headers["Authorization"] == "Bearer connect-token"
        if self.gone:
            return 401, {}, b"{}"
        cipher = self.tab.handle(int(body["sequence"]), body["cipher"])
        return 200, {}, json.dumps({"sequence": body["sequence"], "cipher": cipher}).encode()


class MCPOAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["OWL_MCP_TOKEN_DB"] = os.path.join(cls.tmp.name, "tokens.sqlite")
        os.environ["OWL_MCP_PUBLIC_URL"] = "https://ndevr.org/api/owl/mcp"
        os.environ["OWL_MCP_CONNECT_CLIENT_ID"] = "connect-client"
        os.environ["OWL_MCP_CONNECT_CLIENT_SECRET"] = "connect-secret"
        os.environ["OWL_MCP_GPT_CLIENT_ID"] = "gpt-client"
        os.environ["OWL_MCP_GPT_CLIENT_SECRET_SHA256"] = hashlib.sha256(b"gpt-secret").hexdigest()
        cls.m = importlib.import_module("mcp_server")
        cls.mc = importlib.import_module("mcp_connect")
        cls.files = {"23": ("draft.md", b"first draft"),
                     "11": ("notes.md", "# Plan\nship it ✅".encode()),
                     "12": ("blob.bin", bytes(range(256)) * 4),
                     "13": ("long.txt", b"x" * 100000),
                     "14": ("pic.png", b"\x89PNG\r\n\x1a\nfake")}
        cls.tabs = []
        cls.next_scopes = ["files:read", "files:write", "files:edit", "mail:drafts", "editors:read", "editors:edit"]

        def make_relay(token, secret):
            tab = FakeTab(secret, cls.files, cls.next_scopes)
            cls.tabs.append(tab)
            return cls.mc.ConnectRelay("https://x/api", token, secret, api_factory=lambda base: FakeRelayApi(tab))
        cls.exchanged = []

        def exchange(code, verifier):
            cls.exchanged.append((code, verifier))
            return "connect-token", 28800, list(cls.next_scopes)
        cls.m.AUTH.make_relay = make_relay
        cls.m.AUTH.connect_exchange = exchange
        cls.srv = cls.m.PrivacyHTTPServer(("127.0.0.1", 0), cls.m.Handler)
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    def setUp(self):
        # Separate client scenarios share a loopback IP. Keep the real limits within each test.
        with self.m._rate_lock:
            self.m._rate_windows.clear()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.m.TOKENS.close()
        cls.m.AUTH.clients.close()
        cls.tmp.cleanup()

    def request(self, method, path, body=None, headers=None, form=False):
        data = None
        headers = dict(headers or {})
        if body is not None:
            if form:
                data = urllib.parse.urlencode(body).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            with urllib.request.build_opener(NoRedirect).open(req) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers), e.read()

    def rpc(self, method, params=None, token=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        return self.request("POST", "/api/owl/mcp", {"jsonrpc": "2.0", "id": 1, "method": method,
                                                     "params": params or {}}, headers)

    def call(self, token, name, args):
        _, _, raw = self.rpc("tools/call", {"name": name, "arguments": args}, token)
        return json.loads(raw)["result"]

    def connect(self, scope=None):
        """Run the whole flow as an MCP client + the user would; return the MCP access token."""
        if scope:
            type(self).next_scopes = scope.split()
        else:
            type(self).next_scopes = ["files:read", "files:write", "files:edit", "mail:drafts", "editors:read", "editors:edit"]
        status, _, raw = self.request("POST", "/api/owl/mcp/oauth/register", {
            "client_name": "ChatGPT", "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"]})
        self.assertEqual(status, 201)
        client_id = json.loads(raw)["client_id"]
        verifier = "v" * 64
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        q = {"response_type": "code", "client_id": client_id, "state": "chatgpt-state",
             "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
             "code_challenge": challenge, "code_challenge_method": "S256",
             "resource": self.m.AUTH.resource}
        if scope:
            q["scope"] = scope
        status, headers, _ = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode(q))
        self.assertEqual(status, 302)
        consent = urllib.parse.urlsplit(headers["Location"])
        self.assertEqual(consent.path, "/owl/connect-authorize")
        cq = dict(urllib.parse.parse_qsl(consent.query))
        self.assertEqual(cq["client_id"], "connect-client")
        self.assertEqual(cq["redirect_uri"], self.m.AUTH.resource + "/oauth/callback")
        self.assertRegex(consent.fragment, r"^connect_secret=[0-9a-f]{64}$")
        self.assertNotIn(consent.fragment.split("=")[1], consent.query)
        status, headers, _ = self.request("GET", "/api/owl/mcp/oauth/callback?" + urllib.parse.urlencode(
            {"code": "connect-code", "state": cq["state"]}))
        self.assertEqual(status, 302)
        back = urllib.parse.urlsplit(headers["Location"])
        self.assertEqual(back.netloc, "chatgpt.com")
        bq = dict(urllib.parse.parse_qsl(back.query))
        self.assertEqual(bq["state"], "chatgpt-state")
        code, connect_verifier = self.exchanged[-1]
        self.assertEqual(code, "connect-code")
        self.assertEqual(self.m.mcp_oauth.s256(connect_verifier), cq["code_challenge"])
        status, _, raw = self.request("POST", "/api/owl/mcp/oauth/token", {
            "grant_type": "authorization_code", "code": bq["code"], "client_id": client_id,
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect", "code_verifier": verifier},
            form=True)
        self.assertEqual(status, 200, raw)
        token = json.loads(raw)
        self.assertEqual(token["token_type"], "Bearer")
        status, _, raw = self.request("POST", "/api/owl/mcp/oauth/token", {
            "grant_type": "authorization_code", "code": bq["code"], "client_id": client_id,
            "code_verifier": verifier}, form=True)
        self.assertEqual((status, json.loads(raw)["error"]), (400, "invalid_grant"))
        return token["access_token"]

    def test_unauthenticated_mcp_gets_oauth_challenge(self):
        status, headers, _ = self.rpc("initialize")
        self.assertEqual(status, 401)
        self.assertIn('resource_metadata="https://ndevr.org/.well-known/oauth-protected-resource/api/owl/mcp"',
                      headers["WWW-Authenticate"])
        status, headers, _ = self.rpc("tools/list", token="not-a-token")
        self.assertEqual(status, 401)
        self.assertIn('error="invalid_token"', headers["WWW-Authenticate"])

    def test_public_discovery_requires_both_flags(self):
        for public, typed in [("", "1"), ("1", ""), ("catalog", ""), ("unknown", "1")]:
            with mock.patch.dict(os.environ, OWL_MCP_PUBLIC_DISCOVERY=public, OWL_MCP_AI_TOOLS=typed):
                for method in ("initialize", "tools/list", "resources/list", "resources/templates/list", "prompts/list"):
                    self.assertEqual(self.rpc(method)[0], 401)

    @mock.patch.dict(os.environ, OWL_MCP_PUBLIC_DISCOVERY="catalog", OWL_MCP_AI_TOOLS="1")
    def test_catalog_only_challenges_on_initialize(self):
        for method in ("initialize", "notifications/initialized", "ping", "tools/call",
                       "resources/list", "resources/templates/list", "prompts/list"):
            status, headers, _ = self.rpc(method)
            self.assertEqual(status, 401)
            self.assertIn("resource_metadata=", headers["WWW-Authenticate"])
        self.assertEqual(self.rpc("tools/list")[0], 200)
        self.assertEqual(self.rpc("tools/list", token="expired")[0], 401)
        token = self.connect(scope="files:read")
        self.assertEqual(self.rpc("initialize", token=token)[0], 200)
        _, _, raw = self.rpc("tools/list", token=token)
        self.assertEqual([t["name"] for t in json.loads(raw)["result"]["tools"]], ["search", "read"])

    @mock.patch.dict(os.environ, OWL_MCP_PUBLIC_DISCOVERY="1", OWL_MCP_AI_TOOLS="1")
    def test_public_catalog_never_opens_a_session_or_runs_tools(self):
        with mock.patch.object(self.mc, "call_tool") as execute, mock.patch.object(self.m.AUTH, "make_relay") as relay:
            status, _, raw = self.rpc("initialize")
            self.assertEqual(status, 200)
            self.assertIn("Sign in", json.loads(raw)["result"]["instructions"])
            self.assertEqual(self.request("POST", "/api/owl/mcp", {
                "jsonrpc": "2.0", "method": "notifications/initialized"})[0], 202)
            self.assertEqual(self.rpc("ping")[0], 200)
            status, _, raw = self.rpc("tools/list")
            self.assertEqual(status, 200)
            tools = json.loads(raw)["result"]["tools"]
            self.assertEqual({t["name"] for t in tools}, {"search", "read", "create", "organize", "share", "delete", "undo"})
            for tool in tools:
                self.assertLessEqual(set(tool), {"name", "title", "description", "inputSchema", "annotations"})
                status, headers, _ = self.rpc("tools/call", {"name": tool["name"], "arguments": {}})
                self.assertEqual(status, 401)
                self.assertIn("resource_metadata=", headers["WWW-Authenticate"])
            for method, key in (("resources/list", "resources"), ("resources/templates/list", "resourceTemplates"),
                                ("prompts/list", "prompts")):
                status, _, raw = self.rpc(method)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(raw)["result"], {key: []})
                self.assertEqual(self.rpc(method, token="expired")[0], 401)
            for method in ("resources/read", "resources/subscribe", "prompts/get", "unknown/list"):
                self.assertEqual(self.rpc(method)[0], 401)
            self.assertEqual(self.request("POST", "/api/owl/mcp/gpt/read_actions", {})[0], 401)
            self.assertEqual(self.request("POST", "/api/owl/mcp", [{"method": "tools/list"}])[0], 401)
            for credential in ("Bearer invalid", "Bearer ", "Basic invalid"):
                status, headers, _ = self.request("POST", "/api/owl/mcp",
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {"Authorization": credential})
                self.assertEqual(status, 401)
                self.assertIn('error="invalid_token"', headers["WWW-Authenticate"])
            execute.assert_not_called()
            relay.assert_not_called()

    @mock.patch.dict(os.environ, OWL_MCP_PUBLIC_DISCOVERY="1", OWL_MCP_AI_TOOLS="1")
    def test_deferred_oauth_uses_only_granted_tools_and_requires_reconnect(self):
        args = {"name": "search", "arguments": {"query": "notes"}}
        self.assertEqual(self.rpc("tools/call", args)[0], 401)
        token = self.connect(scope="files:read")
        session = self.m.AUTH.resolve(token)
        _, _, raw = self.rpc("tools/list", token=token)
        self.assertEqual([t["name"] for t in json.loads(raw)["result"]["tools"]], ["search", "read"])
        with mock.patch.object(session.relay, "call", return_value={"ok": True}) as relay:
            self.assertTrue(self.call(token, "delete", {"ids": ["11"]})["isError"])
            relay.assert_not_called()
            status, _, raw = self.rpc("tools/call", args, token)
            self.assertEqual(status, 200)
            self.assertFalse(json.loads(raw)["result"]["isError"])
            relay.assert_called_once()
            self.assertEqual(relay.call_args.args[0]["args"]["tool"], "search")
        session.dead = True
        for method in ("initialize", "tools/list", "tools/call"):
            self.assertEqual(self.rpc(method, token=token)[0], 401)

    @mock.patch.dict(os.environ, OWL_MCP_AI_TOOLS="1")
    def test_discovery_grants_stay_with_their_own_endpoint(self):
        production = self.m.AUTH
        previous = []
        for suffix, mode in (("-preview", "catalog"), ("-preview-public", "1"), ("-public", "1")):
            resource = production.resource + suffix
            clients = self.m.mcp_oauth.ClientStore(os.path.join(self.tmp.name, suffix + ".sqlite"))
            self.addCleanup(clients.close)
            auth = self.m.mcp_oauth.AuthServer(resource, clients, "connect-client",
                                              production.connect_exchange, production.make_relay)
            with mock.patch.object(self.m, "AUTH", auth), mock.patch.dict(os.environ, OWL_MCP_PUBLIC_DISCOVERY=mode):
                self.assertEqual(self.rpc("initialize")[0], 401 if mode == "catalog" else 200)
                self.assertEqual(self.rpc("tools/call")[0], 401)
                token = self.connect(scope="files:read")
                _, _, body = self.rpc("tools/list", token=token)
                self.assertEqual([t["name"] for t in json.loads(body)["result"]["tools"]], ["search", "read"])
                self.assertIsNone(production.resolve(token))
                for other, other_token in previous:
                    self.assertIsNone(other.resolve(token))
                    self.assertEqual(self.rpc("initialize", token=other_token)[0], 401)
                previous.append((auth, token))

    def test_discovery_documents(self):
        for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/api/owl/mcp"):
            status, _, raw = self.request("GET", path)
            prm = json.loads(raw)
            self.assertEqual(status, 200)
            self.assertEqual(prm["resource"], "https://ndevr.org/api/owl/mcp")
            self.assertEqual(prm["authorization_servers"], ["https://ndevr.org/api/owl/mcp"])
        status, _, raw = self.request("GET", "/.well-known/oauth-authorization-server/api/owl/mcp")
        meta = json.loads(raw)
        self.assertEqual(meta["issuer"], "https://ndevr.org/api/owl/mcp")
        self.assertEqual(meta["registration_endpoint"], "https://ndevr.org/api/owl/mcp/oauth/register")
        self.assertEqual(meta["code_challenge_methods_supported"], ["S256"])

    def test_grok_starts_consent_in_an_independent_tab(self):
        from html.parser import HTMLParser

        class Links(HTMLParser):
            def handle_starttag(self, tag, attrs):
                if tag == "a":
                    self.link = dict(attrs)

        callback = "https://grok.com/connectors-oauth-success"
        _, _, raw = self.request("POST", "/api/owl/mcp/oauth/register",
                                 {"client_name": "Grok", "redirect_uris": [callback]})
        q = {"response_type": "code", "client_id": json.loads(raw)["client_id"], "state": 'review&"state',
             "code_challenge": "z" * 43, "code_challenge_method": "S256", "redirect_uri": callback}
        start = "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode(q)
        status, headers, raw = self.request("GET", start)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertNotIn(b"connect_secret", raw)
        links = Links()
        links.feed(raw.decode())
        self.assertEqual(links.link["target"], "_blank")
        self.assertEqual(set(links.link["rel"].split()), {"noopener", "noreferrer"})
        target = urllib.parse.urlsplit(links.link["href"])
        self.assertEqual((target.scheme, target.netloc, target.path), ("https", "ndevr.org", start.split("?")[0]))
        self.assertEqual(dict(urllib.parse.parse_qsl(target.query)), {**q, "approval_tab": "1"})
        status, headers, _ = self.request("GET", target.path + "?" + target.query)
        self.assertEqual(status, 302)
        consent = urllib.parse.urlsplit(headers["Location"])
        self.assertEqual(consent.path, "/owl/connect-authorize")
        self.assertIn(("approval_tab", "1"), urllib.parse.parse_qsl(consent.query))
        self.assertRegex(consent.fragment, r"^connect_secret=[0-9a-f]{64}$")

    def test_head_probe_answers_like_get(self):
        status, headers, raw = self.request("HEAD", "/.well-known/oauth-protected-resource/api/owl/mcp")
        self.assertEqual((status, raw), (200, b""))
        self.assertEqual(headers["Content-Type"], "application/json")

    def test_registration_rejects_unsafe_redirects(self):
        for uris in (["http://evil.example/cb"], ["javascript:alert(1)"], ["https://a.example/cb#frag"], []):
            status, _, _ = self.request("POST", "/api/owl/mcp/oauth/register", {"redirect_uris": uris})
            self.assertEqual(status, 400, uris)

    def test_authorize_never_redirects_to_unregistered_uri(self):
        _, _, raw = self.request("POST", "/api/owl/mcp/oauth/register",
                                 {"redirect_uris": ["https://chatgpt.com/cb"]})
        client_id = json.loads(raw)["client_id"]
        status, headers, _ = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": client_id, "redirect_uri": "https://evil.example/cb",
            "code_challenge": "x" * 43, "code_challenge_method": "S256"}))
        self.assertEqual(status, 400)
        self.assertNotIn("Location", headers)

    def test_pkce_mismatch_is_rejected(self):
        _, _, raw = self.request("POST", "/api/owl/mcp/oauth/register", {"redirect_uris": ["https://c.example/cb"]})
        client_id = json.loads(raw)["client_id"]
        challenge = self.m.mcp_oauth.s256("a" * 64)
        _, headers, _ = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": client_id, "code_challenge": challenge,
            "code_challenge_method": "S256", "state": "s"}))
        state = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))["state"]
        _, headers, _ = self.request("GET", "/api/owl/mcp/oauth/callback?code=c&state=" + state)
        code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))["code"]
        status, _, raw = self.request("POST", "/api/owl/mcp/oauth/token", {
            "grant_type": "authorization_code", "code": code, "code_verifier": "b" * 64}, form=True)
        self.assertEqual((status, json.loads(raw)["error"]), (400, "invalid_grant"))

    def test_denied_consent_returns_access_denied(self):
        _, _, raw = self.request("POST", "/api/owl/mcp/oauth/register", {"redirect_uris": ["https://c.example/cb"]})
        client_id = json.loads(raw)["client_id"]
        _, headers, _ = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": client_id, "code_challenge": "x" * 43,
            "code_challenge_method": "S256", "state": "s1"}))
        state = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))["state"]
        _, headers, _ = self.request("GET", "/api/owl/mcp/oauth/callback?error=access_denied&state=" + state)
        self.assertEqual(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query)),
                         {"error": "access_denied", "state": "s1"})

    def pending_state(self, client_id, redirect_uri, **extra):
        q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "state": "ai-state",
             "code_challenge": "x" * 43, "code_challenge_method": "S256", **extra}
        status, headers, raw = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode(q))
        self.assertEqual(status, 302, raw)
        return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))["state"]

    def requester(self, state):
        status, headers, raw = self.request("GET", "/api/owl/mcp/oauth/requester?" + urllib.parse.urlencode(
            {"state": state}))
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        return status, json.loads(raw)

    def test_requester_names_the_ai_client_behind_a_pending_consent(self):
        _, _, raw = self.request("POST", "/api/owl/mcp/oauth/register", {
            "client_name": "Claude", "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]})
        client_id = json.loads(raw)["client_id"]
        state = self.pending_state(client_id, "https://claude.ai/api/mcp/auth_callback")
        status, who = self.requester(state)
        self.assertEqual(status, 200)
        self.assertEqual(who, {"client_name": "Claude", "redirect_host": "claude.ai", "name_verified": False})
        # Nothing secret leaks: no relay secret, verifier, client state or redirect path.
        pending = self.m.AUTH._pending[state]
        text = json.dumps(who)
        for secret in (pending["relay_secret"], pending["verifier"], "ai-state", "auth_callback", client_id):
            self.assertNotIn(secret, text)
        # Used (the consent returned) or unknown states answer 404.
        self.request("GET", "/api/owl/mcp/oauth/callback?error=access_denied&state=" + state)
        for gone in (state, "", "not-a-state"):
            status, body = self.requester(gone)
            self.assertEqual((status, body["error"]), (404, "not_found"), gone)

    def test_requester_expires_with_the_pending_authorization(self):
        _, _, raw = self.request("POST", "/api/owl/mcp/oauth/register", {
            "client_name": "Claude", "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]})
        state = self.pending_state(json.loads(raw)["client_id"], "https://claude.ai/api/mcp/auth_callback")
        with mock.patch.object(self.m.mcp_oauth.time, "time", return_value=time.time() + 16 * 60):
            self.assertEqual(self.requester(state)[0], 404)

    def test_requester_name_is_untrusted_display_text(self):
        hostile = "Cla\u202eude\u200b\n<b>OWL Admin</b>\x00" + "x" * 300
        _, _, raw = self.request("POST", "/api/owl/mcp/oauth/register", {
            "client_name": hostile, "redirect_uris": ["https://b\u00fccher.example/cb"]})
        state = self.pending_state(json.loads(raw)["client_id"], "https://b\u00fccher.example/cb")
        _, who = self.requester(state)
        self.assertEqual(who["redirect_host"], "xn--bcher-kva.example")
        self.assertFalse(who["name_verified"])
        name = who["client_name"]
        self.assertLessEqual(len(name), self.m.mcp_oauth.REQUESTER_NAME_MAX)
        self.assertTrue(name.startswith("Cla ude <b>OWL Admin</b> xxx"), name)  # markup stays text for the page
        self.assertFalse(any(ord(c) < 32 or c in "\u202e\u200b" for c in name))
        self.assertTrue(name.endswith("\u2026"))

    def test_requester_uses_configured_client_names(self):
        state = self.pending_state("gpt-client", self.GPT_CALLBACK, code_challenge="", code_challenge_method="")
        status, who = self.requester(state)
        self.assertEqual(status, 200)
        self.assertEqual(who, {"client_name": "NDEVR OWL GPT", "redirect_host": "chatgpt.com", "name_verified": True})

    def test_unified_four_tools_run_files_mail_editors_and_undo_through_tab(self):
        token = self.connect()
        status, _, raw = self.rpc("initialize", {"protocolVersion": "2025-06-18"}, token)
        self.assertEqual(status, 200)
        status, _, raw = self.rpc("tools/list", token=token)
        names = [t["name"] for t in json.loads(raw)["result"]["tools"]]
        self.assertEqual(names, ["list_actions", "describe_action", "read_actions", "run_actions"])

        listed = self.call(token, "list_actions", {"group": "files"})
        self.assertFalse(listed["isError"])
        self.assertIn("files.read", [a["id"] for a in listed["structuredContent"]["actions"]])

        # read_actions runs files.list and files.read concurrently.
        read_res = self.call(token, "read_actions", {"steps": [
            {"id": "files.list", "args": {"search": "NOTES"}},
            {"id": "files.read", "args": {"resource_id": "11"}},
            {"id": "files.read", "args": {"resource_id": "14"}},
        ]})
        self.assertFalse(read_res["isError"])
        results = read_res["structuredContent"]["results"]
        self.assertEqual([f["resource_id"] for f in results[0]["result"]["files"]], ["11"])
        self.assertIn("ship it ✅", results[1]["result"]["text"])
        # Images are lifted into MCP native image blocks.
        img_blocks = [c for c in read_res["content"] if c["type"] == "image"]
        self.assertEqual(len(img_blocks), 1)
        self.assertEqual(base64.b64decode(img_blocks[0]["data"]), self.files["14"][1])

        # read_actions refuses mutating actions before running.
        rejected = self.call(token, "read_actions", {"steps": [{"id": "files.create", "args": {"name": "bad.txt", "content": "x"}}]})
        self.assertTrue(rejected["isError"])

        # run_actions creates a file, edits an existing file, and returns batch_id for session.undo.
        created = self.call(token, "run_actions", {"steps": [
            {"id": "files.create", "args": {"name": "summary.txt", "content": "hello"}},
        ]})
        self.assertFalse(created["isError"])
        self.assertEqual(self.tabs[-1].uploads, [("summary.txt", b"hello")])

        # Save + session.undo restores prior version.
        saved = self.call(token, "run_actions", {"steps": [
            {"id": "files.save", "args": {"resource_id": "23", "content": "rewritten", "expected_version": "1"}},
        ]})
        self.assertFalse(saved["isError"])
        self.assertEqual(self.files["23"][1], b"rewritten")
        batch_id = saved["structuredContent"]["batch_id"]
        # Stale expected_version fails cleanly.
        stale = self.call(token, "run_actions", {"steps": [
            {"id": "files.save", "args": {"resource_id": "23", "content": "stale", "expected_version": "1"}},
        ]})
        self.assertTrue(stale["isError"])
        # Undo restores version 1 bytes as new head version.
        undone = self.call(token, "run_actions", {"steps": [{"id": "session.undo", "args": {"batch_id": batch_id}}]})
        self.assertFalse(undone["isError"])
        self.assertEqual(self.files["23"][1], b"first draft")

        # Open editor tab edit + undo.
        ed = self.call(token, "run_actions", {
            "target": {"tab_id": "tab-doc-1"},
            "steps": [{"id": "doc.text.replace", "args": {"find": "Original", "replace": "Updated"}}],
        })
        self.assertFalse(ed["isError"])
        self.assertEqual(self.tabs[-1].editor_text, "Updated heading")
        self.call(token, "run_actions", {"steps": [{"id": "session.undo", "args": {"batch_id": ed["structuredContent"]["batch_id"]}}]})
        self.assertEqual(self.tabs[-1].editor_text, "Original heading")

    def test_mail_draft_and_undo_require_mail_scope(self):
        args = {"request_id": "c325f912-1039-4eca-8182-856df3126321", "to": ["person@example.org"],
                "subject": "Review", "body": "Draft only"}
        files_only = self.connect(scope="files:read files:write files:edit")
        denied = self.call(files_only, "run_actions", {"steps": [{"id": "mail.draft.create", "args": args}]})
        self.assertTrue(denied["isError"])
        mail_token = self.connect(scope="mail:drafts")
        created = self.call(mail_token, "run_actions", {"steps": [{"id": "mail.draft.create", "args": args}]})
        self.assertFalse(created["isError"])
        self.assertIn(args["request_id"], self.tabs[-1].drafts)
        # Undo discards the draft cleanly.
        self.call(mail_token, "run_actions", {"steps": [{"id": "session.undo"}]})
        self.assertNotIn(args["request_id"], self.tabs[-1].drafts)

    def test_read_only_grant_hides_and_blocks_run_actions(self):
        token = self.connect(scope="files:read")
        _, _, raw = self.rpc("tools/list", token=token)
        self.assertEqual([t["name"] for t in json.loads(raw)["result"]["tools"]],
                         ["list_actions", "describe_action", "read_actions"])
        self.assertTrue(self.call(token, "run_actions", {"steps": [{"id": "files.create", "args": {"name": "x.txt"}}]})["isError"])

    def test_ended_connect_session_forces_reconnect(self):
        token = self.connect()
        session = self.m.AUTH.resolve(token)
        session.relay._api.gone = True
        res = self.call(token, "read_actions", {"steps": [{"id": "files.list", "args": {}}]})
        self.assertIn("connection ended", res["content"][0]["text"])
        status, headers, _ = self.rpc("tools/list", token=token)
        self.assertEqual(status, 401)
        self.assertIn("resource_metadata=", headers["WWW-Authenticate"])

    # ------------------------------------------------------------------ Custom GPT (GPT Actions)
    GPT_CALLBACK = "https://chatgpt.com/aip/g-0a1b2c3d4e/oauth/callback"

    def gpt_code(self, redirect_uri=None):
        type(self).next_scopes = ["files:read", "files:write"]
        status, headers, raw = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": "gpt-client", "redirect_uri": redirect_uri or self.GPT_CALLBACK,
            "scope": "files:read files:write", "state": "gpt-state"}))
        self.assertEqual(status, 302, raw)
        consent = urllib.parse.urlsplit(headers["Location"])
        self.assertEqual(consent.path, "/owl/connect-authorize")
        state = dict(urllib.parse.parse_qsl(consent.query))["state"]
        _, headers, _ = self.request("GET", "/api/owl/mcp/oauth/callback?" + urllib.parse.urlencode(
            {"code": "connect-code", "state": state}))
        back = urllib.parse.urlsplit(headers["Location"])
        self.assertEqual(back.scheme + "://" + back.netloc + back.path, redirect_uri or self.GPT_CALLBACK)
        bq = dict(urllib.parse.parse_qsl(back.query))
        self.assertEqual(bq["state"], "gpt-state")
        return bq["code"]

    def gpt_token(self):
        code = self.gpt_code()
        status, _, raw = self.request("POST", "/api/owl/mcp/oauth/token", {
            "grant_type": "authorization_code", "code": code, "client_id": "gpt-client",
            "client_secret": "gpt-secret", "redirect_uri": self.GPT_CALLBACK}, form=True)
        self.assertEqual(status, 200, raw)
        return json.loads(raw)["access_token"]

    def action(self, name, body, token):
        headers = {"Authorization": "Bearer " + token} if token else {}
        status, headers, raw = self.request("POST", "/api/owl/mcp/gpt/" + name, body, headers)
        return status, headers, json.loads(raw)

    def test_gpt_client_needs_its_secret(self):
        for form in ({"client_secret": "wrong"}, {}):
            code = self.gpt_code()
            status, _, raw = self.request("POST", "/api/owl/mcp/oauth/token", {
                "grant_type": "authorization_code", "code": code, "client_id": "gpt-client", **form}, form=True)
            self.assertEqual((status, json.loads(raw)["error"]), (401, "invalid_client"))
        code = self.gpt_code()
        basic = base64.b64encode(b"gpt-client:gpt-secret").decode()
        status, _, raw = self.request("POST", "/api/owl/mcp/oauth/token", {
            "grant_type": "authorization_code", "code": code}, {"Authorization": "Basic " + basic}, form=True)
        self.assertEqual(status, 200, raw)

    def test_gpt_client_only_redirects_to_chatgpt_callbacks(self):
        for uri in ("https://evil.example/aip/g-1/oauth/callback", "https://chatgpt.com/aip/g-1/oauth/callback/x",
                    "https://chatgpt.com.evil.example/aip/g-1/oauth/callback", "https://chatgpt.com/other"):
            status, headers, _ = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode({
                "response_type": "code", "client_id": "gpt-client", "redirect_uri": uri}))
            self.assertEqual(status, 400, uri)
            self.assertNotIn("Location", headers)
        self.gpt_code("https://chat.openai.com/aip/g-XYZ_9-a/oauth/callback")

    def test_public_clients_still_require_pkce(self):
        _, _, raw = self.request("POST", "/api/owl/mcp/oauth/register", {"redirect_uris": ["https://c.example/cb"]})
        client_id = json.loads(raw)["client_id"]
        _, headers, _ = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": client_id, "state": "s"}))
        self.assertEqual(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))["error"],
                         "invalid_request")

    def test_gpt_unified_actions_run_through_the_approving_tab(self):
        status, headers, _ = self.action("read_actions", {"steps": [{"id": "files.list", "args": {}}]}, None)
        self.assertEqual(status, 401)
        self.assertIn("resource_metadata=", headers["WWW-Authenticate"])
        token = self.gpt_token()

        status, _, body = self.action("read_actions", {"steps": [
            {"id": "files.list", "args": {"search": "notes"}},
            {"id": "files.read", "args": {"resource_id": "13"}},
            {"id": "files.read", "args": {"resource_id": "14"}},
        ]}, token)
        self.assertEqual((status, body["ok"]), (200, True))
        self.assertEqual([f["resource_id"] for f in body["results"][0]["result"]["files"]], ["11"])
        self.assertEqual(body["results"][1]["result"]["next_offset"], self.m.GPT_TEXT_BYTES)
        self.assertLess(len(json.dumps(body)), 100000)
        image = body["openaiFileResponse"][0]
        self.assertEqual(image["mime_type"], "image/png")
        self.assertEqual(base64.b64decode(image["content"]), self.files["14"][1])

        _, _, body = self.action("run_actions", {"steps": [
            {"id": "files.create", "args": {"name": "gpt.txt", "content": "from gpt"}},
        ]}, token)
        self.assertTrue(body["ok"])
        self.assertEqual(self.tabs[-1].uploads, [("gpt.txt", b"from gpt")])

        status, _, _ = self.action("delete_everything", {}, token)
        self.assertEqual(status, 404)

        self.m.AUTH.resolve(token).relay._api.gone = True
        status, _, body = self.action("read_actions", {"steps": [{"id": "files.list", "args": {}}]}, token)
        self.assertEqual(status, 401)
        self.assertIn("Sign in to NDEVR OWL again", body["error"])

    def test_gpt_setup_documents(self):
        _, _, raw = self.request("GET", "/api/owl/mcp/gpt")
        manifest = json.loads(raw)
        self.assertEqual(manifest["authentication"]["client_id"], "gpt-client")
        self.assertEqual(manifest["authentication"]["token_url"], "https://ndevr.org/api/owl/mcp/oauth/token")
        self.assertNotIn("gpt-secret", raw.decode())
        _, _, raw = self.request("GET", "/api/owl/mcp/gpt/openapi.json")
        spec = json.loads(raw)
        self.assertEqual(spec["servers"], [{"url": "https://ndevr.org/api/owl/mcp/gpt"}])
        self.assertTrue(spec["paths"]["/run_actions"]["post"]["x-openai-isConsequential"])
        self.assertFalse(spec["paths"]["/read_actions"]["post"]["x-openai-isConsequential"])

    def test_offline_access_is_ignored_without_accepting_unknown_scopes(self):
        mo = self.m.mcp_oauth
        self.assertEqual(mo.parse_scope("files:read offline_access"), ["files:read"])
        self.assertEqual(mo.parse_scope("offline_access"), list(mo.SCOPES))
        with self.assertRaises(mo.OAuthError) as ctx:
            mo.parse_scope("files:read admin:all")
        self.assertEqual(ctx.exception.error, "invalid_scope")

    def test_gemini_and_muse_static_clients_and_callbacks(self):
        mo = self.m.mcp_oauth
        # Google Connected Apps callback pattern (prod, test, sandbox)
        for uri in (
            "https://oauth-redirect.googleusercontent.com/r/app123-ndevr-org",
            "https://oauth-redirect.googleusercontent.com/a/app123-ndevr-org",
            "https://oauth-redirect-test.googleusercontent.com/r/app123-ndevr-org",
            "https://oauth-redirect-sandbox.googleusercontent.com/r/app123-ndevr-org",
        ):
            self.assertIsNotNone(mo.GOOGLE_CONNECTED_APPS_CALLBACK.fullmatch(uri), uri)
        for bad in (
            "https://oauth-redirect.googleusercontent.com/r/app123/extra",
            "https://evil.example/r/app123",
            "http://oauth-redirect.googleusercontent.com/r/app123",
        ):
            self.assertIsNone(mo.GOOGLE_CONNECTED_APPS_CALLBACK.fullmatch(bad), bad)

        # Meta Muse callback pattern (consumer agent, Muse app, developer portal tester)
        for uri in (
            "https://agent.meta.ai/api/hatch/oauth/callback",
            "https://muse.ai/api/hatch/oauth/callback",
            "https://platform.muse.ai/oauth/credential-test/callback",
        ):
            self.assertIsNotNone(mo.MUSE_CALLBACK.fullmatch(uri), uri)
        for bad in (
            "https://evil.muse.ai/api/hatch/oauth/callback",
            "https://agent.meta.ai/api/hatch/oauth/callback/extra",
            "http://agent.meta.ai/api/hatch/oauth/callback",
        ):
            self.assertIsNone(mo.MUSE_CALLBACK.fullmatch(bad), bad)

        # Public PKCE static client (verified name, no secret) + confidential static client with exact redirect URIs
        gemini = mo.static_client("gemini-pub", "Google Gemini", redirect_pattern=mo.GOOGLE_CONNECTED_APPS_CALLBACK)
        self.assertEqual(gemini["gemini-pub"]["client_name"], "Google Gemini")
        self.assertNotIn("secret_sha256", gemini["gemini-pub"])
        muse = mo.static_client("muse-conf", "Meta Muse",
                                redirect_uris=["https://agent.meta.ai/api/hatch/oauth/callback"],
                                secret_sha256=mo.secret_hash("muse-secret"))
        self.assertEqual(muse["muse-conf"]["redirect_uris"], ["https://agent.meta.ai/api/hatch/oauth/callback"])
        self.assertEqual(muse["muse-conf"]["secret_sha256"], mo.secret_hash("muse-secret"))

        # End-to-end authorize + requester lookup for a verified Gemini static client with offline_access
        self.m.AUTH.static_clients.update(gemini)
        try:
            verifier = "g" * 48
            status, headers, _ = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode({
                "response_type": "code", "client_id": "gemini-pub",
                "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/ndevr-owl",
                "scope": "files:read offline_access", "state": "gstate",
                "code_challenge": mo.s256(verifier), "code_challenge_method": "S256",
            }))
            self.assertEqual(status, 302)
            pending_state = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["Location"]).query))["state"]
            status, _, raw = self.request("GET", "/api/owl/mcp/oauth/requester?state=" + urllib.parse.quote(pending_state))
            self.assertEqual(status, 200)
            who = json.loads(raw)
            self.assertEqual(who, {"client_name": "Google Gemini",
                                   "redirect_host": "oauth-redirect.googleusercontent.com",
                                   "name_verified": True})
            # Spoofed redirect URI must be refused with 400 and no Location redirect
            status, headers, _ = self.request("GET", "/api/owl/mcp/oauth/authorize?" + urllib.parse.urlencode({
                "response_type": "code", "client_id": "gemini-pub",
                "redirect_uri": "https://evil.example/cb",
                "code_challenge": mo.s256(verifier), "code_challenge_method": "S256",
            }))
            self.assertEqual(status, 400)
            self.assertNotIn("Location", headers)
        finally:
            self.m.AUTH.static_clients.pop("gemini-pub", None)


if __name__ == "__main__":
    unittest.main()

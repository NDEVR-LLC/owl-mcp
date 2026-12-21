#!/usr/bin/env python3
"""Focused tests for the MCP sidecar: retired link/agent paths stay gone; unified 4-tool surface & catalog scopes."""
import base64
import importlib
import json
import os
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG_DIR = os.path.normpath(os.path.join(HERE, "..", "..", "docs", "actions"))


def _share_link(permission_id=42):
    raw = b"ndevr.org\0" + struct.pack("<H", 443) + struct.pack("<i", permission_id) + bytes(range(16)) + bytes(range(16, 32))
    token = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return "https://ndevr.org/OWL?a=OWL" + token


def _catalog(platform):
    with open(os.path.join(CATALOG_DIR, f"catalog.{platform}.json")) as f:
        return json.load(f)


class _SessionScopes:
    def __init__(self, scopes):
        self._scopes = set(scopes)

    def has(self, scope):
        return scope in self._scopes


class MCPServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["OWL_MCP_TOKEN_DB"] = os.path.join(cls.tmp.name, "tokens.sqlite")
        sys.path.insert(0, HERE)
        cls.m = importlib.import_module("mcp_server")
        cls.actions = importlib.import_module("mcp_actions")
        cls.srv = cls.m.PrivacyHTTPServer(("127.0.0.1", 0), cls.m.Handler)
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.m.TOKENS.close()
        cls.m.AUTH.clients.close()
        cls.tmp.cleanup()

    def post_mcp(self, bearer):
        req = urllib.request.Request(self.url + "/api/owl/mcp", method="POST",
                                     data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + bearer})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, dict(r.headers)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers)

    def test_legacy_agent_path_is_gone(self):
        for name in ("AGENTS", "agent_bridge", "office_bridge", "_handle_mcp", "_handle_tool_call",
                     "_resolve_direct_link", "_resolve_mcp_bearer"):
            self.assertFalse(hasattr(self.m, name), name)

    def test_non_oauth_bearers_must_sign_in(self):
        with mock.patch.object(self.m.oc, "Api") as api:
            for bearer in (_share_link(), "owl-legacy-minted-token"):
                status, headers = self.post_mcp(bearer)
                self.assertEqual(status, 401)
                self.assertIn("resource_metadata=", headers["WWW-Authenticate"])
        api.assert_not_called()

    def test_gpt_actions_schema_exposes_unified_four_tools(self):
        spec = self.m._gpt_openapi()
        self.assertEqual(sorted(spec["paths"]), ["/describe_action", "/list_actions", "/read_actions", "/run_actions"])
        self.assertTrue(spec["paths"]["/run_actions"]["post"]["x-openai-isConsequential"])
        for readonly_path in ("/list_actions", "/describe_action", "/read_actions"):
            self.assertFalse(spec["paths"][readonly_path]["post"]["x-openai-isConsequential"])
        for op in spec["paths"].values():
            self.assertNotIn("owl_link", json.dumps(op))

    def test_unified_tool_defs_and_read_only_gating(self):
        self.assertEqual(sorted(self.actions.NAMES), ["describe_action", "list_actions", "read_actions", "run_actions"])
        ro_tools = self.actions.tool_defs(_SessionScopes(["files:read"]))
        self.assertEqual([t["name"] for t in ro_tools], ["list_actions", "describe_action", "read_actions"])
        for tool in ro_tools:
            self.assertTrue(tool["annotations"]["readOnlyHint"])
        rw_tools = self.actions.tool_defs(_SessionScopes(["files:read", "files:edit"]))
        self.assertEqual([t["name"] for t in rw_tools], ["list_actions", "describe_action", "read_actions", "run_actions"])

    def test_scopes_come_from_web_catalog(self):
        web_doc = _catalog("web")
        self.assertIn("scopes", web_doc)
        self.assertEqual(tuple(web_doc["scopes"].keys()), self.m.mcp_oauth.SCOPES)
        for required in ("files:read", "files:write", "files:edit", "mail:drafts", "editors:read", "editors:edit"):
            self.assertIn(required, self.m.mcp_oauth.SCOPES)

    def test_catalog_list_and_describe_respect_scopes(self):
        read_only = _SessionScopes(["files:read"])
        listed = self.actions.catalog_list({"group": "files"}, session=read_only)
        self.assertFalse(listed["isError"])
        keys = {a["key"] for a in listed["structuredContent"]["actions"]}
        self.assertEqual(keys, {"files/list", "files/read", "files/folder.list"})
        # Write actions are hidden and refused on read-only sessions.
        self.assertTrue(self.actions.catalog_describe({"id": "files.save"}, session=read_only)["isError"])
        # Granting files:edit reveals files/save, files/version.restore, and session/undo.
        editor = _SessionScopes(["files:read", "files:edit"])
        self.assertFalse(self.actions.catalog_describe({"id": "files.save"}, session=editor)["isError"])
        self.assertFalse(self.actions.catalog_describe({"id": "session/undo"}, session=editor)["isError"])
        # Mail drafts stay blocked without mail:drafts.
        self.assertTrue(self.actions.catalog_describe({"id": "mail/draft.create"}, session=editor)["isError"])

    def test_ai_tools_listed_only_when_enabled_and_by_scope(self):
        read_only = _SessionScopes(["files:read"])
        with mock.patch.dict(os.environ, {self.actions.AI_TOOLS_ENV: ""}):
            self.assertIn("list_actions", [t["name"] for t in self.actions.tool_defs(read_only)])
        with mock.patch.dict(os.environ, {self.actions.AI_TOOLS_ENV: "1"}):
            tools = self.actions.tool_defs(read_only)
            self.assertEqual([t["name"] for t in tools], ["search", "read"])
            self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))
            drafts = [t["name"] for t in self.actions.tool_defs(_SessionScopes(["mail:drafts"]))]
            self.assertIn("create", drafts)
            # send covers no action yet, so it would refuse every call: it is not listed.
            self.assertNotIn("send", drafts)
            self.assertNotIn("share", drafts)
            # A tool the grant does not list is refused before anything reaches the OWL tab.
            reply = self.m.mcp_connect.call_tool(read_only, "delete", {"ids": ["1"]})
            self.assertTrue(reply["isError"])
            # The GPT Actions schema keeps documenting the dispatcher tools until it is rebuilt.
            self.assertIn("/run_actions", self.m._gpt_openapi()["paths"])
            # ...and its calls still reach the dispatcher, not the typed-tool refusal.
            sent = []
            relayed = _SessionScopes(["files:read"])
            relayed.relay = mock.Mock(call=lambda req: sent.append(req) or {"ok": True, "result": []})
            status, _ = self.m._handle_gpt_action(relayed, "list_actions", {})
            self.assertEqual(status, 200)
            self.assertEqual([req["operation"] for req in sent], ["action_list"])


if __name__ == "__main__":
    unittest.main()

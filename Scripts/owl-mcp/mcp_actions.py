"""mcp_actions.py — the 4 unified MCP / GPT action tools shared with Web QUAIL.

Both Remote OWL MCP and ChatGPT Custom GPT Actions expose the exact same 4 meta-tools as Web QUAIL
(`list_actions`, `describe_action`, `read_actions`, `run_actions`) over the approving OWL browser tab:
  - list_actions    (readOnly): discover actions allowed by the session's OAuth scopes
  - describe_action (readOnly): inspect schema, scope, undo behavior, and live availability
  - read_actions    (readOnly): execute 1..25 read-only steps concurrently (`effect == "read"`)
  - run_actions     (mutating): execute 1..25 steps in order with tiered undo (`batch_id` + `session.undo`)

Catalog metadata comes strictly from `docs/actions/catalog.web.json` via `Scripts/owl/action_catalog.py`;
this sidecar keeps no per-action schema list of its own.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "owl"))
import action_catalog  # noqa: E402

LIST_LIMIT_DEFAULT = 200
LIST_LIMIT_MAX = 500
MAX_STEPS = 25
WRITE_SCOPES = frozenset(("files:write", "files:edit", "mail:drafts", "editors:edit"))

_TARGET_SCHEMA = {
    "type": "object",
    "description": "Optional open editor tab target from workspace.tabs.list when running editor actions.",
    "properties": {
        "tab_id": {"type": "string", "description": "tab_id from workspace.tabs.list"},
        "resource_id": {"type": "string", "description": "numeric resource_id open in an OWL editor tab"},
    },
    "additionalProperties": False,
}

_STEPS_SCHEMA = {
    "type": "array",
    "minItems": 1,
    "maxItems": MAX_STEPS,
    "items": {
        "type": "object",
        "properties": {
            "id": {"type": "string", "description": "Action id or key from list_actions (e.g. files.read, doc.text.replace)."},
            "args": {"type": "object", "description": "Arguments matching the action's input_schema."},
        },
        "required": ["id"],
        "additionalProperties": False,
    },
}

ALL_TOOL_DEFS = [
    {
        "name": "list_actions",
        "title": "List available OWL actions",
        "description": "List the NDEVR OWL actions available in this session (filtered by granted scopes and open "
                       "editor tabs). Filter by group (e.g. files, mail, session, workspace, doc, workbook), "
                       "category, or search query. Narrow matches include help and full input_schema directly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group": {"type": "string", "description": "Action group, e.g. files, mail, session, workspace, doc"},
                "category": {"type": "string", "description": "Action category, e.g. files, compose, edit, navigate"},
                "query": {"type": "string", "description": "Case-insensitive words matching id, name, or help"},
                "target": _TARGET_SCHEMA,
                "include_schemas": {"type": "boolean", "description": "Include full help and input_schema for every result"},
                "limit": {"type": "integer", "minimum": 1, "maximum": LIST_LIMIT_MAX, "default": LIST_LIMIT_DEFAULT},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "describe_action",
        "title": "Describe OWL action(s)",
        "description": "Describe one action (id) or several actions at once (ids): help text, effect, scope, "
                       "undo behavior, live availability, and full input_schema.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "One action id or key, e.g. files.read or mail/draft.create"},
                "ids": {"type": "array", "minItems": 1, "maxItems": MAX_STEPS, "items": {"type": "string"},
                        "description": "Multiple action ids to describe in one call"},
                "target": _TARGET_SCHEMA,
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "read_actions",
        "title": "Run read-only OWL actions",
        "description": "Run 1 to 25 read-only actions (effect: \"read\") concurrently without modifying anything "
                       "(e.g. files.list, files.read, workspace.tabs.list, session.undo.list, or reading an open editor). "
                       "Mutating actions are rejected before running.",
        "inputSchema": {
            "type": "object",
            "required": ["steps"],
            "properties": {
                "steps": _STEPS_SCHEMA,
                "target": _TARGET_SCHEMA,
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "run_actions",
        "title": "Run OWL actions",
        "description": "Run 1 to 25 actions in order within this session's granted scopes (e.g. files.create, "
                       "files.save, mail.draft.create, session.undo, or any action of an open OWL editor). "
                       "Actions marked needs_approval (anything that sends, shares or deletes) wait for the user "
                       "to press Allow in their OWL tab, and are refused if they decline or do not answer within "
                       "40 seconds. Stops at the first refusal or failure. Reversible batches return a batch_id "
                       "you can revert with session.undo.",
        "inputSchema": {
            "type": "object",
            "required": ["steps"],
            "properties": {
                "steps": _STEPS_SCHEMA,
                "target": _TARGET_SCHEMA,
            },
            "additionalProperties": False,
        },
        # Destructive and external (sharing, sending) actions are reachable, each behind the user's Allow.
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True},
    },
]

TOOL_DEFS = ALL_TOOL_DEFS
NAMES = frozenset(t["name"] for t in ALL_TOOL_DEFS)

# AI-native tools (.claude/plans/ai-native-tools.md): typed resource-level tools generated into
# docs/actions/ai-tools.json. Off until the OWL tab answers the `tool_call` relay operation (Phase 1).
AI_TOOLS_ENV = "OWL_MCP_AI_TOOLS"


def ai_tools_enabled():
    return os.environ.get(AI_TOOLS_ENV) == "1"


def has_write_scope(session):
    return any(session.has(scope) for scope in WRITE_SCOPES)


def legacy_tool_defs(session):
    """The 4 dispatcher tools permitted for this session (omit run_actions on read-only grants)."""
    if has_write_scope(session):
        return list(ALL_TOOL_DEFS)
    return [t for t in ALL_TOOL_DEFS if t["name"] != "run_actions"]


def ai_tool_defs(session):
    """The generated AI-native tools whose scopes the session holds (any one of a tool's scopes is enough).
    A tool that covers no action yet (send, until mail sending lands) refuses every call, so it is not listed."""
    return [entry["tool"] for entry in action_catalog.ai_tools()
            if entry.get("covers") and any(session.has(scope) for scope in entry.get("scopes") or ())]


_SERVER_INSTRUCTIONS_AI = (
    "Work with the user's NDEVR OWL drive and unsent OWL Mail drafts. Use search to find items (ids such as "
    "file:123), read to read one, and create, organize, share and delete to change them. Each change returns a "
    "batch_id that undo reverses within this session. Creating a file, sharing and deleting wait for the user to "
    "press Allow in their ndevr.org tab, and Don't allow or no answer in 40 seconds refuses them. Every call runs "
    "in that tab; if it stops responding, ask the user to bring it back and unlock their computer.")
_SERVER_INSTRUCTIONS_LEGACY = (
    "Work with the user's NDEVR OWL drive, unsent mail drafts, and open OWL editors "
    "through the unified action engine: call list_actions to discover permitted actions "
    "(and workspace.tabs.list via read_actions to inspect open editors), describe_action "
    "for full schemas, read_actions for read-only steps, and run_actions for mutating "
    "batches (reversible batches return a batch_id for session.undo). Each call runs in "
    "the user's open ndevr.org approval tab; if it stops responding, ask the user to "
    "bring it back and unlock their computer.")


def server_instructions():
    """The MCP initialize instructions, matching the tool set this server lists."""
    return _SERVER_INSTRUCTIONS_AI if ai_tools_enabled() else _SERVER_INSTRUCTIONS_LEGACY


def tool_defs(session):
    """The tools this session lists: the AI-native set when enabled, otherwise the 4 dispatcher tools."""
    return ai_tool_defs(session) if ai_tools_enabled() else legacy_tool_defs(session)


def required_scope(entry):
    """Mirror web/src/shared/actions/scopes.js requiredScopeForAction()."""
    if not entry or entry.get("ai") == "hidden":
        return None
    explicit = entry.get("scope")
    if isinstance(explicit, str) and explicit:
        return explicit
    runtime = entry.get("runtime") or "editor"
    if runtime == "headless":
        return None
    return "editors:read" if entry.get("effect") == "read" else "editors:edit"


def allowed_by_scopes(entry, session):
    if not entry or entry.get("ai") == "hidden":
        return False
    key = entry.get("key")
    if key in ("session/undo", "session/undo.list"):
        return has_write_scope(session)
    # Every external/destructive action is `ai: confirm`, so the OWL tab asks the person before each run.
    if entry.get("effect") in ("external", "destructive") and entry.get("ai") != "confirm" and not entry.get("scope"):
        return False
    needed = required_scope(entry)
    return bool(needed and session.has(needed))


def _result(structured, is_error=False):
    return {"content": [{"type": "text", "text": json.dumps(structured, indent=1)}],
            "structuredContent": structured, "isError": bool(is_error)}


def _error(text):
    return {"content": [{"type": "text", "text": text}], "isError": True}


def catalog_list(args, session=None):
    """Catalog-backed fallback for list_actions (used when querying static metadata or in unit tests)."""
    args = dict(args or {})
    try:
        limit = int(args.get("limit") or LIST_LIMIT_DEFAULT)
    except (TypeError, ValueError):
        return _error("invalid arguments: limit must be an integer")
    limit = max(1, min(LIST_LIMIT_MAX, limit))
    try:
        rows = action_catalog.search(platform="web", group=args.get("group"), query=args.get("query"), ai_only=True)
    except action_catalog.CatalogMissing:
        return _error("The action catalog is not installed on this server.")
    category = str(args.get("category") or "").strip().lower()
    if category:
        rows = [r for r in rows if str(r.get("category") or "").lower() == category]
    if session is not None:
        rows = [r for r in rows if allowed_by_scopes(r, session)]
    return _result({"actions": [action_catalog.summary(r) for r in rows[:limit]],
                    "count": len(rows), "truncated": len(rows) > limit})


def catalog_describe(args, session=None):
    """Catalog-backed fallback for describe_action."""
    args = dict(args or {})
    ids = args.get("ids")
    keys = [str(k or "").strip() for k in ids[:MAX_STEPS]] if isinstance(ids, list) and ids else [str(args.get("id") or "").strip()]
    if not any(keys):
        return _error("invalid arguments: missing 'id' or 'ids'")
    try:
        out = []
        for raw in keys:
            found = [e for e in action_catalog.describe(raw, platform="web")
                     if action_catalog.ai_visible(e) and (session is None or allowed_by_scopes(e, session))]
            if found:
                out.append({"ok": True, **found[0]})
            else:
                out.append({"ok": False, "id": raw, "error": f"No permitted action '{action_catalog.normalize_key(raw)}'."})
    except action_catalog.CatalogMissing:
        return _error("The action catalog is not installed on this server.")
    if len(keys) == 1 and not isinstance(ids, list):
        if not out[0]["ok"]:
            return _error(out[0]["error"])
        return _result(out[0])
    return _result({"ok": all(item["ok"] for item in out), "actions": out})

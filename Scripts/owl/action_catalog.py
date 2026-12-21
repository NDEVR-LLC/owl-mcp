"""action_catalog.py — read the generated action catalogs (the one command vocabulary).

Every user action is declared once (web `defineActions`, native `CommandSpec`) and generated into
`docs/actions/catalog.web.json` and `docs/actions/catalog.native.json` (schema:
`web/src/shared/actions/catalog.schema.json`). The CLI (`owl actions`) and the MCP sidecar
(`list_actions` / `describe_action`) read those files through this module; neither keeps its own list.

Where the catalogs are found, first match wins:
  1. $OWL_ACTION_CATALOG_DIR                (explicit override)
  2. <this module's dir>/actions/           (bundled next to the CLI: MCP sidecar deploy, a packaged CLI)
  3. <repo>/docs/actions/                   (running from an NDEVR checkout)
"""
import json
import os

PLATFORMS = ("web", "native")
CATALOG_ENV = "OWL_ACTION_CATALOG_DIR"
SUMMARY_FIELDS = ("key", "platform", "group", "verb", "name", "category", "effect", "undo", "ai", "scope", "runtime")

_HERE = os.path.dirname(os.path.abspath(__file__))
_CACHE = {}
_SCOPES_CACHE = {}


class CatalogMissing(RuntimeError):
    """No catalog file for a platform in any known location."""


def _candidates(platform, name=None):
    name = name or f"catalog.{platform}.json"
    override = os.environ.get(CATALOG_ENV)
    if override:
        yield os.path.join(override, name)
    yield os.path.join(_HERE, "actions", name)
    if os.path.isfile(__file__):
        yield os.path.normpath(os.path.join(_HERE, "..", "..", "docs", "actions", name))


def _read(path):
    """Read a file from disk or from inside a zipapp (owl.pyz), whose loader serves archive paths."""
    loader = globals().get("__loader__")
    get_data = getattr(loader, "get_data", None)
    if get_data is not None and not os.path.isfile(path):
        return get_data(path)
    with open(path, "rb") as f:
        return f.read()


def load(platform):
    """Return {key: entry} for one platform; each entry gains `key` and `platform`."""
    if platform not in PLATFORMS:
        raise ValueError(f"unknown platform '{platform}' (one of: {', '.join(PLATFORMS)})")
    if platform in _CACHE:
        return _CACHE[platform]
    tried = []
    for path in _candidates(platform):
        tried.append(path)
        try:
            raw = _read(path)
        except (OSError, IOError):
            continue
        doc = json.loads(raw.decode("utf-8"))
        commands = doc.get("commands") if isinstance(doc, dict) else None
        if doc.get("platform") != platform or not isinstance(commands, dict):
            raise ValueError(f"{path} is not a {platform} action catalog")
        raw_scopes = doc.get("scopes")
        _SCOPES_CACHE[platform] = dict(raw_scopes) if isinstance(raw_scopes, dict) else {}
        out = {}
        for key, entry in commands.items():
            row = dict(entry)
            row["key"] = key
            row["platform"] = platform
            out[key] = row
        _CACHE[platform] = out
        return out
    raise CatalogMissing(f"the {platform} action catalog was not found (looked in: {', '.join(tried)}); "
                         f"run from an NDEVR checkout or set {CATALOG_ENV} to a folder holding "
                         f"catalog.web.json and catalog.native.json")


AI_TOOLS_FILE = "ai-tools.json"
_AI_TOOLS_CACHE = []


def ai_tools():
    """The generated AI-native tool set (docs/actions/ai-tools.json, written by web/scripts/check-ai-tools.mjs):
    [{tool: <MCP tool object>, scopes: [...], covers: [...], tokens: n}, ...]."""
    if _AI_TOOLS_CACHE:
        return _AI_TOOLS_CACHE[0]
    tried = []
    for path in _candidates("web", AI_TOOLS_FILE):
        tried.append(path)
        try:
            raw = _read(path)
        except (OSError, IOError):
            continue
        doc = json.loads(raw.decode("utf-8"))
        tools = doc.get("tools") if isinstance(doc, dict) else None
        if doc.get("schema_version") != 1 or not isinstance(tools, list):
            raise ValueError(f"{path} is not an AI tool set")
        _AI_TOOLS_CACHE.append(tools)
        return tools
    raise CatalogMissing(f"{AI_TOOLS_FILE} was not found (looked in: {', '.join(tried)}); "
                         f"run from an NDEVR checkout or set {CATALOG_ENV}")


def scopes(platform="web"):
    """Return {scope_id: {title, description}} declared in the platform's action catalog."""
    load(platform)
    return dict(_SCOPES_CACHE.get(platform) or {})


def entries(platform=None):
    """All entries, web then native, sorted by key within each platform."""
    rows = []
    for p in ([platform] if platform else PLATFORMS):
        catalog = load(p)
        rows.extend(catalog[k] for k in sorted(catalog))
    return rows


def ai_visible(entry):
    return entry.get("ai") != "hidden"


def normalize_key(key):
    """Accept `group/verb` (catalog key) or the web source id `group.verb`."""
    key = str(key or "").strip()
    if "/" in key or "." not in key:
        return key
    group, _, verb = key.partition(".")
    return f"{group}/{verb}"


def search(platform=None, group=None, query=None, ai_only=False):
    """Entries matching every given filter. `query` is a case-insensitive substring of key, name or help."""
    needle = str(query or "").strip().lower()
    group = str(group or "").strip().lower()
    out = []
    for entry in entries(platform):
        if group and entry.get("group") != group:
            continue
        if ai_only and not ai_visible(entry):
            continue
        if needle and needle not in " ".join(
                (entry["key"], str(entry.get("name") or ""), str(entry.get("help") or ""))).lower():
            continue
        out.append(entry)
    return out


def describe(key, platform=None):
    """Every entry with this key (a shared verb exists on both platforms)."""
    key = normalize_key(key)
    return [load(p)[key] for p in ([platform] if platform else PLATFORMS) if key in load(p)]


def summary(entry):
    return {field: entry.get(field) for field in SUMMARY_FIELDS}


def groups(platform=None):
    """{group: count} across the selected catalogs."""
    counts = {}
    for entry in entries(platform):
        counts[entry["group"]] = counts.get(entry["group"], 0) + 1
    return dict(sorted(counts.items()))

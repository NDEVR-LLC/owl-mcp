# How the gateway handles a request

## Discovery and sign-in

The two hosted URLs use separate gateway processes. Each has its own OAuth issuer, callback, Connect registration and state directory. The reverse proxy maps the external endpoint and its OAuth routes to the handler's internal `/api/owl/mcp` prefix. The external URL determines the issuer and the resource metadata advertised to clients.

| Unauthenticated request | Public discovery | Sign-in during setup |
| --- | --- | --- |
| `initialize`, `ping`, `tools/list` | HTTP 200 | HTTP 401 |
| `notifications/initialized` | HTTP 202 | HTTP 401 |
| `resources/list`, `resources/templates/list`, `prompts/list` | Empty lists | HTTP 401 |
| `tools/call`, `resources/read`, `prompts/get` | HTTP 401 | HTTP 401 |

An expired or malformed Authorization header returns 401 even on the public discovery route. A successful anonymous listing gives the client schemas only. It creates no session and grants no access to OWL content.

1. The client follows the protected resource metadata in the OAuth challenge. It can register dynamically or use a configured client registration.
2. The gateway validates the redirect URI and authorization request. Public clients use PKCE with S256. The gateway starts a separate OWL Connect authorization and passes the browser a relay secret in the URL fragment.
3. The user reviews the requested scopes and approves in OWL. The gateway redeems the Connect code, then returns a single-use authorization code to the MCP client.
4. The client exchanges that code for an opaque access token. The gateway resolves it to a Connect session and filters the available tools by scope.
5. The gateway seals requests for the approving tab. The tab checks the requested action and prompts the user for operations that require confirmation. It sends the result back through the encrypted relay. The gateway opens the result and returns it to the MCP client.

The gateway and the client can see tool inputs and returned content. The OWL relay transports encrypted messages between the gateway and the approving browser. Closing the tab, an expired grant or a gateway restart can require reconnection.

## Configuration

| Environment variable | Purpose |
| --- | --- |
| `OWL_MCP_PUBLIC_URL` | Full external MCP URL. Use the exact URL registered for this issuer. |
| `OWL_MCP_BASE` | Upstream OWL API base. Defaults to `https://ndevr.org/api`. |
| `OWL_MCP_PORT` | Listener port, default 8790. Keep the listener on loopback behind a TLS proxy. |
| `OWL_MCP_TOKEN_DB` | Private SQLite path for dynamic client registrations and legacy token records. Use a separate path for each instance. |
| `OWL_MCP_AI_TOOLS` | Set to `1` for the typed MCP tools. The default exposes the four action dispatchers after sign-in. |
| `OWL_MCP_PUBLIC_DISCOVERY` | With typed tools enabled, `1` allows public discovery, `catalog` allows only anonymous tool listing, and unset requires sign-in during setup. |
| `OWL_MCP_READ_ONLY` | Set to `1` to advertise only `files:read`. Match the upstream registration to that scope. |
| `OWL_MCP_CONNECT_CLIENT_ID`, `OWL_MCP_CONNECT_CLIENT_SECRET` | Issuer-specific credentials for OWL Connect. Register the exact callback at the public URL plus `/oauth/callback`. |

Keep secrets and databases outside the checkout. Access tokens, pending OAuth grants and relay secrets live in process memory. [Legacy token storage](../Scripts/owl-mcp/mcp_tokens.py) supports inspecting and revoking old owner records. The legacy minting endpoint returns HTTP 410.

## What this snapshot includes

- The gateway, tests and [registry manifest](../Scripts/owl-mcp/server.json) use their original directory layout. The local smoke test in the README uses the internal route. A real deployment also needs the OWL consent page, a Connect registration, the file server and HTTPS routing.
- [The OWL HTTP client](../Scripts/owl/owl_core.py) contains the gateway subset of the shared client. Each instance starts with empty credentials. CLI configuration, password retrieval and automatic account login are excluded. The relay uses the shared message framing and crypto routines. The tests run the standard library path with optional site packages disabled.
- [The typed tool definitions](actions/ai-tools.json) come from the OWL action registry. An entry with no covered actions, such as `send`, is omitted from discovery. Sending mail is unavailable.
- [The web catalog excerpt](actions/catalog.web.json) includes six OAuth scopes and 18 entries for files, drafts, session undo and workspace discovery. Live editor actions are resolved by the approving tab. The offline catalog omits the full editor command set.
- Production configuration, deployment automation, client submissions, user data and the surrounding OWL application are outside this repository.

# NDEVR OWL MCP gateway

Connect an MCP client to OWL to search files, read documents, organize a drive and prepare unsent mail drafts. The user approves access in an OWL browser tab. That tab runs the requested operations and must stay open.

This repository contains the Python gateway for `org.ndevr/owl` version **0.8.1**. You can run the tests and inspect the tool catalog locally without an OWL account. Live operations depend on OWL Connect and the OWL web app.

## Choose a hosted endpoint

Use Streamable HTTP. Pick one URL per connection.

| Client behavior | URL | First sign-in prompt |
| --- | --- | --- |
| Can discover tools before signing in | `https://ndevr.org/api/owl/mcp-public` | First protected request |
| Expects an OAuth challenge during setup, including Grok | `https://ndevr.org/api/owl/mcp` | Initialization |

The public catalog describes **search**, **read**, **create**, **organize**, **share**, **delete** and **undo**. Every tool call requires an authorized session. After sign-in, the grant determines which tools appear. If you change endpoints, sign in again.

[Hosted setup](https://ndevr.org/mcp/) · [Registry manifest](Scripts/owl-mcp/server.json) · [Gateway design and configuration](docs/gateway.md)

## Run the tests

From the repository root, use Python 3.11 or newer with SQLite support.

```sh
python3 test.py
```

The runner uses isolated Python processes, temporary databases and loopback servers. The OAuth tests simulate an approving browser and the Connect service. They exercise real HTTP handlers, redirects, PKCE and encrypted relay messages. No packages, account credentials or external services are required.

## Inspect discovery locally

Run this in a terminal with no OWL credentials configured. This example uses a temporary database, binds to loopback and points the upstream API at an unused local port.

```sh
state=$(mktemp -d)
OWL_MCP_TOKEN_DB="$state/test.sqlite" \
OWL_MCP_BASE=http://127.0.0.1:1 \
OWL_MCP_PUBLIC_URL=http://127.0.0.1:8790/api/owl/mcp \
OWL_MCP_AI_TOOLS=1 OWL_MCP_PUBLIC_DISCOVERY=1 \
python3 Scripts/owl-mcp/mcp_server.py --host 127.0.0.1 --port 8790
```

In another terminal, run the following requests. Expect HTTP 200 with the seven tool definitions, then HTTP 401 with a `WWW-Authenticate` header. The second request stops before executing a search.

```sh
url=http://127.0.0.1:8790/api/owl/mcp
curl -i -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "$url"
curl -i -H 'Content-Type: application/json' --data '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"query":"example"}}}' "$url"
```

Stop with Ctrl-C. To try sign-in during setup, restart with `OWL_MCP_PUBLIC_DISCOVERY=0`. Both requests should now return 401. The local demo has no Connect registration, so a full sign-in requires the test fixtures or a configured deployment.

## Review the source

| Area | Start here |
| --- | --- |
| Request handling and discovery | [mcp_server.py](Scripts/owl-mcp/mcp_server.py) |
| Client registration, consent, codes and sessions | [mcp_oauth.py](Scripts/owl-mcp/mcp_oauth.py) |
| Tool definitions and scope checks | [mcp_actions.py](Scripts/owl-mcp/mcp_actions.py) and [tool catalog](docs/actions/ai-tools.json) |
| Browser relay | [mcp_connect.py](Scripts/owl-mcp/mcp_connect.py) and [message framing](Scripts/owl/connect_relay.py) |
| Tests | [OAuth](Scripts/owl-mcp/test_mcp_oauth.py), [server](Scripts/owl-mcp/test_mcp_server.py) and [client isolation](Scripts/owl-mcp/test_gateway_client.py) |

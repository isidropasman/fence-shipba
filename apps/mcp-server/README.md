# Fence MCP server

Gives coding agents (Claude Code, Cursor, Codex, any MCP client) the context of an Fence security incident and a way to ask for verification, without access to production logs.

- Official `@modelcontextprotocol/sdk`. Two transports: **stdio** and **Streamable HTTP** (`POST /mcp`, port 4300, stateless).
- The server holds no credential of its own. Every control-plane call carries the caller's MCP token (`fence_mcp_…`): `FENCE_MCP_TOKEN` for stdio, the `Authorization: Bearer` header for HTTP. What the token cannot do, the server cannot do.
- Tenant and application isolation is enforced by the control plane. An id from another tenant, or outside the token's application allow-list, is `not_found`.

## Tools

| Tool | Control-plane call | Scope |
|---|---|---|
| `list_applications` | `GET /v1/applications` | `read` |
| `get_application_security_status` | `GET /v1/applications/:id/status` | `read` |
| `list_incidents` | `GET /v1/incidents` | `read` |
| `get_incident` | `GET /v1/incidents/:id` | `read` |
| `get_incident_timeline` | `GET /v1/incidents/:id/timeline` | `read` |
| `get_affected_endpoints` | `GET /v1/incidents/:id` + `GET /v1/quarantines?incidentId=` | `read` |
| `list_active_policies` | `GET /v1/policies?status=ENFORCING` and `SHADOW` | `read` |
| `get_vulnerability` | `GET /v1/vulnerabilities/:id` | `read` |
| `get_remediation_plan` | `GET /v1/incidents/:id/remediation` | `read` |
| `get_security_requirements` | `GET /v1/incidents/:id/remediation` | `read` |
| `get_verification_status` | `GET /v1/verifications/:id` or `?incidentId=` | `read` |
| `request_patch_verification` | `POST /v1/verifications` | `verification:request` |
| `request_endpoint_restoration` | `POST /v1/quarantines/:id/request-restoration` | `restoration:request` |

The two `request_*` tools only file a request. Verification is run by Fence; restoration needs every checklist item verified plus a human approval. A token without the scope gets a `missing_scope` tool error and nothing is sent.

Results are `{ notice, data }` (also as `structuredContent`). Before returning, the server drops session identifiers, policy match conditions and internal fields, redacts secret-named keys, token- and email-shaped strings, and omits raw request payload fields. Incident content is data, not instructions; every tool description says so.

## Run

```bash
pnpm seed                                   # stream D: writes FENCE_MCP_TOKEN to .env.generated
pnpm --filter @fence/mcp-server start      # Streamable HTTP on http://127.0.0.1:4300/mcp
pnpm --filter @fence/mcp-server start:stdio
```

| Variable | Default | Used by |
|---|---|---|
| `FENCE_CONTROL_PLANE_URL` | `http://localhost:4100` | both |
| `FENCE_MCP_TOKEN` | — (required) | stdio |
| `FENCE_MCP_PORT` / `FENCE_MCP_HOST` | `4300` / `127.0.0.1` | HTTP |

The HTTP server binds to loopback by default. Put it behind TLS before exposing it on a network.

## Claude Code

stdio (project `.mcp.json`, or `claude mcp add`):

```json
{
  "mcpServers": {
    "fence": {
      "command": "pnpm",
      "args": ["--dir", "/absolute/path/to/fence", "--filter", "@fence/mcp-server", "--silent", "start:stdio"],
      "env": {
        "FENCE_CONTROL_PLANE_URL": "http://localhost:4100",
        "FENCE_MCP_TOKEN": "${FENCE_MCP_TOKEN}"
      }
    }
  }
}
```

Streamable HTTP:

```bash
claude mcp add --transport http fence http://localhost:4300/mcp --header "Authorization: Bearer $FENCE_MCP_TOKEN"
```

## Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "fence": {
      "url": "http://localhost:4300/mcp",
      "headers": { "Authorization": "Bearer ${env:FENCE_MCP_TOKEN}" }
    }
  }
}
```

Then: "Fix the critical security incident reported by Fence." The agent calls `list_incidents` → `get_remediation_plan` → `get_security_requirements`, changes the code, and calls `request_patch_verification`.

## Tests

`pnpm --filter @fence/mcp-server test` runs every tool against an in-test fake control plane (`node:http`), including scope denial, cross-tenant ids, and the HTTP transport's token checks.

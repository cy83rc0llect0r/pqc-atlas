# MCP server

PQC Atlas speaks the Model Context Protocol, so an AI client can assess one asset and fetch the result.

| Transport | How |
|---|---|
| HTTP | `POST /mcp` on the hub. Plain JSON responses (no streaming). Works with `mcp-remote`. |
| stdio | `pqc-atlas mcp --data <workspace dir>` (newline-delimited JSON-RPC), against a local workspace. |

## Authentication (HTTP)

Every request needs an API key in the header:

```
Authorization: Bearer <key>
```

Create keys in the web UI after login: **Account and security > API keys and MCP > Create key**. The key is shown once, acts as the
user who created it and reaches only that user's workspace. A browser session cookie does **not** open `/mcp`. Revoking a key, or
disabling the user, stops it at once. In single-user local mode the URL token printed by `serve` is the key.

Client configuration (for example Claude Desktop), with `mcp-remote` bridging to the hub:

```json
{
  "mcpServers": {
    "pqc-atlas": {
      "command": "npx",
      "args": ["mcp-remote", "https://pqc-atlas.example.org/mcp", "--header", "Authorization:${PQC_ATLAS_AUTH}"],
      "env": { "PQC_ATLAS_AUTH": "Bearer <key>" }
    }
  }
}
```

For a hub on plain `http://127.0.0.1` add `--allow-http`. For stdio: `{"command": "pqc-atlas", "args": ["mcp", "--data", "/path/to/workspace"]}`.

## Tools

One asset at a time; there is no bulk operation.

| Tool | Purpose |
|---|---|
| `assess_asset` | `target` (one host or IP, optional port), `authorized_by`, `confirm_authorized: true`, optional `ports`, `wait_seconds` (default 45, max 100). Adds the asset and assesses it now with TLS/SSH handshakes only. Returns when done, or a `job_id` to poll. |
| `get_assessment_status` | `job_id`. Status and steps of the run. |
| `get_assessment_result` | `target`. A findings summary plus a ZIP of every report format (HTML, Markdown, summary, inventory/coverage/CMDB CSV, SARIF, CycloneDX CBOM, SIEM events, run JSON, and a PDF when the server has Chrome or Chromium) as an embedded `application/zip` resource. |

Each asset assessed this way lives in its own group, `mcp-<host>`, so its report contains that asset and nothing else. An asset the
user already keeps in another group is not moved: the tool says so. Authorisation is mandatory and is written to the audit log.

## Shared hubs and private targets

A multi-user hub refuses targets that are, or resolve to, loopback, link-local (including cloud metadata addresses) or private
addresses, so one user cannot probe the machine or cluster the hub runs on. The operator can allow them with
`PQC_ATLAS_ALLOW_PRIVATE_TARGETS=1`. This applies to the web UI too.

## Honesty

A result states what was observed. "No findings" is not "secure": the summary includes coverage, and the reports list what could not be reached.

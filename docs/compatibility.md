# MCP client compatibility

A client is listed as **Verified** only when the server was actually run in it. Each test records the date, the
client version, the transport and the features that were exercised. Every other client is **Not yet verified**: its
configuration follows the vendor's documentation and hasn't been confirmed.

Transport: **stdio only**. Remote HTTP is not available in this release.

## Verified to work

| Client | Version | Date | Transport | Verified | Not verified |
|---|---|---|---|---|---|
| Claude Code (CLI, headless `-p`) | 2.1.353 | 2026-12-24 | stdio | The server connected; all 8 tools were listed; `list_standards`, `assess`, `classify_schema` and `review_schema_change` were called and their text results used correctly; a project outside `--allow-root` was refused as a tool error | Prompts, elicitation (live-check authorisation), the other 4 tools from this client |
| Claude desktop app, Code tab (project `.mcp.json`) | 19.56994.1 (2725f4) | 2026-12-24 | stdio | The server connected; all 8 tools were listed; `assess`, `classify_schema`, `review_schema_change` (a card security code column blocked, a mobile number column not blocked) and `generate_register` were called and their text results used correctly, with the register presented as a draft | Prompts, elicitation (live-check authorisation), `list_standards`, `init_config`, `diff_schema`, `check_retention`; the chat side of the app (`claude_desktop_config.json`) |
| MCP TypeScript SDK client (automated tests, `tests/mcp`, Node 22.24.0 and 24.24.0) | @modelcontextprotocol/sdk 1.32.3 | 2026-12-24 | stdio | All 8 tools called; tools annotated read-only; both prompts listed and one rendered; argument validation; refusal of projects outside `--allow-root`; nothing but JSON-RPC on stdout; CLI JSON equal to MCP JSON; elicitation (accept proceeds, decline/cancel refuse, no capability → terminal `authorize`, nothing persisted) | — |

Results are returned as text content only, with no `structuredContent`. MCP elicitation is tested with the SDK
client only, not yet with an AI client's own approval dialog. Clients without elicitation can authorise live
checks with `governance-mcp authorize` in a terminal.

## Not yet verified (setup taken from each app's documentation)

| Client | Where the configuration goes |
|---|---|
| Claude desktop app, chat | `claude_desktop_config.json`, `mcpServers` |
| Cursor | `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` |
| Antigravity | the editor's MCP server settings |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| VS Code (Copilot) | `.vscode/mcp.json`, `servers` |
| Gemini CLI | `~/.gemini/settings.json`, `mcpServers` |
| Codex CLI | `~/.codex/config.toml`, `[mcp_servers.governance]` |

Every client uses the same command:

```json
{
  "mcpServers": {
    "governance": {
      "command": "node",
      "args": ["/path/to/governance-mcp/dist/cli/main.js", "serve", "--allow-root", "/path/to/projects"]
    }
  }
}
```

## How to record a test

To move a client to Verified:
1. Run `list_standards`, `assess` and `review_schema_change` against `tests/fixtures/example-payments`.
2. Record the date, client version, transport, and the features that worked and those not tried.

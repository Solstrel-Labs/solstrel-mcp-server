# Solstrel MCP Server

A local CPU [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server providing **prompt-injection detection** and **6-language EU PII & secrets pseudonymisation** — zero PyTorch, zero GPU, zero external API calls.

## Tools Exposed

| Tool | What it does | Default Model |
|---|---|---|
| `check_prompt_injection` | Classifies untrusted prompts, RAG chunks, emails, or tool descriptions (`allow` / `block` + probability) | `Solstrel-Labs/solstrel-mcp-guard-small` (`35 MB`, `~10 ms` CPU) |
| `pseudonymize_pii` | Replaces 29 EU PII & secret types (`en, de, fr, es, it, nl`, `0.00%` real Python code FPR) with reversible placeholders (`<PERSON_1>`, `<BANK_ACCOUNT_1>`) | `Solstrel-Labs/solstrel-pii-redactor-eu-small` (`35 MB`, `~10 ms` CPU) |
| `restore_pii` | Restores original values from a `restore_map` | Deterministic |

## Install & Run

```bash
pip install solstrel-mcp-server
solstrel-mcp-server
```

Or run directly without installing via `uvx`:

```bash
uvx solstrel-mcp-server
```

## Claude Desktop / Cursor / Windsurf Config

Add to `claude_desktop_config.json` (or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "solstrel-security": {
      "command": "uvx",
      "args": ["solstrel-mcp-server"]
    }
  }
}
```

## License

Apache-2.0 — models and code by [Solstrel Labs](https://github.com/Solstrel-Labs).

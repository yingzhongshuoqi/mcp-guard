# WardCage (`wardcage`)

Local zero-trust MCP security proxy and client configuration scanner for AI coding agents.

`wardcage` scans local MCP configurations across 9 clients (Claude Desktop, Claude Code, Cursor, VS Code / Copilot, Windsurf / Devin, Codex CLI, OpenCode, Antigravity, Hermes) and proxies STDIO and Streamable HTTP servers with RFC 8785 JCS tool pinning, poisoning detection, dynamic taint tracking, secret redaction, OS sandboxing, and a hash-chained SQLite audit ledger.

## Usage

```bash
# Read-only configuration audit
uvx wardcage scan --card

# Interactive offline demo (does not modify local configs)
uvx wardcage demo

# Wrap detected MCP clients transactionally (reversible with `wardcage rollback`)
uvx wardcage setup
```

## Packaging

Platform wheels bundle static `CGO_ENABLED=0` Go binaries built from `yingzhongshuoqi/wardcage` for macOS (`arm64`, `x86_64`), Linux (`x86_64`, `aarch64`), and Windows (`amd64`, `arm64`).

## License

Apache-2.0 — [yingzhongshuoqi/wardcage](https://github.com/yingzhongshuoqi/wardcage).

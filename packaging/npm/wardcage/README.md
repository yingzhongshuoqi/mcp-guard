# WardCage (`wardcage`)

Local zero-trust MCP security proxy and client configuration scanner for AI coding agents.

`wardcage` scans local MCP configurations across 9 clients (Claude Desktop, Claude Code, Cursor, VS Code / Copilot, Windsurf / Devin, Codex CLI, OpenCode, Antigravity, Hermes) and proxies STDIO and Streamable HTTP servers with RFC 8785 JCS tool pinning, poisoning detection, dynamic taint tracking, secret redaction, OS sandboxing, and a hash-chained SQLite audit ledger.

## Usage

```bash
# Read-only configuration audit
npx wardcage scan --card

# Interactive offline demo (does not modify local configs)
npx wardcage demo

# Wrap detected MCP clients transactionally (reversible with `wardcage rollback`)
npx wardcage setup
```

## Packaging

Platform binaries are distributed as `optionalDependencies` (`@wardcage/cli-{darwin,linux,win32}-{x64,arm64}`) with no `postinstall` or `install` scripts. Only the static `CGO_ENABLED=0` Go binary matching your OS and CPU architecture is installed.

## License

Apache-2.0 — [yingzhongshuoqi/wardcage](https://github.com/yingzhongshuoqi/wardcage).

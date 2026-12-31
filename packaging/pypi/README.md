# WardCage (`wardcage`)

**Zero-trust local MCP security gateway and policy control plane for AI coding agents.**

WardCage audits local MCP client configurations across 9 AI coding clients (Claude Desktop, Claude Code, Cursor, VS Code / Copilot, Windsurf / Devin, Codex CLI, OpenCode, Antigravity, Hermes) and protects local STDIO and remote Streamable HTTP MCP servers with RFC 8785 JCS tool pinning, static poisoning detection, dynamic taint tracking, secret redaction, OS-level sandboxing, and a hash-chained SQLite audit ledger.

## Quick Start with `uvx` / `pip`

```bash
# 3-second read-only audit with shareable redacted security card
uvx wardcage scan --card

# Interactive offline sandbox demo (touches zero real configs)
uvx wardcage demo

# Protect detected MCP clients transactionally (reversible anytime)
uvx wardcage setup
```

## Packaging

Platform wheels wrap the static `CGO_ENABLED=0` Go binaries built from source (`yingzhongshuoqi/wardcage`) for macOS (`arm64`, `x86_64`), Linux (`x86_64`, `aarch64`), and Windows (`amd64`, `arm64`).

## License

Apache-2.0 — see [yingzhongshuoqi/wardcage](https://github.com/yingzhongshuoqi/wardcage).
